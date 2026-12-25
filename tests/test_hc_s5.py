"""hunt-context S5 (criteria 33-37): the `anthropic` history and the reports."""

from __future__ import annotations

import copy
import itertools
from pathlib import Path
from typing import Any

import pytest

from assay.hunt import compactor, context, ledger, taskrun, taskview
from assay.hunt.compactor import Compactor
from assay.hunt.driver import ClaudeCodeDriver, DriverFailed
from assay.hunt.histories import ANTHROPIC
from assay.hunt.settings import HuntSettings
from assay.hunt.tasks import free_task
from assay.hunt.tools import HuntLog
from assay.redact import Redactor
from tests.hc_helpers import make_tools, result


def conv(turns: int, size: int) -> list[dict[str, Any]]:
    """A Messages-API history: brief, then (assistant tool_use, user tool_result) pairs."""
    messages: list[dict[str, Any]] = [{"role": "user", "content": "brief"}]
    for i in range(1, turns + 1):
        messages.append(
            {
                "role": "assistant",
                "content": [
                    {"type": "text", "text": "ok"},
                    {
                        "type": "tool_use",
                        "id": f"t{i}",
                        "name": "box_exec",
                        "input": {"command": f"cmd {i}"},
                    },
                ],
            }
        )
        messages.append(
            {
                "role": "user",
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": f"t{i}",
                        "content": result("x" * size, code=i % 3),
                        "is_error": i % 5 == 0,
                    }
                ],
            }
        )
    return messages


class Backend:
    owns_history = True
    history = ANTHROPIC

    def __init__(self, messages: list[dict[str, Any]]) -> None:
        self.messages = messages


# -- criterion 33 ------------------------------------------------------------------------------


def test_c33_prune_keeps_ids_and_is_error_and_is_idempotent() -> None:
    messages = conv(12, 2000)
    before = copy.deepcopy(messages)
    done = context.maybe_prune(messages, ANTHROPIC, 4000, lambda s: s)
    assert done.count > 0 and done.tokens_after < done.tokens_before
    for old, new in zip(before, messages, strict=True):
        assert old["role"] == new["role"]
        if old["role"] == "user" and isinstance(old["content"], list):
            for o, n in zip(old["content"], new["content"], strict=True):
                assert (o["tool_use_id"], o["is_error"], o["type"]) == (
                    n["tool_use_id"],
                    n["is_error"],
                    n["type"],
                )
        else:
            assert old == new  # assistant turns and the brief are never touched
    first = messages[2]["content"][0]["content"]
    assert "step 1 box_exec exit=1 cmd=cmd 1 out=xxx" in first and "field=pruned" in first
    again = copy.deepcopy(messages)
    assert context.maybe_prune(messages, ANTHROPIC, 4000, lambda s: s).count == 0
    assert messages == again


def test_c33_the_last_six_turns_stay_whole() -> None:
    messages = conv(12, 2000)
    before = copy.deepcopy(messages)
    context.maybe_prune(messages, ANTHROPIC, 1000, lambda s: s)
    assert messages[-12:] == before[-12:]


def test_c33_the_ledger_rides_as_a_text_block_in_the_last_user_message(tmp_path: Path) -> None:
    tools = make_tools(tmp_path)
    for i in range(1, 13):
        tools.box_exec(f"cmd {i}")
    backend = Backend(conv(12, 2000))
    c = Compactor(tools, backend, 4000)
    c.before_turn()
    last = backend.messages[-1]
    assert last["role"] == "user" and last["content"][0]["type"] == "tool_result"
    assert last["content"][-1]["type"] == "text" and last["content"][-1]["text"].startswith(
        ledger.HEADER
    )
    roles = [m["role"] for m in backend.messages]
    assert all(a != b for a, b in itertools.pairwise(roles))  # no two in a row
    # grow again and prune again: still one ledger
    for i in range(13, 25):
        backend.messages += conv(24, 2000)[1 + 2 * (i - 1) : 3 + 2 * (i - 1)]
    c.before_turn()
    texts = [
        b
        for m in backend.messages
        if isinstance(m["content"], list)
        for b in m["content"]
        if b.get("type") == "text" and b["text"].startswith(ledger.HEADER)
    ]
    assert len(texts) == 1 and tools.stats.ledger == 2


# -- criterion 34 ------------------------------------------------------------------------------


def test_c34_claude_code_gets_no_hook_and_says_so_once(tmp_path: Path) -> None:
    tools = make_tools(tmp_path)

    class Own:
        owns_history = False

    settings = HuntSettings("claude-code", "m", 5, 5, 1.0, context_tokens=4000)
    assert compactor.make(tools, Own(), settings) is None and tools.stream_limit == 20_000

    def no_popen(*a: Any, **k: Any) -> Any:
        raise OSError(2, "no such file")

    endpoint = type("E", (), {"tools": tools, "url": "http://x", "token": "t"})()
    for _ in range(2):
        drv = ClaudeCodeDriver(settings, lambda e: None, {}, popen=no_popen)
        with pytest.raises(DriverFailed):
            drv.start("brief", endpoint)  # type: ignore[arg-type]
    log = (tmp_path / "logs" / "hunter.jsonl").read_text()
    assert log.count("context: driver manages its own context") == 1


# -- criteria 35, 36 ---------------------------------------------------------------------------


def records(*contexts: dict[str, Any] | None) -> list[taskrun.Record]:
    out = []
    for c in contexts:
        r = taskrun.Record(free_task())
        r.context = c
        out.append(r)
    return out


STATS = {
    "pruned": 4,
    "chars_freed": 12000,
    "ledger": 2,
    "repeats": 1,
    "refused": 2,
    "notice_at_step": 9,
    "peak_tokens": 5000,
}


def test_c35_summary_line_only_when_a_number_is_above_zero() -> None:
    quiet = taskrun.summary_line(records(None), free_only=True)
    assert "context:" not in quiet
    text = taskrun.summary_line(records(STATS, {**STATS, "pruned": 1}), free_only=True)
    assert (
        text.splitlines()[-1]
        == "  context: pruned 5 outputs (~6000 tokens), ledger 4 times, repeats 6"
    )


def test_c35_json_and_ledger_carry_context_under_the_hunter_entry() -> None:
    doc = taskrun.document("queue", "d", records(STATS))
    assert taskview.json_entries(doc)["context"] == {
        "pruned": 4,
        "chars_freed": 12000,
        "ledger": 2,
        "repeats": 1,
        "refused": 2,
    }
    assert taskview.ledger_entries(doc)["context"]["pruned"] == 4
    empty = taskrun.document("queue", "d", records(None))
    assert "context" not in taskview.json_entries(
        empty
    ) and "context" not in taskview.ledger_entries(empty)


def test_c36_tasks_json_has_context_only_for_a_task_with_activity() -> None:
    doc = taskrun.document("queue", "d", records(STATS, None))
    assert doc["tasks"][0]["context"] == STATS
    assert "context" not in doc["tasks"][1]


def test_c36_an_older_run_without_context_reads_as_absent(tmp_path: Path) -> None:
    doc = taskrun.document("queue", "d", records(None))
    taskrun.write(tmp_path, doc, Redactor())
    read = taskview.read(tmp_path)
    assert read is not None and taskrun.context_sums(read["tasks"]) is None


# -- criterion 37 ------------------------------------------------------------------------------


def test_c37_the_hunt_view_ignores_context_events(tmp_path: Path) -> None:
    from assay.web.hunt_view import build_timeline

    hunt = tmp_path / "findings.run" / "hunt"
    log = HuntLog(hunt, Redactor())
    log.event({"type": "user", "text": "brief"})
    log.event({"type": "assistant", "text": "hi", "tool_calls": []})

    def page() -> Any:
        return build_timeline(tmp_path, "T-free", None)

    base = page()
    log.context("prune", "context: pruned 4 outputs, ~3100 tokens freed", pruned=4)
    log.context("ledger", "context: ledger injected (18 rows)", rows=18)
    log.context("repeat", "repeat: refused command 3 times", refused=3)
    again = page()
    assert again == base and base is not None
