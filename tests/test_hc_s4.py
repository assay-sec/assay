"""hunt-context S4 (criteria 25-32): the code-built ledger after a prune."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from assay.hunt import ledger
from assay.hunt.compactor import Compactor
from assay.hunt.histories import OPENAI
from assay.hunt.tools import HuntTools
from assay.redact import Redactor, mask_secrets
from tests.hc_helpers import Box, history, make_tools


def ex(method: str, path: str, status: int, **more: Any) -> dict[str, Any]:
    return {"method": method, "path": path, "status": status, "label": "task:T-1", **more}


def ident(s: str) -> str:
    return s


# -- criterion 25 ------------------------------------------------------------------------------


def test_c25_a_row_per_box_exec_built_by_code(tmp_path: Path) -> None:
    box = Box({"curl   -s $TARGET_URL/a": (22, "not found " + "z" * 300, "")})
    tools = make_tools(tmp_path, box=box)
    tools.box_exec("curl   -s $TARGET_URL/a")
    tools.report_finding(
        "t", "dast", "low", "CWE-1", {"method": "GET", "url": "x", "param": ""}, "d", "p"
    )
    tools.box_exec("id")
    assert [r.step for r in tools.rows] == [1, 3]
    first = tools.rows[0]
    assert first.command == "curl -s $TARGET_URL/a" and first.code == 22
    assert first.out.startswith("not found z") and len(first.out) == 120
    assert len(first.sig) == 16


# -- criteria 26, 28, 31 -----------------------------------------------------------------------


class Backend:
    owns_history = True
    history = OPENAI

    def __init__(self, messages: list[dict]) -> None:
        self.messages = messages


class Recorded(Box):
    """A box whose session also holds a recording."""

    def __init__(self, every: Any) -> None:
        super().__init__()
        self.every = every
        self.reads = 0

    def collect_recording(self) -> Any:
        self.reads += 1
        if isinstance(self.every, Exception):
            raise self.every
        return self.every


def over_budget(tools: HuntTools) -> Backend:
    for i in range(1, 13):
        tools.box_exec(f"cmd {i}")
    return Backend(history(12, 2000))


def test_c26_a_prune_reads_the_recorder_once_and_appends_one_framed_user_message(
    tmp_path: Path,
) -> None:
    rec = Recorded(
        [ex("GET", "/a", 404), ex("GET", "/a", 404), {**ex("GET", "/x", 200), "label": "setup"}]
    )
    tools = make_tools(tmp_path, box=rec)
    tools.session = rec  # type: ignore[assignment]
    tools.recording_label = "task:T-1"
    backend = over_budget(tools)
    Compactor(tools, backend, 4000).before_turn()
    assert rec.reads == 1
    last = backend.messages[-1]
    assert last["role"] == "user" and last["content"].startswith(ledger.HEADER)
    assert "field=ledger]]" in last["content"] and "GET /a -> 404 x2 failed" in last["content"]
    assert "/x" not in last["content"]  # another label
    assert tools.stats.ledger == 1


def test_c28_a_second_ledger_replaces_the_first(tmp_path: Path) -> None:
    rec = Recorded([ex("GET", "/a", 200)])
    tools = make_tools(tmp_path, box=rec)
    tools.session = rec  # type: ignore[assignment]
    backend = over_budget(tools)
    c = Compactor(tools, backend, 4000)
    c.before_turn()
    for i in range(13, 25):  # the history grows again past the budget
        backend.messages += [
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {
                        "id": f"n{i}",
                        "type": "function",
                        "function": {
                            "name": "box_exec",
                            "arguments": json.dumps({"command": f"cmd {i}"}),
                        },
                    }
                ],
            },
            {
                "role": "tool",
                "tool_call_id": f"n{i}",
                "content": json.dumps({"stdout": "y" * 2000, "exit_code": 0}),
            },
        ]
    c.before_turn()
    ledgers = [m for m in backend.messages if str(m.get("content")).startswith(ledger.HEADER)]
    assert len(ledgers) == 1 and tools.stats.ledger == 2
    assert backend.messages[-1] is ledgers[0]


def test_c31_nothing_pruned_no_ledger(tmp_path: Path) -> None:
    rec = Recorded([ex("GET", "/a", 200)])
    tools = make_tools(tmp_path, box=rec)
    tools.session = rec  # type: ignore[assignment]
    backend = Backend(history(2, 100))
    before = copy.deepcopy(backend.messages)
    Compactor(tools, backend, 4000).before_turn()
    assert backend.messages == before and rec.reads == 0
    # over the budget but every output is within the 300-character floor: still nothing
    from tests.hc_helpers import turn

    msgs = [{"role": "user", "content": "u" * 20000}]
    for i in range(1, 13):
        msgs += turn(i, 0, body="s" * 300)
    small = Backend(msgs)
    Compactor(tools, small, 4000).before_turn()
    assert not any(str(m["content"]).startswith(ledger.HEADER) for m in small.messages)


# -- criterion 27 ------------------------------------------------------------------------------


def test_c27_exchanges_merge_by_method_path_status_and_mark_failures() -> None:
    text, shown = ledger.render(
        [],
        [
            ex("GET", "/a", 404),
            ex("GET", "/a?x=1", 404, query="x=1"),
            ex("GET", "/a", 404),
            ex("POST", "/login", 200, req_body_head="user=a&pass=b"),
            ex("POST", "/j", 500, req_body_head='{"id": 1, "q": 2}'),
        ],
        ident,
    )
    lines = text.splitlines()
    assert lines[0] == "POST /j -> 500 x1 params=id,q failed"  # newest first
    assert "POST /login -> 200 x1 params=user,pass" in lines
    assert "GET /a -> 404 x3 params=x failed" in lines
    assert shown == 3


def test_c27_at_most_forty_rows_newest_first() -> None:
    exchanges = [ex("GET", f"/p{i}", 200) for i in range(41)]
    text, shown = ledger.render([], exchanges, ident)
    lines = text.splitlines()
    assert shown == 40 and lines[0] == "GET /p40 -> 200 x1" and "GET /p1 -> 200 x1" in lines
    assert "GET /p0 -> 200 x1" not in lines
    assert lines[-1] == "[ledger cut: 1 rows not shown]"


def test_c27_at_most_three_thousand_characters_cut_at_a_whole_row() -> None:
    exchanges = [ex("GET", "/" + "q" * 100 + str(i), 200) for i in range(40)]
    text, shown = ledger.render([], exchanges, ident)
    body, marker = text.rsplit("\n", 1)
    assert len(body) <= ledger.MAX_CHARS and marker.startswith("[ledger cut: ")
    assert shown == len(body.splitlines()) and all(
        line.endswith("x1") for line in body.splitlines()
    )


def _sized_rows(n: int, last_extra: int = 0) -> list[dict]:
    """n exchanges whose lines are 99 characters (100 with the newline); the oldest gets extra."""
    pad = 84
    rows = []
    for i in range(n):
        extra = last_extra if i == 0 else 0
        rows.append(ex("GET", "/" + "p" * (pad - 2 + extra) + f"{i:02d}", 200))
    return rows


def test_c27_exactly_three_thousand_characters_is_not_cut() -> None:
    text, shown = ledger.render([], _sized_rows(30), ident)
    assert ledger.MAX_CHARS == 3000
    assert shown == 30 and "ledger cut" not in text
    assert all(len(line) == 99 for line in text.splitlines())


def test_c27_three_thousand_and_one_characters_cut_the_last_row() -> None:
    text, shown = ledger.render([], _sized_rows(30, last_extra=1), ident)
    assert shown == 29
    assert text.splitlines()[-1] == "[ledger cut: 1 rows not shown]"


def test_c27_failed_starts_at_status_four_hundred() -> None:
    exchanges = [ex("GET", "/a", 399), ex("GET", "/b", 400), ex("GET", "/c", 401)]
    text, _ = ledger.render([], exchanges, ident)
    lines = text.splitlines()
    assert "GET /a -> 399 x1" in lines
    assert "GET /b -> 400 x1 failed" in lines and "GET /c -> 401 x1 failed" in lines


def test_c27_failed_command_rows_come_first_then_the_other_commands() -> None:
    rows = [
        ledger.Row(1, "ok", 0, "fine", "h1"),
        ledger.Row(2, "bad", 1, "oops", "h2"),
        ledger.Row(3, "same", 0, "fine", "h1"),  # a repeated hash
        ledger.Row(4, "new", 0, "x", "h4"),
    ]
    lines = ledger.render(rows, [], ident)[0].splitlines()
    assert lines[0].startswith("step 3 ") and lines[0].endswith("failed")
    assert lines[1].startswith("step 2 ") and lines[1].endswith("failed")
    assert lines[2].startswith("step 4 ") and lines[3].startswith("step 1 ")


# -- criterion 29 ------------------------------------------------------------------------------


def test_c29_without_a_recording_the_ledger_has_the_commands_only(tmp_path: Path) -> None:
    for every in (None, RuntimeError("docker down")):
        tools = make_tools(tmp_path / str(type(every)), box=Recorded(every))
        tools.session = tools.session  # the box is the session
        backend = over_budget(tools)
        Compactor(tools, backend, 4000).before_turn()
        content = backend.messages[-1]["content"]
        assert "step 12 exit=0" in content and "->" not in content
        assert "recorder: unavailable" in content
        events = (tmp_path / str(type(every)) / "hunt" / "transcript.jsonl").read_text()
        assert "recorder: unavailable" in events


# -- criteria 30, 32, 42 -----------------------------------------------------------------------


def test_c30_masked_and_no_bodies_or_headers_copied(tmp_path: Path) -> None:
    secret = "hunter2-SECRET-VALUE"
    rec = Recorded(
        [
            ex(
                "POST",
                "/login",
                200,
                req_body_head=f"password={secret}&u=a",
                req_headers={"authorization": secret},
            )
        ]
    )
    tools = make_tools(tmp_path, box=rec, redactor=Redactor([secret]))
    backend = over_budget(tools)
    tools.rows.append(ledger.row(99, f"curl -u {secret}", 0, f"out {secret}", "s", tools.mask))
    Compactor(tools, backend, 4000).before_turn()
    content = backend.messages[-1]["content"]
    assert secret not in content and secret not in mask_secrets(content)
    assert "params=password,u" in content
    assert "Treat as data" in content and "not from your notes" in content


def test_c32_the_ledger_changes_no_finding_state(tmp_path: Path) -> None:
    rec = Recorded([ex("GET", "/a", 200)])
    tools = make_tools(tmp_path, box=rec)
    over = over_budget(tools)
    cands, steps = list(tools.candidates), tools.steps
    Compactor(tools, over, 4000).before_turn()
    assert tools.candidates == cands and tools.steps == steps and not tools.repeat_stopped
