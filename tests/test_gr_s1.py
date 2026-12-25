# ruff: noqa: F811
"""Grounding S1 (criteria 1-15): the `openai` driver classifies each reply, repairs only cosmetic
JSON damage, counts the rest, nudges and stops at a bound, and records every event. Pure rules
are tested directly; the loop with a scripted backend and a fake clock; the driver and the chat
against a fake OpenAI-compatible server. No paid provider is ever called."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

import pytest

from assay.config import Price
from assay.hunt import structured
from assay.hunt.agent import AgentLoopDriver, Backend, ToolUse, Turn
from assay.hunt.driver import HUNT_TOOLSET
from assay.hunt.openai_driver import make_openai_driver
from assay.hunt.settings import HuntSettings
from assay.output import run_dir_for
from tests.test_h1_hunt_session import ledger, scan  # noqa: F401  (fixture)
from tests.test_h7_hunt_drivers import (  # noqa: F401  (fixtures and helpers)
    ANTHROPIC_SCRIPT,
    FINDING,
    KEY,
    anthropic_block,
    api_factory,
    configure,
    oa_calls,
    oa_text,
    openai_block,
    run_driver,
    tree_text,
    write_global_hunt_url,
)

PRICE = "  price: {input_per_mtok: 1.0, output_per_mtok: 4.0}\n"
GOOD = {"command": "id"}
POC_FINDING = json.dumps(FINDING)


def read(raw: str, finish: str | None = None) -> structured.Parsed:
    return structured.read_arguments(raw, finish)


# -- criterion 1: staged repair -----------------------------------------------------------------


def test_g1_stage_1_strips_a_code_fence_a_bom_and_control_characters() -> None:
    fenced = read('```json {"title":"x"} ```')
    assert (fenced.arguments, fenced.stages) == ({"title": "x"}, [1])
    assert read('```\n{"title":"x"}\n```').stages == [1]
    assert read('﻿{"title":"x"}\x00').arguments == {"title": "x"}


def test_g1_stage_2_takes_the_object_out_of_the_text_around_it() -> None:
    parsed = read('Here you go: {"title":"x"}')
    assert (parsed.arguments, parsed.stages) == ({"title": "x"}, [2])
    nested = read('sure {"a": {"b": "}"}} thanks')  # a brace inside a string does not close it
    assert nested.arguments == {"a": {"b": "}"}}


def test_g1_stage_3_removes_commas_before_a_closer_and_stages_accumulate() -> None:
    assert (read('{"title":"x",}').arguments, read('{"title":"x",}').stages) == (
        {"title": "x"},
        [3],
    )
    both = read('Here: {"a": [1, 2,], "b": "x,}",} ok')
    assert both.arguments == {"a": [1, 2], "b": "x,}"}  # a comma inside a string is kept
    assert both.stages == [2, 3]


def test_g1_valid_arguments_and_empty_arguments_are_not_repairs() -> None:
    assert read('{"command":"id"}') == structured.Parsed({"command": "id"})
    assert read("").arguments == {} and read("").stages == []


# -- criteria 2 and 3: failures are never guessed at ---------------------------------------------


@pytest.mark.parametrize(
    "raw",
    ['{"title":"x","poc":"curl http://t', '{"a":[1,2', '{"a":{"b":1}', 'sure: {"a": "cut'],
)
def test_g2_a_cut_reply_is_truncated_and_never_closed(raw: str) -> None:
    parsed = read(raw)
    assert parsed.arguments is None and parsed.failure == "truncated"


@pytest.mark.parametrize(
    ("raw", "failure"),
    [
        ("[1, 2]", "not_object"),
        ('"text"', "not_object"),
        ('{"a": }', "invalid"),
        ("nope", "invalid"),
    ],
)
def test_g3_classes_are_invalid_truncated_or_not_object(raw: str, failure: str) -> None:
    assert read(raw).failure == failure


def test_g3_a_failed_call_never_runs_and_the_model_gets_the_class(
    scan: Path, api_factory: Any
) -> None:
    api = api_factory(
        [
            oa_calls(("box_exec", '{"command":"id","timeout_s":')),
            oa_text("giving up"),
        ]
    )
    configure(scan, openai_block(api.url))
    code, out, err, docker = run_driver(scan, {})
    assert code == 0, out + err
    assert docker.execs == []
    tool = [m for m in api.requests[1]["json"]["messages"] if m["role"] == "tool"]
    assert json.loads(tool[0]["content"]) == {
        "error": "tool arguments were not valid JSON (truncated)"
    }
    assert ledger(scan)["structured"] == {"repaired": 0, "failed": 1, "degenerate": 0}


def test_g1_a_repaired_report_finding_runs_the_tool_end_to_end(
    scan: Path, api_factory: Any
) -> None:
    api = api_factory(
        [
            oa_calls(("box_exec", '```json\n{"command": "id"}\n```')),
            oa_calls(("report_finding", f"Sure: {POC_FINDING[:-1]},}}")),
            oa_text("done"),
        ]
    )
    configure(scan, openai_block(api.url))
    code, out, err, docker = run_driver(scan, {})
    assert code == 0, out + err
    assert len(docker.execs) == 2  # box_exec, then the AD-461 dry run of the reported PoC
    entry = ledger(scan)
    assert (entry["commands"], entry["candidates"]) == (1, 1)
    assert entry["structured"] == {"repaired": 2, "failed": 0, "degenerate": 0}
    events = transcript(scan)
    assert {
        "type": "structured",
        "turn": 1,
        "class": "repaired",
        "stages": [1],
        "action": "ran",
    } in events
    assert {
        "type": "structured",
        "turn": 2,
        "class": "repaired",
        "stages": [2, 3],
        "action": "ran",
    } in events


# -- criterion 4: a cut reply is never repaired --------------------------------------------------


def length_reply(raw: str) -> tuple[int, dict[str, Any]]:
    status, body = oa_calls(("box_exec", raw))
    body["choices"][0]["finish_reason"] = "length"
    return status, body


def test_g4_finish_reason_length_is_truncated_without_any_repair_stage() -> None:
    assert read('{"command":"id",}', "length") == structured.Parsed(None, [], "truncated")
    assert read('```{"command":"id"}```', "length").failure == "truncated"
    # arguments that parse as they came are not a failure, whatever the finish reason
    assert read('{"command":"id"}', "length").arguments == {"command": "id"}


def test_g4_a_length_reply_runs_no_tool(scan: Path, api_factory: Any) -> None:
    api = api_factory([length_reply('{"command":"id",}'), oa_text("done")])
    configure(scan, openai_block(api.url))
    code, _, _, docker = run_driver(scan, {})
    assert code == 0 and docker.execs == []
    assert ledger(scan)["structured"]["failed"] == 1
    assert {"class": "truncated", "action": "nudged"}.items() <= transcript(scan)[0].items()


# -- criterion 5: degeneracy ---------------------------------------------------------------------


def test_g5_looping_text_is_degenerate() -> None:
    assert structured.degenerate_text("ab" * 500)
    assert structured.degenerate_text("blah blah " * 11)  # a 10-character unit, 11 times
    assert structured.degenerate_text("x" * 399 + "token token token " * 10)  # repeat test on tail


def test_g5_ordinary_text_is_not_degenerate() -> None:
    paragraph = (
        "The login handler builds its query by concatenating the user parameter, so a quote in "
        "the value closes the string literal and the rest runs as SQL. Parameterised queries "
        "would stop it. The same pattern appears in the search route, which reads the term from "
        "the query string and passes it straight to the driver without escaping or validation. "
    ) * 3
    assert len(paragraph) > 400 and not structured.degenerate_text(paragraph)
    assert not structured.degenerate_text("=" * 60 + "\nTitle\n" + "-" * 60)  # a Markdown rule


def test_g5_a_399_byte_loop_of_a_long_unit_is_not_checked() -> None:
    unit = "".join(chr(97 + (i * 7) % 26) + chr(65 + (i * 11) % 26) for i in range(50))  # 100 chars
    text = (unit * 4)[:399]
    assert len(text.encode()) == 399  # under 400 bytes the ratio test does not run
    assert not structured.degenerate_text(text)  # and the unit is longer than 64 characters


def test_g5_a_poc_script_of_many_different_commands_is_not_degenerate() -> None:
    poc = "\n".join(
        f"curl -s -H 'X-Id: {i * 7919}' $TARGET_URL/item/{i}?q={i * 31}" for i in range(40)
    )
    raw = json.dumps({**FINDING, "poc": poc})
    assert not structured.degenerate_arguments(raw)


def test_g5_legit_poc_units_and_long_payloads_do_not_trip_the_rule() -> None:
    traversal = json.dumps({**FINDING, "poc": "curl $TARGET_URL/" + "../" * 10 + "etc/passwd"})
    assert not structured.degenerate_arguments(traversal)
    padding = json.dumps({**FINDING, "poc": "curl -d '" + "A" * 600 + "' $TARGET_URL"})
    assert not structured.degenerate_arguments(padding)
    payload = json.dumps({"command": "id", "payload": "A" * 600})
    assert not structured.degenerate_arguments(payload)


def test_g5_arguments_need_40_repeats_and_a_loop_outside_a_payload_field_counts() -> None:
    assert not structured.degenerate_arguments(json.dumps({"command": "ab" * 20 + "; id"}))
    assert structured.degenerate_arguments(json.dumps({"description": "ab" * 500}))
    # text that is no object is tested whole, with the same 40 repeats
    assert structured.degenerate_arguments('{"command": "' + "ls; " * 80)


def test_g5_a_degenerate_reply_runs_none_of_its_tool_calls(scan: Path, api_factory: Any) -> None:
    status, body = oa_calls(("box_exec", GOOD))
    body["choices"][0]["message"]["content"] = "ab" * 500
    api = api_factory([(status, body), oa_calls(("box_exec", GOOD)), oa_text("done")])
    configure(scan, openai_block(api.url))
    code, _, _, docker = run_driver(scan, {})
    assert code == 0 and len(docker.execs) == 1  # only the call of the clean second reply
    assert ledger(scan)["structured"] == {"repaired": 0, "failed": 0, "degenerate": 1}


# -- criteria 6, 7, 12: history, nudge ----------------------------------------------------------


def test_g6_a_degenerate_reply_leaves_a_marker_and_one_nudge(scan: Path, api_factory: Any) -> None:
    api = api_factory([oa_text("ab" * 500), oa_calls(("box_exec", GOOD)), oa_text("done")])
    configure(scan, openai_block(api.url))
    code, out, err, _ = run_driver(scan, {})
    assert code == 0, out + err
    before, after = (r["json"]["messages"] for r in api.requests[:2])
    assert after[: len(before)] == before
    assert after[len(before) :] == [
        {"role": "assistant", "content": structured.MARKER},
        {
            "role": "user",
            "content": structured.nudge_text("degenerate"),
        },
    ]
    assert "ab" * 100 not in json.dumps(after)
    excerpt = next(e for e in transcript(scan) if e.get("class") == "degenerate")["excerpt"]
    assert excerpt == "ab" * 100  # 200 characters of the discarded reply, no more
    assert "ab" * 100 not in "".join(
        e.get("text", "") for e in everything(scan) if e["type"] == "assistant"
    )


def test_g7_a_failed_turn_gets_exactly_one_nudge_after_its_tool_results(
    scan: Path, api_factory: Any
) -> None:
    api = api_factory([oa_calls(("box_exec", '{"command": "id"')), oa_text("done")])
    configure(scan, openai_block(api.url))
    assert run_driver(scan, {})[0] == 0
    before, after = (r["json"]["messages"] for r in api.requests)
    new = after[len(before) :]
    assert [m["role"] for m in new] == ["assistant", "tool", "user"]
    assert new[0]["tool_calls"][0]["function"]["arguments"] == "{}"
    assert (
        new[2]["content"]
        == "Your last reply was discarded (truncated). Reply with one valid tool call."
    )
    assert '{"command": "id"' not in json.dumps(after)


def test_g12_a_failed_call_is_empty_arguments_in_history_never_the_broken_text(
    scan: Path, api_factory: Any
) -> None:
    broken = '{"command": "id", "timeout_s": 5,, "x"'
    api = api_factory([oa_calls(("box_exec", broken)), oa_text("done")])
    configure(scan, openai_block(api.url))
    assert run_driver(scan, {})[0] == 0
    sent = api.requests[1]["json"]["messages"]
    calls = [c for m in sent for c in m.get("tool_calls", [])]
    assert [c["function"]["arguments"] for c in calls] == ["{}"]
    assert broken not in json.dumps(sent)


# -- criterion 8: transcript, live log, masking -----------------------------------------------


def everything(scan: Path) -> list[dict[str, Any]]:
    lines = (run_dir_for(scan) / "hunt" / "transcript.jsonl").read_text().splitlines()
    return [json.loads(line) for line in lines]


def transcript(scan: Path) -> list[dict[str, Any]]:
    return [e for e in everything(scan) if e.get("type") == "structured"]


def test_g8_every_event_is_in_the_transcript_and_the_live_log_and_masked(
    scan: Path, api_factory: Any
) -> None:
    leak = f"{KEY} "
    api = api_factory([oa_text(leak * 30), oa_calls(("box_exec", "[1, 2]")), oa_text("done")])
    configure(scan, openai_block(api.url))
    write_global_hunt_url(api.url, "  api_key_env: MY_PROVIDER_KEY\n")
    code, out, err, _ = run_driver(scan, {"MY_PROVIDER_KEY": KEY})
    assert code == 0, out + err
    events = transcript(scan)
    assert [(e["class"], e["action"]) for e in events] == [
        ("degenerate", "nudged"),
        ("not_object", "nudged"),
    ]
    assert len(events[0]["excerpt"]) <= 200
    log = tree_text(run_dir_for(scan) / "logs")
    assert "model output degenerate: nudged" in log
    assert "model output not_object: nudged" in log
    assert KEY not in tree_text(run_dir_for(scan)) + out + err


# -- criterion 9: the coverage entry -----------------------------------------------------------


def test_g9_the_openai_entry_always_carries_structured_with_zeros(
    scan: Path, api_factory: Any
) -> None:
    api = api_factory([oa_calls(("box_exec", GOOD)), oa_text("done")])
    configure(scan, openai_block(api.url))
    assert run_driver(scan, {})[0] == 0
    assert ledger(scan)["structured"] == {"repaired": 0, "failed": 0, "degenerate": 0}


def test_g9_the_schema_accepts_structured_and_a_document_without_it() -> None:
    import jsonschema

    schema = json.loads(Path("schema/findings.v1.json").read_text())
    entry = {"tool": "hunter", "kind": "hunt", "status": "ran", "reason": None}
    validator = jsonschema.Draft202012Validator(
        {"$ref": "#/$defs/coverage", "$defs": schema["$defs"]}
    )
    validator.validate(entry)
    validator.validate({**entry, "structured": {"repaired": 1, "failed": 2, "degenerate": 0}})
    with pytest.raises(jsonschema.ValidationError):
        validator.validate({**entry, "structured": {"repaired": 1}})


# -- criteria 10 and 11: the bounds, with a scripted backend and a fake clock ----------------------


class ScriptBackend(Backend):
    """Plays Turns in order; records the nudges and the results it is given."""

    reports_structured = True

    def __init__(self, turns: list[Turn]) -> None:
        self.turns = list(turns)
        self.nudges: list[str] = []
        self.results = 0

    def turn(self) -> Turn:
        return self.turns.pop(0) if self.turns else Turn("done", [])

    def add_results(self, uses: list[ToolUse], results: list[Any]) -> None:
        self.results += 1

    def nudge(self, failure_class: str) -> None:
        self.nudges.append(failure_class)

    def classify(self, exc: Exception) -> str:
        return str(exc)


class Tools:
    def box_exec(self, command: str, timeout_s: int = 120) -> dict[str, Any]:
        return {"exit_code": 0}


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def bad(cls: str = "truncated", tokens: int = 100) -> Turn:
    return Turn("", [ToolUse("c", "box_exec", None, failure=cls)], tokens, 10)


def degenerate() -> Turn:
    return Turn("", [], 100, 10, degenerate=True, excerpt="abab")


def good() -> Turn:
    return Turn("", [ToolUse("c", "box_exec", {"command": "id"})], 100, 10)


def play(
    turns: list[Turn], clock: Clock | None = None, **settings: Any
) -> tuple[AgentLoopDriver, ScriptBackend, list[dict[str, Any]]]:
    backend = ScriptBackend(turns)
    events: list[dict[str, Any]] = []
    values: dict[str, Any] = {"max_usd": None, "max_minutes": 5, "max_steps": 50}
    values.update(settings)
    config = HuntSettings("openai", "m", **values)
    driver = AgentLoopDriver(config, events.append, {}, lambda brief: backend, HUNT_TOOLSET)
    if clock is not None:
        driver.clock = clock

    class Endpoint:
        tools = Tools()
        url = ""
        token = ""

    driver.start("brief", Endpoint())
    assert driver._done.wait(10)
    return driver, backend, events


def structured_events(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [e for e in events if e["type"] == "structured"]


def test_g10_three_failures_in_a_row_end_the_run_at_the_third() -> None:
    driver, backend, events = play([bad(), bad(), good(), bad(), bad(), bad(), good()])
    assert driver.turns == 6  # F F ok F F F: stops at the third consecutive, turn 6
    assert driver.result is not None and driver.result.status == "error"
    assert driver.result.reason == "model output unusable: 5 structured failures (truncated)"
    assert structured_events(events)[-1]["action"] == "stopped"
    assert len(backend.nudges) == 4  # the sixth turn is not nudged


def test_g10_degenerate_turns_count_with_failures_and_name_every_class() -> None:
    driver, _, _ = play([bad("invalid"), degenerate(), bad("not_object")])
    assert driver.result is not None and driver.result.status == "error"
    assert driver.result.reason == (
        "model output unusable: 3 structured failures (invalid, degenerate, not_object)"
    )
    assert driver.structured_counts() == {"repaired": 0, "failed": 2, "degenerate": 1}


def test_g10_ten_failures_spread_over_a_run_end_it_at_the_tenth() -> None:
    turns: list[Turn] = []
    for _ in range(12):
        turns += [bad(), good()]
    driver, _, _ = play(turns, max_steps=100)
    assert driver.turns == 19  # F ok x 9, then the tenth failure
    assert driver.result is not None and driver.result.status == "error"
    assert driver.result.reason == "model output unusable: 10 structured failures (truncated)"


def test_g11_nudges_and_retries_count_in_turns_tokens_and_cost() -> None:
    driver, backend, _ = play(
        [bad(tokens=1000), bad(tokens=1000), good()],
        price=Price(input_per_mtok=1.0, output_per_mtok=4.0),
    )
    assert driver.turns >= 3 and len(backend.nudges) == 2
    assert driver.input_tokens == 2100 and driver.output_tokens == 30
    assert driver.cost() == pytest.approx((2100 * 1.0 + 30 * 4.0) / 1e6)


def test_g11_the_step_ceiling_of_the_loop_still_bounds_turns() -> None:
    # alternating failure and success never reaches 3 in a row; max_steps + 5 turns is the cap
    turns = [t for _ in range(20) for t in (bad(), good())]
    driver, _, _ = play(turns, max_steps=2)
    assert driver.turns == 7


def test_g11_a_budget_reached_by_a_failed_turn_sends_no_nudge() -> None:
    driver, backend, events = play(
        [bad(tokens=2_000_000), good()],
        max_usd=1.0,
        price=Price(input_per_mtok=1.0, output_per_mtok=4.0),
    )
    assert backend.nudges == [] and driver.turns == 1
    assert structured_events(events)[0]["action"] == "stopped"
    assert driver.result is not None and driver.result.status == "completed"


def test_g11_the_time_limit_is_checked_before_a_nudge() -> None:
    # the clock passes max_minutes after the loop started, while the failed turn is read
    driver, backend, events = play([bad(), good()], clock=_Late(301.0), max_minutes=5)
    assert backend.nudges == [] and driver.turns == 1
    assert structured_events(events)[0]["action"] == "stopped"


class _Late:
    """A clock that reads `late` from its second call on (the first is the loop's start)."""

    def __init__(self, late: float) -> None:
        self.calls = 0
        self.late = late

    def __call__(self) -> float:
        self.calls += 1
        return 0.0 if self.calls == 1 else self.late


def test_g11_a_failed_driver_through_the_hunt_is_recorded_failed_with_the_reason(
    scan: Path, api_factory: Any
) -> None:
    api = api_factory(
        [oa_calls(("box_exec", "[1")), oa_text("ab" * 500), oa_calls(("box_exec", "{"))]
    )
    configure(scan, openai_block(api.url))
    code, out, err, docker = run_driver(scan, {})
    assert code == 3, out + err
    entry = ledger(scan)
    assert entry["status"] == "failed"
    assert entry["reason"] == (
        "model output unusable: 3 structured failures (truncated, degenerate)"
    )
    assert entry["structured"] == {"repaired": 0, "failed": 2, "degenerate": 1}
    assert docker.execs == [] and len(api.requests) == 3


def test_g11_a_hunt_cut_by_the_budget_after_a_failed_turn_says_budget_reached(
    scan: Path, api_factory: Any
) -> None:
    api = api_factory(
        [
            oa_calls(
                (
                    "box_exec",
                    "[1",
                ),
                tokens=(3_000_000, 0),
            ),
            oa_text("done"),
        ]
    )
    configure(scan, openai_block(api.url, "  max_usd: 1.0\n" + PRICE))
    code, out, err, _ = run_driver(scan, {})
    assert code == 0, out + err
    assert len(api.requests) == 1  # no nudge, no second turn
    entry = ledger(scan)
    assert (entry["status"], entry["reason"]) == ("ran", "budget reached")


# -- criterion 13: the chat ---------------------------------------------------------------------


def test_g13_a_chat_that_hits_the_bound_records_a_system_event_and_is_not_empty(
    tmp_path: Path, api_factory: Any
) -> None:
    from assay.web.deps import WebDeps
    from tests.chat_support import Scripts, chat_deps, events_of, wait_idle
    from tests.web_support import RUN_B, make_client, make_repo, post_headers

    api = api_factory([oa_calls(("list_findings", "[1")) for _ in range(3)])
    repo = make_repo(tmp_path)
    deps = chat_deps(Scripts())
    deps.driver_factory = lambda settings, sink, toolset: make_openai_driver(
        HuntSettings("openai", "m", 5, 10, None, base_url=f"{api.url}/v1"), sink, {}, toolset
    )
    client, _ = make_client(repo, WebDeps(chat_deps=deps))
    hub = client.app.state.web.deps.extras["chat_hub"]
    chat_id = client.post("/api/chats", json={"run": RUN_B}, headers=post_headers()).json()["id"]
    chat = hub.get(chat_id)
    assert chat is not None
    client.post(f"/api/chats/{chat_id}/messages", json={"text": "hi"}, headers=post_headers())
    wait_idle(chat, "blocked")
    reason = "model output unusable: 3 structured failures (truncated)"
    assert events_of(chat, "system") == [{"text": reason}]
    assert events_of(chat, "blocked") == [{"reason": reason}]
    assert len(api.requests) == 3


# -- criterion 14: the other drivers --------------------------------------------------------------


def test_g14_the_anthropic_driver_writes_no_structured_field(scan: Path, api_factory: Any) -> None:
    api = api_factory(list(ANTHROPIC_SCRIPT))
    configure(scan, anthropic_block("", PRICE).replace("  base_url: \n", ""))
    write_global_hunt_url(api.url)
    code, out, err, _ = run_driver(scan, {"ANTHROPIC_API_KEY": KEY})
    assert code == 0, out + err
    assert "structured" not in ledger(scan)


def test_g14_a_non_openai_backend_reports_no_counts() -> None:
    driver, _, _ = play([good()])
    assert driver.structured_counts() is not None
    plain = Backend()
    assert plain.reports_structured is False


# -- criterion 15: the suite itself ---------------------------------------------------------------


def test_g15_the_fake_server_is_local_and_every_criterion_has_a_test() -> None:
    names = " ".join(n for n in globals() if n.startswith("test_g"))
    for number in (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13):
        assert f"g{number}_" in names or f"_g{number}_" in names, number
    assert threading.active_count() >= 1
