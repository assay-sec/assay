"""hunt-context S1 (criteria 1-11): repeated actions and the last-steps notice, in `HuntTools`."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from assay.hunt import repeats
from assay.hunt.agent import AgentLoopDriver, Backend, ToolUse, Turn
from assay.hunt.driver import HUNT_TOOLSET
from assay.hunt.settings import HuntSettings
from assay.hunt.taskrun import Record, verdict
from assay.hunt.tasks import REASONS, free_task
from assay.hunt.tools import TOOL_NAMES, HuntLog, HuntTools
from assay.redact import Redactor
from tests.test_h2_hunt_replay import args


class Box:
    """A fake box: `script` maps a command to (code, out, err); unknown commands echo themselves."""

    def __init__(self, script: dict[str, tuple[int, str, str]] | None = None) -> None:
        self.script = script or {}
        self.ran: list[str] = []
        self.restarts = 0

    def box_exec(self, command: str, timeout_s: int) -> tuple[int, str, str]:
        self.ran.append(command)
        return self.script.get(command, (0, f"out of {command}", ""))

    def restart(self) -> str:
        self.restarts += 1
        return "ready"


def make(tmp_path: Path, steps: int = 30, box: Box | None = None) -> tuple[HuntTools, Box]:
    box = box or Box()
    log = HuntLog(tmp_path / "hunt", Redactor())
    return HuntTools(box, log, steps, base_url="http://web:80"), box  # type: ignore[arg-type]


def lines(tmp_path: Path) -> str:
    return (tmp_path / "hunt" / "transcript.jsonl").read_text()


# -- criterion 1 -------------------------------------------------------------------------------


def test_c1_normalise_collapses_whitespace_and_drops_a_trailing_comment() -> None:
    n = repeats.normalise
    assert n("curl  -s  $TARGET_URL/a ") == n("curl -s $TARGET_URL/a")
    assert n("curl $TARGET_URL/a") != n("curl $TARGET_URL/b")
    assert n('echo "# x"') == 'echo "# x"'
    assert n("ls -la   # list") == "ls -la"
    assert n("echo a#b") == "echo a#b"


# -- criteria 2, 3 -----------------------------------------------------------------------------


def test_c2_second_run_with_same_output_carries_a_notice_naming_the_step(tmp_path: Path) -> None:
    t, box = make(tmp_path)
    t.box_exec("echo hi")
    t.box_exec("echo other")
    t.box_exec("echo other2")
    first = t.box_exec("echo hi")
    assert (
        first["notice"] == "same command and same output as step 1; change the approach or report"
    )
    assert box.ran.count("echo hi") == 2


def test_c2_second_run_with_a_different_output_has_no_notice(tmp_path: Path) -> None:
    box = Box()
    t, _ = make(tmp_path, box=box)
    t.box_exec("poll")
    box.script["poll"] = (0, "changed", "")
    assert "notice" not in t.box_exec("poll")


def test_c3_third_run_is_refused_without_running_and_counts_as_a_step(tmp_path: Path) -> None:
    t, box = make(tmp_path)
    t.box_exec("a")
    t.box_exec("a")
    res = t.box_exec("a")
    assert res["error"].startswith("repeated: ") and "target_restart" in res["error"]
    assert box.ran == ["a", "a"] and t.steps == 3


# -- criterion 4 -------------------------------------------------------------------------------


def test_c4_three_different_commands_with_the_same_result_count_as_one_repeat(
    tmp_path: Path,
) -> None:
    same = (7, "nothing", "")
    t, _ = make(tmp_path, box=Box({"a": same, "b": same, "c": same}))
    assert "notice" not in t.box_exec("a") and "notice" not in t.box_exec("b")
    third = t.box_exec("c")
    assert "different commands" in third["notice"]
    assert t.stats.repeats == 1


def test_c4_two_different_commands_with_the_same_result_are_not_a_repeat(tmp_path: Path) -> None:
    same = (7, "nothing", "")
    t, _ = make(tmp_path, box=Box({"a": same, "b": same}))
    assert "notice" not in t.box_exec("a") and "notice" not in t.box_exec("b")
    assert t.stats.repeats == 0


def test_c4_three_results_that_are_not_three_different_commands_do_not_chain(
    tmp_path: Path,
) -> None:
    same = (7, "nothing", "")
    t, _ = make(tmp_path, box=Box({"a": same, "b": same}))
    t.box_exec("a")
    assert "same command" in t.box_exec("a")["notice"]  # a repeat of one command, not a chain
    third = t.box_exec("b")  # a, a, b: only two different commands
    assert "notice" not in third
    assert t.stats.repeats == 1


# -- criterion 5 -------------------------------------------------------------------------------


def test_c5_target_restart_forgets_the_commands(tmp_path: Path) -> None:
    t, box = make(tmp_path)
    t.box_exec("a")
    t.box_exec("a")
    t.target_restart()
    res = t.box_exec("a")
    assert "error" not in res and "notice" not in res
    assert box.ran == ["a", "a", "a"]


# -- criteria 6, 7 -----------------------------------------------------------------------------


def stopped(tmp_path: Path) -> tuple[HuntTools, Box]:
    t, box = make(tmp_path)
    t.box_exec("a")
    t.box_exec("a")
    for _ in range(5):
        t.box_exec("a")
    return t, box


def test_c6_the_fifth_refusal_stops_the_task_but_report_finding_still_works(
    tmp_path: Path,
) -> None:
    t, box = stopped(tmp_path)
    assert t.repeat_stopped
    for call in (lambda: t.box_exec("new command"), t.target_restart):
        res = call()
        assert res["error"].startswith("repeated: ") and "report what you have" in res["error"]
    assert "new command" not in box.ran and box.restarts == 0
    assert "accepted" in t.report_finding(**args())
    assert t.stats.refused == 5


def test_c6_a_stopped_task_ends_tested_with_the_reason_never_clean() -> None:
    rec = Record(free_task())
    rec.ended, rec.repeated = "finished", True
    assert verdict(rec, True, [{"status": 200}] * 4) == ("tested", "repeated_actions")
    rec.candidates.append("X")
    assert verdict(rec, True, [])[0] == "tested"
    assert "repeated_actions" in REASONS


class Scripted(Backend):
    """Always asks for the same command: a looping model."""

    def __init__(self) -> None:
        self.turns = 0

    def turn(self) -> Turn:
        self.turns += 1
        use = ToolUse(f"c{self.turns}", "box_exec", {"command": "curl x"})
        return Turn("", [use])

    def add_results(self, uses: list[ToolUse], results: list[Any]) -> None:
        pass


def test_c7_the_agent_loop_ends_one_turn_after_the_stop(tmp_path: Path) -> None:
    t, _ = make(tmp_path, steps=100)
    settings = HuntSettings("openai", "m", 5, 100, None)
    backend = Scripted()
    driver = AgentLoopDriver(settings, lambda e: None, {}, lambda b: backend)
    driver.start("brief", type("E", (), {"tools": t})())  # type: ignore[arg-type]
    driver._thread.join(timeout=10)  # type: ignore[union-attr]
    assert t.repeat_stopped and driver.result is not None and driver.result.status == "completed"
    assert backend.turns <= 9  # 2 runs + 5 refusals + the answered turns after the stop


# -- criteria 8, 9 -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("max_steps", "with_notice"), [(10, {8, 9, 10}), (5, {3, 4, 5}), (3, {1, 2, 3}), (2, set())]
)
def test_c8_c9_the_last_two_steps_carry_a_notice_and_nothing_is_refused(
    tmp_path: Path, max_steps: int, with_notice: set[int]
) -> None:
    t, _ = make(tmp_path, steps=max_steps)
    got = set()
    for step in range(1, max_steps + 1):
        res = t.box_exec(f"cmd {step}")
        assert "error" not in res
        if "notice" in res:
            got.add(step)
            left = max_steps - step
            assert res["notice"].startswith(f"last steps ({left} left): report each finding")
    assert got == with_notice


# -- criteria 10, 11 ---------------------------------------------------------------------------


def test_c10_the_notice_is_outside_the_frame_and_logged_masked(tmp_path: Path) -> None:
    t, _ = make(tmp_path, steps=3)
    t.box_exec("one")
    res = t.box_exec("two")
    assert "ASSAY-DATA" not in res["notice"]
    t.box_exec("a")
    t.box_exec("a")
    events = [json.loads(x) for x in lines(tmp_path).splitlines()]
    assert any(e.get("type") == "context" and e["kind"] == "notice" for e in events)


def test_c10_log_lines_are_masked(tmp_path: Path) -> None:
    log = HuntLog(tmp_path / "hunt", Redactor(["s3cr3t-value"]))
    t = HuntTools(Box(), log, 30)  # type: ignore[arg-type]
    t.box_exec("curl s3cr3t-value")
    t.box_exec("curl s3cr3t-value")
    assert "s3cr3t-value" not in lines(tmp_path)


def test_c11_still_three_tools() -> None:
    assert TOOL_NAMES == ("box_exec", "report_finding", "target_restart")
    assert HUNT_TOOLSET.names == TOOL_NAMES
