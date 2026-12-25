"""hunt-box-reset: a task that ended wedged the target (a ceiling), the next box reset ended with
the egress self-test, and its control probe got no answer because the target was restarted only
AFTER the reset: every remaining task was `not_tested: box_reset_failed`. The target now comes
back first; a reset that really fails still stops the queue and says why. Fake Docker, no model."""

from __future__ import annotations

from pathlib import Path

from assay.hunt.tools import HuntTools
from assay.runner import Outcome
from tests.test_h1_hunt_session import HuntDocker, deps_for, hunt, probe_json
from tests.test_h1_hunt_session import scan as scan
from tests.test_ht_s1 import seed, tasks_json, ups


def test_a_wedged_target_is_restarted_before_the_box_reset_is_judged(scan: Path) -> None:
    seed(scan)
    docker = HuntDocker()
    wedged_at: list[int] = []

    def target_answers(argv: list[str]) -> Outcome:
        gone = bool(wedged_at) and ups(docker) <= wedged_at[0]
        return Outcome(0, probe_json(http=not gone))

    docker.probe_handler = target_answers
    count = {"n": 0}

    def script(t: HuntTools) -> None:
        count["n"] += 1
        if count["n"] == 1:
            for i in range(60):  # past the step ceiling: the task ends by a ceiling
                t.box_exec(f"echo {i}")
            wedged_at.append(ups(docker))  # and leaves the target wedged

    deps, made = deps_for(docker, script)
    hunt(scan, deps, focus=["sqli"])
    rows = tasks_json(scan)["tasks"]
    assert rows[0]["reason"] == "cut_short"
    assert "box_reset_failed" not in [r.get("reason") for r in rows]
    assert len(made) >= 2  # the queue went on after the ceiling


def test_a_reset_that_really_fails_stops_the_queue_and_says_why(scan: Path) -> None:
    seed(scan)
    docker = HuntDocker()
    seen = {"n": 0}

    def control_dead_after_first(argv: list[str]) -> Outcome:
        seen["n"] += 1
        return Outcome(0, probe_json(http=seen["n"] == 1))

    docker.probe_handler = control_dead_after_first
    deps, made = deps_for(docker, lambda t: None)
    hunt(scan, deps, focus=["sqli"])
    rows = tasks_json(scan)["tasks"]
    assert rows[0]["reason"] != "box_reset_failed"
    skipped = rows[1:]
    assert skipped and all(r["reason"] == "box_reset_failed" for r in skipped)
    assert all("control_failed" in r["detail"] for r in skipped)
    assert len(made) == 1
