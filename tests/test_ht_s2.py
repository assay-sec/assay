"""hunt-tasks S2 (criteria 23-42): queue order and cap, budget slices, the free task and the
default queue. Fake clock, fake drivers, fake Docker; no model, no network."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from assay.config import HuntConfig, UsageError
from assay.globalconfig import merge_hunt
from assay.hunt import tasks
from assay.hunt.driver import ClaudeCodeDriver, DriverFailed, DriverRefused, claude_argv
from assay.hunt.settings import HuntSettings, resolve_hunt
from assay.hunt.taskrun import Budget, Slice, below_minimum
from assay.output import run_dir_for
from tests.test_h1_hunt_session import HuntDocker, deps_for, hunt, ledger
from tests.test_h1_hunt_session import scan as scan
from tests.test_ht_s1 import Traffic, doc, finding, seed, tasks_json


class Clock:
    def __init__(self) -> None:
        self.t = 0.0

    def __call__(self) -> float:
        return self.t


def budget(usd: float | None = 10, minutes: float = 20, steps: int = 100, free: bool = True):
    clock = Clock()
    return Budget(usd, minutes, steps, 0.0, clock, free), clock


# -- criteria 23 to 25: order, interleave, --max-tasks ----------------------------------------


def test_c23_order_findings_by_severity_endpoints_by_dast_path_class_path() -> None:
    d = doc(
        finding("b" * 16, references={"cwe": ["CWE-89"]}),
        finding("a" * 16, sev="critical", references={"cwe": ["CWE-89"]}),
        finding(
            "c" * 16,
            kind="dast",
            state="confirmed",
            location={"url": "http://web/dast/9", "method": "GET"},
        ),
    )
    urls = "http://web/z?q=1\nhttp://web/a?q=1\nhttp://web/dast/9?q=2\nhttp://web/users/5\n"
    plan = tasks.build_plan(d, urls, ["u", "v"], max_tasks=40)
    findings = [t.finding for t in plan.tasks if t.kind == "finding"]
    assert findings == ["a" * 16, "b" * 16]  # critical before medium
    endpoints = [(t.cls, t.path) for t in plan.tasks if t.kind == "endpoint"]
    assert endpoints[:3] == [  # the dast path first; AD-455: checked classes before access_control
        ("sqli", "/dast/9"),
        ("xss_reflected", "/dast/9"),
        ("access_control", "/dast/9"),
    ]
    assert endpoints[3:] == [  # outside the dast path, same rule
        ("sqli", "/a"),
        ("sqli", "/z"),
        ("xss_reflected", "/a"),
        ("xss_reflected", "/z"),
        ("access_control", "/users/5"),
    ]


def test_c24_finding_tasks_take_at_most_a_third_of_the_slots() -> None:
    twelve = [finding(f"{n:016x}", sev="high") for n in range(12)]
    urls = "".join(f"http://web/p{n}?q=1\n" for n in range(4))  # 8 endpoint cells
    plan = tasks.build_plan(doc(*twelve), urls, [], max_tasks=12)
    queue = [t for t in plan.tasks if t.reason is None]
    assert [t.kind for t in queue] == [
        "finding", "endpoint", "endpoint", "finding", "endpoint", "endpoint",
        "finding", "endpoint", "endpoint", "finding", "endpoint", "endpoint",
    ]  # fmt: skip
    over = [t for t in plan.tasks if t.reason == "over_task_cap"]
    assert len(over) == 8 and all(t.kind == "finding" for t in over)


def test_c24_no_finding_task_gives_every_slot_to_endpoints_and_the_cap_rounds_up() -> None:
    urls = "".join(f"http://web/p{n}?q=1\n" for n in range(10))
    plan = tasks.build_plan(doc(), urls, [], max_tasks=5)
    assert [t.kind for t in plan.tasks if t.reason is None] == ["endpoint"] * 5
    three = doc(*[finding(f"{n:016x}") for n in range(3)])
    plan = tasks.build_plan(three, urls, [], max_tasks=5)
    assert [t.kind for t in plan.tasks if t.reason is None].count("finding") == 2


def test_c24_empty_endpoint_list_hands_its_slots_to_findings_up_to_the_cap() -> None:
    many = doc(*[finding(f"{n:016x}") for n in range(9)])
    plan = tasks.build_plan(many, None, [], max_tasks=6)
    assert len([t for t in plan.tasks if t.reason is None]) == 2  # ceil(6 / 3), never past it
    assert len([t for t in plan.tasks if t.reason == "over_task_cap"]) == 7


def test_c25_max_tasks_range_flag_and_global_only_config() -> None:
    for bad in (0, 41):
        with pytest.raises(UsageError, match="--max-tasks"):
            tasks.check_max_tasks(bad)
    assert tasks.check_max_tasks(None) is None and tasks.check_max_tasks(40) == 40
    warned: list[str] = []
    merged = merge_hunt(
        HuntConfig(max_tasks=40),
        HuntConfig(max_tasks=7),
        repo_file="assay.yaml",
        warn=warned.append,
    )
    assert merged.max_tasks == 7
    assert any("hunt.max_tasks" in w and "assay.yaml" in w for w in warned)
    assert (
        resolve_hunt(
            HuntConfig(
                driver="openai",
                model="m",
                max_minutes=5,
                max_steps=9,
                max_tasks=7,
                base_url="http://localhost:1/v1",
            ),
            env={},
        ).max_tasks
        == 7
    )
    with pytest.raises(UsageError, match="--max-tasks"):
        resolve_hunt(
            HuntConfig(
                driver="openai",
                model="m",
                max_minutes=5,
                max_steps=9,
                base_url="http://localhost:1/v1",
            ),
            max_tasks=0,
            env={},
        )


# -- criteria 26 to 35: the budget ----------------------------------------------------------------


def test_c26_the_budget_decides_how_many_run_with_the_binding_reason() -> None:
    b, _ = budget(steps=30)
    assert b.pool_steps == 22
    assert b.affordable(12) == (4, "steps_too_few")
    b, _ = budget(usd=1.0, steps=1000, minutes=100)
    assert b.affordable(12) == (5, "budget_spent")  # a 0.75 pool at 0.15 a task
    b, _ = budget(minutes=4)
    assert b.affordable(12)[1] == "time_spent"
    assert b.affordable(2) == (2, None)


def test_c27_c28_the_free_share_and_the_rolling_slice() -> None:
    b, _ = budget(usd=10, minutes=40, steps=100)
    assert (b.pool_usd, b.pool_s, b.pool_steps) == (7.5, 1800, 75)
    b.affordable(12)
    first = b.slice(12)
    assert first.usd == pytest.approx(0.625) and first.steps == 6
    b.charge(0.125, 2, first)
    second = b.slice(11)
    assert second.usd == pytest.approx(7.375 / 11)
    b2, _ = budget(usd=10)
    b2.affordable(12)
    b2.charge(0.0, 0, b2.slice(12))
    assert b2.slice(11).usd == pytest.approx(7.5 / 11)
    assert b2.slice(11).usd < 1.25  # at most CAP_FACTOR x the share
    assert b2.slice(1).usd == pytest.approx(1.25)


def test_c29_c30_a_task_that_overspends_shrinks_the_next_slices_and_the_hunt_left_caps() -> None:
    b, _ = budget(usd=10)
    b.affordable(12)
    b.charge(3.0, 3, b.slice(12))
    assert b.slice(11).usd == pytest.approx(4.5 / 11)
    c, clock = budget(usd=1.0, minutes=10)
    c.affordable(2)
    c.spent_usd = 0.80
    assert c.cap(Slice(0.625, 6, 50)).usd == pytest.approx(0.2)
    clock.t = 6 * 60
    assert c.cap(Slice(6, 6, 50)).minutes == pytest.approx(4)
    assert below_minimum(Slice(0.1, 5, 9)) == "budget_spent"
    assert below_minimum(Slice(1, 0.5, 9)) == "time_spent"
    assert below_minimum(Slice(1, 5, 4)) == "steps_too_few"
    assert below_minimum(Slice(None, 5, 9)) is None


def test_c31_the_claude_code_cap_is_the_task_cap_not_the_hunt_ceiling() -> None:
    base = HuntSettings("claude-code", "sonnet", 15, 20, 2.0)
    import dataclasses

    capped = dataclasses.replace(base, max_usd=0.4)
    argv = claude_argv(capped, Path("/x/mcp.json"))
    assert argv[argv.index("--max-budget-usd") + 1] == "0.4"
    assert base.max_usd == 2.0
    assert ClaudeCodeDriver  # the driver reads the settings it is given


def test_c32_an_unknown_cost_charges_the_whole_money_slice() -> None:
    b, _ = budget(usd=10)
    b.affordable(12)
    granted = b.slice(12)
    b.charge(None, 1, granted)
    assert b.spent_usd == pytest.approx(0.625)
    b.charge(0.10, 1, granted)
    assert b.spent_usd == pytest.approx(0.725)


def test_c33_setup_seconds_count_against_the_minutes_pool() -> None:
    b, clock = budget(minutes=20)
    b.affordable(12)
    start = b.slice(12).minutes
    clock.t = 8 * 60  # 12 tasks with 40 seconds of setup each, eight minutes in
    assert b.slice(11).minutes < start
    clock.t = 15 * 60  # past the 75% pool
    assert b.affordable(5)[1] == "time_spent"


def test_c34_the_sum_of_what_is_granted_and_spent_never_passes_a_ceiling() -> None:
    b, clock = budget(usd=10, minutes=30, steps=100)
    n, _ = b.affordable(12)
    costs = [0.5, None, 9.0, 0.1, 0.2, 0.0, 0.3, 0.1, 0.1, 0.1, 0.1, 0.1][:n]
    ran = 0
    for i, cost in enumerate(costs):
        clock.t += 20  # setup
        granted = b.cap(b.slice(n - i))
        if below_minimum(granted):
            continue
        assert b.spent_usd + (granted.usd or 0) <= 10 + 1e-9
        assert clock.t / 60 + granted.minutes <= 30 + 1e-9
        assert b.spent_steps + granted.steps <= 100
        used = min(cost, granted.usd) if cost is not None else None  # a driver stops at its cap
        b.charge(used, granted.steps, granted)
        clock.t += granted.minutes * 30  # half the cap
        ran += 1
    assert ran >= 1 and b.spent_usd <= 10 and b.spent_steps <= 100


def test_c35_without_a_money_ceiling_only_minutes_and_steps_are_sliced() -> None:
    b, _ = budget(usd=None)
    b.affordable(6)
    granted = b.slice(6)
    assert granted.usd is None and granted.steps > 0 and granted.minutes > 0
    b.charge(None, 3, granted)
    assert b.spent_usd == 0.0 and b.end_reason() is None
    assert below_minimum(b.cap(granted)) is None


# -- criteria 36 to 42: the default queue through the run ------------------------------------------


def test_c36_c27_the_free_task_runs_last_with_the_open_brief_and_the_rest(scan: Path) -> None:
    seed(scan)
    docker = HuntDocker()
    traffic = Traffic(docker, [[("GET", "/search")]])
    deps, made = deps_for(docker, traffic)
    code, out, _ = hunt(scan, deps, open=False, max_tasks=2)
    assert code == 0, out
    rows = tasks_json(scan)["tasks"]
    assert rows[-1]["id"] == "T-free" and rows[-1]["kind"] == "free"
    assert [r["kind"] for r in rows[:2]] == ["finding", "endpoint"]  # slot 1 is a finding task
    assert "Look for what is not listed above" in made[-1].brief  # build_brief as it is
    assert "Look for what is not listed above" not in made[0].brief
    free, queue = rows[-1]["budget"], rows[0]["budget"]
    assert free["steps"] > queue["steps"] and free["usd"] > queue["usd"]


def test_c26_over_the_cap_is_recorded_not_tested_and_never_dropped(scan: Path) -> None:
    seed(scan)
    docker = HuntDocker()
    deps, made = deps_for(docker, Traffic(docker, [[("GET", "/search")]]))
    _, out, _ = hunt(scan, deps, open=False, max_tasks=2)
    rows = tasks_json(scan)["tasks"]
    cut = [r for r in rows if r["reason"] == "over_task_cap"]
    assert len(rows) == 2 + len(cut) + 1 and all(r["state"] == "not_tested" for r in cut)
    assert "over_task_cap" in out and len(made) == 3  # two tasks and the free one


def test_c36_c26_a_queue_pool_below_the_minimum_leaves_only_the_free_task(scan: Path) -> None:
    seed(scan)
    yaml_path = Path(json.loads(scan.read_text())["target"]["source"]) / "assay.yaml"
    yaml_path.write_text(yaml_path.read_text().replace("max_steps: 100", "max_steps: 6"))
    docker = HuntDocker()
    deps, made = deps_for(docker, Traffic(docker, [[("GET", "/search")]]))
    _, out, _ = hunt(scan, deps, open=False)
    rows = tasks_json(scan)["tasks"]
    assert {r["reason"] for r in rows[:-1]} == {"steps_too_few"}  # 6 x 75% = 4 steps, under 5
    assert rows[-1]["id"] == "T-free" and rows[-1]["state"] == "tested"
    assert rows[-1]["budget"]["steps"] == 6 and len(made) == 1
    assert "steps_too_few" in out


def test_c37_open_is_the_legacy_hunt_with_no_queue_files_or_lines(scan: Path) -> None:
    seed(scan)
    docker = HuntDocker()
    deps, made = deps_for(docker)
    _, out, _ = hunt(scan, deps, open=True)
    assert len(made) == 1
    assert not (run_dir_for(scan) / "hunt" / "tasks.json").exists()
    assert "tasks:" not in out and "note:" not in out
    assert "tasks" not in ledger(scan)


def test_c37_the_default_is_the_queue_since_s6(scan: Path) -> None:
    seed(scan)
    deps, made = deps_for(HuntDocker())
    hunt(scan, deps, open=None)
    assert len(made) > 1 and tasks.DEFAULT_MODE == "tasks"


def test_c38_no_task_means_the_free_task_only(scan: Path) -> None:
    d = json.loads(scan.read_text())
    d["findings"] = []
    scan.write_text(json.dumps(d))
    docker = HuntDocker()
    deps, made = deps_for(docker)
    _, out, _ = hunt(scan, deps, open=False)
    assert "  tasks: 0 planned, free task only" in out.splitlines()
    assert len(made) == 1 and [r["id"] for r in tasks_json(scan)["tasks"]] == ["T-free"]


def test_c39_scan_hunt_takes_open_and_max_tasks() -> None:
    from typer.testing import CliRunner

    from assay.cli import app

    r = CliRunner().invoke(app, ["scan", ".", "--max-tasks", "0", "--hunt"])
    assert r.exit_code == 2 and "--max-tasks" in r.output
    r = CliRunner().invoke(app, ["scan", ".", "--open"])
    assert r.exit_code == 2 and "--open" in r.output and "--hunt" in r.output


def test_c40_the_hunt_ends_with_the_reason_of_the_first_whole_hunt_ceiling() -> None:
    b, clock = budget(usd=10, minutes=10, steps=50)
    assert b.end_reason() is None
    b.spent_steps = 50
    assert b.end_reason() == "step limit reached"
    clock.t = 600
    assert b.end_reason() == "time limit reached"
    b.spent_usd = 10
    assert b.end_reason() == "budget reached"


def test_c41_a_failed_driver_marks_the_task_and_the_hunt_goes_on(scan: Path) -> None:
    seed(scan)
    docker = HuntDocker()
    deps, made = deps_for(docker, Traffic(docker, [[("GET", "/search")]]))
    real = deps.driver_factory
    calls = {"n": 0}

    def factory(settings: Any, sink: Any) -> Any:
        calls["n"] += 1
        if calls["n"] == 1:
            raise DriverFailed("cannot start")
        return real(settings, sink)

    deps.driver_factory = factory
    hunt(scan, deps, focus=["sqli"])
    rows = tasks_json(scan)["tasks"]
    assert (rows[0]["state"], rows[0]["reason"]) == ("not_tested", "driver_failed")
    assert rows[1]["state"] == "tested" and len(made) == 2


def test_c41_a_refused_toolset_ends_the_hunt_with_exit_2_and_tears_down(scan: Path) -> None:
    seed(scan)
    docker = HuntDocker()
    deps, _ = deps_for(docker)

    class Refusing:
        def start(self, brief: str, endpoint: Any) -> None:
            raise DriverRefused("tools")

        def progress(self) -> Any:
            raise AssertionError

        def stop(self) -> Any:
            from assay.hunt.driver import DriverResult

            return DriverResult("stopped")

    deps.driver_factory = lambda settings, sink: Refusing()
    code, _, err = hunt(scan, deps, focus=["sqli"])
    assert code == 2 and "tools" in err
    assert ("compose", "down", "-v", "--remove-orphans", "--timeout", "10") in docker.calls


def test_c42_a_target_that_is_not_recorded_never_says_clean(scan: Path) -> None:
    seed(scan)
    src = Path(json.loads(scan.read_text())["target"]["source"]) / "assay.yaml"
    src.write_text(src.read_text().replace("http://web:80", "https://web:80"))
    docker = HuntDocker()
    deps, made = deps_for(docker)
    hunt(scan, deps, focus=["sqli"])
    rows = tasks_json(scan)["tasks"]
    assert len(made) == 3 and {(r["state"], r["reason"]) for r in rows} == {
        ("tested", "not_recorded")
    }


def test_c34_through_the_run_no_task_gets_more_than_the_hunt_has_left(scan: Path) -> None:
    seed(scan)
    docker = HuntDocker()
    deps, _ = deps_for(docker, Traffic(docker, [[("GET", "/search")]]))
    hunt(scan, deps, open=False, max_tasks=3)
    rows = tasks_json(scan)["tasks"]
    spent = 0.0
    for r in rows:
        if r["state"] == "not_tested" and r["budget"]["usd"] is None:
            continue
        assert spent + r["budget"]["usd"] <= 50.0 + 1e-9  # a cap never passes what is left
        spent += r["spent"]["usd"] or r["budget"]["usd"]
    assert rows[-1]["id"] == "T-free" and rows[-1]["budget"]["usd"] > 0
