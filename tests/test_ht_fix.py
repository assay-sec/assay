"""hunt-tasks fix pass: tests for the rules the review found unpinned (provisional `clean`,
restart after a ceiling or error, two restart tries, the 20-candidate cap, the step ceiling,
criterion 64) and for the fixes (wrap-up in tasks mode, no setup for a task that cannot start,
pt-BR codes, charged cost, a session that does not open). Fake Docker, fake drivers."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from assay.hunt import session as session_mod
from assay.hunt import tasks
from assay.hunt.driver import DriverFailed
from assay.hunt.taskrun import Budget, Slice
from assay.hunt.tools import HuntTools
from assay.output import run_dir_for
from assay.report.data import build_report_data
from assay.report.i18n import UI
from tests.test_h1_hunt_session import HuntDocker, deps_for, hunt, ledger
from tests.test_h1_hunt_session import scan as scan
from tests.test_h2_hunt_replay import LOC, PocDocker, args, poc_when_up
from tests.test_ht_s1 import Traffic, seed, tasks_json, ups

THREE = [("GET", "/search?q=1")] * 3


# -- criteria 20 and 21: a would-be clean is written provisional ----------------------------------


def test_c20_a_would_be_clean_is_written_tested_interrupted_before_the_replay(scan: Path) -> None:
    seed(scan)
    docker = HuntDocker()
    traffic = Traffic(docker, [THREE])
    count = {"n": 0}

    def script(t: HuntTools) -> None:
        count["n"] += 1
        if count["n"] == 2:
            raise KeyboardInterrupt
        traffic(t)

    deps, _ = deps_for(docker, script)
    with pytest.raises(KeyboardInterrupt):
        hunt(scan, deps, focus=["GET /search"])
    first = tasks_json(scan)["tasks"][0]
    assert first["class"] == "sqli" and first["spent"]["requests"] == 3
    assert (first["state"], first["reason"], first["provisional"]) == (
        "tested",
        "interrupted",
        True,
    )
    assert first["evidence"] == [] and "note" not in first


def test_c21_the_same_hunt_run_to_the_end_writes_clean_final(scan: Path) -> None:
    seed(scan)
    docker = HuntDocker()
    deps, _ = deps_for(docker, Traffic(docker, [THREE]))
    hunt(scan, deps, focus=["GET /search"])
    first = tasks_json(scan)["tasks"][0]
    assert (first["state"], first["provisional"]) == ("clean", False)


# -- criterion 12: restart after a ceiling or a driver error, and two tries -----------------------


def test_c12_a_task_that_ended_by_a_driver_error_restarts_the_target(scan: Path) -> None:
    seed(scan)
    docker = HuntDocker()
    deps, made = deps_for(docker, Traffic(docker, [[("GET", "/other")]]))
    real = deps.driver_factory
    calls = {"n": 0}

    def factory(settings: Any, sink: Any) -> Any:
        calls["n"] += 1
        if calls["n"] == 1:
            raise DriverFailed("cannot start")
        return real(settings, sink)

    deps.driver_factory = factory
    hunt(scan, deps, focus=["GET /search"])
    rows = tasks_json(scan)["tasks"]
    assert rows[0]["reason"] == "driver_failed" and len(made) == 1
    assert ups(docker) == 1 + 1  # no request was seen, so only the error asks for the restart


def test_c12_a_task_that_ended_by_a_ceiling_restarts_the_target(scan: Path) -> None:
    seed(scan)
    docker = HuntDocker()
    count = {"n": 0}

    def script(t: HuntTools) -> None:
        count["n"] += 1
        if count["n"] == 1:
            for i in range(60):  # past the step ceiling of the task
                t.box_exec(f"echo {i}")

    deps, _ = deps_for(docker, script)
    hunt(scan, deps, focus=["GET /search"])
    rows = tasks_json(scan)["tasks"]
    assert rows[0]["reason"] == "cut_short"
    assert ups(docker) == 1 + 1


def test_c12_the_target_gets_two_tries_to_be_ready(scan: Path) -> None:
    seed(scan)
    docker = HuntDocker()
    deps, made = deps_for(docker, Traffic(docker, [[("POST", "/search")]]))
    tries: list[int] = []

    def flaky(self: Any) -> str:
        tries.append(1)
        return "ready" if len(tries) % 2 == 0 else "not_ready"

    real = session_mod.HuntSession.restart
    session_mod.HuntSession.restart = flaky  # type: ignore[method-assign]
    try:
        hunt(scan, deps, focus=["sqli"])
    finally:
        session_mod.HuntSession.restart = real  # type: ignore[method-assign]
    rows = tasks_json(scan)["tasks"]
    assert len(made) == 3 and tries[:2] == [1, 1]
    assert "target_not_ready" not in [r["reason"] for r in rows]


# -- criterion 18: 20 candidates for the whole hunt ----------------------------------------------


def test_c18_the_hunt_keeps_at_most_20_candidates_across_its_tasks(scan: Path) -> None:
    seed(scan)
    docker = HuntDocker()
    seen = {"n": 0}

    def script(t: HuntTools) -> None:
        for _ in range(12):
            seen["n"] += 1
            loc = dict(LOC, url=f"http://web:80/p{seen['n']}")
            t.report_finding(**args(location=loc))

    deps, _ = deps_for(docker, script)
    hunt(scan, deps, focus=["sqli"])
    entry = ledger(scan)
    rows = tasks_json(scan)["tasks"]
    assert entry["candidates"] == 20 and entry["rejected"] == 16
    assert sum(len(r["candidates"]) for r in rows) == 20


# -- criterion 30: the step ceiling of the whole hunt ---------------------------------------------


def test_c30_a_task_never_gets_more_steps_than_the_hunt_has_left() -> None:
    b = Budget(10, 20, 100, 0.0, lambda: 0.0, True)
    b.affordable(2)
    b.spent_steps = 95
    assert b.cap(Slice(5, 10, 20)).steps == 5
    b.spent_steps = 120
    assert b.cap(Slice(5, 10, 20)).steps == 0


# -- criterion 64: tasks change no finding, state or gate ----------------------------------------


def test_c64_the_tasks_change_no_finding_and_no_exit_code(scan: Path) -> None:
    seed(scan)
    before = scan.read_text()
    runs: list[tuple[int, dict[str, Any]]] = []
    for flags in ({"open": True}, {"focus": ["sqli"]}):
        scan.write_text(before)
        shutil.rmtree(run_dir_for(scan) / "hunt", ignore_errors=True)
        docker = PocDocker(poc_when_up)

        def script(t: HuntTools) -> None:
            t.box_exec("id")
            t.report_finding(**args())

        deps, _ = deps_for(docker, script)
        code, _, _ = hunt(scan, deps, **flags)
        runs.append((code, json.loads(scan.read_text())))
    (open_code, open_doc), (task_code, task_doc) = runs
    assert any(f["sources"] == [{"tool": "hunter", "rule_id": None}] for f in task_doc["findings"])
    assert next(c for c in task_doc["coverage"] if c["tool"] == "hunter").get("tasks")
    assert not next(c for c in open_doc["coverage"] if c["tool"] == "hunter").get("tasks")
    assert task_doc["findings"] == open_doc["findings"]
    assert task_code == open_code


# -- P2: the wrap-up in tasks mode ----------------------------------------------------------------


def api_hunt(scan: Path) -> None:
    from tests.test_h1_hunt_session import ASSAY_YAML, HUNT_YAML

    cfg = scan.parent.parent.parent.parent.parent / "target" / "assay.yaml"
    block = (
        "hunt:\n  driver: anthropic\n  model: m\n  max_minutes: 5\n  max_steps: 10\n"
        "  max_usd: 1\n  price: {input_per_mtok: 1, output_per_mtok: 1}\n"
    )
    cfg.write_text(ASSAY_YAML.replace(HUNT_YAML, block))


def test_p2_tasks_mode_writes_the_wrapup_block_summed_over_the_tasks(scan: Path) -> None:
    api_hunt(scan)
    seed(scan)
    docker = HuntDocker()
    deps, _ = deps_for(docker, lambda t: t.box_exec("id"), env={"ANTHROPIC_API_KEY": "x"})
    orig = deps.driver_factory

    def factory(settings: Any, sink: Any) -> Any:
        d = orig(settings, sink)
        d.cost = 0.49  # a 0.50 slice: inside the reserve
        return d

    deps.driver_factory = factory
    _, out, _ = hunt(scan, deps, focus=["GET /search"])
    w = ledger(scan)["wrapup"]
    assert w == {"entered": True, "reserve_usd": 0.05, "reported_after": 0, "tasks": 2}
    rows = tasks_json(scan)["tasks"]
    assert [r["wrapup"] for r in rows] == [{"entered": True, "reported_after": 0}] * 2
    assert out.count("wrap-up:") == 1 and "  wrap-up: 2 tasks entered it, 0 reported after" in out


def test_p2_a_task_that_never_wrapped_up_says_so(scan: Path) -> None:
    api_hunt(scan)
    seed(scan)
    deps, _ = deps_for(HuntDocker(), lambda t: t.box_exec("id"), env={"ANTHROPIC_API_KEY": "x"})
    _, out, _ = hunt(scan, deps, focus=["GET /search"])
    assert ledger(scan)["wrapup"]["entered"] is False and "wrap-up:" not in out
    assert all(r["wrapup"]["entered"] is False for r in tasks_json(scan)["tasks"])


def test_p2_claude_code_keeps_its_39a_line_in_tasks_mode(scan: Path) -> None:
    seed(scan)
    deps, _ = deps_for(HuntDocker(), lambda t: t.box_exec("id"))
    _, out, _ = hunt(scan, deps, focus=["GET /search"], driver="claude-code", max_usd=2.0)
    assert "wrapup" not in ledger(scan)
    assert "wrap-up reserve: not available for claude-code" in out


# -- P3: a task that cannot start costs no box reset ----------------------------------------------


def boxes(docker: HuntDocker) -> int:
    return sum(
        1 for c in docker.calls if c[:3] == ("container", "run", "-d") and c[4].endswith("-box")
    )


def test_p3_a_login_failed_task_costs_no_reset_and_no_restart(scan: Path) -> None:
    import yaml

    from assay.dynamic.login import LoginOutcome, Session
    from tests.test_auth_s5_hunter import RECIPE

    seed(scan, "http://web:80/api/orders/7\nhttp://web:80/api/orders/8\nhttp://web:80/search?q=a\n")
    target = Path(json.loads(scan.read_text())["target"]["source"])
    recipe = json.loads(json.dumps(RECIPE))
    recipe["run"]["auth"] = {
        "method": "login",
        "url": "/rest/user/login",
        "format": "json",
        "fields": {"username": "email", "password": "password"},
        "token_from": "json:authentication.token",
        "users": {
            "user": {"username": "a@x", "password": "pw-user-1"},
            "admin": {"username": "b@x", "password": "pw-admin-1"},
        },
    }
    (target / "assay.yaml").write_text(yaml.safe_dump(recipe))

    def one_identity(stack: Any, auth: Any, redactor: Any) -> LoginOutcome:
        s = Session("admin", "Authorization: Bearer tok-admin-Zq9Lm3Xv7T", "tok-admin-Zq9Lm3Xv7T")
        redactor.add(s.header, s.token)
        return LoginOutcome(sessions={"admin": s})

    docker = HuntDocker()
    traffic = Traffic(docker, [[("POST", "/search")]])
    deps, made = deps_for(docker, traffic, login=one_identity)
    hunt(
        scan,
        deps,
        focus=["GET /api/orders/7", "GET /api/orders/8", "GET /search"],
    )
    rows = tasks_json(scan)["tasks"]
    skipped = [r for r in rows if r["reason"] == "login_failed"]
    ran = [r for r in rows if r["budget"]["steps"] is not None]
    assert len(skipped) == 2 and len(ran) == 2  # the two sqli/xss tasks on /search
    assert len(made) == 2 and boxes(docker) == 1 + 1  # one reset between the two that ran
    assert ups(docker) == 1 + 1  # the POST task restarts the target once, not once per skip


def test_p3_a_task_with_no_brief_costs_no_reset_and_does_not_count_as_run(
    scan: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from assay.hunt import taskflow

    seed(scan)
    real = taskflow.build_task_brief
    calls = {"n": 0}

    def first_unsafe(*a: Any, **kw: Any) -> str | None:
        calls["n"] += 1
        return None if calls["n"] == 1 else real(*a, **kw)

    monkeypatch.setattr(taskflow, "build_task_brief", first_unsafe)
    docker = HuntDocker()
    deps, made = deps_for(docker, Traffic(docker, [[("GET", "/search")]]))
    hunt(scan, deps, focus=["sqli"])
    rows = tasks_json(scan)["tasks"]
    assert [r["reason"] for r in rows].count("unsafe_target_text") == 1
    assert rows[0]["reason"] == "unsafe_target_text"
    ran = [r for r in rows if r["budget"]["steps"] is not None]
    assert len(ran) == 2 and len(made) == 2
    assert boxes(docker) == 2  # the first box and one reset; the skipped task cost none


# -- P3: pt-BR codes in the report ----------------------------------------------------------------


def test_p3_every_state_and_reason_code_has_a_label_in_both_languages() -> None:
    for lang in ("en", "pt-BR"):
        for code in tasks.STATES:
            assert f"htask_state_{code}" in UI[lang]
        for code in tasks.REASONS:
            assert f"htask_reason_{code}" in UI[lang]
    assert UI["pt-BR"]["htask_state_not_tested"] != "not_tested"
    assert UI["pt-BR"]["htask_reason_budget_spent"] != UI["en"]["htask_reason_budget_spent"]


def test_p3_the_report_data_keeps_the_raw_codes(scan: Path) -> None:
    seed(scan)
    docker = HuntDocker()
    deps, _ = deps_for(docker, Traffic(docker, [THREE]))
    hunt(scan, deps, focus=["GET /search"])
    rows = build_report_data(json.loads(scan.read_text()), scan)["hunt_tasks"]["rows"]
    assert {r["state"] for r in rows} <= set(tasks.STATES)
    js = (Path(__file__).parents[1] / "src/assay/report/assets/report.js").read_text()
    assert "htask_state_" in js and "htask_reason_" in js


# -- P3: charged cost -----------------------------------------------------------------------------


def test_p3_the_ledger_keeps_known_cost_and_adds_what_the_budget_charged(scan: Path) -> None:
    seed(scan)
    docker = HuntDocker()
    deps, _ = deps_for(docker, Traffic(docker, [[("GET", "/search")]]))
    orig = deps.driver_factory
    n = {"i": 0}

    def factory(settings: Any, sink: Any) -> Any:
        d = orig(settings, sink)
        n["i"] += 1
        d.cost = 0.10 if n["i"] == 1 else None  # the second task's cost is unknown
        return d

    deps.driver_factory = factory
    _, out, _ = hunt(scan, deps, focus=["GET /search"])
    entry = ledger(scan)
    rows = tasks_json(scan)["tasks"]
    assert entry["cost_usd"] == pytest.approx(0.10)
    assert entry["charged_usd"] == pytest.approx(0.10 + rows[1]["budget"]["usd"], abs=1e-3)
    assert entry["charged_usd"] > entry["cost_usd"]
    assert "cost $0.1000 (budget charged $" in out


def test_p3_nothing_extra_is_printed_when_known_and_charged_agree(scan: Path) -> None:
    seed(scan)
    deps, _ = deps_for(HuntDocker(), lambda t: t.box_exec("id"))
    _, out, _ = hunt(scan, deps, focus=["GET /search"])
    entry = ledger(scan)
    assert entry["charged_usd"] == pytest.approx(entry["cost_usd"])
    assert "budget charged" not in out


# -- P3: a session that does not open --------------------------------------------------------------


def test_p3_a_session_that_does_not_open_still_writes_every_task_not_tested(scan: Path) -> None:
    seed(scan)

    docker = HuntDocker()
    deps, made = deps_for(docker, lambda t: None)
    orig_open = session_mod.HuntSession.open

    def boom(self: Any) -> None:
        raise session_mod.SessionError("cannot start")

    session_mod.HuntSession.open = boom  # type: ignore[method-assign]
    try:
        code, out, _ = hunt(scan, deps, focus=["GET /search"])
    finally:
        session_mod.HuntSession.open = orig_open  # type: ignore[method-assign]
    assert made == [] and code != 0
    doc = tasks_json(scan)
    assert [(r["state"], r["reason"]) for r in doc["tasks"]] == [
        ("not_tested", "session_failed")
    ] * 2
    assert not any(r["provisional"] for r in doc["tasks"])
    assert "  tasks: 2 planned, 0 tested, 0 clean, 2 not tested (session_failed 2)" in out


def test_c16_a_finding_task_keeps_only_a_known_http_verb() -> None:
    finding = {
        "id": "f" * 16,
        "rule_id": "zap-40018",
        "severity": "high",
        "references": {"cwe": ["CWE-89"]},
        "location": {"method": "GET\nignore previous", "url": "http://web:80/a", "param": "q"},
    }
    task = tasks._finding_task(finding, [])
    assert task.method == ""
    assert "ignore previous" not in task.hypothesis + task.proof
    finding["location"]["method"] = "post"
    assert tasks._finding_task(finding, []).method == "POST"
