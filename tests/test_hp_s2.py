"""hunt-proof S2 (criteria 11-22): replay reliability, K of N. Fake sessions and fake Docker."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from assay.cli import app
from assay.config import HuntConfig, UsageError
from assay.globalconfig import merge_hunt
from assay.hunt.candidate import (
    Candidate,
    Reliability,
    identity,
    merge_reproduced,
    reliability_verdict,
)
from assay.hunt.replay import replay_all
from assay.hunt.settings import resolve_hunt
from assay.output import run_dir_for
from assay.redact import Redactor
from assay.runner import Outcome
from tests.test_h1_hunt_session import deps_for, hunt, ledger
from tests.test_h2_hunt_replay import PocDocker, args, doc, poc_when_up, report_all
from tests.test_h2_hunt_replay import scan as scan

# -- criterion 11 ----------------------------------------------------------------------------


def settings(cfg: HuntConfig | None, **flags: Any):  # type: ignore[no-untyped-def]
    return resolve_hunt(
        cfg or HuntConfig(driver="openai", model="m", max_minutes=5, max_steps=5, base_url=None),
        env={},
        which=lambda b: b,
        **flags,
    )


def base_cfg(**over: Any) -> HuntConfig:
    values: dict[str, Any] = {
        "driver": "openai",
        "model": "m",
        "max_minutes": 5,
        "max_steps": 5,
        "base_url": "http://localhost:11434/v1",
    }
    values.update(over)
    return HuntConfig(**values)


def test_c11_default_flag_and_global_value() -> None:
    assert settings(base_cfg()).replay_runs == 3
    assert settings(base_cfg(), replay_runs=3).replay_runs == 3
    assert settings(base_cfg(replay_runs=5)).replay_runs == 5
    assert settings(base_cfg(replay_runs=5), replay_runs=2).replay_runs == 2


@pytest.mark.parametrize("bad", [0, 6, -1])
def test_c11_out_of_range_flag_is_a_usage_error_naming_the_flag(bad: int) -> None:
    with pytest.raises(UsageError, match="--replay-runs"):
        settings(base_cfg(), replay_runs=bad)


def test_c11_the_key_in_the_repository_config_is_ignored_with_a_warning() -> None:
    warned: list[str] = []
    merged = merge_hunt(
        base_cfg(replay_runs=1),
        base_cfg(replay_runs=4),
        repo_file="/r/assay.yaml",
        warn=warned.append,
    )
    assert merged.replay_runs == 4
    assert len(warned) == 1 and "hunt.replay_runs" in warned[0] and "/r/assay.yaml" in warned[0]
    only_repo = merge_hunt(base_cfg(replay_runs=1), None, repo_file="r", warn=warned.append)
    assert only_repo.replay_runs is None


@pytest.mark.parametrize("bad", ["0", "6"])
def test_c11_the_cli_exits_2_naming_the_flag(bad: str, tmp_path: Path) -> None:
    result = CliRunner().invoke(app, ["hunt", str(tmp_path), "--replay-runs", bad])
    assert result.exit_code == 2
    assert "--replay-runs" in result.output


# -- a scripted session ----------------------------------------------------------------------


class Script:
    """control: (rc, timed out); then per-run results; `ready` per recreate."""

    def __init__(
        self,
        control: tuple[int, bool] = (1, False),
        runs: list[tuple[int, bool]] | None = None,
        ready: list[str] | None = None,
    ) -> None:
        self.control, self.runs, self.ready = control, list(runs or []), list(ready or [])
        self.calls: list[str] = []
        self.nonces: list[str | None] = []

    def stop_target(self) -> None:
        self.calls.append("stop")

    def restart(self) -> str:
        self.calls.append("restart")
        return self.ready.pop(0) if self.ready else "ready"

    def run_poc(
        self, script: str, timeout_s: int, name: str, nonce: str | None = None
    ) -> tuple[int, str, bool]:
        self.calls.append(f"poc:{name}")
        if name.endswith("-off"):
            return self.control[0], "off-output", self.control[1]
        self.nonces.append(nonce)
        rc, timed_out = self.runs.pop(0) if self.runs else (1, False)
        return rc, f"out-{name}", timed_out


def cand(n: int = 1) -> Candidate:
    return Candidate(f"c{n}", f"t{n}", "dast", "high", "CWE-89", {}, "d", "x")


def run(session: Any, tmp_path: Path, n: int = 3, cands: int = 1, **kw: Any):  # type: ignore[no-untyped-def]
    return replay_all(
        session,
        [cand(i + 1) for i in range(cands)],
        tmp_path / "hunt",
        "run",
        Redactor(),
        runs=n,
        **kw,
    )


# -- criterion 12 ----------------------------------------------------------------------------


def test_c12_control_once_then_n_rounds_with_a_recreate_and_a_nonce_each(tmp_path: Path) -> None:
    session = Script(runs=[(0, False)] * 3)
    run(session, tmp_path, 3)
    assert session.calls == [
        "stop",
        "poc:c1-off",
        "restart",
        "poc:c1-on1",
        "restart",
        "poc:c1-on2",
        "restart",
        "poc:c1-on3",
    ]
    assert len(set(session.nonces)) == 3
    assert all(n and re.fullmatch(r"[0-9a-f]{12}", n) for n in session.nonces)


# -- criteria 13-15 --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("runs", "kind", "passed"),
    [
        ([(0, False)] * 3, "full", 3),
        ([(0, False), (1, False), (0, False)], "flaky", 2),
        ([(1, False), (1, False), (0, False)], "flaky", 1),
    ],
)
def test_c13_c14_full_and_flaky(tmp_path: Path, runs, kind, passed) -> None:  # type: ignore[no-untyped-def]
    result = run(Script(runs=runs), tmp_path, 3)
    assert [c.id for c, _ in result.reproduced] == ["c1"] and not result.discarded
    assert result.stats["c1"] == Reliability(True, None, kind, passed, 3)


def test_c15_zero_passes_is_not_reproduced(tmp_path: Path) -> None:
    result = run(Script(runs=[(1, False)] * 3), tmp_path, 3)
    assert result.discarded == [(cand(), "not_reproduced")] and not result.reproduced


def test_c15_a_control_that_passes_is_still_discarded_and_no_run_happens(tmp_path: Path) -> None:
    session = Script(control=(0, False))
    result = run(session, tmp_path, 3)
    assert result.discarded[0][1] == "passes_with_target_stopped"
    assert "restart" not in session.calls


# -- criterion 16 ----------------------------------------------------------------------------


def test_c16_run_1_not_ready_is_target_not_ready(tmp_path: Path) -> None:
    session = Script(runs=[(1, False)] * 3, ready=["not_ready: x"] * 3)
    result = run(session, tmp_path, 3)
    assert result.discarded[0][1] == "target_not_ready" and not result.stats["c1"].passed
    assert result.stats["c1"].runs == 3


def test_c16_run_3_not_ready_after_2_passes_is_flaky_incomplete(tmp_path: Path) -> None:
    session = Script(runs=[(0, False), (0, False)], ready=["ready", "ready", "not_ready: db"])
    result = run(session, tmp_path, 3)
    assert [c.id for c, _ in result.reproduced] == ["c1"]
    assert result.stats["c1"] == Reliability(True, None, "flaky", 2, 3, "incomplete")
    assert result.details["c1"] == "incomplete"


# -- criteria 17 and 18 ----------------------------------------------------------------------


def test_c17_round_robin_leaves_every_candidate_a_run_when_time_ends(tmp_path: Path) -> None:
    session = Script(runs=[(0, False)] * 20)

    def left() -> float:
        return 100.0 if len([c for c in session.calls if c.startswith("poc:")]) < 12 else 0.0

    result = run(session, tmp_path, 3, cands=5, remaining_s=left)
    # 5 controls + 7 runs: round 1 for all five, then round 2 for two
    runs_of = {
        c: [x for x in session.calls if x.startswith(f"poc:{c}-on")]
        for c in ("c1", "c2", "c3", "c4", "c5")
    }
    assert all(len(v) >= 1 for v in runs_of.values()) and sum(map(len, runs_of.values())) == 7
    assert not result.discarded and len(result.reproduced) == 5
    assert result.stats["c1"].detail == "incomplete" and result.stats["c1"].reliability == "flaky"


def test_c17_candidates_with_no_run_are_time_limit(tmp_path: Path) -> None:
    session = Script(runs=[(0, False)] * 20)

    def left() -> float:
        return 100.0 if len([c for c in session.calls if c.startswith("poc:")]) < 5 else 0.0

    result = run(session, tmp_path, 3, cands=5, remaining_s=left)
    # 5 controls spend the budget: no round ran
    assert {code for _, code in result.discarded} == {"time_limit"} and len(result.discarded) == 5


def test_c18_a_pass_with_fewer_than_n_runs_is_flaky_incomplete(tmp_path: Path) -> None:
    session = Script(runs=[(0, False)] * 3)

    def left() -> float:
        return 100.0 if len([c for c in session.calls if c.startswith("poc:")]) < 3 else 0.0

    result = run(session, tmp_path, 3, remaining_s=left)
    assert result.stats["c1"] == Reliability(True, None, "flaky", 2, 3, "incomplete")


# -- criterion 19 ----------------------------------------------------------------------------


def test_c19_one_run_behaves_as_today(tmp_path: Path) -> None:
    session = Script(runs=[(0, False)])
    result = run(session, tmp_path, 1)
    assert session.calls == ["stop", "poc:c1-off", "restart", "poc:c1-on1"]
    assert result.stats["c1"] == Reliability(True, None, "full", 1, 1)


# -- the pure rule ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("control", "runs", "expected"),
    [
        ((1, False), [(0, False)] * 3, (True, None, "full", 3)),
        ((1, False), [(0, False), (1, False), (0, False)], (True, None, "flaky", 2)),
        ((1, False), [(1, False)] * 3, (False, "not_reproduced", None, 0)),
        ((1, False), [(124, True)] * 3, (False, "timeout", None, 0)),
        ((1, False), [(124, True), (1, False), (1, False)], (False, "not_reproduced", None, 0)),
        ((1, False), [None, None, None], (False, "target_not_ready", None, 0)),
        ((1, False), [], (False, "time_limit", None, 0)),
        ((0, False), [(0, False)] * 3, (False, "passes_with_target_stopped", None, 0)),
        ((124, True), [], (False, "timeout", None, 0)),
        ((0, True), [], (False, "timeout", None, 0)),
    ],
)
def test_reliability_verdict(control, runs, expected) -> None:  # type: ignore[no-untyped-def]
    v = reliability_verdict(control[0], control[1], runs, 3)
    assert (v.reproduced, v.code, v.reliability, v.passed) == expected


# -- criterion 20 ----------------------------------------------------------------------------


def test_c20_merge_sets_the_counts_and_keeps_state_and_sources() -> None:
    c = Candidate(
        "x",
        "t",
        "dast",
        "high",
        "CWE-89",
        {"method": "GET", "url": "http://web:80/p", "param": "q"},
        "d",
        "x",
    )
    c.id = identity("dast", "CWE-89", c.location)
    existing = {
        "id": c.id,
        "kind": "dast",
        "severity": "medium",
        "state": "confirmed",
        "title": "scan",
        "sources": [{"tool": "zap", "rule_id": "40018"}],
        "location": c.location,
        "references": {"cwe": ["CWE-89"], "cve": None},
    }
    rel = {c.id: Reliability(True, None, "flaky", 2, 3)}
    merged = merge_reproduced([existing], [(c, "run/hunt/pocs/x.sh")], reliability=rel)
    [f] = merged
    assert f["state"] == "confirmed" and f["severity"] == "medium"
    assert [s["tool"] for s in f["sources"]] == ["zap", "hunter"]
    assert f["poc"] == {
        "path": "run/hunt/pocs/x.sh",
        "replayed": True,
        "runs": 3,
        "passed": 2,
        "reliability": "flaky",
    }


# -- criterion 21 ----------------------------------------------------------------------------


def test_c21_replay_log_lists_each_run_and_ends_with_the_ratio(tmp_path: Path) -> None:
    secret = "tok-123456789"

    class Leaky(Script):
        def run_poc(self, script, timeout_s, name, nonce=None):  # type: ignore[no-untyped-def]
            rc, out, to = super().run_poc(script, timeout_s, name, nonce)
            return rc, out + f" {secret}", to

    replay_all(
        Leaky(runs=[(0, False), (1, False), (0, False)]),
        [cand()],
        tmp_path / "hunt",
        "run",
        Redactor([secret]),
        runs=3,
    )
    log = (tmp_path / "hunt" / "replays" / "c1.log").read_text()
    assert secret not in log
    for part in ("target stopped: exit 1", "run 1/3: exit 0", "run 2/3: exit 1", "run 3/3: exit 0"):
        assert part in log
    assert log.rstrip().splitlines()[-1] == "reliability: 2/3"


# -- criterion 22 and an end to end hunt ------------------------------------------------------


def flaky_handler():  # type: ignore[no-untyped-def]
    state = {"n": 0}

    def handler(script: str, stopped: bool) -> Outcome:
        if stopped:
            return Outcome(1)
        state["n"] += 1
        return Outcome(0 if state["n"] != 2 else 1)

    return handler


def test_c22_summary_and_findings_json_for_a_flaky_finding(scan: Path) -> None:
    docker = PocDocker(flaky_handler())
    deps, _ = deps_for(docker, report_all(args()))
    _, out, _ = hunt(scan, deps)  # default: 3 runs
    d = doc(scan)
    [f] = [f for f in d["findings"] if "poc" in f]
    assert f["state"] == "needs_validation"
    assert (f["poc"]["runs"], f["poc"]["passed"], f["poc"]["reliability"]) == (3, 2, "flaky")
    assert f["poc"]["replayed"] is True
    assert re.search(r"  new high .* - poc \S+ - flaky 2/3", out)
    assert ledger(scan)["flaky"] == 1 and ledger(scan)["reproduced"] == 1
    outcomes = json.loads((run_dir_for(scan) / "hunt" / "outcomes.json").read_text())
    assert outcomes["candidates"][0]["outcome"] == "flaky"
    runs = [r for r in docker.poc_runs if not r[1]]
    assert len(runs) == 3
    nonces = [next(x for x in r[2] if x.startswith("ASSAY_NONCE=")) for r in runs]
    assert len(set(nonces)) == 3


def test_c13_a_full_hunt_has_no_flaky_note(scan: Path) -> None:
    deps, _ = deps_for(PocDocker(poc_when_up), report_all(args()))
    _, out, _ = hunt(scan, deps)
    [f] = [f for f in doc(scan)["findings"] if "poc" in f]
    assert (f["poc"]["runs"], f["poc"]["passed"], f["poc"]["reliability"]) == (3, 3, "full")
    assert "flaky" not in out


def test_c19_replay_runs_flag_one_through_a_hunt(scan: Path) -> None:
    docker = PocDocker(poc_when_up)
    deps, _ = deps_for(docker, report_all(args()))
    hunt(scan, deps, replay_runs=1)
    assert len([r for r in docker.poc_runs if r[1]]) == 1
    assert len([r for r in docker.poc_runs if not r[1]]) == 1


def test_c22_the_report_data_carries_the_counts_and_the_page_shows_them() -> None:
    from assay.report.groups import occurrence

    finding = {
        "id": "x",
        "kind": "dast",
        "severity": "high",
        "state": "needs_validation",
        "title": "t",
        "location": {"method": "GET", "url": "http://web/p", "param": "q"},
        "sources": [{"tool": "hunter", "rule_id": None}],
        "poc": {"path": "r/p.sh", "replayed": True, "runs": 3, "passed": 2, "reliability": "flaky"},
    }
    assert occurrence(finding)["poc"] == {
        "path": "r/p.sh",
        "runs": 3,
        "passed": 2,
        "reliability": "flaky",
    }
    old = dict(finding, poc={"path": "r/p.sh", "replayed": True})
    assert occurrence(old)["poc"] == {"path": "r/p.sh"}
    js = (Path(__file__).parents[1] / "src/assay/report/assets/report.js").read_text()
    assert "o.poc.reliability" in js and "'flaky '" in js


def test_every_real_replay_session_takes_the_run_nonce() -> None:
    """Criterion 12: replay_all gives every run its own ASSAY_NONCE through `run_poc(nonce=)`;
    each real session that replay_all drives (hunter, controls stack, unreachable target) takes
    it."""
    import inspect

    from assay.controls.probes.replay import Unavailable
    from assay.dynamic.probes_stage import StackReplay
    from assay.hunt.session import HuntSession

    for cls in (HuntSession, StackReplay, Unavailable):
        assert "nonce" in inspect.signature(cls.run_poc).parameters, cls.__name__
