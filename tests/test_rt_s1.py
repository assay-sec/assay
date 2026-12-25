"""retest S1 (criteria 1-15): `assay retest <id>` replays the stored PoC with no model and records
one of three results. A fake session stands in for Docker; the real session is `-m docker`."""

from __future__ import annotations

import hashlib
import io
import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any, ClassVar

import pytest

from assay.hunt.run import HuntDeps
from assay.hunt.session import SessionError
from assay.retest import run as retest_run
from assay.retest.run import run_retest
from tests.conftest import FakeRunner
from tests.test_s5_dynamic import COMPOSE, FakeClock, FakeDocker

RUN_A = "2026-12-01T10-00-00Z"
RUN_B = "2026-12-02T10-00-00Z"
FID = "9f2c41ab77d01e55"
LOC = {"method": "GET", "url": "http://web:80/rest/products/search", "param": "q"}
POC = "curl -s $TARGET_URL/rest/products/search?q=%27 | grep -q SQLITE_ERROR"
RECIPE = (
    "run:\n  compose: compose.yaml\n  base_url: http://web:80\n"
    "  ready: {path: /health, status: 200, timeout_s: 60}\n"
)
OK_EXCHANGE = {"method": "GET", "path": "/rest/products/search", "status": 200}


def finding(**over: Any) -> dict[str, Any]:
    base = {
        "id": FID,
        "kind": "dast",
        "severity": "high",
        "state": "needs_validation",
        "title": "SQL injection in search",
        "rule_id": None,
        "sources": [{"tool": "hunter", "rule_id": None}],
        "location": dict(LOC),
        "references": {"cve": None, "cwe": ["CWE-89"]},
        "evidence": "q is concatenated",
        "poc": {"path": f"findings.run/hunt/pocs/{FID}.sh", "replayed": True},
    }
    base.update(over)
    return base


def make_run(
    repo: Path, run_id: str, findings: list[dict[str, Any]], poc: str | None = POC
) -> Path:
    folder = repo / ".assay" / "runs" / run_id
    pocs = folder / "findings.run" / "hunt" / "pocs"
    pocs.mkdir(parents=True)
    if poc is not None:
        (pocs / f"{FID}.sh").write_text(poc + "\n")
    doc = {
        "schema_version": 1,
        "run": {"finished_at": "2026-12-01T10:05:00+00:00", "fail_on": "high"},
        "target": {"source": str(repo), "commit": None, "ref": None},
        "tools": [],
        "findings": findings,
        "coverage": [],
    }
    (folder / "findings.json").write_text(json.dumps(doc))
    return folder


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "compose.yaml").write_text(COMPOSE.replace('ports: ["8080:80"]', ""))
    (root / "assay.yaml").write_text(RECIPE)
    (root / "init").mkdir()
    make_run(root, RUN_A, [finding()])
    return root


class FakeRecorder:
    def __init__(self) -> None:
        self.label = "live"

    def mark(self, label: str) -> bool:
        self.label = label
        return True


class FakeSession:
    """What `HuntSession` gives `replay_all`: a plan per control and per run, never Docker."""

    plan: ClassVar[dict[str, Any]] = {}
    instances: ClassVar[list[FakeSession]] = []

    def __init__(self, *a: Any, **kw: Any) -> None:
        self.opened = False
        self.closed = False
        self.box_notes: list[str] = list(self.plan.get("box_notes", []))
        self.recorder: FakeRecorder | None = FakeRecorder()
        self.calls: list[str] = []
        self.scripts: list[str] = []
        self.nonces: list[str | None] = []
        self.log: list[dict[str, Any]] = []
        self.canary_on = False
        FakeSession.instances.append(self)

    def open(self) -> None:
        if self.plan.get("open_error"):
            raise SessionError(self.plan["open_error"])
        self.opened = True

    def close(self) -> None:
        self.closed = True

    def stop_target(self) -> None:
        self.calls.append("stop")

    def restart(self) -> str:
        self.calls.append("restart")
        ready: list[str] = self.plan.setdefault("ready", [])
        return ready.pop(0) if ready else "ready"

    def run_poc(
        self, script: str, timeout_s: int, name: str, nonce: str | None = None
    ) -> tuple[int, str, bool]:
        self.calls.append(f"poc:{name}")
        self.scripts.append(script)
        if name.endswith("-off"):
            rc, timed_out = self.plan.get("control", (1, False))
            return rc, "off", timed_out
        self.nonces.append(nonce)
        runs: list[tuple[int, bool]] = self.plan.setdefault("runs", [])
        rc, timed_out = runs.pop(0) if runs else (1, False)
        assert self.recorder is not None
        for e in self.plan.get("exchanges", [OK_EXCHANGE]):
            self.log.append({**e, "label": self.recorder.label})
        return rc, f"out-{name}", timed_out

    def collect_recording(self) -> list[dict[str, Any]] | None:
        return None if self.recorder is None or self.plan.get("not_recorded") else self.log


@pytest.fixture
def plan(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    FakeSession.plan = {}
    FakeSession.instances = []
    monkeypatch.setattr(retest_run, "HuntSession", FakeSession)
    return FakeSession.plan


def deps(docker: Any = None, *, monotonic: Callable[[], float] | None = None) -> HuntDeps:
    def never(*a: Any, **k: Any) -> Any:
        raise AssertionError("a model driver was built")

    extra: dict[str, Any] = {"monotonic": monotonic} if monotonic else {}
    return HuntDeps(
        runner=FakeRunner(),
        docker=docker or FakeDocker(),
        clock=FakeClock(),
        env={},
        which=lambda b: f"/usr/local/bin/{b}",
        driver_factory=never,
        **extra,
    )


def retest(
    repo: Path, fid: str = FID, d: HuntDeps | None = None, **kw: Any
) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = run_retest(fid, repo, deps=d or deps(), stdout=out, stderr=err, **kw)
    return code, out.getvalue(), err.getvalue()


def results(repo: Path) -> list[Path]:
    return sorted((repo / ".assay" / "retests").glob("*/*/result.json"))


def saved(repo: Path) -> dict[str, Any]:
    (path,) = results(repo)
    return json.loads(path.read_text())


# -- criteria 1 and 2 ------------------------------------------------------------------------


def test_c1_c3_three_of_three_is_still_reproducible_with_the_three_lines(
    repo: Path, plan: dict[str, Any]
) -> None:
    plan["runs"] = [(0, False)] * 3
    code, out, err = retest(repo)
    assert (code, err) == (1, "")
    assert out.splitlines() == [
        f"retest {FID}: still_reproducible",
        "  runs 3 of 3 reproduced",
    ]
    assert saved(repo)["result"] == "still_reproducible"


def test_c1_cannot_confirm_adds_the_reason_line(repo: Path, plan: dict[str, Any]) -> None:
    plan["runs"] = [(127, False)] * 3
    code, out, _ = retest(repo)
    assert code == 3
    assert out.splitlines() == [
        f"retest {FID}: cannot_confirm",
        "  runs 0 of 3 reproduced",
        "  reason poc_error",
    ]


def test_c2_no_hunt_block_no_key_no_driver_built_and_the_poc_text_is_what_ran(
    repo: Path, plan: dict[str, Any]
) -> None:
    assert "hunt" not in (repo / "assay.yaml").read_text()
    code, _, _ = retest(repo)  # deps() raises if a driver is ever built
    assert code == 0
    assert FakeSession.instances[0].scripts == [POC + "\n"] * 4  # control + 3 runs


def test_c1_the_recipe_comes_from_config(repo: Path, plan: dict[str, Any], tmp_path: Path) -> None:
    (repo / "assay.yaml").unlink()
    code, _, err = retest(repo)
    assert code == 2 and "run recipe is missing" in err
    cfg = repo / "other.yaml"
    cfg.write_text(RECIPE)
    assert retest(repo, config=cfg)[0] == 0


# -- criteria 3 to 10 ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("runs", "passed"),
    [([(0, False), (1, False), (1, False)], 1), ([(1, False), (0, False), (0, False)], 2)],
)
def test_c3_a_flaky_pass_is_still_reproducible(
    repo: Path, plan: dict[str, Any], runs: list[tuple[int, bool]], passed: int
) -> None:
    plan["runs"] = runs
    code, out, _ = retest(repo)
    assert code == 1 and f"  runs {passed} of 3 reproduced" in out


def test_c4_control_exit_0_is_cannot_confirm_even_when_every_run_passes(
    repo: Path, plan: dict[str, Any]
) -> None:
    plan["control"] = (0, False)
    plan["runs"] = [(0, False)] * 3
    code, out, _ = retest(repo)
    assert code == 3 and "reason poc_passes_without_target" in out
    assert FakeSession.instances[0].calls.count("restart") == 0


def test_c5_three_exits_of_1_is_fixed_and_a_2_in_the_mix_is_poc_error(
    repo: Path, plan: dict[str, Any]
) -> None:
    code, out, _ = retest(repo)
    assert code == 0 and out.startswith(f"retest {FID}: fixed\n  runs 0 of 3 reproduced")
    plan["runs"] = [(1, False), (2, False), (1, False)]
    code, out, _ = retest(repo)
    assert code == 3 and "reason poc_error" in out


def test_c6_exit_127_on_every_run_is_never_fixed(repo: Path, plan: dict[str, Any]) -> None:
    plan["runs"] = [(127, False)] * 3
    code, out, _ = retest(repo)
    assert code == 3 and "fixed" not in out and "poc_error" in out


def test_c7_a_timed_out_control_or_run_is_timeout(repo: Path, plan: dict[str, Any]) -> None:
    plan["control"] = (124, True)
    assert "reason timeout" in retest(repo)[1]
    plan["control"] = (1, False)
    plan["runs"] = [(1, False), (124, True), (1, False)]
    assert "reason timeout" in retest(repo)[1]


def test_c8_no_round_ready_is_target_not_ready_with_the_why(
    repo: Path, plan: dict[str, Any]
) -> None:
    plan["ready"] = ["not_ready: login failed"] * 3
    code, out, _ = retest(repo)
    assert code == 3 and "reason target_not_ready" in out
    assert "login failed" in saved(repo)["detail"]


def test_c8_one_round_not_ready_and_two_runs_exit_1_is_incomplete(
    repo: Path, plan: dict[str, Any]
) -> None:
    plan["ready"] = ["not_ready"]
    code, out, _ = retest(repo)
    assert code == 3 and "reason incomplete" in out and "fixed" not in out


def test_c9_budget_spent_before_round_one_is_time_limit(repo: Path, plan: dict[str, Any]) -> None:
    ticks = iter([0.0, 0.0, 0.0] + [1300.0] * 50)  # the 20 minutes are gone after the control
    code, out, _ = retest(repo, d=deps(monotonic=lambda: next(ticks)))
    assert code == 3 and "reason time_limit" in out


def test_c9_c10_a_pass_stays_still_reproducible_when_another_run_did_not_execute(
    repo: Path, plan: dict[str, Any]
) -> None:
    plan["runs"] = [(0, False)]
    plan["ready"] = ["ready", "not_ready", "not_ready"]
    code, out, _ = retest(repo)
    assert code == 1 and "runs 1 of 3 reproduced" in out


# -- criterion 11 ----------------------------------------------------------------------------


def test_c11_docker_down_is_exit_3_with_no_result_file(repo: Path, plan: dict[str, Any]) -> None:
    code, out, err = retest(repo, d=deps(FakeDocker(daemon=False)))
    assert (code, out) == (3, "")
    assert err == "assay: error: docker daemon not reachable\n"
    assert not (repo / ".assay" / "retests").exists()


def test_c11_a_session_that_cannot_open_is_exit_3_with_no_result_file_and_is_closed(
    repo: Path, plan: dict[str, Any]
) -> None:
    plan["open_error"] = "target not ready"
    code, _, err = retest(repo)
    assert code == 3 and "target not ready" in err
    assert not (repo / ".assay" / "retests").exists()
    assert FakeSession.instances[0].closed


def test_c24_a_failed_egress_self_test_is_exit_3_with_no_result_file_and_is_closed(
    repo: Path, plan: dict[str, Any]
) -> None:
    plan["open_error"] = "egress self-test failed: external_reachable 1.1.1.1:443"
    code, out, err = retest(repo)
    assert (code, out) == (3, "")
    assert "egress self-test failed: external_reachable 1.1.1.1:443" in err
    assert not (repo / ".assay" / "retests").exists()
    assert FakeSession.instances[0].closed and FakeSession.instances[0].calls == []


# -- criterion 12 and 13 ---------------------------------------------------------------------


def tree_hashes(root: Path) -> dict[str, str]:
    return {
        str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def test_c12_the_result_the_poc_copy_and_the_log_are_written_and_the_run_is_untouched(
    repo: Path, plan: dict[str, Any]
) -> None:
    before = tree_hashes(repo / ".assay" / "runs")
    plan["runs"] = [(0, False)] * 3
    retest(repo)
    assert tree_hashes(repo / ".assay" / "runs") == before
    (path,) = results(repo)
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d-\d\d-\d\dZ", path.parent.name)
    assert (path.parent / "pocs" / f"{FID}.sh").read_text().strip() == POC
    assert "retest: still_reproducible" in (path.parent / "replays" / f"{FID}.log").read_text()
    doc = json.loads(path.read_text())
    assert doc["schema"] == 1 and doc["finding"] == FID and doc["run"] == RUN_A
    assert doc["runs"] == 3 and doc["passed"] == 3 and doc["reason"] is None
    assert doc["poc_sha256"] == hashlib.sha256((POC + "\n").encode()).hexdigest()
    assert set(doc["target"]) == {"commit", "run_commit", "same_commit"}


def test_c12_every_retest_is_a_new_directory(repo: Path, plan: dict[str, Any]) -> None:
    retest(repo)
    retest(repo)
    assert len(results(repo)) == 2


def test_c13_json_is_one_object_with_exit_and_the_same_code(
    repo: Path, plan: dict[str, Any]
) -> None:
    plan["runs"] = [(0, False)] * 3
    code, out, _ = retest(repo, as_json=True)
    doc = json.loads(out)
    assert code == 1 and doc["exit"] == 1 and doc["result"] == "still_reproducible"
    assert {k: v for k, v in doc.items() if k != "exit"} == saved(repo)


# -- criterion 14 ----------------------------------------------------------------------------


def test_c14_each_run_has_its_own_12_hex_nonce(repo: Path, plan: dict[str, Any]) -> None:
    retest(repo)
    nonces = FakeSession.instances[0].nonces
    assert len(set(nonces)) == 3 and all(re.fullmatch(r"[0-9a-f]{12}", n or "") for n in nonces)


@pytest.mark.parametrize("bad", [0, 6])
def test_c14_runs_outside_1_to_5_is_exit_2_naming_the_flag(
    repo: Path, plan: dict[str, Any], bad: int
) -> None:
    code, _, err = retest(repo, runs=bad)
    assert code == 2 and "--runs" in err and not FakeSession.instances


def test_c14_runs_flag_sets_n(repo: Path, plan: dict[str, Any]) -> None:
    assert retest(repo, runs=5)[1].splitlines()[1] == "  runs 0 of 5 reproduced"


def test_c14_the_global_value_is_used_and_the_repository_key_is_ignored_with_a_warning(
    repo: Path, plan: dict[str, Any], _assay_home: Path
) -> None:
    _assay_home.mkdir(parents=True)
    (_assay_home / "config.yaml").write_text(
        "hunt:\n  driver: openai\n  model: m\n  max_minutes: 5\n  max_steps: 5\n"
        "  base_url: http://localhost:11434/v1\n  replay_runs: 4\n"
    )
    (repo / "assay.yaml").write_text(RECIPE + "hunt:\n  replay_runs: 1\n")
    _, out, err = retest(repo)
    assert "runs 0 of 4" in out
    assert "ignoring hunt.replay_runs" in err


# -- criterion 15 ----------------------------------------------------------------------------


def test_c15_the_newest_run_holding_the_id_with_a_poc_is_used(
    repo: Path, plan: dict[str, Any]
) -> None:
    make_run(repo, RUN_B, [finding(id="aaaaaaaaaaaaaaaa", poc=None)])  # newer, no such finding
    retest(repo)
    assert saved(repo)["run"] == RUN_A
    make_run(repo, "2026-12-03T10-00-00Z", [finding()])
    retest(repo)
    assert {json.loads(p.read_text())["run"] for p in results(repo)} == {
        RUN_A,
        "2026-12-03T10-00-00Z",
    }


def test_c15_an_unknown_id_is_exit_2_and_no_container_starts(
    repo: Path, plan: dict[str, Any]
) -> None:
    code, _, err = retest(repo, fid="deadbeefdeadbeef")
    assert code == 2 and f"finding deadbeefdeadbeef not found in any run of {repo.resolve()}" in err
    assert not FakeSession.instances


def test_c15_run_names_the_run(repo: Path, plan: dict[str, Any]) -> None:
    make_run(repo, RUN_B, [finding()])
    retest(repo, run=RUN_A)
    assert saved(repo)["run"] == RUN_A
