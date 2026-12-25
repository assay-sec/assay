"""scan-speed-3 S1: supply-chain file rules in worker processes (criteria 1 to 8, AD-543)."""

from __future__ import annotations

import os
import signal
import time
from pathlib import Path

import pytest

from assay import runner
from assay.speed.budget import HEAVY_WEIGHT, MAX_RULE_WORKERS, rule_workers, shares
from assay.supply_chain.code import pool as pool_mod
from assay.supply_chain.code import rules, stage
from assay.supply_chain.code.pool import RulePool
from tests.conftest import FakeRunner
from tests.test_sc_s3 import Registry, case_npm, case_pypi

BIDI = "var a = 1; // ‮ evil\n"
EVAL = "eval(atob(s))\n"


def _package(tmp_path: Path) -> tuple[str, tuple[str, ...]]:
    root = tmp_path / "pkg"
    root.mkdir()
    (root / "index.js").write_text("ok\n" + BIDI + EVAL, encoding="utf-8")
    (root / "readme.txt").write_text("nothing here\n")
    return str(root), ("index.js", "readme.txt")


def test_c1_a_worker_returns_the_same_signals_as_the_thread(tmp_path: Path):
    root, files = _package(tmp_path)
    local = rules.scan_files(root, files, "npm", False)
    with RulePool(2) as pool:
        remote = pool.scan(root, files, "npm", False)
        assert pool.fallback is None
    assert remote == local
    assert [(r[0], r[1], r[2]) for r in remote] == [
        ("assay-bidi-unicode", "index.js", 2),
        ("assay-eval-decoded", "index.js", 3),
    ]


def test_c2_the_worker_environment_holds_only_path_and_home(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_notarealtoken")
    monkeypatch.setenv("ASSAY_SECRET", "x")
    with RulePool(1) as pool:
        executor = pool._start()
        assert executor is not None
        keys = executor.submit(pool_mod._env_keys).result(timeout=60)
    assert set(keys) <= {"PATH", "HOME"}


def test_c3_a_warm_scan_starts_no_process(tmp_path: Path, monkeypatch):
    dep, routes = case_npm()
    started: list[int] = []
    real = pool_mod.ProcessPoolExecutor

    def spy(*a, **k):
        started.append(1)
        return real(*a, **k)

    monkeypatch.setattr(pool_mod, "ProcessPoolExecutor", spy)
    reg = Registry(routes)
    stage.analyze([dep], reg, FakeRunner(), tmp_path / "c", tmp_path, rule_workers=1)
    assert started == [1]  # cold: the pool starts
    (res,) = stage.analyze([dep], reg, FakeRunner(), tmp_path / "c", tmp_path, rule_workers=1)
    assert res.status == "cached"
    assert started == [1]  # warm: nothing new


def test_c1_the_stage_finds_the_same_with_and_without_the_pool(tmp_path: Path):
    cases = [case_npm(), case_pypi()]
    routes = {}
    for _dep, r in cases:
        routes.update(r)
    deps = [dep for dep, _ in cases]
    reg = Registry(routes)
    plain = stage.analyze(deps, reg, FakeRunner(), tmp_path / "c1", tmp_path)
    pooled = stage.analyze(deps, reg, FakeRunner(), tmp_path / "c2", tmp_path, rule_workers=2)
    assert [(r.dep.name, r.status, r.signals) for r in pooled] == [
        (r.dep.name, r.status, r.signals) for r in plain
    ]
    assert all(r.signals for r in pooled)


def test_c4_a_pool_that_cannot_start_falls_back_and_says_so_once(tmp_path: Path, monkeypatch):
    lines: list[str] = []
    monkeypatch.setattr(pool_mod.runlog, "emit", lambda src, line, **k: lines.append(line))

    def boom(*a, **k):
        raise OSError("no processes")

    monkeypatch.setattr(pool_mod, "ProcessPoolExecutor", boom)
    root, files = _package(tmp_path)
    with RulePool(2) as pool:
        first = pool.scan(root, files, "npm", False)
        second = pool.scan(root, files, "npm", False)
    assert first == second == rules.scan_files(root, files, "npm", False)
    assert lines == ["code rules run in threads: the process pool could not start (OSError)"]


def test_c5_a_different_rule_set_in_the_worker_runs_in_the_thread(tmp_path: Path, monkeypatch):
    lines: list[str] = []
    monkeypatch.setattr(pool_mod.runlog, "emit", lambda src, line, **k: lines.append(line))
    monkeypatch.setattr(rules, "rules_version", lambda: "not-the-workers")
    root, files = _package(tmp_path)
    with RulePool(1) as pool:
        out = pool.scan(root, files, "npm", False)
        monkeypatch.undo()  # the next package matches again: the worker answers
        again = pool.scan(root, files, "npm", False)
    assert again == out
    assert [r[0] for r in out] == ["assay-bidi-unicode", "assay-eval-decoded"]
    # this package only: the pool stays in use and the ledger names the mismatch
    assert lines == [
        f"code rules for {root} run in the thread: "
        "worker rule set differs from the parent's (not-the-workers)"
    ]
    assert pool.fallback is None


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def test_c6_terminate_children_ends_the_workers(tmp_path: Path):
    root, files = _package(tmp_path)
    runner.resume_children()
    with RulePool(2) as pool:
        pool.scan(root, files, "npm", False)
        procs = list(pool._executor._processes.values())
        pids = [p.pid for p in procs]
        assert pids
        runner.terminate_children()
        deadline = time.monotonic() + 5
        while any(_alive(p) for p in pids) and time.monotonic() < deadline:
            time.sleep(0.1)
        assert not any(_alive(p) for p in pids)
        with pytest.raises(InterruptedError):  # a stopped pool takes no work
            pool.scan(root, files, "npm", False)
    runner.resume_children()
    assert pool_mod.RulePool.terminate not in runner._STOP_HOOKS


def test_c6_a_sigterm_to_a_worker_is_a_fallback_not_a_crash(tmp_path: Path):
    root, files = _package(tmp_path)
    with RulePool(1) as pool:
        pool.scan(root, files, "npm", False)
        (proc,) = pool._executor._processes.values()
        os.kill(proc.pid, signal.SIGKILL)
        proc.join(5)
        out = pool.scan(root, files, "npm", False)  # the broken pool: same answer, in the thread
    assert out == rules.scan_files(root, files, "npm", False)
    assert pool.fallback == "the process pool failed (BrokenProcessPool)"


def test_c7_results_keep_the_sorted_package_order(tmp_path: Path):
    cases = [case_pypi(), case_npm()]
    routes = {}
    for _dep, r in cases:
        routes.update(r)
    reg = Registry(routes)
    res = stage.analyze(
        [d for d, _ in cases], reg, FakeRunner(), tmp_path / "c", tmp_path, rule_workers=3
    )
    keys = [(r.dep.ecosystem, r.dep.name) for r in res]
    assert keys == sorted(keys)
    assert len(res) == 2


def test_c8_the_pool_size_is_the_budget_share_capped_at_four():
    assert rule_workers(2) == 2
    assert rule_workers(9) == 4 == MAX_RULE_WORKERS
    assert rule_workers(0) == 1
    assert rule_workers(None, cores=10) == 4
    assert rule_workers(None, cores=2) == 1
    assert rule_workers(None, cores=1) == 1


def test_c8_supply_chain_has_a_share_of_nine_jobs():
    assert HEAVY_WEIGHT["supply-chain"] == 1
    assert shares(9, ["codeql", "semgrep", "supply-chain"]) == {
        "codeql": 4,
        "semgrep": 3,
        "supply-chain": 2,
    }


def hold_and_report_env(barrier_dir, i):  # runs in a worker: holds its task until all 3 run
    import os
    import time
    from pathlib import Path

    (Path(barrier_dir) / f"in{i}").write_text(str(os.getpid()))
    deadline = time.monotonic() + 60
    while len(list(Path(barrier_dir).glob("in*"))) < 3 and time.monotonic() < deadline:
        time.sleep(0.05)
    return sorted(os.environ), os.getpid()


def test_every_worker_reduces_its_env_and_the_parent_env_is_untouched(tmp_path, monkeypatch):
    monkeypatch.setenv("ASSAY_SENTINEL", "secret")
    with RulePool(3) as pool:
        executor = pool._start()
        futs = [executor.submit(hold_and_report_env, str(tmp_path), i) for i in range(3)]
        got = [f.result(timeout=120) for f in futs]
        assert os.environ["ASSAY_SENTINEL"] == "secret"  # the parent keeps its own
    assert len({pid for _, pid in got}) == 3  # one task on each of three workers
    for keys, _ in got:
        # the child itself adds a locale name and a macOS text-encoding name
        assert set(keys) - {"LC_CTYPE", "__CF_USER_TEXT_ENCODING"} <= {"PATH", "HOME"}
        assert "ASSAY_SENTINEL" not in keys
    assert not hasattr(pool_mod, "scrubbed_spawn_env")  # nothing mutates the parent process


def start_subprocess():  # runs in a worker
    import subprocess

    return subprocess.run(["true"], check=False).returncode


def test_a_worker_cannot_start_a_subprocess():
    with RulePool(1) as pool:
        fut = pool._start().submit(start_subprocess)
        with pytest.raises(RuntimeError, match="must not start a subprocess"):
            fut.result(timeout=60)


def pick_scan(version, root, files, ecosystem, wheel):  # runs in the worker
    import threading
    import time
    from pathlib import Path

    if root.endswith("block"):
        threading.Event().wait()
    marker = Path(root + ".seen")
    if not marker.exists():  # first run: in flight until the pool is replaced
        marker.write_text("1")
        time.sleep(120)
    return []


def test_packages_in_flight_when_a_worker_times_out_run_again_on_the_new_pool(tmp_path):
    import threading
    import time

    from assay.supply_chain.code.pool import RuleTimeout

    with RulePool(3) as pool:
        pool.timeout_s = 8.0
        pool._task = pick_scan
        out: dict[str, object] = {}

        def run(name):
            try:
                out[name] = pool.scan(str(tmp_path / name), ["a.js"], "npm", False)
            except RuleTimeout as exc:
                out[name] = exc

        threads = [threading.Thread(target=run, args=("block",))]
        threads[0].start()
        time.sleep(3)  # the two others are submitted later, so they are still in flight
        for name in ("one", "two"):
            t = threading.Thread(target=run, args=(name,))
            t.start()
            threads.append(t)
        for t in threads:
            t.join(timeout=120)
            assert not t.is_alive()
        assert isinstance(out["block"], RuleTimeout)
        assert out["one"] == [] and out["two"] == []
        assert pool.fallback is None


def blocking_scan(version, root, files, ecosystem, wheel):  # runs in the worker
    import threading

    threading.Event().wait()  # never set: only the parent's timeout ends this worker
    return []


def test_a_stuck_worker_times_out_is_replaced_and_the_package_is_a_recorded_failure(
    tmp_path: Path, monkeypatch
):
    lines: list[str] = []
    monkeypatch.setattr(pool_mod.runlog, "emit", lambda src, line, **k: lines.append(line))
    dep, routes = case_npm()
    with RulePool(1) as pool:
        pool.timeout_s = 2.0
        pool._task = blocking_scan
        analyzers = [a for a in stage.ANALYZERS if a.applies(dep.ecosystem)]
        res = stage._analyze_one(
            dep,
            Registry(routes),
            FakeRunner(),
            tmp_path / "c",
            tmp_path,
            analyzers,
            stage._key(FakeRunner(), analyzers),
            pool,
        )
        assert res.status == "failed"
        assert res.reason == "RuleTimeout: the file rules ran past 2 s"
        assert pool._executor is None  # its workers were ended, the next package starts new ones
        pool._task = pool_mod._scan
        pool.timeout_s = 60.0  # a busy machine needs more than 2 s to start a worker
        root, files = _package(tmp_path)
        assert pool.scan(root, files, "npm", False) == rules.scan_files(root, files, "npm", False)
        assert pool.fallback is None
    assert any("timed out" in line for line in lines)


def test_the_executor_offers_a_way_to_reach_its_workers():
    # `terminate_workers` reads `_processes` (CPython 3.12 has no public call); this pins it
    with RulePool(1) as pool:
        executor = pool._start()
        assert hasattr(executor, "terminate_workers") or len(executor._processes) >= 1
