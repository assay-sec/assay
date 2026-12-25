"""triggers S4 (criteria 52-65): `assay watch`.

Timing runs on a fake clock and a scripted poller: `sleep` advances the clock, the snapshot is a
function of the clock, the scan is a fake that writes the run folder the real one would. The
snapshot itself is tested against real temporary git repositories."""

from __future__ import annotations

import io
import json
import os
import re
import signal
import socket
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from typer.testing import CliRunner

from assay import runlog
from assay.cli import app
from assay.config import ScanOptions
from assay.runner import Outcome, run_binary
from assay.runs import list_runs
from assay.triggers import watch
from assay.triggers.spawn import STATIC_KINDS, SpawnResult, run_scan_process
from assay.triggers.watch import Batch, WatchDeps, WatchOptions, run_watch
from tests.conftest import FakeRunner, run_cli
from tests.test_trg_s1 import Fake, commit, finding, make_repo, seed_run, write_global

NEW_ID = "2026-03-01T00-00-{:02d}Z"


class Clock:
    """`sleep` moves time; `polls` bounds the run like a Ctrl-C would; `actions` run on a poll."""

    def __init__(self, polls: int) -> None:
        self.t = 0.0
        self.polls = 0
        self.limit = polls
        self.actions: dict[int, Callable[[], None]] = {}

    def now(self) -> float:
        return self.t

    def sleep(self, seconds: float) -> None:
        self.polls += 1
        if self.polls > self.limit:
            raise KeyboardInterrupt
        self.t += seconds
        if self.polls in self.actions:
            self.actions[self.polls]()


class Spawner:
    """A fake scan: records when it ran and with what, writes one finished scoped run."""

    def __init__(self, clock: Clock, duration: float = 0, script: list[str] | None = None) -> None:
        self.clock = clock
        self.duration = duration
        self.script = script or []
        self.calls: list[dict[str, Any]] = []
        self.busy = 0
        self.findings: list[dict] = []

    def __call__(self, argv, repo, timeout, kind):  # type: ignore[no-untyped-def]
        self.busy += 1
        assert self.busy == 1, "two scans at once"
        started = self.clock.t
        self.clock.t += self.duration
        self.busy -= 1
        n = len(self.calls) + 50
        self.calls.append({"at": started, "argv": list(argv), "kind": kind, "n": n})
        mode = self.script.pop(0) if self.script else "ok"
        if mode == "fail":
            return SpawnResult(2, None, "boom: semgrep exploded")
        if mode == "timeout":
            return SpawnResult(-2, None, "", True)
        run_id = NEW_ID.format(n)
        seed_run(repo, run_id, self.findings, trigger={"kind": kind, "scoped": True})
        return SpawnResult(0, run_id)

    def files(self, call: dict[str, Any]) -> list[str]:
        return sorted(a.split("=", 1)[1] for a in call["argv"] if a.startswith("--restrict-to="))


def watching(
    repo: Path,
    snapshot: Callable[[float], dict],
    *,
    polls: int,
    duration: float = 0,
    script: list[str] | None = None,
    debounce: float = 3,
    interval: float = 1,
    max_runs: int | None = None,
    as_json: bool = False,
    clock: Clock | None = None,
    spawner: Spawner | None = None,
):
    clock = clock or Clock(polls)
    spawner = spawner or Spawner(clock, duration, script)
    deps = WatchDeps(
        prefix=["assay"],
        spawn=spawner,
        clock=clock.now,
        sleep=clock.sleep,
        snapshot=lambda: snapshot(clock.t),
    )
    out, err = io.StringIO(), io.StringIO()
    code = run_watch(WatchOptions(repo, debounce, interval, max_runs, as_json), deps, out, err)
    return code, out.getvalue(), err.getvalue(), spawner


def touched_at(times: dict[str, list[float]]) -> Callable[[float], dict]:
    """A snapshot where file `name` has been saved once per listed time up to `t`."""

    def snap(t: float) -> dict:
        return {name: (sum(1 for x in at if x <= t), 1) for name, at in times.items()}

    return snap


def repo_with_files(tmp_path: Path) -> Path:
    repo = make_repo(tmp_path)
    commit(repo, "first", {"a.py": "x = 1\n", "b.py": "y = 2\n"})
    return repo


# -- criterion 52: the first snapshot ---


def test_watch_starts_with_a_snapshot_announces_it_and_scans_nothing(tmp_path: Path):
    repo = make_repo(tmp_path)
    commit(repo, "first", {"a.py": "1\n", ".gitignore": "*.log\n"})
    (repo / "new.py").write_text("untracked\n")
    (repo / "skip.log").write_text("ignored\n")
    calls: list[list[str]] = []

    def runner(argv, *, cwd=None, timeout=60, extra_env=None):  # type: ignore[no-untyped-def]
        calls.append(list(argv))
        return run_binary(argv, cwd=cwd, timeout=timeout, extra_env=extra_env)

    clock = Clock(1)
    spawner = Spawner(clock)
    deps = WatchDeps(runner=runner, prefix=["assay"], spawn=spawner, sleep=clock.sleep)
    err = io.StringIO()
    code = run_watch(WatchOptions(repo, 3, 2), deps, io.StringIO(), err)
    assert code == 0 and spawner.calls == []
    announced = f"assay: watching {repo.resolve()} (3 files); debounce 3 s; Ctrl-C to stop"
    assert announced in err.getvalue()
    listing = next(c for c in calls if "ls-files" in c)
    assert listing[:3] == ["git", "-c", "core.fsmonitor=false"]
    assert {"-z", "--cached", "--others", "--exclude-standard"} <= set(listing)


# -- criterion 53: what counts as a change ---


def test_the_next_snapshot_reports_new_altered_and_retouched_files_not_assay_or_git(
    tmp_path: Path,
):
    repo = repo_with_files(tmp_path)
    before = watch.take_snapshot(run_binary, repo)
    assert set(before) == {"a.py", "b.py"}
    (repo / "c.py").write_text("new\n")  # new
    (repo / "a.py").write_text("x = 1000\n")  # altered
    stat = (repo / "b.py").stat()
    os.utime(repo / "b.py", ns=(stat.st_atime_ns, stat.st_mtime_ns + 5_000_000_000))  # touched
    (repo / ".assay").mkdir()
    (repo / ".assay" / "noise.json").write_text("{}")
    after = watch.take_snapshot(run_binary, repo)
    changed, deleted = watch.diff(before, after)
    assert changed == {"a.py", "b.py", "c.py"} and deleted == set()
    assert not any(p.startswith((".assay/", ".git/")) for p in after)
    (repo / "c.py").unlink()
    assert watch.diff(after, watch.take_snapshot(run_binary, repo))[1] == {"c.py"}


# -- criterion 54: the debounce ---


def test_changes_at_1_2_and_3_seconds_give_one_scan_after_3_quiet_seconds(tmp_path: Path):
    repo = repo_with_files(tmp_path)
    snap = touched_at({"f1": [1], "f2": [2], "f3": [3]})
    code, _, _, spawner = watching(repo, snap, polls=20, max_runs=1)
    assert code == 0
    assert [c["at"] for c in spawner.calls] == [6.0]  # last change at 3 + 3 s quiet
    assert spawner.files(spawner.calls[0]) == ["/f1", "/f2", "/f3"]


def test_a_busy_tree_is_scanned_30_seconds_after_the_first_change_of_the_batch(tmp_path: Path):
    repo = repo_with_files(tmp_path)
    snap = touched_at({"busy": [float(t) for t in range(1, 200)]})
    _, _, _, spawner = watching(repo, snap, polls=70, max_runs=2)
    times = [c["at"] for c in spawner.calls]
    assert times[0] == 31.0  # first change at 1, so 1 + 30
    assert times[1] - times[0] == 31.0  # the next batch starts at its own first change


def test_batch_rules_are_pure():
    b = Batch()
    b.add(0, {"a"}, set())
    assert not b.due(2.9, 3) and b.due(3, 3)
    b.add(2, {"b"}, set())
    assert not b.due(4.9, 3) and b.due(5, 3)
    busy = Batch()
    for t in range(0, 31):
        busy.add(t, {f"f{t}"}, set())
    assert busy.due(30, 3)  # quiet never came, the cap did


# -- criterion 55: one scan at a time ---


def test_changes_during_a_scan_become_one_batch_after_it_and_scans_never_overlap(tmp_path: Path):
    repo = repo_with_files(tmp_path)
    snap = touched_at({"first": [1], "g1": [5], "g2": [8], "g3": [11]})
    _, _, _, spawner = watching(repo, snap, polls=40, duration=10, max_runs=2)
    assert len(spawner.calls) == 2  # Spawner itself asserts there is never a second at once
    assert spawner.calls[0]["at"] == 4.0
    assert spawner.files(spawner.calls[1]) == ["/g1", "/g2", "/g3"]


# -- criterion 56: only deletions ---


def test_a_batch_of_only_deleted_files_is_not_scanned(tmp_path: Path):
    repo = repo_with_files(tmp_path)

    def snap(t: float) -> dict:
        return {"keep.py": (1, 1), **({} if t >= 2 else {"gone.py": (1, 1)})}

    code, _, _, spawner = watching(repo, snap, polls=12)
    assert code == 0 and spawner.calls == []


# -- criterion 57: what a batch runs ---


def test_a_batch_scans_only_its_files_as_a_watch_trigger_against_the_newest_full_run(
    tmp_path: Path,
):
    repo = repo_with_files(tmp_path)
    seed_run(repo, "2026-01-01T00-00-00Z", [])  # the full base
    seed_run(repo, "2026-02-01T00-00-00Z", [], trigger={"kind": "watch", "scoped": True})
    snap = touched_at({"src/a.py": [1]})
    code, _, _, spawner = watching(repo, snap, polls=10, max_runs=1)
    assert code == 0  # never blocks
    argv = spawner.calls[0]["argv"]
    assert spawner.calls[0]["kind"] == "watch"
    assert argv[argv.index("--trigger") + 1] == "watch"
    assert argv[argv.index("--baseline") + 1] == "2026-01-01T00-00-00Z"
    assert argv[argv.index("--only") + 1] == STATIC_KINDS
    assert spawner.files(spawner.calls[0]) == ["src/a.py"]
    for flag in ("--hunt", "--triage", "--fix-guide", "--config"):
        assert flag not in argv


# -- criterion 58: the result line, JSON and retention ---


def test_the_result_line_counts_new_and_fixed_findings_and_names_the_run(tmp_path: Path):
    repo = repo_with_files(tmp_path)
    seed_run(
        repo,
        "2026-01-01T00-00-00Z",
        [finding("F1", path="a.py"), finding("F2", path="b.py")],
    )
    clock = Clock(10)
    spawner = Spawner(clock)
    spawner.findings = [finding("F2", path="b.py"), finding("F3", "critical", path="a.py")]
    snap = touched_at({"a.py": [1], "b.py": [1]})
    _, out, err, _ = watching(
        repo, snap, polls=10, max_runs=1, as_json=True, clock=clock, spawner=spawner
    )
    run_id = NEW_ID.format(50)
    assert re.search(rf"\d\d:\d\d:\d\d 2 file\(s\) -> 1 new, 1 fixed \({run_id}\)", err)
    events = [json.loads(x) for x in out.splitlines()]
    assert [e["event"] for e in events] == ["watching", "scan", "stopped"]
    scan = events[1]
    assert scan["new"] == 1 and scan["fixed"] == 1 and scan["run"] == run_id
    assert scan["top"][0]["severity"] == "critical" and "at" in scan


def test_the_scoped_retention_is_applied_after_a_scan(tmp_path: Path):
    repo = repo_with_files(tmp_path)
    for n in range(1, 23):
        seed_run(repo, f"2026-01-01T00-00-{n:02d}Z", [], trigger={"kind": "watch", "scoped": True})
    write_global("retention:\n  scoped: 20\n")
    _, _, err, _ = watching(repo, touched_at({"a.py": [1]}), polls=10, max_runs=1)
    assert "assay: pruned 3 old run(s)" in err


# -- criterion 59: a held lock waits ---


def test_a_held_lock_makes_watch_wait_and_retry_without_losing_the_batch(tmp_path: Path):
    repo = repo_with_files(tmp_path)
    lock = repo / ".assay" / "trigger.lock"
    lock.parent.mkdir(parents=True)
    lock.write_text(json.dumps({"pid": os.getpid(), "host": socket.gethostname()}))
    clock = Clock(30)
    clock.actions[14] = lock.unlink
    snap = touched_at({"a.py": [1], "b.py": [2]})
    code, _, err, spawner = watching(repo, snap, polls=30, max_runs=1, clock=clock)
    assert code == 0
    assert len(spawner.calls) == 1 and spawner.calls[0]["at"] >= 14
    assert spawner.files(spawner.calls[0]) == ["/a.py", "/b.py"]
    assert "failed" not in err


# -- criterion 60: failures ---


def every_other_poll(t: float) -> dict:
    return {"a.py": (int(t // 2) + 1, 1)}


def test_a_failed_scan_is_reported_and_watching_goes_on_until_5_in_a_row(tmp_path: Path):
    repo = repo_with_files(tmp_path)
    code, out, err, spawner = watching(
        repo, every_other_poll, polls=200, debounce=1, script=["fail"] * 9, as_json=True
    )
    assert code == 3
    assert len(spawner.calls) == 5
    assert err.count("failed: boom: semgrep exploded") == 5
    assert "5 scans failed in a row" in err
    kinds = [json.loads(x)["event"] for x in out.splitlines()]
    assert kinds.count("failed") == 5 and kinds[-1] == "stopped"


def test_a_good_scan_resets_the_failure_count(tmp_path: Path):
    repo = repo_with_files(tmp_path)
    script = ["fail"] * 4 + ["ok"] + ["fail"] * 4 + ["ok"]
    code, _, err, spawner = watching(
        repo, every_other_poll, polls=100, debounce=1, script=script, max_runs=10
    )
    assert code == 0 and len(spawner.calls) == 10
    assert "scans failed in a row" not in err


def test_a_timed_out_scan_counts_as_a_failure(tmp_path: Path):
    repo = repo_with_files(tmp_path)
    _, _, err, _ = watching(
        repo, touched_at({"a.py": [1]}), polls=10, script=["timeout"], max_runs=1
    )
    assert "failed: scan timed out after 600 s" in err


# -- criterion 61: signals ---


def test_an_interrupt_while_scanning_stops_cleanly_with_exit_0(tmp_path: Path):
    repo = repo_with_files(tmp_path)
    clock = Clock(30)

    def interrupted(argv, repo, timeout, kind):  # type: ignore[no-untyped-def]
        raise KeyboardInterrupt

    deps = WatchDeps(
        prefix=["assay"],
        spawn=interrupted,
        clock=clock.now,
        sleep=clock.sleep,
        snapshot=lambda: touched_at({"a.py": [1]})(clock.t),
    )
    out, err = io.StringIO(), io.StringIO()
    assert run_watch(WatchOptions(repo, 3, 1, None, True), deps, out, err) == 0
    assert json.loads(out.getvalue().splitlines()[-1])["event"] == "stopped"


def test_an_interrupted_scan_process_is_signalled_and_leaves_no_unfinished_run(tmp_path: Path):
    repo = repo_with_files(tmp_path)
    fake = Fake(tmp_path)
    fake.config(mode="sleep")
    argv = [*fake.prefix, "scan", str(repo), "--trigger", "watch"]

    def interrupt(signum, frame):  # type: ignore[no-untyped-def]
        raise KeyboardInterrupt

    previous = signal.signal(signal.SIGALRM, interrupt)
    signal.setitimer(signal.ITIMER_REAL, 1.5)
    raised = False
    try:
        run_scan_process(argv, repo, 60, "watch")
    except KeyboardInterrupt:
        raised = True
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
    assert raised
    runs = repo / ".assay" / "runs"
    assert not runs.exists() or list(runs.iterdir()) == []


def test_sigint_and_sigterm_to_the_real_command_exit_0(tmp_path: Path):
    repo = repo_with_files(tmp_path)
    env = {k: os.environ[k] for k in ("PATH", "HOME", "ASSAY_HOME") if k in os.environ}
    for sig in (signal.SIGINT, signal.SIGTERM):
        proc = subprocess.Popen(
            [sys.executable, "-m", "assay", "watch", str(repo), "--interval", "1"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert proc.stderr is not None
        line = proc.stderr.readline()
        assert line.startswith("assay: watching"), line
        proc.send_signal(sig)
        assert proc.wait(timeout=20) == 0, sig


# -- criterion 62: where it will not run ---


def test_outside_a_git_work_tree_watch_exits_2(tmp_path: Path):
    plain = tmp_path / "plain"
    plain.mkdir()
    code, _, err, _ = watching(plain, lambda t: {}, polls=1)
    assert code == 2 and "not a git work tree" in err


def test_more_than_50000_files_exits_2(tmp_path: Path):
    repo = repo_with_files(tmp_path)
    names = "\0".join(f"f{i}.py" for i in range(50_001)) + "\0"

    def runner(argv, *, cwd=None, timeout=60, extra_env=None):  # type: ignore[no-untyped-def]
        if "ls-files" in argv:
            return Outcome(0, names, "")
        return run_binary(argv, cwd=cwd, timeout=timeout, extra_env=extra_env)

    err = io.StringIO()
    deps = WatchDeps(runner=runner, prefix=["assay"], sleep=lambda s: None)
    assert run_watch(WatchOptions(repo), deps, io.StringIO(), err) == 2
    assert "too many files to watch (50001); use a hook or a schedule" in err.getvalue()


def test_option_ranges_are_checked(tmp_path: Path):
    repo = repo_with_files(tmp_path)
    for args in (["--debounce", "0"], ["--interval", "61"], ["--max-runs", "0"]):
        assert CliRunner().invoke(app, ["watch", str(repo), *args]).exit_code == 2


# -- criterion 63: --max-runs ---


def test_max_runs_stops_after_n_finished_scans(tmp_path: Path):
    repo = repo_with_files(tmp_path)
    code, _, _, spawner = watching(repo, every_other_poll, polls=100, debounce=1, max_runs=3)
    assert code == 0 and len(spawner.calls) == 3


# -- criterion 64: the Live tab and the run list ---


def test_a_watch_scan_is_a_running_marker_and_a_run_tagged_watch(tmp_path: Path):
    repo = repo_with_files(tmp_path)
    seen: list[Any] = []

    def spy(argv: list[str]) -> Outcome:
        if argv[1] == "--version":
            return Outcome(0, "Version: 0.74.0\n")
        for folder in (repo / ".assay" / "runs").glob("*/findings.run"):
            seen.append(runlog.in_progress(runlog.logs_dir_of(folder)))
        return Outcome(0, json.dumps({"SchemaVersion": 2, "Results": []}))

    res = run_cli(
        ScanOptions(
            target=str(repo), only=STATIC_KINDS.split(","), tools=["trivy"], trigger="watch"
        ),
        FakeRunner(handlers={"trivy": spy}),
    )
    assert res.code in (0, 3)
    assert seen and seen[0]["state"] == "running"
    assert list_runs(repo)[0]["trigger"] == "watch"


# -- criterion 65: the docs ---


def test_docs_cover_watch():
    text = (Path(__file__).parent.parent / "docs" / "integrations" / "triggers.md").read_text()
    for needle in ("assay watch", "polling", "git ls-files", "50 000", "--debounce", "--interval"):
        assert needle in text, needle
    flat = " ".join(text.split())
    assert "does not replace the hook" in flat
    assert "no new dependency" in flat
