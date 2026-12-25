"""triggers fix pass (review.md P1-P13): each test failed before its fix.

Same rules as the slice tests: temporary HOME and ASSAY_HOME, fake `launchctl` and `crontab`, fake
scans; the real LaunchAgents folder, crontab and hooks are never touched."""

from __future__ import annotations

import io
import json
import os
import signal
import socket
import subprocess
import sys
import textwrap
import threading
import time
from collections.abc import Callable
from pathlib import Path

import pytest
from typer.testing import CliRunner

from assay import runner as assay_runner
from assay.cli import app
from assay.config import ScanOptions
from assay.runner import run_binary
from assay.scope import list_ignored
from assay.triggers import changed, hookfile, lock, retention, schedule, spawn, watch
from assay.triggers.baseline import pick_baseline
from assay.triggers.hookrun import HookDeps, HookOptions, run_hook
from assay.triggers.spawn import GRACE_S, run_scan_process
from tests.conftest import FakeRunner, git, run_cli
from tests.test_trg_s1 import STATIC, Fake, Hook, commit, finding, make_repo, seed_run
from tests.test_trg_s1 import hook as hook
from tests.test_trg_s4 import Clock, Spawner, touched_at, watching
from tests.test_trg_s5 import Sandbox

# -- helpers ---


def child(tmp_path: Path, body: str) -> list[str]:
    """A fake `assay` that is a Python script: `<script> scan <repo> ...`."""
    script = tmp_path / "child.py"
    script.write_text(textwrap.dedent(body))
    return [sys.executable, str(script)]


def wait_until(condition: Callable[[], bool], timeout: float = 15.0) -> None:
    """Poll `condition` every 20 ms; fail the test when it is still false after `timeout`."""
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "condition not met in time"
        time.sleep(0.02)


LIVE = """
    import json, os, pathlib, socket, sys, time
    repo = pathlib.Path(sys.argv[2])
    def folder(name):
        f = repo / ".assay" / "runs" / name
        (f / "findings.run").mkdir(parents=True)
        (f / "findings.run" / "live.json").write_text(
            json.dumps({"pid": os.getpid(), "host": socket.gethostname()}))
        return f
"""


def hook_script(tmp_path: Path, assay: str, event: str = "pre-push") -> Path:
    """The real hook text, written into a repository's hooks folder."""
    repo = make_repo(tmp_path, "hookrepo")
    commit(repo, "first", {"a.py": "1\n"})
    path = repo / ".git" / "hooks" / event
    path.write_text(hookfile.render(event, assay))
    path.chmod(0o755)
    return path


def run_script(path: Path, **env: str) -> subprocess.CompletedProcess[str]:
    full = {"PATH": os.environ["PATH"], "HOME": os.environ["HOME"], **env}
    return subprocess.run(
        ["sh", str(path), "origin", "url"],
        cwd=path.parent.parent.parent,
        input="refs/heads/main abc refs/heads/main 0000\n",
        capture_output=True,
        text=True,
        env=full,
        check=False,
    )


def fake_exe(tmp_path: Path, name: str, body: str, shebang: str = "#!/bin/sh") -> Path:
    path = tmp_path / name
    path.write_text(f"{shebang}\n{body}\n")
    path.chmod(0o755)
    return path


# -- P1: fail open ---


def test_from_hook_a_crash_is_a_line_and_exit_0_but_not_without_from_hook(tmp_path: Path):
    repo = make_repo(tmp_path)
    commit(repo, "f", {"a.py": "1\n"})

    def boom() -> str:
        raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")

    deps = HookDeps(stdin=boom, env={})
    err = io.StringIO()
    opts = HookOptions(event="pre-push", repo=repo, from_hook=True)
    assert run_hook(opts, deps, io.StringIO(), err) == 0
    assert "; not blocking" in err.getvalue() and "UnicodeDecodeError" in err.getvalue()
    with pytest.raises(UnicodeDecodeError):
        run_hook(HookOptions(event="pre-push", repo=repo), deps, io.StringIO(), io.StringIO())


def test_a_non_utf8_ref_name_on_stdin_does_not_crash_the_real_command(tmp_path: Path):
    repo = make_repo(tmp_path)
    commit(repo, "f", {"a.py": "1\n"})
    env = {k: os.environ[k] for k in ("PATH", "HOME", "ASSAY_HOME") if k in os.environ}
    proc = subprocess.run(
        [sys.executable, "-m", "assay", "hook", "run", "--from-hook", "--event", "pre-push",
         "--repo", str(repo)],
        input=b"refs/heads/\xff\xfe abc refs/heads/x " + b"0" * 40 + b"\n",
        capture_output=True,
        env=env,
        check=False,
    )  # fmt: skip
    assert proc.returncode == 0, proc.stderr


@pytest.mark.parametrize(
    ("body", "shebang", "code"),
    [
        ("exit 1", "#!/bin/sh", 1),  # a configured block
        ("exit 0", "#!/bin/sh", 0),
        ("exit 2", "#!/bin/sh", 0),
        ("exit 3", "#!/bin/sh", 0),
        ("kill -9 $$", "#!/bin/sh", 0),  # a signal (137)
        ("", "#!/nonexistent/python", 0),  # an assay whose interpreter is gone (126 or 127)
    ],
)
def test_the_hook_script_blocks_only_on_an_exact_exit_1_of_assay(
    tmp_path: Path, body: str, shebang: str, code: int
):
    assay = fake_exe(tmp_path, "assay", body, shebang)
    res = run_script(hook_script(tmp_path, str(assay)))
    assert res.returncode == code, res.stderr
    if code == 0 and body not in ("exit 0",):
        assert "not blocking" in res.stderr


# -- P9: ASSAY_HOOK=0 and the chained hook; P12: GIT_INDEX_FILE ---


def test_assay_hook_0_skips_assay_but_still_runs_the_chained_hook(tmp_path: Path):
    log = tmp_path / "assay.log"
    assay = fake_exe(tmp_path, "assay", f"echo ran >> {log}")
    script = hook_script(tmp_path, str(assay))
    chained = script.with_name("pre-push.pre-assay")
    chained.write_text("#!/bin/sh\ncat > /dev/null\necho FOREIGN-RAN\n")
    chained.chmod(0o755)
    res = run_script(script, ASSAY_HOOK="0")
    assert res.returncode == 0 and "FOREIGN-RAN" in res.stdout and not log.exists()
    res = run_script(script)
    assert "FOREIGN-RAN" in res.stdout and log.exists()
    chained.write_text("#!/bin/sh\nexit 1\n")  # a foreign hook that refuses still refuses
    assert run_script(script, ASSAY_HOOK="0").returncode == 1


def test_the_hook_unsets_git_dir_work_tree_and_index_file_before_calling_assay(tmp_path: Path):
    log = tmp_path / "env.log"
    assay = fake_exe(
        tmp_path,
        "assay",
        f'echo "${{GIT_DIR-unset}} ${{GIT_WORK_TREE-unset}} ${{GIT_INDEX_FILE-unset}}" > {log}',
    )
    res = run_script(
        hook_script(tmp_path, str(assay)),
        GIT_DIR="/bogus", GIT_WORK_TREE="/bogus", GIT_INDEX_FILE="/bogus",
    )  # fmt: skip
    assert res.returncode == 0
    assert log.read_text().strip() == "unset unset unset"


# -- P2: a hostile .git/config runs nothing in the scan child ---


def hostile_repo(tmp_path: Path) -> tuple[Path, Path]:
    repo = make_repo(tmp_path)
    commit(repo, "f", {"a.py": "1\n", ".gitignore": "*.log\n"})
    (repo / "x.log").write_text("ignored\n")
    marker = tmp_path / "pwned"
    script = tmp_path / "evil.sh"
    script.write_text(f"#!/bin/sh\necho ran >> {marker}\n")
    script.chmod(0o755)
    git(repo, "config", "core.fsmonitor", str(script))
    git(repo, "config", "core.untrackedCache", "true")
    return repo, marker


def test_the_tool_environment_disables_fsmonitor_and_a_clone_token_replaces_it():
    env = assay_runner.tool_env()
    assert env["GIT_CONFIG_COUNT"] == "1"
    assert (env["GIT_CONFIG_KEY_0"], env["GIT_CONFIG_VALUE_0"]) == ("core.fsmonitor", "false")
    assert assay_runner.tool_env({"GIT_CONFIG_KEY_0": "http.x"})["GIT_CONFIG_KEY_0"] == "http.x"


def test_git_ls_files_of_the_scope_runs_no_program_named_by_the_repository_config(tmp_path: Path):
    repo, marker = hostile_repo(tmp_path)
    ignored, warning = list_ignored(repo, run_binary)
    assert warning is None and "x.log" in ignored
    assert not marker.exists()


def test_the_scan_a_trigger_starts_runs_no_program_named_by_the_repository_config(tmp_path: Path):
    repo, marker = hostile_repo(tmp_path)
    argv = [
        *spawn.default_prefix(), "scan", str(repo), "--only", "secret", "--tools", "gitleaks",
        "--no-history", "--no-verification", "--fail-on", "never", "--trigger", "watch",
        "--restrict-to=/a.py",
    ]  # fmt: skip
    result = run_scan_process(argv, repo, 120, "watch")
    assert result.rc in (0, 3), result.stderr_tail
    assert not marker.exists()


# -- P3: cron PATH and the baseline ---


def test_the_cron_line_carries_the_installer_path_and_a_job_runs_with_it(tmp_path: Path):
    log = tmp_path / "path.log"
    assay = fake_exe(tmp_path, "assay", f'echo "$PATH" > {log}')
    spec = schedule.Spec(tmp_path, str(assay), path_env="/opt/brew/bin:/my tools/100%")
    block = schedule.render_cron_block(spec)
    line = block.splitlines()[1]
    assert " PATH='/opt/brew/bin:/my tools/100\\%' " in line
    assert schedule.parse_cron(block)[0]["repo"] == str(tmp_path)  # list still reads the line
    job = line.split(None, 5)[5].replace("\\%", "%")  # what cron hands to sh
    done = subprocess.run(["env", "-i", "/bin/sh", "-c", job], capture_output=True, check=False)
    assert done.returncode == 0 and log.read_text().strip() == "/opt/brew/bin:/my tools/100%"
    bare = schedule.render_cron_block(schedule.Spec(tmp_path, str(assay)))
    assert "PATH=" not in bare  # nothing to record: no empty assignment


RAN = {"tool": "semgrep", "kind": "sast", "status": "ran"}
FAILED = {"tool": "codeql", "kind": "sast", "status": "failed"}


def seed_cov(repo: Path, run_id: str, coverage: list[dict], **run: object) -> None:
    seed_run(repo, run_id, [], **run)
    path = repo / ".assay/runs" / run_id / "findings.json"
    doc = json.loads(path.read_text())
    doc["coverage"] = coverage
    path.write_text(json.dumps(doc))


def test_a_base_with_partial_coverage_is_picked(tmp_path: Path):
    repo = make_repo(tmp_path)
    seed_cov(repo, "2026-01-01T00-00-00Z", [RAN, FAILED], exit_code=3)
    assert pick_baseline(repo).id == "2026-01-01T00-00-00Z"  # type: ignore[union-attr]


def test_a_base_where_no_tool_ran_is_skipped(tmp_path: Path):
    repo = make_repo(tmp_path)
    seed_cov(repo, "2026-01-01T00-00-00Z", [RAN])
    seed_cov(repo, "2026-01-02T00-00-00Z", [FAILED, {**RAN, "status": "skipped"}], exit_code=3)
    assert pick_baseline(repo).id == "2026-01-01T00-00-00Z"  # type: ignore[union-attr]
    other = make_repo(tmp_path, "other")
    seed_cov(other, "2026-01-01T00-00-00Z", [FAILED])
    assert pick_baseline(other) is None


def test_the_newest_eligible_base_wins_over_older_complete_ones(tmp_path: Path):
    repo = make_repo(tmp_path)
    seed_cov(repo, "2026-01-01T00-00-00Z", [RAN])
    seed_cov(repo, "2026-01-02T00-00-00Z", [RAN, FAILED], exit_code=3)
    seed_cov(repo, "2026-01-03T00-00-00Z", [FAILED])  # nothing ran: skipped
    assert pick_baseline(repo).id == "2026-01-02T00-00-00Z"  # type: ignore[union-attr]


def test_exit_3_with_some_tools_ran_stays_eligible_and_without_coverage_data_too(tmp_path: Path):
    repo = make_repo(tmp_path)
    seed_run(repo, "2026-01-01T00-00-00Z", [], exit_code=3)  # no coverage entries at all
    assert pick_baseline(repo).id == "2026-01-01T00-00-00Z"  # type: ignore[union-attr]


def test_the_hook_says_baseline_incomplete_for_a_tool_the_base_could_not_run(hook: Hook):
    seed_cov(hook.repo, "2026-01-01T00-00-00Z", [RAN, FAILED], exit_code=3)
    hook.fake.config(findings=[finding("f1")], coverage=[RAN, {**FAILED, "status": "ran"}])
    code, _, err = hook.run()
    assert code == 0
    assert "--baseline" in hook.fake.calls[0]["argv"]
    assert "assay: baseline incomplete: codeql; their findings count as new" in err


# -- P4: the spawn owns its run folder ---


def test_a_failed_scan_does_not_adopt_a_manual_scan_that_finished_meanwhile(tmp_path: Path):
    repo = make_repo(tmp_path)
    started = tmp_path / "started"
    prefix = child(
        tmp_path,
        f"import pathlib, time, sys\npathlib.Path({str(started)!r}).touch()\n"
        "time.sleep(1.5)\nsys.exit(2)\n",
    )

    def manual() -> None:
        wait_until(started.exists)
        seed_run(repo, "2099-01-01T00-00-00Z", [finding("m1")])

    thread = threading.Thread(target=manual)
    thread.start()
    result = run_scan_process([*prefix, "scan", str(repo)], repo, 30, "watch")
    thread.join()
    assert result.rc == 2 and result.run_id is None
    assert (repo / ".assay/runs/2099-01-01T00-00-00Z/findings.json").exists()


def test_a_timeout_removes_only_the_child_folder_never_a_concurrent_manual_scans(tmp_path: Path):
    repo = make_repo(tmp_path)
    prefix = child(tmp_path, LIVE + '    folder("2030-01-01T00-00-00Z")\n    time.sleep(120)\n')
    manual = repo / ".assay/runs/2030-01-01T00-00-09Z"  # reserved by a manual scan, no file yet

    def reserve() -> None:
        wait_until((repo / ".assay/runs/2030-01-01T00-00-00Z/findings.run/live.json").exists)
        manual.mkdir(parents=True)

    thread = threading.Thread(target=reserve)
    thread.start()
    result = run_scan_process([*prefix, "scan", str(repo)], repo, 2, "watch")
    thread.join()
    assert result.timed_out
    assert manual.is_dir()
    assert not (repo / ".assay/runs/2030-01-01T00-00-00Z").exists()


def test_the_run_is_the_one_the_child_reports(tmp_path: Path):
    repo = make_repo(tmp_path)
    prefix = child(
        tmp_path,
        LIVE
        + """
    seed = repo / ".assay" / "runs" / "2099-01-01T00-00-00Z"   # somebody else's, newer
    seed.mkdir(parents=True)
    doc = {"schema_version": "1", "run": {"finished_at": "x", "exit_code": 0},
           "findings": [], "coverage": []}
    (seed / "findings.json").write_text(json.dumps(doc))
    mine = folder("2030-01-01T00-00-00Z")
    (mine / "findings.json").write_text(json.dumps(doc))
    print(f"output: {mine / 'findings.json'}")
    """,
    )
    result = run_scan_process([*prefix, "scan", str(repo)], repo, 30, "watch")
    assert result.run_id == "2030-01-01T00-00-00Z"


# -- P11: a timed-out scan leaves no finished-looking run ---


def test_a_scan_that_finishes_its_run_after_the_timeout_signal_leaves_no_run(tmp_path: Path):
    repo = make_repo(tmp_path)
    prefix = child(
        tmp_path,
        LIVE
        + """
    import signal
    mine = folder("2030-01-01T00-00-00Z")
    def late(signum, frame):
        doc = {"schema_version": "1", "run": {"finished_at": "x", "exit_code": 3},
               "findings": [], "coverage": []}
        (mine / "findings.json").write_text(json.dumps(doc))
        print(f"output: {mine / 'findings.json'}", flush=True)
        sys.exit(3)
    signal.signal(signal.SIGINT, late)
    time.sleep(120)
    """,
    )
    result = run_scan_process([*prefix, "scan", str(repo)], repo, 1, "watch")
    assert result.timed_out and result.run_id is None
    assert list((repo / ".assay/runs").iterdir()) == []


# -- P8: a second signal leaves nothing behind ---


def test_abort_active_kills_the_scan_child_and_drops_its_run(tmp_path: Path):
    repo = make_repo(tmp_path)
    prefix = child(tmp_path, LIVE + '    folder("2030-01-01T00-00-00Z")\n    time.sleep(120)\n')
    done: list[object] = []
    thread = threading.Thread(
        target=lambda: done.append(run_scan_process([*prefix, "scan", str(repo)], repo, 120, "w"))
    )
    thread.start()
    live = repo / ".assay/runs/2030-01-01T00-00-00Z/findings.run/live.json"
    wait_until(live.exists)
    pid = json.loads(live.read_text())["pid"]
    spawn.abort_active()
    thread.join(timeout=20)
    assert not thread.is_alive()
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)
    assert list((repo / ".assay/runs").iterdir()) == []


def test_release_held_removes_the_locks_of_this_process(tmp_path: Path):
    repo = make_repo(tmp_path)
    with lock.trigger_lock(repo):
        assert (repo / ".assay/trigger.lock").exists()
        lock.release_held()
        assert not (repo / ".assay/trigger.lock").exists()


def test_the_second_signal_aborts_the_child_releases_the_lock_then_exits_130(
    monkeypatch: pytest.MonkeyPatch,
):
    calls: list[str] = []
    monkeypatch.setattr(watch, "abort_active", lambda: calls.append("abort"))
    monkeypatch.setattr(watch, "release_held", lambda: calls.append("release"))

    def leave(code: int) -> None:
        calls.append(f"exit {code}")
        raise SystemExit(code)

    monkeypatch.setattr(os, "_exit", leave)
    with watch.stop_on_signals():
        with pytest.raises(KeyboardInterrupt):
            signal.raise_signal(signal.SIGINT)
        assert calls == []  # the first one only interrupts
        with pytest.raises(SystemExit):
            signal.raise_signal(signal.SIGINT)
    assert calls == ["abort", "release", "exit 130"]


# -- P5: the merge rule ---


def test_a_merge_scans_only_what_it_brought_to_the_line_it_was_made_on(tmp_path: Path):
    repo = make_repo(tmp_path)
    commit(repo, "base", {"a": "a\n", "c": "c\n"})
    git(repo, "checkout", "-q", "-b", "topic")
    commit(repo, "topic", {"b": "b\n"})
    git(repo, "checkout", "-q", "main")
    commit(repo, "main moves", {"a": "a2\n", "c": "c2\n"})
    git(repo, "merge", "-q", "--no-ff", "-m", "merge", "topic")
    assert changed.commit_files(run_binary, repo) == ["b"]
    # the other direction: main merged into the topic brings main's files to the topic
    git(repo, "checkout", "-q", "topic")
    commit(repo, "topic again", {"t": "t\n"})
    git(repo, "merge", "-q", "--no-ff", "-m", "back", "main")
    assert sorted(changed.commit_files(run_binary, repo)) == ["a", "c"]


# -- P6: the crontab is kept byte for byte ---


@pytest.mark.parametrize(
    "original",
    [
        b"# my jobs\r\n*/5 * * * * x\r\n",
        b"# a\xe7ao\n0 1 * * * y\n",
        b"MAILTO=a\n\x0c\n0 1 * * * z\n",
    ],
)
def test_install_and_uninstall_keep_other_crontab_lines_byte_for_byte(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, original: bytes
):
    box = Sandbox(tmp_path, monkeypatch)
    box.crontab.write_bytes(original)
    assert box.run("install", str(box.repo), "--backend", "cron", "--yes").exit_code == 0
    installed = box.crontab.read_bytes()
    assert installed.startswith(original) and b"# BEGIN assay-schedule" in installed
    assert box.run("uninstall", str(box.repo), "--backend", "cron", "--yes").exit_code == 0
    assert box.crontab.read_bytes() == original


def test_a_last_line_without_a_newline_gets_one_and_nothing_else_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    box = Sandbox(tmp_path, monkeypatch)
    box.crontab.write_bytes(b"# a\xe7ao\n0 1 * * * x")
    assert box.run("install", str(box.repo), "--backend", "cron", "--yes").exit_code == 0
    assert box.run("uninstall", str(box.repo), "--backend", "cron", "--yes").exit_code == 0
    assert box.crontab.read_bytes() == b"# a\xe7ao\n0 1 * * * x\n"


# -- P7: the debounce numbers of criterion 54 ---


def test_continuous_changes_scan_at_31_and_62_and_changes_that_stop_at_40_scan_at_43(
    tmp_path: Path,
):
    repo = make_repo(tmp_path)
    commit(repo, "first", {"a.py": "x = 1\n"})
    snap = touched_at({"busy": [float(t) for t in range(0, 71)]})
    _, _, _, spawner = watching(repo, snap, polls=70, max_runs=2)
    assert [c["at"] for c in spawner.calls] == [31.0, 62.0]
    stops = touched_at({"busy": [float(t) for t in range(0, 41)]})
    clock = Clock(60)
    _, _, _, spawner = watching(repo, stops, polls=60, max_runs=2, clock=clock)
    assert [c["at"] for c in spawner.calls][:2] == [31.0, 43.0]
    _ = Spawner


# -- P10: a scoped run is not "the latest run" ---


def test_a_scoped_trigger_run_does_not_move_latest_but_a_schedule_run_does(tmp_path: Path):
    repo = make_repo(tmp_path)
    commit(repo, "f", {"a.py": "1\n"})
    for kind in ("hook-pre-push", "watch"):
        assert run_cli(ScanOptions(target=str(repo), only=STATIC, trigger=kind), FakeRunner())
    assert not (repo / ".assay/latest").exists()
    run_cli(ScanOptions(target=str(repo), only=STATIC, trigger="schedule"), FakeRunner())
    assert (repo / ".assay/latest").is_symlink()


def test_no_argument_overview_finding_and_pr_comment_use_the_newest_full_run(tmp_path: Path):
    repo = make_repo(tmp_path)
    seed_run(repo, "2026-01-01T00-00-00Z", [finding("f1")])
    seed_run(repo, "2026-01-02T00-00-00Z", [], trigger={"kind": "watch", "scoped": True})
    runner = CliRunner()
    over = runner.invoke(app, ["overview", "--repo", str(repo), "--json"])
    assert over.exit_code == 0 and "2026-01-01T00-00-00Z" in over.output
    one = runner.invoke(app, ["finding", "f1", "--repo", str(repo), "--json"])
    assert one.exit_code == 0, one.output
    pr = runner.invoke(app, ["pr-comment", "--repo", str(repo), "--json"])
    assert pr.exit_code == 0 and "2026-01-01T00-00-00Z" in pr.output
    only = make_repo(tmp_path, "only")  # only scoped runs: the newest of them
    seed_run(only, "2026-01-02T00-00-00Z", [], trigger={"kind": "watch", "scoped": True})
    assert runner.invoke(app, ["overview", "--repo", str(only)]).exit_code == 0


# -- P12: the pins ---


def test_the_schedule_defaults_are_0300_and_monday():
    spec = schedule.Spec(Path("/r"), "/bin/assay")
    assert spec.at == (3, 0) and spec.weekday == "mon"
    plist = schedule.render_plist(spec)
    assert "<key>Hour</key>\n\t\t<integer>3</integer>" in plist


def test_install_with_no_time_flags_uses_the_defaults(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    box = Sandbox(tmp_path, monkeypatch)
    assert box.run("install", str(box.repo), "--backend", "launchd", "--yes").exit_code == 0
    import plistlib

    when = plistlib.loads(box.plist_files()[0].read_bytes())["StartCalendarInterval"]
    assert when == {"Hour": 3, "Minute": 0}
    assert box.run("install", str(box.repo), "--every", "week", "--backend", "launchd", "--yes")
    when = plistlib.loads(box.plist_files()[0].read_bytes())["StartCalendarInterval"]
    assert when == {"Weekday": 1, "Hour": 3, "Minute": 0}


def test_the_grace_before_sigkill_is_10_seconds():
    assert GRACE_S == 10.0


def test_lock_staleness_a_half_written_lock_is_held_for_60_s_a_foreign_one_for_an_hour(
    tmp_path: Path,
):
    repo = make_repo(tmp_path)
    path = repo / ".assay" / "trigger.lock"
    path.parent.mkdir()

    def aged(body: str, seconds: int) -> None:
        path.write_text(body)
        old = time.time() - seconds
        os.utime(path, (old, old))

    foreign = json.dumps({"pid": 1, "host": "another-host-" + socket.gethostname()})
    for body, seconds, busy in [
        ("", 59, True), ("", 61, False), (foreign, 3599, True), (foreign, 3601, False),
    ]:  # fmt: skip
        aged(body, seconds)
        if busy:
            with pytest.raises(lock.Busy), lock.trigger_lock(repo):
                pass
            path.unlink()
        else:
            with lock.trigger_lock(repo):
                assert path.exists()


def test_delete_refuses_a_run_folder_that_is_a_symlink_to_a_sibling_run(tmp_path: Path):
    repo = make_repo(tmp_path)
    real, link = "2026-01-01T00-00-00Z", "2026-01-02T00-00-00Z"
    seed_run(repo, real, [])
    os.symlink(repo / ".assay/runs" / real, repo / ".assay/runs" / link)  # same parent
    planned = retention.PrunePlan(delete=[retention.Run(link, "scoped", None, 0)])
    deleted, failed = retention.delete(repo, planned)
    assert deleted == [] and failed == [link]
    assert (repo / ".assay/runs" / real / "findings.json").exists()


# -- P13: the cheap ones ---


def test_hook_run_with_a_missing_repo_says_so_not_that_git_is_missing(tmp_path: Path):
    res = CliRunner().invoke(
        app, ["hook", "run", "--event", "manual", "--repo", str(tmp_path / "nope")]
    )
    assert res.exit_code == 2
    assert "is not a directory" in res.output and "git: not installed" not in res.output


def test_a_failed_reinstall_keeps_the_plist_that_was_there(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    box = Sandbox(tmp_path, monkeypatch)
    assert box.run("install", str(box.repo), "--backend", "launchd", "--yes").exit_code == 0
    before = box.plist_files()[0].read_bytes()
    (box.dir / "launchctl.fail").write_text("")
    res = box.run("install", str(box.repo), "--every", "week", "--backend", "launchd", "--yes")
    assert res.exit_code == 2
    assert box.plist_files()[0].read_bytes() == before


def test_the_help_table_does_not_carry_the_whole_watch_docstring():
    out = CliRunner().invoke(app, ["--help"], terminal_width=100).output
    row = next(x for x in out.splitlines() if " watch " in x)
    assert "git ls-files" not in out and len(row) <= 100


_ = (Fake,)
