"""triggers S5 (criteria 66-79): `assay schedule install|uninstall|list|run`.

Nothing here touches the real scheduler: HOME is a temporary folder, `launchctl` and `crontab` are
fake scripts that come first on PATH and log every call, and the scan `schedule run` starts is a
fake. The real LaunchAgents folder and the real crontab are never read or written."""

from __future__ import annotations

import json
import os
import plistlib
import shutil
import socket
import stat
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from assay.cli import app
from assay.runner import Outcome
from assay.triggers import schedule
from assay.triggers.schedule import Env, Spec
from assay.triggers.schedulerun import RunDeps, run_schedule
from assay.triggers.spawn import SpawnResult
from tests.test_trg_s1 import commit, finding, make_repo, seed_run, write_global

FAKE_LAUNCHCTL = """#!/bin/sh
echo "launchctl $*" >> "$FAKE_DIR/calls.log"
if [ -f "$FAKE_DIR/launchctl.fail" ] && [ "$1" = "bootstrap" ]; then
  echo "Bootstrap failed: 5: Input/output error" >&2
  exit 5
fi
exit 0
"""
FAKE_CRONTAB = """#!/bin/sh
echo "crontab $*" >> "$FAKE_DIR/calls.log"
case "$1" in
  -l)
    if [ -f "$FAKE_DIR/crontab.fail" ]; then echo "crontab: cannot read" >&2; exit 1; fi
    if [ -f "$FAKE_DIR/crontab" ]; then cat "$FAKE_DIR/crontab"; exit 0; fi
    echo "crontab: no crontab for tester" >&2; exit 1 ;;
  -) cat > "$FAKE_DIR/crontab" ;;
  -r) rm -f "$FAKE_DIR/crontab" ;;
esac
exit 0
"""


class Sandbox:
    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.home = tmp_path / "home"
        self.home.mkdir()
        self.bin = tmp_path / "fakebin"
        self.bin.mkdir()
        self.dir = tmp_path / "fakestate"
        self.dir.mkdir()
        for name, body in (("launchctl", FAKE_LAUNCHCTL), ("crontab", FAKE_CRONTAB)):
            path = self.bin / name
            path.write_text(body.replace("$FAKE_DIR", str(self.dir)))
            path.chmod(0o755)
        monkeypatch.setenv("HOME", str(self.home))
        monkeypatch.setenv("PATH", f"{self.bin}{os.pathsep}{os.environ['PATH']}")
        self.repo = tmp_path / "project"
        self.repo.mkdir()

    @property
    def calls(self) -> list[str]:
        log = self.dir / "calls.log"
        return log.read_text().splitlines() if log.exists() else []

    @property
    def agents(self) -> Path:
        return self.home / "Library" / "LaunchAgents"

    @property
    def crontab(self) -> Path:
        return self.dir / "crontab"

    def run(self, *args: str):
        return CliRunner().invoke(app, ["schedule", *args])

    def plist_files(self) -> list[Path]:
        return sorted(self.agents.glob("*.plist")) if self.agents.exists() else []


@pytest.fixture
def box(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Sandbox:
    return Sandbox(tmp_path, monkeypatch)


def slug(path: Path) -> str:
    return schedule.slug_of(path.resolve())


# -- criterion 66: the dry run ---


def test_install_without_yes_prints_path_content_and_commands_and_writes_nothing(box: Sandbox):
    res = box.run("install", str(box.repo), "--backend", "launchd")
    assert res.exit_code == 0
    plist = box.agents / f"com.assay.schedule.{slug(box.repo)}.plist"
    assert str(plist) in res.output and "<!-- assay-schedule v1 -->" in res.output
    assert f"launchctl bootstrap gui/{os.getuid()} {plist}" in res.output
    assert box.plist_files() == [] and box.calls == []
    cron = box.run("install", str(box.repo), "--backend", "cron")
    assert cron.exit_code == 0 and "crontab -" in cron.output
    assert f"# BEGIN assay-schedule {slug(box.repo)}" in cron.output
    assert box.calls == [] and not box.crontab.exists()


# -- criterion 67: the backend ---


def test_auto_picks_launchd_on_macos_and_cron_elsewhere_and_names_a_missing_binary(
    box: Sandbox,
):
    assert schedule.pick_backend("auto", Env(platform="darwin")) == "launchd"
    assert schedule.pick_backend("auto", Env(platform="linux")) == "cron"
    with pytest.raises(schedule.ScheduleError, match="crontab not found"):
        schedule.pick_backend("auto", Env(platform="linux", which=lambda name: None))
    empty = box.home / "empty"
    empty.mkdir()
    os.environ["PATH"] = str(empty)
    res = box.run("install", str(box.repo), "--backend", "cron")
    assert res.exit_code == 2 and "crontab" in res.output


# -- criterion 68: the plist ---


def parsed_plist(box: Sandbox) -> dict[str, Any]:
    files = box.plist_files()
    assert len(files) == 1
    return plistlib.loads(files[0].read_bytes())


def test_the_plist_has_the_calendar_interval_and_nothing_resident(box: Sandbox):
    res = box.run(
        "install", str(box.repo), "--backend", "launchd", "--every", "week",
        "--weekday", "fri", "--at", "22:30", "--yes",
    )  # fmt: skip
    assert res.exit_code == 0, res.output
    data = parsed_plist(box)
    assert data["StartCalendarInterval"] == {"Weekday": 5, "Hour": 22, "Minute": 30}
    assert data["Label"] == f"com.assay.schedule.{slug(box.repo)}"
    assert box.plist_files()[0].name == data["Label"] + ".plist"
    assert data["ProgramArguments"][1:] == ["schedule", "run", str(box.repo.resolve())]
    assert "KeepAlive" not in data and "RunAtLoad" not in data
    assert set(data["EnvironmentVariables"]) == {"PATH", "HOME"}
    assert data["StandardOutPath"] == data["StandardErrorPath"]
    assert data["StandardOutPath"].endswith(f"schedule/{slug(box.repo)}.log")
    assert "<!-- assay-schedule v1 -->" in box.plist_files()[0].read_text()


def test_the_default_is_daily_at_3_and_a_bad_time_exits_2(box: Sandbox):
    box.run("install", str(box.repo), "--backend", "launchd", "--yes")
    assert parsed_plist(box)["StartCalendarInterval"] == {"Hour": 3, "Minute": 0}
    for bad in ("25:00", "3pm", "12:60"):
        assert box.run("install", str(box.repo), "--at", bad, "--backend", "launchd").exit_code == 2
    assert box.run("install", str(box.repo), "--every", "hour", "--backend", "cron").exit_code == 2


# -- criterion 69: writing the plist ---


def test_yes_writes_the_plist_0644_makes_the_log_folder_and_bootstraps(box: Sandbox):
    res = box.run("install", str(box.repo), "--backend", "launchd", "--yes")
    assert res.exit_code == 0
    plist = box.plist_files()[0]
    assert stat.S_IMODE(plist.stat().st_mode) == 0o644
    assert (Path(os.environ["ASSAY_HOME"]) / "schedule").is_dir()
    assert box.calls == [f"launchctl bootstrap gui/{os.getuid()} {plist}"]


def test_a_failed_bootstrap_removes_the_plist_and_shows_launchctls_output(box: Sandbox):
    (box.dir / "launchctl.fail").write_text("")
    res = box.run("install", str(box.repo), "--backend", "launchd", "--yes")
    assert res.exit_code == 2 and "Input/output error" in res.output
    assert box.plist_files() == []


# -- criterion 70: a file that is not ours ---


def test_a_foreign_file_with_our_label_is_never_touched_and_ours_is_reinstalled(box: Sandbox):
    box.agents.mkdir(parents=True)
    plist = box.agents / f"com.assay.schedule.{slug(box.repo)}.plist"
    plist.write_text("<plist>somebody else</plist>")
    res = box.run("install", str(box.repo), "--backend", "launchd", "--yes")
    assert res.exit_code == 2 and plist.read_text() == "<plist>somebody else</plist>"
    assert box.calls == []
    plist.unlink()
    box.run("install", str(box.repo), "--backend", "launchd", "--yes")
    box.run("install", str(box.repo), "--backend", "launchd", "--at", "04:15", "--yes")
    gid = f"gui/{os.getuid()}"
    assert box.calls[1:] == [
        f"launchctl bootout {gid}/com.assay.schedule.{slug(box.repo)}",
        f"launchctl bootstrap {gid} {plist}",
    ]
    assert parsed_plist(box)["StartCalendarInterval"] == {"Hour": 4, "Minute": 15}


# -- criterion 71: the crontab ---


def test_cron_adds_and_replaces_only_its_own_block_keeping_other_lines_byte_for_byte(box: Sandbox):
    other = Spec(Path("/srv/other"), "/bin/assay", log=Path("/tmp/o.log"))
    block = schedule.render_cron_block(other)
    mine = "MAILTO=me@example.com\n0 5 * * * /usr/bin/backup  --now\n  # odd  spacing\t\n"
    box.crontab.write_text(mine + block)
    assert box.run("install", str(box.repo), "--backend", "cron", "--yes").exit_code == 0
    text = box.crontab.read_text()
    assert text.startswith(mine + block) and f"# BEGIN assay-schedule {slug(box.repo)}" in text
    box.run("install", str(box.repo), "--backend", "cron", "--at", "05:45", "--yes")
    again = box.crontab.read_text()
    assert again.count(f"# BEGIN assay-schedule {slug(box.repo)}") == 1
    assert again.startswith(mine + block) and "45 5 * * *" in again


def test_no_crontab_is_an_empty_one_and_any_other_failure_writes_nothing(box: Sandbox):
    assert box.run("install", str(box.repo), "--backend", "cron", "--yes").exit_code == 0
    assert box.crontab.read_text().startswith("# BEGIN assay-schedule")
    box.crontab.unlink()
    (box.dir / "crontab.fail").write_text("")
    before = len(box.calls)
    res = box.run("install", str(box.repo), "--backend", "cron", "--yes")
    assert res.exit_code == 2 and not box.crontab.exists()
    assert all("crontab -\n" not in c + "\n" for c in box.calls[before:])


# -- criterion 72: quoting ---


def test_odd_paths_are_quoted_for_cron_and_kept_as_one_plist_item(box: Sandbox):
    odd = box.repo.parent / "my repo's $HOME"
    odd.mkdir()
    box.run("install", str(odd), "--backend", "cron", "--yes")
    line = next(x for x in box.crontab.read_text().splitlines() if "schedule run" in x)
    assert "'" + str(odd.resolve()).replace("'", "'\\''") + "'" in line
    box.run("install", str(odd), "--backend", "launchd", "--yes")
    assert parsed_plist(box)["ProgramArguments"][3] == str(odd.resolve())
    assert schedule.quote("/Users/x/my repo's") == "'/Users/x/my repo'\\''s'"


def test_a_percent_is_escaped_for_cron_and_a_line_break_is_refused(box: Sandbox):
    pct = box.repo.parent / "100%"
    pct.mkdir()
    box.run("install", str(pct), "--backend", "cron", "--yes")
    assert "100\\%" in box.crontab.read_text()
    broken = box.repo.parent / "two\nlines"
    broken.mkdir()
    before = box.crontab.read_text()
    res = box.run("install", str(broken), "--backend", "cron", "--yes")
    assert res.exit_code == 2 and box.crontab.read_text() == before


# -- criterion 73: never root ---


def test_root_is_refused_and_nothing_is_written(box: Sandbox, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    for args in (["install", str(box.repo), "--yes"], ["uninstall", str(box.repo), "--yes"]):
        res = box.run(*args, "--backend", "launchd")
        assert res.exit_code == 2
        assert "assay schedule is user-level only; run it as your own user" in res.output
    assert box.calls == [] and box.plist_files() == []


# -- criterion 74: uninstall ---


def test_uninstall_shows_first_then_boots_out_and_removes_only_our_plist(box: Sandbox):
    box.run("install", str(box.repo), "--backend", "launchd", "--yes")
    plist = box.plist_files()[0]
    shown = box.run("uninstall", str(box.repo), "--backend", "launchd")
    assert shown.exit_code == 0 and str(plist) in shown.output and plist.exists()
    box.run("uninstall", str(box.repo), "--backend", "launchd", "--yes")
    assert not plist.exists()
    assert (
        box.calls[-1] == f"launchctl bootout gui/{os.getuid()}/com.assay.schedule.{slug(box.repo)}"
    )
    gone = box.run("uninstall", str(box.repo), "--backend", "launchd", "--yes")
    assert gone.exit_code == 0 and "not installed" in gone.output


def test_uninstall_leaves_a_foreign_plist_alone(box: Sandbox):
    box.agents.mkdir(parents=True)
    plist = box.agents / f"com.assay.schedule.{slug(box.repo)}.plist"
    plist.write_text("not ours")
    assert box.run("uninstall", str(box.repo), "--backend", "launchd", "--yes").exit_code == 2
    assert plist.read_text() == "not ours" and box.calls == []


def test_cron_uninstall_removes_only_its_block(box: Sandbox):
    box.crontab.write_text("0 1 * * * keep-me\n")
    box.run("install", str(box.repo), "--backend", "cron", "--yes")
    assert box.run("uninstall", str(box.repo), "--backend", "cron").exit_code == 0
    assert "BEGIN" in box.crontab.read_text()  # dry run
    box.run("uninstall", str(box.repo), "--backend", "cron", "--yes")
    assert box.crontab.read_text() == "0 1 * * * keep-me\n"
    again = box.run("uninstall", str(box.repo), "--backend", "cron", "--yes")
    assert again.exit_code == 0 and "not installed" in again.output


# -- criterion 75: list ---


def test_list_shows_our_schedules_from_both_backends(box: Sandbox):
    other = box.repo.parent / "second"
    other.mkdir()
    box.run("install", str(box.repo), "--backend", "launchd", "--every", "week", "--weekday", "tue",
            "--at", "07:05", "--yes")  # fmt: skip
    box.run("install", str(other), "--backend", "cron", "--at", "23:10", "--yes")
    (box.agents / "com.assay.schedule.fake.plist").write_text("no marker")
    rows = json.loads(box.run("list", "--json").stdout)
    by_backend = {r["backend"]: r for r in rows}
    plist = box.agents / f"com.assay.schedule.{slug(box.repo)}.plist"
    assert len(rows) == 2
    assert by_backend["launchd"] == {
        "slug": slug(box.repo), "repo": str(box.repo.resolve()), "backend": "launchd",
        "every": "week", "at": "07:05", "weekday": "tue", "path": str(plist),
    }  # fmt: skip
    assert by_backend["cron"]["repo"] == str(other.resolve())
    assert by_backend["cron"]["at"] == "23:10" and by_backend["cron"]["every"] == "day"
    text = box.run("list").output
    assert slug(box.repo) in text and "launchd" in text and "cron" in text


# -- criterion 76, 77: schedule run ---


class Scan:
    def __init__(self, *, exit_code: int = 0, coverage: list | None = None, findings=None):
        self.calls: list[list[str]] = []
        self.exit_code, self.coverage, self.findings = exit_code, coverage or [], findings or []

    def __call__(self, argv, repo, timeout, kind):  # type: ignore[no-untyped-def]
        self.calls.append(list(argv))
        run_id = f"2026-04-01T00-00-{len(self.calls):02d}Z"
        seed_run(repo, run_id, self.findings, trigger={"kind": kind, "scoped": False},
                 exit_code=self.exit_code)  # fmt: skip
        doc = repo / ".assay" / "runs" / run_id / "findings.json"
        data = json.loads(doc.read_text())
        data["coverage"] = self.coverage
        doc.write_text(json.dumps(data))
        return SpawnResult(0, run_id)


def scheduled(repo: Path, scan: Scan, as_json: bool = False):
    import io

    out, err = io.StringIO(), io.StringIO()
    code = run_schedule(repo, RunDeps(prefix=["assay"], spawn=scan), as_json, out, err)
    return code, out.getvalue(), err.getvalue()


def test_schedule_run_is_a_full_static_scan_against_the_newest_full_run_with_scheduled_retention(
    tmp_path: Path,
):
    repo = make_repo(tmp_path)
    commit(repo, "first", {"a.py": "1\n"})
    seed_run(repo, "2026-01-01T00-00-00Z", [finding("OLD")])
    for n in range(1, 32):  # 31 scheduled runs; the new one makes 32, keep 30
        seed_run(
            repo, f"2026-02-01T00-00-{n:02d}Z", [], trigger={"kind": "schedule", "scoped": False}
        )
    write_global("")
    scan = Scan(findings=[finding("NEW", "critical", path="x.py")])
    code, _, err = scheduled(repo, scan)
    argv = scan.calls[0]
    assert code == 0
    assert argv[1:3] == ["scan", str(repo.resolve())]
    assert argv[argv.index("--only") + 1] == "sca,secret,sast,iac,supply-chain,agent-config"
    assert argv[argv.index("--trigger") + 1] == "schedule"
    assert argv[argv.index("--baseline") + 1] == "2026-02-01T00-00-31Z"
    assert "--fail-on" in argv and "--no-verification" in argv
    assert not any(a.startswith("--restrict-to") for a in argv) and "--no-history" not in argv
    assert "assay: 1 new finding(s) in 1 file(s) vs 2026-02-01T00-00-31Z" in err
    assert "critical" in err and "assay: pruned 2 old run(s)" in err
    assert "2026-01-01T00-00-00Z" in os.listdir(repo / ".assay" / "runs")  # manual: untouched


def test_incomplete_coverage_exits_3_and_json_carries_the_object(tmp_path: Path):
    repo = make_repo(tmp_path)
    scan = Scan(exit_code=3, coverage=[{"tool": "semgrep", "status": "failed"}])
    code, out, err = scheduled(repo, scan, as_json=True)
    assert code == 3 and "coverage incomplete (semgrep)" in err
    assert json.loads(out)["run"] and json.loads(out)["reason"].startswith("coverage incomplete")


def test_a_held_lock_skips_with_exit_0(tmp_path: Path):
    repo = make_repo(tmp_path)
    lock = repo / ".assay" / "trigger.lock"
    lock.parent.mkdir()
    lock.write_text(json.dumps({"pid": os.getpid(), "host": socket.gethostname()}))
    scan = Scan()
    code, _, err = scheduled(repo, scan)
    assert code == 0 and "skipped" in err and scan.calls == []


def test_hunt_triage_fix_guide_and_a_missing_repo_exit_2(box: Sandbox, tmp_path: Path):
    for flag in ("--hunt", "--triage", "--fix-guide"):
        assert box.run("run", str(box.repo), flag).exit_code == 2
    res = box.run("run", str(tmp_path / "missing"))
    assert res.exit_code == 2
    assert box.calls == []  # no scheduler call, no container: the scan is never started


# -- criterion 78: the tests stay in the sandbox ---


def test_the_scheduler_binaries_are_the_fakes_and_home_is_temporary(box: Sandbox):
    assert Path(shutil.which("launchctl") or "").parent == box.bin
    assert Path(shutil.which("crontab") or "").parent == box.bin
    assert Path.home() == box.home
    out = schedule.run_tool(["crontab", "-l"], None)
    assert isinstance(out, Outcome) and box.calls == ["crontab -l"]


# -- criterion 79: the docs ---


def test_docs_cover_schedule():
    text = (Path(__file__).parent.parent / "docs" / "integrations" / "triggers.md").read_text()
    flat = " ".join(text.split())
    needles = (
        "assay schedule install", "launchd", "cron", "--yes", "Dry run", "wakes",
        "schedule/<slug>.log", "launchctl bootout", "crontab -e", "uninstall",
    )  # fmt: skip
    for needle in needles:
        assert needle in flat, needle
    assert "cron does not" in flat
