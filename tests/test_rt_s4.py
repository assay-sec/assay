"""retest S4 (criteria 26-32): scope and safety refusals. The PoC is model-written code and the
run folder is untrusted input."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

from assay.hunt.tools import DESCRIPTIONS, REPORT_FINDING_PLAIN
from assay.retest import run as retest_run
from tests import test_rt_s1 as s1
from tests.test_rt_s1 import FID, POC, RUN_A, finding, make_run, results, retest, saved

repo = s1.repo
plan = s1.plan


def no_container(repo_dir: Path) -> None:
    assert not s1.FakeSession.instances and not (repo_dir / ".assay" / "retests").exists()


# -- criterion 26 ----------------------------------------------------------------------------


def test_c26_a_tool_finding_has_no_poc_and_is_exit_2(repo: Path, plan: dict[str, Any]) -> None:
    make_run(repo, "2026-12-02T10-00-00Z", [finding(id="1111111111111111", poc=None)])
    code, _, err = retest(repo, fid="1111111111111111")
    assert code == 2
    assert "finding 1111111111111111 has no stored PoC; retest replays hunter PoCs only" in err
    no_container(repo)


def test_c26_a_hunter_finding_merged_into_a_tool_finding_is_retested(
    repo: Path, plan: dict[str, Any]
) -> None:
    merged = finding(sources=[{"tool": "zap", "rule_id": "40018"}, {"tool": "hunter"}])
    make_run(repo, "2026-12-02T10-00-00Z", [merged])
    assert retest(repo)[0] == 0
    assert saved(repo)["run"] == "2026-12-02T10-00-00Z"


# -- criterion 27 ----------------------------------------------------------------------------


def poc_missing(repo: Path, out: tuple[int, str, str]) -> None:
    code, text, _ = out
    assert code == 3 and "reason poc_missing" in text
    assert saved(repo)["reason"] == "poc_missing"
    assert not s1.FakeSession.instances  # nothing was started, so nothing ran


def edit_path(repo: Path, path: str) -> None:
    file = repo / ".assay" / "runs" / RUN_A / "findings.json"
    doc = json.loads(file.read_text())
    doc["findings"][0]["poc"]["path"] = path
    file.write_text(json.dumps(doc))


def test_c27_a_path_that_climbs_out_of_the_run_folder(repo: Path, plan: dict[str, Any]) -> None:
    edit_path(repo, "../../etc/passwd")
    poc_missing(repo, retest(repo))


def test_c27_an_absolute_path(repo: Path, plan: dict[str, Any]) -> None:
    edit_path(repo, "/etc/passwd")
    poc_missing(repo, retest(repo))


def test_c27_a_symlink(repo: Path, plan: dict[str, Any], tmp_path: Path) -> None:
    secret = tmp_path / "elsewhere.sh"
    secret.write_text("echo hi\n")
    target = repo / ".assay" / "runs" / RUN_A / "findings.run" / "hunt" / "pocs" / f"{FID}.sh"
    target.unlink()
    os.symlink(secret, target)
    poc_missing(repo, retest(repo))


def test_c27_missing_empty_and_too_long(repo: Path, plan: dict[str, Any]) -> None:
    pocs = repo / ".assay" / "runs" / RUN_A / "findings.run" / "hunt" / "pocs" / f"{FID}.sh"
    pocs.write_text("  \n")
    poc_missing(repo, retest(repo))
    for p in results(repo):
        p.unlink()
    pocs.write_text("x" * 20_001)
    assert retest(repo)[0] == 3 and saved(repo)["reason"] == "poc_missing"
    for p in results(repo):
        p.unlink()
    pocs.unlink()
    assert retest(repo)[0] == 3 and saved(repo)["reason"] == "poc_missing"


def test_c27_exactly_20000_characters_runs(repo: Path, plan: dict[str, Any]) -> None:
    pocs = repo / ".assay" / "runs" / RUN_A / "findings.run" / "hunt" / "pocs" / f"{FID}.sh"
    pocs.write_text("x" * 20_000)
    assert retest(repo)[0] == 0 and s1.FakeSession.instances


# -- criterion 28 and 29 ---------------------------------------------------------------------


def test_c28_the_script_text_reaches_only_run_poc(repo: Path, plan: dict[str, Any]) -> None:
    assert retest(repo)[0] == 0
    session = s1.FakeSession.instances[0]
    assert session.scripts and set(session.scripts) == {POC + "\n"}
    assert {c.split(":")[0] for c in session.calls} <= {"stop", "restart", "poc"}


def test_c28_the_retest_never_starts_a_container_or_a_process_itself() -> None:
    """The box rules (internal network, caps dropped, no mounts) live in `HuntSession.run_poc`;
    the retest package only calls it, so it holds no process or docker call of its own."""
    root = Path(retest_run.__file__).parent
    for file in root.glob("*.py"):
        source = file.read_text()
        assert "subprocess" not in source and "os.system" not in source, file.name
        assert "container(" not in source, file.name


def test_c29_the_poc_copy_and_the_log_are_masked(repo: Path, plan: dict[str, Any]) -> None:
    secret = "sk-ant-api03-SUPERSECRETVALUE1234567890"
    d = s1.deps()
    d.env = {"ANTHROPIC_API_KEY": secret}
    pocs = repo / ".assay" / "runs" / RUN_A / "findings.run" / "hunt" / "pocs" / f"{FID}.sh"
    pocs.write_text(f"curl -H 'x: {secret}' $TARGET_URL\n")
    retest(repo, d=d)
    (path,) = results(repo)
    for name in (f"pocs/{FID}.sh", f"replays/{FID}.log", "result.json"):
        assert secret not in (path.parent / name).read_text()


# -- criteria 30 and 31 ----------------------------------------------------------------------


def git(repo: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@t",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@t",
    }
    return subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, check=True, env=env
    ).stdout.strip()


def with_run_commit(repo: Path, commit: str | None) -> None:
    file = repo / ".assay" / "runs" / RUN_A / "findings.json"
    doc = json.loads(file.read_text())
    doc["target"]["commit"] = commit
    file.write_text(json.dumps(doc))


def test_c30_c31_same_commit_prints_the_note_and_fixed_stays_fixed(
    repo: Path, plan: dict[str, Any]
) -> None:
    git(repo, "init", "-q")
    git(repo, "add", "compose.yaml", "assay.yaml")
    git(repo, "commit", "-qm", "x")
    head = git(repo, "rev-parse", "HEAD")
    with_run_commit(repo, head)
    code, out, _ = retest(repo)
    assert code == 0 and "retest " + FID + ": fixed" in out
    assert "  note: code unchanged since the run" in out
    assert saved(repo)["target"] == {"commit": head, "run_commit": head, "same_commit": True}


def test_c30_a_different_or_unknown_commit(repo: Path, plan: dict[str, Any]) -> None:
    git(repo, "init", "-q")
    git(repo, "add", "compose.yaml", "assay.yaml")
    git(repo, "commit", "-qm", "x")
    with_run_commit(repo, "a" * 40)
    _, out, _ = retest(repo)
    assert "note:" not in out and saved(repo)["target"]["same_commit"] is False
    for p in results(repo):
        p.unlink()
    with_run_commit(repo, None)
    retest(repo)
    assert saved(repo)["target"]["same_commit"] is None


def test_c30_the_code_under_test_is_repo_not_a_checkout(repo: Path, plan: dict[str, Any]) -> None:
    retest(repo)
    # no git clone or checkout is asked for: the runner only sees `rev-parse`
    assert saved(repo)["target"]["run_commit"] is None


# -- criterion 32 ----------------------------------------------------------------------------


def test_c32_the_report_finding_text_states_the_exit_contract() -> None:
    for text in (REPORT_FINDING_PLAIN, DESCRIPTIONS["report_finding"]):
        assert "exit 1" in text and "any other code" in text and "exits 0" in text


def test_c27_a_shipped_retests_symlink_is_refused_and_nothing_is_written_outside(
    repo: Path, plan: dict[str, Any], tmp_path: Path
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    os.symlink(outside, repo / ".assay" / "retests")
    code, _out, err = retest(repo)
    assert code == 2 and "symlink" in err
    assert list(outside.iterdir()) == []


def test_c22_a_stale_box_warning_reaches_the_retest_result_and_stderr(
    repo: Path, plan: dict[str, Any]
) -> None:
    note = "stale attack box used: rebuild failed: no route"
    plan["box_notes"] = [note]
    plan["runs"] = [(0, False)] * 3
    _, _, err = retest(repo)
    assert note in err
    assert note in saved(repo)["detail"]
