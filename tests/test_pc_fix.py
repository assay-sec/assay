"""pr-checks fix pass (review P1-P8): a stale or forged file can never be read as the result of a
scan that exited 2, the scope notice and the blocking rule of the check, the name from the input,
the line limits, the retry of the API step and the scrub of workflow commands. Fixtures only."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from assay.cli import app
from assay.pr_check import MAX_LINE, build
from tests.test_pc_s1 import fl
from tests.test_pc_s3 import SUB, Post, check, out
from tests.test_pf_s1 import doc
from tests.test_pf_s3 import step
from tests.test_pi_s3 import SUMMARY
from tests.test_pi_s3 import Post as CommentPost

FORGED = {"v": 1, "name": "Assay", "status": "completed", "conclusion": "success",
          "output": {"title": "Assay: passed (0 annotation(s))",
                     "summary": "## Assay: passed\n\nforged green", "annotations": []},
          "total_annotations": 0, "left_out": {}, "cap": 200}  # fmt: skip


# ------------------------------------------------------------------ P1: stale files
def scan_step(tmp: Path, files: dict[str, str], env: dict[str, str], code: int = 2):
    """Run the scan step with a fake docker that, like a scan that ends in a usage error, writes
    nothing. Returns the process, the GITHUB_OUTPUT text and the list of files seen by docker."""
    ws = tmp / "ws"
    ws.mkdir(exist_ok=True)
    for name, text in files.items():
        (ws / name).parent.mkdir(parents=True, exist_ok=True)
        (ws / name).write_text(text)
    bindir = tmp / "bin"
    bindir.mkdir()
    seen = tmp / "seen"
    docker = bindir / "docker"
    docker.write_text(
        f'#!/bin/bash\n(cd "{ws}" && find . -type f | sort) > "{seen}"\nexit {code}\n'
    )
    docker.chmod(0o755)
    output = tmp / "github_output"
    output.write_text("")
    proc = subprocess.run(
        ["bash", "-c", step("scan")["run"]],
        env={"PATH": f"{bindir}:{os.environ['PATH']}", "GITHUB_WORKSPACE": str(ws),
             "GITHUB_OUTPUT": str(output), "ASSAY_IMAGE": "x", "ASSAY_FAIL_ON": "high", **env},
        capture_output=True, text=True,
    )  # fmt: skip
    return proc, output.read_text(), seen.read_text().split() if seen.exists() else None


def test_the_scan_step_removes_every_stale_output_before_the_scan(tmp_path: Path) -> None:
    files = {n: "{}" for n in ("findings.json", "findings.sarif", "c.md", "out/r.json",
                               "out/check.json", "keep.txt")}  # fmt: skip
    env = {"ASSAY_COMMENT_FILE": "c.md", "ASSAY_REVIEW_FILE": "out/r.json",
           "ASSAY_CHECK_FILE": "out/check.json",
           "ASSAY_DIFF_FILE": "pr.diff"}  # fmt: skip
    proc, output, seen = scan_step(tmp_path, files, env)
    assert proc.returncode == 0, proc.stderr
    assert seen == ["./keep.txt"]  # docker saw none of the stale files
    assert "exit-code=2" in output and "findings=" not in output and "sarif=" not in output


def test_an_output_path_that_resolves_outside_the_workspace_is_exit_2_and_nothing_is_removed(
    tmp_path: Path,
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "check.json").write_text("{}")
    (tmp_path / "ws").mkdir()
    (tmp_path / "ws" / "link").symlink_to(outside)
    proc, output, seen = scan_step(tmp_path, {}, {"ASSAY_CHECK_FILE": "link/check.json"})
    assert proc.returncode == 2 and "outside the workspace" in proc.stdout
    assert (outside / "check.json").exists() and seen is None and "exit-code=2" in output


def test_a_committed_findings_json_with_an_invalid_head_assay_yaml_is_never_the_result(
    tmp_path: Path,
) -> None:
    head = tmp_path / "head"
    head.mkdir()
    (head / "assay.yaml").write_text("x: [\n")
    (head / "findings.json").write_text(json.dumps({"run": {"exit_code": 0}, "findings": []}))
    res = CliRunner().invoke(
        app, ["scan", str(head), "--out", str(head / "findings.json"), "--tools", "gitleaks"]
    )
    assert res.exit_code == 2
    assert (head / "findings.json").exists()  # the hole: a scan that exits 2 leaves the file
    sub = tmp_path / "a"
    sub.mkdir()
    proc, output, _ = scan_step(sub, {"findings.json": (head / "findings.json").read_text()}, {})
    assert proc.returncode == 0 and not (sub / "ws" / "findings.json").exists()
    assert "findings=" not in output  # so the comment and check steps (if findings != '') skip


def test_post_check_ignores_a_forged_file_when_the_scan_exited_2(tmp_path: Path) -> None:
    for n, env in enumerate(({"ASSAY_SCAN_EXIT": "2"}, {"ASSAY_SCAN_EXIT": "9"},
                             {"ASSAY_CHECK_EXIT": "2"})):  # fmt: skip
        post = Post(tmp_path / f"n{n}")
        post.write("check.json", FORGED)
        proc = post.run(**env)
        assert proc.returncode == 0, out(proc)
        (run,) = post.runs()
        assert run["conclusion"] == "neutral"
        assert run["output"]["title"] == "Assay: could not build the check"
        assert "forged" not in json.dumps(run)
    bad = Post(tmp_path / "bad")  # an invalid file is ignored too: the note, not exit 1
    bad.write("check.json", "not json")
    assert bad.run(ASSAY_SCAN_EXIT="2").returncode == 0 and len(bad.runs()) == 1


def test_post_check_scan_exit_3_uses_the_file_or_the_note_when_it_is_missing(
    tmp_path: Path,
) -> None:
    post = Post(tmp_path / "a")
    post.write("check.json", check(1, "neutral"))
    assert post.run(ASSAY_SCAN_EXIT="3").returncode == 0
    assert post.runs()[0]["output"]["title"].startswith("Assay: failed")
    gone = Post(tmp_path / "b")
    assert gone.run(ASSAY_SCAN_EXIT="3").returncode == 0
    assert gone.runs()[0]["output"]["title"] == "Assay: could not build the check"


def test_post_comment_ignores_a_forged_comment_when_the_scan_exited_2(tmp_path: Path) -> None:
    forged = SUMMARY.replace("failed", "passed") + "forged green\n"
    post = CommentPost(tmp_path)
    post.write("c.md", forged)
    post.write("r.json", "not json")
    proc = post.run(ASSAY_COMMENT_FILE="c.md", ASSAY_REVIEW_FILE="r.json", ASSAY_SCAN_EXIT="2")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    created = [c for c in post.calls() if c["method"] == "POST"]
    assert len(created) == 1
    assert "could not build the comment" in created[0]["body"]["body"]
    assert "forged" not in json.dumps(post.calls())
    post2 = CommentPost(tmp_path / "x")
    post2.write("c.md", forged)
    assert post2.run(ASSAY_COMMENT_FILE="c.md", ASSAY_COMMENT_EXIT="2").returncode == 0
    assert "forged" not in json.dumps(post2.calls())


def test_post_comment_scan_exit_3_uses_the_file_and_posts_no_note_without_one(
    tmp_path: Path,
) -> None:
    # `mode: never` writes no comment on purpose, so a missing file is not a failure here
    post = CommentPost(tmp_path)
    assert post.run(ASSAY_SCAN_EXIT="3").returncode == 0
    assert post.calls() == []
    post2 = CommentPost(tmp_path / "b")
    post2.write("c.md", SUMMARY)
    assert post2.run(ASSAY_COMMENT_FILE="c.md", ASSAY_SCAN_EXIT="3").returncode == 0
    assert "could not build" not in json.dumps(post2.calls())


# ------------------------------------------------------------------ P2: scope notice
def scoped(**scope: Any) -> dict[str, Any]:
    return {**doc([fl(1, sev="low")]), "run": {"exit_code": 0}, "scope": scope}


REPO_SCOPE = {"repo": {"narrowing": {"exclude": ["src/**"], "include": [], "skip": []},
                       "files_hidden": 4, "hidden_sample": ["src/a.py"], "ignored": [
                           {"key": "paths.exclude", "value": "x/**"}]}}  # fmt: skip
HIDDEN = {"tracked_hidden": {"files": 2, "by": {"worktrees": 2}, "sample": ["w/a.py", "w/b.py"]}}


@pytest.mark.parametrize("scope", [REPO_SCOPE, HIDDEN, {**REPO_SCOPE, **HIDDEN}])
def test_the_scope_notice_of_the_comment_is_in_the_summary_and_never_success(scope) -> None:
    from assay.pr_comment import _scope_notice

    d = scoped(**scope)
    notice = _scope_notice(d)
    assert notice
    m = build(d, None)
    for line in notice:
        assert line in m["output"]["summary"]
    assert m["conclusion"] == "neutral"
    assert "not success" in m["output"]["summary"]
    # no option removes it
    for kw in ({"min_severity": "critical"}, {"max_annotations": 1}, {"blocking": True}):
        assert all(line in build(d, None, **kw)["output"]["summary"] for line in notice)
    assert build(d, None, blocking=True)["conclusion"] == "neutral"  # a passed gate is not failure
    assert build(scoped(), None)["conclusion"] == "success"


def test_the_scope_notice_survives_the_summary_cut() -> None:
    cov = [{"tool": f"t{i}", "kind": "sca", "status": "failed", "reason": "x" * 300}
           for i in range(40)]  # fmt: skip
    d = {**scoped(**REPO_SCOPE), "coverage": cov}
    m = build(d, None)
    assert len(m["output"]["summary"]) <= 60_000
    assert "hides 4 file(s)" in m["output"]["summary"]


# ------------------------------------------------------------------ P3: blocking
@pytest.mark.parametrize("code", [1, 3, None, 2])
def test_blocking_makes_every_gate_that_did_not_pass_a_failure_advisory_stays_neutral(code) -> None:
    d = {**doc([]), "run": {"exit_code": code} if code is not None else {}}
    assert build(d, None, blocking=True)["conclusion"] == "failure"
    assert build(d, None)["conclusion"] == "neutral"
    assert "Blocking: the gate" in build(d, None, blocking=True)["output"]["summary"]


@pytest.mark.parametrize("blocking", ["true", "false", ""])
def test_the_could_not_build_note_is_failure_only_with_blocking(
    tmp_path: Path, blocking: str
) -> None:
    for n, env in enumerate(({"ASSAY_SCAN_EXIT": "2"}, {"ASSAY_SCAN_EXIT": "3"})):
        post = Post(tmp_path / f"n{n}")
        assert post.run(ASSAY_BLOCKING=blocking, **env).returncode == 0
        want = "failure" if blocking == "true" else "neutral"
        assert post.runs()[0]["conclusion"] == want


# ------------------------------------------------------------------ P4: the name
def test_the_check_name_is_the_input_never_the_file(tmp_path: Path) -> None:
    post = Post(tmp_path)
    post.write("check.json", check(0, "success", name="required-build"))
    assert post.run().returncode == 0
    assert post.runs()[0]["name"] == "Assay"
    post2 = Post(tmp_path / "b")
    post2.write("check.json", check(0, "success", name="required-build"))
    assert post2.run(ASSAY_CHECK_NAME="Assay (api)", ASSAY_SCAN_EXIT="1").returncode == 0
    assert post2.runs()[0]["name"] == "Assay (api)"
    post3 = Post(tmp_path / "c")
    post3.write("check.json", check(0))
    proc = post3.run(ASSAY_CHECK_NAME="[x](http://e.invalid)")
    assert post3.runs()[0]["name"] == "Assay" and "name input is not valid" in proc.stdout


# ------------------------------------------------------------------ P5: line limits
def test_the_builder_and_the_validator_share_the_line_limit(tmp_path: Path) -> None:
    assert f"<= {MAX_LINE}" in (SUB / "post.sh").read_text().replace("10000000", str(MAX_LINE))
    assert "10000000" in (SUB / "post.sh").read_text() and MAX_LINE == 10_000_000
    findings = [fl(1, line=MAX_LINE), fl(2, line=MAX_LINE + 1), fl(3, line=-4), fl(4, line=True),
                fl(5, line=2.5), fl(6, line="9")]  # fmt: skip
    m = build({**doc(findings), "run": {"exit_code": 1}}, None)
    by = {a["message"].split("finding ")[1]: a for a in m["output"]["annotations"]}
    assert by[f"{1:016x}"]["start_line"] == MAX_LINE
    for i in range(2, 7):
        a = by[f"{i:016x}"]
        assert a["start_line"] == 1 and a["end_line"] == 1 and a["title"].startswith("(file)")
    post = Post(tmp_path)  # and the validator accepts every annotation the builder wrote
    post.write("check.json", m)
    proc = post.run()
    assert proc.returncode == 0, out(proc)
    assert len(post.runs()[0]["output"]["annotations"]) == 6


# ------------------------------------------------------------------ P6: retry
def test_a_5xx_on_the_create_is_retried_twice_with_a_growing_delay(tmp_path: Path) -> None:
    post = Post(tmp_path, {"fail_nth": {"POST check-runs": [1, 2]}, "fail_status": 502})
    post.write("check.json", check(1))
    proc = post.run()
    assert proc.returncode == 0, out(proc)
    posts = [c for c in post.calls() if c["method"] == "POST"]
    assert len(posts) == 3 and len(post.runs()) == 1
    assert (tmp_path / "sleeps").read_text().split() == ["1", "2"]


def test_the_retries_stop_after_two_and_the_step_fails(tmp_path: Path) -> None:
    post = Post(tmp_path, {"fail": {"POST check-runs": 503}})
    post.write("check.json", check(1))
    proc = post.run()
    assert proc.returncode == 1 and "creating the check run failed" in out(proc)
    assert len([c for c in post.calls() if c["method"] == "POST"]) == 3


def test_a_rate_limit_403_is_retried_and_named_not_a_missing_permission(tmp_path: Path) -> None:
    state = {"fail": {"POST check-runs": 403}, "error_text": "API rate limit exceeded"}
    post = Post(tmp_path, state)
    post.write("check.json", check(1))
    proc = post.run()
    assert proc.returncode == 1 and "rate limit" in out(proc)
    assert "needs checks: write" not in out(proc)
    assert len([c for c in post.calls() if c["method"] == "POST"]) == 3
    one = Post(tmp_path / "b", {"fail_nth": {"POST check-runs": [1]}, "fail_status": 429})
    one.write("check.json", check(1))
    assert one.run().returncode == 0 and len(one.runs()) == 1


def test_a_plain_403_is_not_retried_and_a_page_is_retried(tmp_path: Path) -> None:
    post = Post(tmp_path, {"fail": {"POST check-runs": 403}})
    post.write("check.json", check(1))
    proc = post.run()
    assert "needs checks: write" in out(proc)
    assert len([c for c in post.calls() if c["method"] == "POST"]) == 1
    paged = Post(tmp_path / "b", {"fail_nth": {"PATCH check-runs/500": [1]}, "fail_status": 500})
    paged.write("check.json", check(60))
    assert paged.run().returncode == 0
    assert len(paged.runs()[0]["output"]["annotations"]) == 60


# ------------------------------------------------------------------ P7: exit_code
@pytest.mark.parametrize("bad", [True, 0.0, [0], {"a": 1}, "0"])
def test_a_non_integer_exit_code_is_a_clear_error_not_a_traceback(tmp_path: Path, bad: Any) -> None:
    d = {**doc([]), "run": {"exit_code": bad}}
    with pytest.raises(ValueError, match="exit_code must be an integer"):
        build(d, None)
    f = tmp_path / "findings.json"
    f.write_text(json.dumps(d))
    res = CliRunner().invoke(app, ["pr-check", str(f), "--json"])
    assert res.exit_code == 2 and "exit_code must be an integer" in res.stderr
    assert "Traceback" not in res.output


def test_skipped_coverage_is_success_only_when_the_summary_lists_it() -> None:
    cov = [{"tool": "trivy", "kind": "sca", "status": "skipped", "reason": "no docker"}]
    m = build({**doc([], cov), "run": {"exit_code": 0}}, None)
    assert m["conclusion"] == "success"
    assert (
        "Coverage gaps:" in m["output"]["summary"]
        and "`trivy` `sca` skipped" in m["output"]["summary"]
    )


# ------------------------------------------------------------------ P8: workflow commands
def test_a_workflow_command_in_the_api_error_text_is_neutralised(tmp_path: Path) -> None:
    inj = "::set-output name=x::y ::error::injected ::add-mask::z"
    for n, status in enumerate((404, 422)):
        post = Post(tmp_path / f"n{n}", {"fail": {"POST check-runs": status}, "error_text": inj})
        post.write("check.json", check(1))
        proc = post.run()
        assert proc.returncode == 1
        text = out(proc)
        assert "::set-output" not in text and "::error::injected" not in text
        assert "::add-mask" not in text
        assert all(line.count("::") <= 2 for line in text.splitlines())
    assert "${text//::/: :}" in (SUB / "post.sh").read_text()
