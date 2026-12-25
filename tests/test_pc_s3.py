"""pr-checks S3 (criteria 20-29): the `post-check/` sub-action. The script runs against a fake
`gh` (a JSON state file) and a fake `sleep`; nothing here touches the network or GitHub."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests import pc_fake_gh
from tests.test_pf_s3 import ROOT

SUB = ROOT / "post-check"
SUB_ACTION = yaml.safe_load((SUB / "action.yml").read_text(encoding="utf-8"))
SCRIPT = (SUB / "post.sh").read_text(encoding="utf-8")
SHA = "a" * 40
TOKEN = "tok-SECRET-0123456789"


def ann(i: int, path: str | None = None, line: int = 3, level: str = "warning") -> dict[str, Any]:
    return {
        "path": path or f"f{i}.py", "start_line": line, "end_line": line,
        "annotation_level": level, "title": f"high: t{i}", "message": f"m{i}",
    }  # fmt: skip


def check(n: int = 0, conclusion: str = "neutral", **over: Any) -> dict[str, Any]:
    body = {
        "v": 1, "name": "Assay", "status": "completed", "conclusion": conclusion,
        "output": {
            "title": f"Assay: failed ({n} annotation(s))",
            "summary": "## Assay: failed\n\nAdvisory: this check does not block the merge",
            "annotations": [ann(i) for i in range(n)],
        },
        "total_annotations": n, "left_out": {}, "cap": 200,
    }  # fmt: skip
    body.update(over)
    return body


class Post:
    def __init__(self, tmp: Path, state: dict[str, Any] | None = None) -> None:
        self.tmp = tmp
        self.ws = tmp / "ws"
        self.ws.mkdir(parents=True)
        self.bin = tmp / "bin"
        self.state = tmp / "state.json"
        pc_fake_gh.install(self.bin, self.state, state or {})
        sleeper = self.bin / "sleep"
        sleeper.write_text(f'#!/bin/bash\necho "$1" >> "{tmp}/sleeps"\n')
        sleeper.chmod(0o755)
        self.summary = tmp / "step_summary"
        self.summary.write_text("")

    def write(self, name: str, body: Any) -> None:
        path = self.ws / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body if isinstance(body, str) else json.dumps(body))

    def run(self, **env: str) -> subprocess.CompletedProcess[str]:
        full = {
            **pc_fake_gh.env_for(self.bin, self.state),
            "HOME": str(self.tmp),
            "GITHUB_WORKSPACE": str(self.ws),
            "GITHUB_REPOSITORY": "o/r",
            "GITHUB_STEP_SUMMARY": str(self.summary),
            "GITHUB_RUN_ID": "99",
            "GH_TOKEN": TOKEN,
            "ASSAY_PR_NUMBER": "7",
            "ASSAY_HEAD_REPO": "o/r",
            "ASSAY_COMMIT_ID": SHA,
            "ASSAY_CHECK_FILE": "check.json",
            "ASSAY_POST_DELAY": "1",
            **env,
        }
        return subprocess.run(
            ["bash", str(SUB / "post.sh")], env=full, capture_output=True, text=True
        )

    def data(self) -> dict[str, Any]:
        return json.loads(self.state.read_text())

    def calls(self) -> list[dict[str, Any]]:
        return pc_fake_gh.calls(self.state)

    def runs(self) -> list[dict[str, Any]]:
        return self.data()["check_runs"]


def out(proc: subprocess.CompletedProcess[str]) -> str:
    return proc.stdout + proc.stderr


def posted(tmp: Path, body: Any, state: dict | None = None, **env: str):
    post = Post(tmp, state)
    post.write("check.json", body)
    return post, post.run(**env)


# criterion 20
def test_the_check_is_created_on_the_workflow_commit_not_the_files(tmp_path: Path) -> None:
    body = check(2)
    body["head_sha"] = "b" * 40
    post, proc = posted(tmp_path, body)
    assert proc.returncode == 0, out(proc)
    (call,) = [c for c in post.calls() if c["method"] == "POST"]
    assert call["path"] == "repos/o/r/check-runs"
    sent = call["body"]
    assert sent["head_sha"] == SHA and sent["name"] == "Assay"
    assert sent["status"] == "completed" and sent["conclusion"] == "neutral"
    assert sent["output"]["title"] == body["output"]["title"]
    assert sent["output"]["summary"] == body["output"]["summary"]
    assert sent["output"]["annotations"] == body["output"]["annotations"]
    assert len(post.runs()) == 1


# criterion 21
@pytest.mark.parametrize(
    ("total", "sizes"),
    [(0, [0]), (1, [1]), (50, [50]), (51, [50, 1]), (120, [50, 50, 20]), (1000, [50] * 20)],
)
def test_annotations_go_in_pages_of_50_and_all_arrive(
    tmp_path: Path, total: int, sizes: list[int]
) -> None:
    body = check(total)
    post, proc = posted(tmp_path, body)
    assert proc.returncode == 0, out(proc)
    writes = [c for c in post.calls() if c["method"] != "GET"]
    assert [len(c["body"]["output"]["annotations"]) for c in writes] == sizes
    assert [c["method"] for c in writes] == ["POST"] + ["PATCH"] * (len(sizes) - 1)
    (run,) = post.runs()
    assert run["output"]["annotations"] == body["output"]["annotations"]  # in file order
    for c in writes[1:]:
        assert c["path"] == "repos/o/r/check-runs/500"
        assert set(c["body"]) == {"output"}
        assert c["body"]["output"]["title"] and c["body"]["output"]["summary"]


# criterion 22
def test_a_refused_page_is_a_warning_and_the_summary_says_how_many(tmp_path: Path) -> None:
    state = {"fail_nth": {"PATCH check-runs/500": [1]}, "fail_status": 422}
    post, proc = posted(tmp_path, check(120), state)
    assert proc.returncode == 0, out(proc)
    assert "::warning::annotations 51 to 100 of 120 were not posted (HTTP 422)" in proc.stdout
    (run,) = post.runs()
    assert len(run["output"]["annotations"]) == 70  # the first page and the third
    assert "**50 annotation(s) could not be posted**" in run["output"]["summary"]
    assert run["output"]["summary"].startswith(check(120)["output"]["summary"])


def test_a_403_page_is_counted_and_a_server_error_fails_the_step_after_the_rest(
    tmp_path: Path,
) -> None:
    post, proc = posted(
        tmp_path, check(120), {"fail_nth": {"PATCH check-runs/500": [2, 3, 4]}, "fail_status": 500}
    )
    assert proc.returncode == 1 and "other than 403 or 422" in proc.stdout
    (run,) = post.runs()
    assert len(run["output"]["annotations"]) == 100
    assert "**20 annotation(s) could not be posted**" in run["output"]["summary"]
    post2, proc2 = posted(
        tmp_path / "b", check(60), {"fail_nth": {"PATCH check-runs/500": [1]}, "fail_status": 403}
    )
    assert proc2.returncode == 0 and "could not be posted" in post2.runs()[0]["output"]["summary"]


# criterion 23
def test_creation_403_needs_checks_write_and_other_errors_fail(tmp_path: Path) -> None:
    post, proc = posted(tmp_path, check(1), {"fail": {"POST check-runs": 403}})
    assert proc.returncode == 1 and "post-check needs checks: write" in proc.stdout
    assert post.runs() == []
    _, proc2 = posted(tmp_path / "b", check(1), {"fail": {"POST check-runs": 500}})
    assert proc2.returncode == 1 and "creating the check run failed" in proc2.stdout


# criterion 24
@pytest.mark.parametrize(
    ("conclusion", "blocking", "want"),
    [("failure", "", "neutral"), ("failure", "false", "neutral"), ("failure", "true", "failure"),
     ("success", "true", "success"), ("neutral", "true", "neutral")],
)  # fmt: skip
def test_failure_is_only_posted_when_the_workflow_opts_in(
    tmp_path: Path, conclusion: str, blocking: str, want: str
) -> None:
    post, proc = posted(tmp_path, check(1, conclusion), ASSAY_BLOCKING=blocking)
    assert proc.returncode == 0, out(proc)
    assert post.runs()[0]["conclusion"] == want


def test_a_conclusion_outside_the_three_is_exit_1(tmp_path: Path) -> None:
    for n, bad in enumerate(("action_required", "cancelled", "SUCCESS", None, 1)):
        post, proc = posted(tmp_path / f"c{n}", check(1, bad))
        assert proc.returncode == 1 and "invalid check file: " in out(proc)
        assert post.calls() == []


# criterion 25
def bad_cases() -> list[tuple[str, Any]]:
    def edit(**kw: Any) -> dict[str, Any]:
        body = check(2)
        body.update(kw)
        return body

    def annot(**kw: Any) -> dict[str, Any]:
        body = check(2)
        body["output"]["annotations"][1].update(kw)
        return body

    def output(**kw: Any) -> dict[str, Any]:
        body = check(2)
        body["output"].update(kw)
        return body

    return [
        ("not json", "{nope"),
        ("list", []),
        ("v", edit(v=2)),
        ("status", edit(status="in_progress")),
        ("name md", edit(name="[x](http://e.invalid)")),
        ("name long", edit(name="x" * 65)),
        ("title control", output(title="a\x1bb")),
        ("title long", output(title="x" * 256)),
        ("summary long", output(summary="x" * 65536)),
        ("summary control", output(summary="a\x00b")),
        ("annotations type", output(annotations={})),
        ("too many", output(annotations=[ann(i) for i in range(1001)])),
        ("path abs", annot(path="/etc/passwd")),
        ("path dotdot", annot(path="a/../b")),
        ("path dot", annot(path="./a.py")),
        ("path empty segment", annot(path="a//b")),
        ("path backslash", annot(path="a\\b")),
        ("path empty", annot(path="")),
        ("path control", annot(path="a\nb")),
        ("path long", annot(path="x" * 513)),
        ("line zero", annot(start_line=0, end_line=0)),
        ("line float", annot(start_line=1.5)),
        ("line str", annot(start_line="3")),
        ("end before start", annot(start_line=5, end_line=4)),
        ("level", annot(annotation_level="critical")),
        ("ann title long", annot(title="x" * 256)),
        ("ann title control", annot(title="a\nb")),
        ("message long", annot(message="x" * 64001)),
        ("message control", annot(message="a\x1b")),
        ("not an object", output(annotations=["x"])),
    ]


@pytest.mark.parametrize(("label", "body"), bad_cases(), ids=[c[0] for c in bad_cases()])
def test_an_invalid_file_is_exit_1_before_any_api_call(
    tmp_path: Path, label: str, body: Any
) -> None:
    post, proc = posted(tmp_path, body if isinstance(body, str) else json.dumps(body))
    assert proc.returncode == 1, label
    assert "::error::invalid check file: " in proc.stdout
    assert post.calls() == []


def test_a_file_at_the_limits_is_valid(tmp_path: Path) -> None:
    body = check(1000)
    body["output"]["title"] = "t" * 255
    body["output"]["summary"] = "s" * 65535
    body["output"]["annotations"][0].update(title="x" * 255, message="m\n\t" + "m" * 63990)
    post, proc = posted(tmp_path, body)
    assert proc.returncode == 0, out(proc)
    assert len(post.runs()[0]["output"]["annotations"]) == 1000


# criterion 26
def test_a_fork_pull_request_calls_no_api_and_writes_the_summary(tmp_path: Path) -> None:
    for head in ("x/r", ""):
        base = tmp_path / (head or "empty")
        post, proc = posted(base, check(3), ASSAY_HEAD_REPO=head)
        assert proc.returncode == 0
        assert "::notice::fork pull request: the token is read-only, the check was not posted" in (
            proc.stdout
        )
        assert post.calls() == []
        assert post.summary.read_text() == check(3)["output"]["summary"] + "\n"


def test_the_fork_summary_is_cut_at_one_mebibyte(tmp_path: Path) -> None:
    body = check(1)
    body["output"]["summary"] = "x" * 65535
    post, proc = posted(tmp_path, body, ASSAY_HEAD_REPO="x/r")
    assert proc.returncode == 0 and len(post.summary.read_text()) <= 1048576


# criterion 27
@pytest.mark.parametrize("pr", ["", "abc", "7x", "-1"])
def test_not_a_pull_request_posts_nothing(tmp_path: Path, pr: str) -> None:
    post, proc = posted(tmp_path, check(1), ASSAY_PR_NUMBER=pr)
    assert proc.returncode == 0 and "not a pull request event" in proc.stdout
    assert post.calls() == []


@pytest.mark.parametrize("sha", ["", "xyz", "A" * 40, "a" * 39, "a" * 65, "a" * 40 + "\nb"])
def test_a_bad_commit_id_is_exit_1_and_never_taken_from_the_file(tmp_path: Path, sha: str) -> None:
    body = check(1)
    body["head_sha"] = "b" * 40
    post, proc = posted(tmp_path, body, ASSAY_COMMIT_ID=sha)
    assert proc.returncode == 1 and "invalid commit id" in proc.stdout
    assert post.calls() == []


# criterion 28
def test_no_file_and_a_failure_posts_the_fixed_neutral_note(tmp_path: Path) -> None:
    cases = ({"ASSAY_SCAN_EXIT": "2"}, {"ASSAY_CHECK_EXIT": "2"}, {"ASSAY_CHECK_EXIT": "1"},
             {"ASSAY_SCAN_EXIT": "3"}, {"ASSAY_SCAN_EXIT": "7"})  # fmt: skip
    for n, env in enumerate(cases):
        post = Post(tmp_path / f"n{n}")
        proc = post.run(**env)
        assert proc.returncode == 0, out(proc)
        (run,) = post.runs()
        assert run["conclusion"] == "neutral" and run["head_sha"] == SHA
        assert run["output"]["title"] == "Assay: could not build the check"
        assert "https://github.com/o/r/actions/runs/99" in run["output"]["summary"]
        assert run["output"]["annotations"] == []


def test_the_note_uses_a_valid_name_only(tmp_path: Path) -> None:
    post = Post(tmp_path)
    post.run(ASSAY_SCAN_EXIT="2", ASSAY_CHECK_NAME="Assay (api)")
    assert post.runs()[0]["name"] == "Assay (api)"
    post2 = Post(tmp_path / "b")
    post2.run(ASSAY_SCAN_EXIT="2", ASSAY_CHECK_NAME="[x](http://e.invalid)")
    assert post2.runs()[0]["name"] == "Assay"


def test_no_file_and_no_failure_posts_nothing(tmp_path: Path) -> None:
    cases = ({}, {"ASSAY_SCAN_EXIT": "1"}, {"ASSAY_SCAN_EXIT": "0", "ASSAY_CHECK_EXIT": "0"})
    for n, env in enumerate(cases):
        post = Post(tmp_path / f"n{n}")
        proc = post.run(**env)
        assert proc.returncode == 0 and "no check file: nothing to post" in proc.stdout
        assert post.calls() == []


def test_the_note_on_a_fork_goes_to_the_step_summary(tmp_path: Path) -> None:
    post = Post(tmp_path)
    proc = post.run(ASSAY_SCAN_EXIT="2", ASSAY_HEAD_REPO="x/r")
    assert proc.returncode == 0 and post.calls() == []
    assert "could not build the check" in post.summary.read_text()


# criterion 29
def test_the_token_stays_in_the_environment_and_out_of_the_logs(tmp_path: Path) -> None:
    _, proc = posted(tmp_path, check(60), {"leak": True, "fail": {"POST check-runs": 500}})
    assert proc.returncode == 1 and TOKEN not in out(proc)
    post2, proc2 = posted(tmp_path / "b", check(60))
    assert proc2.returncode == 0 and TOKEN not in out(proc2)
    assert not any(c["token_in_argv"] for c in post2.calls())
    assert TOKEN not in json.dumps(post2.runs())
    assert "GH_TOKEN" in SUB_ACTION["runs"]["steps"][0]["env"]
    assert "github-token" not in SCRIPT  # the token is never an argument of the script


def test_the_check_file_must_be_a_regular_file_inside_the_workspace(tmp_path: Path) -> None:
    post = Post(tmp_path)
    (tmp_path / "outside.json").write_text(json.dumps(check(1)))
    (post.ws / "link.json").symlink_to(tmp_path / "outside.json")
    (post.ws / "dir.json").mkdir()
    for raw in ("link.json", "dir.json", "../outside.json", "/etc/hosts", str(tmp_path / "x")):
        proc = post.run(ASSAY_CHECK_FILE=raw)
        assert proc.returncode == 1 and "invalid check file:" in proc.stdout, raw
    assert post.calls() == []
    post.write("sub/check.json", check(1))
    assert post.run(ASSAY_CHECK_FILE="sub/check.json").returncode == 0
    assert post.run(ASSAY_CHECK_FILE=str(post.ws / "sub" / "check.json")).returncode == 0


def test_the_sub_action_runs_no_code_of_the_pull_request() -> None:
    text = (SUB / "action.yml").read_text(encoding="utf-8")
    for word in ("checkout", "docker", "eval", "setup-", "npm", "pip "):
        assert not re.search(rf"\b{word}", text), word
    for word in ("checkout", "docker ", "eval ", "source ", "ghcr.io"):
        assert word not in SCRIPT, word
    assert [s.get("shell") for s in SUB_ACTION["runs"]["steps"]] == ["bash"]
    assert SUB_ACTION["inputs"]["github-token"]["default"] == "${{ github.token }}"
    assert SUB_ACTION["inputs"]["blocking"]["default"] == "false"
    assert "head_sha" not in json.dumps(SUB_ACTION["inputs"])
    assert {"check-exit-code", "exit-code", "commit-id", "head-repo"} <= set(SUB_ACTION["inputs"])
    # inputs reach the script only through env, never through the run line
    step = SUB_ACTION["runs"]["steps"][0]
    assert "${{" not in step["run"]


def test_every_run_creates_its_own_check(tmp_path: Path) -> None:
    post, proc = posted(tmp_path, check(2))
    assert proc.returncode == 0
    assert post.run().returncode == 0
    assert len(post.runs()) == 2  # no upsert: a re-run never edits or duplicates annotations
    assert all(len(r["output"]["annotations"]) == 2 for r in post.runs())
    assert not [c for c in post.calls() if c["method"] == "GET"]
