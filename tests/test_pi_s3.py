"""pr-inline S3 (criteria 39-50): the action inputs and the `post-comment/` sub-action. The main
action's bash runs against a fake `docker`, the sub-action's script against a fake `gh` (a JSON
state file); nothing here touches the network, Docker or GitHub."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from assay.cli import app
from tests import pi_fake_gh
from tests.test_pf_s1 import jf
from tests.test_pf_s2 import comment, pair
from tests.test_pf_s3 import ACTION, ROOT, run_step

SUB = ROOT / "post-comment"
SUB_ACTION = yaml.safe_load((SUB / "action.yml").read_text(encoding="utf-8"))
SCRIPT = (SUB / "post.sh").read_text(encoding="utf-8")
SHA = "a" * 40
TOKEN = "tok-SECRET-0123456789"
SUMMARY = "<!-- assay-pr-comment -->\n## Assay: failed (new-only vs base)\n\nbody\n"
QUIET = "<!-- assay-pr-comment -->\n<!-- assay-quiet -->\n## Assay: passed (new-only vs base)\nx\n"


def item(i: str, path: str = "app.py", line: int = 12, body: str | None = None) -> dict[str, Any]:
    return {
        "id": i, "path": path, "line": line, "side": "RIGHT", "severity": "high", "also": [],
        "body": body if body is not None else f"<!-- assay-inline:{i} -->\n**high** `t`",
    }  # fmt: skip


def review(*items: dict[str, Any], **extra: Any) -> str:
    base = {"v": 1, "marker": "<!-- assay-review -->", "commit_id": None, "cap": 10}
    return json.dumps({**base, "comments": list(items), **extra})


class Post:
    """One run of `post-comment/post.sh` in a temp workspace with the fake gh and sleep."""

    def __init__(self, tmp: Path, state: dict[str, Any] | None = None) -> None:
        self.tmp = tmp
        self.ws = tmp / "ws"
        self.ws.mkdir(parents=True)
        self.bin = tmp / "bin"
        self.state = tmp / "state.json"
        pi_fake_gh.install(self.bin, self.state, state or {})
        sleeper = self.bin / "sleep"
        sleeper.write_text(f'#!/bin/bash\necho "$1" >> "{tmp}/sleeps"\n')
        sleeper.chmod(0o755)
        self.summary = tmp / "step_summary"
        self.summary.write_text("")

    def write(self, name: str, text: str | bytes) -> None:
        path = self.ws / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text if isinstance(text, bytes) else text.encode())

    def run(self, **env: str) -> subprocess.CompletedProcess[str]:
        full = {
            **pi_fake_gh.env_for(self.bin, self.state),
            "HOME": str(self.tmp),
            "GITHUB_WORKSPACE": str(self.ws),
            "GITHUB_REPOSITORY": "o/r",
            "GITHUB_STEP_SUMMARY": str(self.summary),
            "GITHUB_RUN_ID": "99",
            "GH_TOKEN": TOKEN,
            "ASSAY_PR_NUMBER": "7",
            "ASSAY_HEAD_REPO": "o/r",
            "ASSAY_COMMIT_ID": SHA,
            "ASSAY_POST_DELAY": "1",
            "ASSAY_COMMENT_FILE": "",
            "ASSAY_REVIEW_FILE": "",
            **env,
        }
        return subprocess.run(
            ["bash", str(SUB / "post.sh")], env=full, capture_output=True, text=True
        )

    def calls(self) -> list[dict[str, Any]]:
        return pi_fake_gh.calls(self.state)

    def data(self) -> dict[str, Any]:
        return json.loads(self.state.read_text())


def writes(post: Post) -> list[tuple[str, str]]:
    return [(c["method"], c["path"]) for c in post.calls() if c["method"] != "GET"]


def combined(proc: subprocess.CompletedProcess[str]) -> str:
    return proc.stdout + proc.stderr


# ---------------------------------------------------------------------------- main action

PATH_VARS = {
    "ASSAY_COMMENT_CONFIG": "--comment-config /src/{}",
    "ASSAY_DIFF_FILE": "--diff /src/{}",
    "ASSAY_REVIEW_FILE": "--review-json /src/{}",
}


# criterion 39
def test_every_comment_input_adds_its_flag_and_empty_inputs_change_nothing(tmp_path: Path) -> None:
    for name in (
        "comment-config", "comment-mode", "comment-inline", "comment-max-inline",
        "comment-min-severity", "diff-file", "review-file",
    ):  # fmt: skip
        assert ACTION["inputs"][name]["default"] == ""
    proc, plain, _ = run_step(tmp_path, "comment", {"ASSAY_COMMENT_FILE": "c.md"})
    assert proc.returncode == 0
    assert plain[0].endswith("pr-comment /src/findings.json --out /src/c.md")
    (tmp_path / "docker.log").unlink()
    env = {
        "ASSAY_COMMENT_FILE": "c.md",
        "ASSAY_COMMENT_CONFIG": "base/assay.yaml",
        "ASSAY_COMMENT_MODE": "on-failure",
        "ASSAY_COMMENT_INLINE": "true",
        "ASSAY_COMMENT_MAX_INLINE": "5",
        "ASSAY_COMMENT_MIN_SEVERITY": "medium",
        "ASSAY_DIFF_FILE": "pr.diff",
        "ASSAY_REVIEW_FILE": "out/review.json",
    }
    proc, full, _ = run_step(tmp_path, "comment", env)
    assert proc.returncode == 0
    assert full[0].split("pr-comment ")[1] == (
        "/src/findings.json --out /src/c.md --comment-config /src/base/assay.yaml "
        "--mode on-failure --inline --max-inline 5 --min-severity medium --diff /src/pr.diff "
        "--review-json /src/out/review.json"
    )
    (tmp_path / "docker.log").unlink()
    _, off, _ = run_step(tmp_path, "comment", {**env, "ASSAY_COMMENT_INLINE": "false"})
    assert " --no-inline " in off[0] and " --inline " not in off[0]


def test_the_review_output_and_a_review_only_run(tmp_path: Path) -> None:
    (tmp_path / "ws").mkdir()
    (tmp_path / "ws" / "r.json").write_text("{}")
    proc, calls, out = run_step(
        tmp_path, "comment", {"ASSAY_REVIEW_FILE": "r.json", "ASSAY_DIFF_FILE": "d.diff"}
    )
    assert proc.returncode == 0 and "--out" not in calls[0]
    assert f"review={tmp_path}/ws/r.json\n" in out and "comment-exit-code" not in out
    assert "steps.comment.outputs.review" in ACTION["outputs"]["review"]["value"]
    cond = next(s for s in ACTION["runs"]["steps"] if s.get("id") == "comment")["if"]
    assert "inputs.review-file != ''" in cond and "inputs.comment-file != ''" in cond


def test_a_failing_pr_comment_fails_the_step_visibly(tmp_path: Path) -> None:
    proc, _, out = run_step(tmp_path, "comment", {"ASSAY_COMMENT_FILE": "c.md"}, docker_exit=2)
    assert proc.returncode == 2
    assert "::error::assay pr-comment failed with exit 2" in proc.stdout
    assert "comment-exit-code=2" in out and "comment=" not in out


# criterion 40
@pytest.mark.parametrize("var", list(PATH_VARS))
@pytest.mark.parametrize(
    "bad", ["/etc/passwd", "../x", "a/../../x", "a/..", "..", "./../x", "a\nb=c", "x\ry", "a\x07"]
)
def test_comment_path_inputs_must_stay_in_the_workspace_exit_2_before_the_scan(
    tmp_path: Path, var: str, bad: str
) -> None:
    proc, calls, out = run_step(tmp_path, "scan", {var: bad})
    assert proc.returncode == 2 and calls == []
    assert "must be a relative path inside the workspace" in proc.stdout
    assert out == "exit-code=2\n", "a newline in an input never writes another output line"


@pytest.mark.parametrize(
    ("var", "bad"),
    [
        ("ASSAY_COMMENT_MODE", "sometimes"),
        ("ASSAY_COMMENT_MODE", "never\nx=1"),
        ("ASSAY_COMMENT_INLINE", "yes"),
        ("ASSAY_COMMENT_MAX_INLINE", "0"),
        ("ASSAY_COMMENT_MAX_INLINE", "26"),
        ("ASSAY_COMMENT_MAX_INLINE", "5; rm -rf /"),
        ("ASSAY_COMMENT_MAX_INLINE", "-3"),
        ("ASSAY_COMMENT_MIN_SEVERITY", "urgent"),
    ],
)
def test_comment_value_inputs_are_checked_exit_2_before_the_scan(
    tmp_path: Path, var: str, bad: str
) -> None:
    proc, calls, out = run_step(tmp_path, "scan", {var: bad})
    assert proc.returncode == 2 and calls == [] and out == "exit-code=2\n"
    assert "has an invalid value" in proc.stdout


@pytest.mark.parametrize(
    ("var", "good"),
    [
        ("ASSAY_COMMENT_MODE", "on-failure"),
        ("ASSAY_COMMENT_INLINE", "false"),
        ("ASSAY_COMMENT_MAX_INLINE", "25"),
        ("ASSAY_COMMENT_MAX_INLINE", "1"),
        ("ASSAY_COMMENT_MIN_SEVERITY", "low"),
        ("ASSAY_DIFF_FILE", "a..b/pr.diff"),
    ],
)
def test_valid_comment_inputs_pass_the_check(tmp_path: Path, var: str, good: str) -> None:
    proc, calls, _ = run_step(tmp_path, "scan", {var: good})
    assert proc.returncode == 0 and len(calls) == 1


# criterion 41
def test_the_main_action_has_no_token_and_never_calls_gh() -> None:
    text = (ROOT / "action.yml").read_text(encoding="utf-8")
    assert "github-token" not in ACTION["inputs"]
    for word in ("github-token", "github.token", "GITHUB_TOKEN", "GH_TOKEN", "api.github.com"):
        assert word not in text
    assert not re.search(r"(^|[^A-Za-z])gh\s+(api|pr|issue)", text)
    assert {"comment", "review"} <= set(ACTION["outputs"])


# ------------------------------------------------------------------------- sub-action


# criterion 42
def test_the_summary_is_found_by_marker_and_bot_login_and_updated(tmp_path: Path) -> None:
    mine = {
        "id": 11,
        "user": {"login": "github-actions[bot]"},
        "body": "<!-- assay-pr-comment -->\nold",
    }
    theirs = {"id": 5, "user": {"login": "someone"}, "body": "<!-- assay-pr-comment -->\nfake"}
    other = {"id": 6, "user": {"login": "github-actions[bot]"}, "body": "no marker"}
    post = Post(tmp_path, {"issue_comments": [theirs, other, mine]})
    post.write("c.md", SUMMARY)
    proc = post.run(ASSAY_COMMENT_FILE="c.md")
    assert proc.returncode == 0, combined(proc)
    assert writes(post) == [("PATCH", "repos/o/r/issues/comments/11")]
    assert post.data()["issue_comments"][2]["body"] == SUMMARY


def test_without_a_comment_of_the_bot_a_new_one_is_created_not_the_users_edited(
    tmp_path: Path,
) -> None:
    theirs = {"id": 5, "user": {"login": "someone"}, "body": "<!-- assay-pr-comment -->\nfake"}
    post = Post(tmp_path, {"issue_comments": [theirs]})
    post.write("c.md", SUMMARY)
    assert post.run(ASSAY_COMMENT_FILE="c.md").returncode == 0
    assert writes(post) == [("POST", "repos/o/r/issues/7/comments")]
    assert post.data()["issue_comments"][0]["body"].endswith("fake")


def test_the_bot_login_is_an_input_and_a_named_marker_id_is_its_own_comment(tmp_path: Path) -> None:
    assert SUB_ACTION["inputs"]["bot-login"]["default"] == "github-actions[bot]"
    other = {"id": 8, "user": {"login": "ci-bot"}, "body": "<!-- assay-pr-comment:api -->\nold"}
    default_one = {"id": 9, "user": {"login": "ci-bot"}, "body": "<!-- assay-pr-comment -->\nold"}
    post = Post(tmp_path, {"issue_comments": [default_one, other]})
    post.write("c.md", SUMMARY.replace("comment -->", "comment:api -->"))
    assert post.run(ASSAY_COMMENT_FILE="c.md", ASSAY_BOT_LOGIN="ci-bot").returncode == 0
    assert writes(post) == [("PATCH", "repos/o/r/issues/comments/8")]


def test_an_unchanged_summary_is_not_written_again(tmp_path: Path) -> None:
    mine = {"id": 11, "user": {"login": "github-actions[bot]"}, "body": SUMMARY}
    post = Post(tmp_path, {"issue_comments": [mine]})
    post.write("c.md", SUMMARY)
    assert post.run(ASSAY_COMMENT_FILE="c.md").returncode == 0 and writes(post) == []


# criterion 43
def test_a_quiet_comment_updates_an_existing_one_and_never_creates(tmp_path: Path) -> None:
    mine = {"id": 11, "user": {"login": "github-actions[bot]"}, "body": SUMMARY}
    post = Post(tmp_path, {"issue_comments": [mine]})
    post.write("q.md", QUIET)
    assert post.run(ASSAY_COMMENT_FILE="q.md").returncode == 0
    assert writes(post) == [("PATCH", "repos/o/r/issues/comments/11")]
    fresh = tmp_path / "fresh"
    fresh.mkdir()
    post = Post(fresh, {})
    post.write("q.md", QUIET)
    proc = post.run(ASSAY_COMMENT_FILE="q.md")
    assert proc.returncode == 0 and writes(post) == []
    assert "none created" in proc.stdout


# criterion 44
def test_inline_comments_are_upserted_by_marker_path_and_line(tmp_path: Path) -> None:
    def existing(i: int, cid: str, path: str, line: int | None, body: str | None = None):
        b = body if body is not None else f"<!-- assay-inline:{cid} -->\n**high** `t`"
        return {"id": i, "user": {"login": "github-actions[bot]"}, "path": path, "line": line,
                "body": b}  # fmt: skip

    state = {
        "review_comments": [
            existing(1, "aaaaaaaaaaaaaaaa", "app.py", 12),  # same: no write
            existing(
                2, "bbbbbbbbbbbbbbbb", "app.py", 20, "<!-- assay-inline:bbbbbbbbbbbbbbbb -->\nold"
            ),
            existing(3, "cccccccccccccccc", "app.py", None),  # outdated: a new one
            existing(4, "dddddddddddddddd", "app.py", 99),  # moved: a new one
        ]
    }
    post = Post(tmp_path, state)
    post.write(
        "r.json",
        review(
            item("aaaaaaaaaaaaaaaa"),
            item("bbbbbbbbbbbbbbbb", line=20),
            item("cccccccccccccccc"),
            item("dddddddddddddddd"),
            item("eeeeeeeeeeeeeeee", path="lib/x.py", line=3),
        ),
    )
    proc = post.run(ASSAY_REVIEW_FILE="r.json")
    assert proc.returncode == 0, combined(proc)
    assert writes(post) == [
        ("PATCH", "repos/o/r/pulls/comments/2"),
        ("POST", "repos/o/r/pulls/7/comments"),
        ("POST", "repos/o/r/pulls/7/comments"),
        ("POST", "repos/o/r/pulls/7/comments"),
    ]
    posted = [c["body"] for c in post.calls() if c["method"] == "POST"]
    assert posted[2] == {
        "body": "<!-- assay-inline:eeeeeeeeeeeeeeee -->\n**high** `t`",
        "commit_id": SHA, "path": "lib/x.py", "line": 3, "side": "RIGHT",
    }  # fmt: skip
    patched = next(c["body"] for c in post.calls() if c["method"] == "PATCH")
    assert patched == {"body": "<!-- assay-inline:bbbbbbbbbbbbbbbb -->\n**high** `t`"}


def test_a_422_on_an_inline_comment_is_a_warning_and_the_step_passes(tmp_path: Path) -> None:
    post = Post(tmp_path, {"fail": {"POST pulls/7/comments": "422"}})
    post.write("r.json", review(item("aaaaaaaaaaaaaaaa"), item("bbbbbbbbbbbbbbbb", line=3)))
    proc = post.run(ASSAY_REVIEW_FILE="r.json")
    assert proc.returncode == 0, combined(proc)
    assert proc.stdout.count("::warning::inline comment") == 2
    assert "HTTP 422" in proc.stdout


def test_a_403_on_every_inline_comment_is_an_error_naming_pull_requests_write(
    tmp_path: Path,
) -> None:
    """P7: only `review-file` and a read-only token must not end green and silent."""
    post = Post(tmp_path, {"fail": {"POST pulls/7/comments": "403"}})
    post.write("r.json", review(item("aaaaaaaaaaaaaaaa"), item("bbbbbbbbbbbbbbbb", line=3)))
    proc = post.run(ASSAY_REVIEW_FILE="r.json")
    assert proc.returncode == 1, combined(proc)
    assert "::error::post-comment needs pull-requests: write" in proc.stdout


def test_a_403_on_some_inline_comments_only_is_still_a_warning(tmp_path: Path) -> None:
    post = Post(tmp_path, {"fail": {"POST pulls/7/comments": "403"}})
    post.write("r.json", review(item("aaaaaaaaaaaaaaaa"), item("bbbbbbbbbbbbbbbb", line=3)))
    post.data()["review_comments"]
    state = post.data()
    state["review_comments"] = [
        {"id": 5, "user": {"login": "github-actions[bot]"}, "path": "app.py", "line": 12,
         "body": "<!-- assay-inline:aaaaaaaaaaaaaaaa -->\nold"}
    ]  # fmt: skip
    post.state.write_text(json.dumps(state))
    proc = post.run(ASSAY_REVIEW_FILE="r.json")
    assert proc.returncode == 0, combined(proc)  # the first is patched, the second is refused


def test_one_post_per_inline_comment_paced_by_a_delay_between_requests(tmp_path: Path) -> None:
    post = Post(tmp_path)
    post.write("r.json", review(*[item(f"{i:016x}", line=i + 1) for i in range(4)]))
    assert post.run(ASSAY_REVIEW_FILE="r.json", ASSAY_POST_DELAY="2").returncode == 0
    assert len(writes(post)) == 4
    assert (tmp_path / "sleeps").read_text().split() == ["2", "2", "2"], "between, not before"
    assert 'DELAY="${ASSAY_POST_DELAY:-1}"' in SCRIPT, "one second is the default pacing"


def test_the_commit_id_comes_from_the_input_then_the_file_else_no_inline_post(
    tmp_path: Path,
) -> None:
    post = Post(tmp_path)
    post.write("r.json", review(item("aaaaaaaaaaaaaaaa"), commit_id="b" * 40))
    assert post.run(ASSAY_REVIEW_FILE="r.json", ASSAY_COMMIT_ID="").returncode == 0
    assert next(c for c in post.calls() if c["method"] == "POST")["body"]["commit_id"] == "b" * 40
    sub = tmp_path / "none"
    sub.mkdir()
    post = Post(sub)
    post.write("r.json", review(item("aaaaaaaaaaaaaaaa")))
    proc = post.run(ASSAY_REVIEW_FILE="r.json", ASSAY_COMMIT_ID="")
    assert proc.returncode == 0 and writes(post) == []
    assert "::warning::no valid commit id" in proc.stdout


# criterion 45
def test_nothing_is_deleted_minimized_or_answered(tmp_path: Path) -> None:
    gone = {"id": 1, "user": {"login": "github-actions[bot]"}, "path": "old.py", "line": 3,
            "body": "<!-- assay-inline:ffffffffffffffff -->\nstale"}  # fmt: skip
    post = Post(tmp_path, {"review_comments": [gone]})
    post.write("r.json", review(item("aaaaaaaaaaaaaaaa")))
    assert post.run(ASSAY_REVIEW_FILE="r.json").returncode == 0
    assert {c["method"] for c in post.calls()} <= {"POST", "PATCH", "GET"}
    assert not any("replies" in p for _, p in writes(post))
    assert post.data()["review_comments"][0] == gone
    for word in ("DELETE", "graphql", "minimize", "replies"):
        assert word not in SCRIPT


# criterion 46
@pytest.mark.parametrize(
    ("name", "text", "reason"),
    [
        ("c.md", "no marker here\n", "first line"),
        ("c.md", "<!-- assay-pr-comment -->x\n", "first line"),
        ("c.md", "<!-- assay-pr-comment -->\n" + "x" * 65_536, "over 65536"),
        ("r.json", "not json", "not valid JSON"),
        ("r.json", json.dumps({"v": 2, "comments": []}), "v is not 1"),
        ("r.json", review(*[item(f"{i:016x}") for i in range(26)]), "more than 25"),
        ("r.json", review({**item("aaaaaaaaaaaaaaaa"), "side": "LEFT"}), "side is not RIGHT"),
        ("r.json", review(item("aaaaaaaaaaaaaaaa", line=0)), "positive integer"),
        ("r.json", review(item("aaaaaaaaaaaaaaaa", line=1.5)), "positive integer"),
        ("r.json", review(item("aaaaaaaaaaaaaaaa", body="no marker")), "marker of its id"),
        (
            "r.json",
            review(item("aaaaaaaaaaaaaaaa", body="<!-- assay-inline:bbbbbbbbbbbbbbbb -->\nx")),
            "marker of its id",
        ),
        ("r.json", review(item("aaaaaaaaaaaaaaaa", path="../x")), "invalid path"),
        ("r.json", review(item("aaaaaaaaaaaaaaaa", path="/etc/passwd")), "invalid path"),
    ],
)
def test_an_invalid_input_file_is_exit_1_without_calling_the_api(
    tmp_path: Path, name: str, text: str, reason: str
) -> None:
    post = Post(tmp_path)
    post.write(name, text)
    key = "ASSAY_COMMENT_FILE" if name == "c.md" else "ASSAY_REVIEW_FILE"
    proc = post.run(**{key: name})
    assert proc.returncode == 1 and post.calls() == []
    assert "::error::invalid comment file: " in proc.stdout
    assert reason.split()[0] in proc.stdout or reason in proc.stdout


def test_a_valid_summary_with_an_invalid_review_posts_nothing_at_all(tmp_path: Path) -> None:
    post = Post(tmp_path)
    post.write("c.md", SUMMARY)
    post.write("r.json", "garbage")
    proc = post.run(ASSAY_COMMENT_FILE="c.md", ASSAY_REVIEW_FILE="r.json")
    assert proc.returncode == 1 and post.calls() == []


@pytest.mark.parametrize("bad", ["/etc/passwd", "../c.md", "a/../../c.md", "x\ny"])
def test_input_paths_outside_the_workspace_are_refused(tmp_path: Path, bad: str) -> None:
    post = Post(tmp_path)
    proc = post.run(ASSAY_COMMENT_FILE=bad)
    assert proc.returncode == 1 and post.calls() == []


def test_a_symlink_to_outside_the_workspace_is_refused(tmp_path: Path) -> None:
    post = Post(tmp_path)
    secret = tmp_path / "secret.md"
    secret.write_text(SUMMARY)
    (post.ws / "c.md").symlink_to(secret)
    proc = post.run(ASSAY_COMMENT_FILE="c.md")
    assert proc.returncode == 1 and post.calls() == []
    assert "not a regular file" in proc.stdout


def test_an_absolute_path_inside_the_workspace_is_what_the_action_output_gives(
    tmp_path: Path,
) -> None:
    post = Post(tmp_path)
    post.write("out/c.md", SUMMARY)
    proc = post.run(ASSAY_COMMENT_FILE=f"{post.ws}/out/c.md")
    assert proc.returncode == 0, combined(proc)
    assert writes(post) == [("POST", "repos/o/r/issues/7/comments")]


# criterion 47
def test_a_fork_pull_request_never_calls_the_api_and_fills_the_job_summary(tmp_path: Path) -> None:
    post = Post(tmp_path)
    post.write("c.md", SUMMARY)
    proc = post.run(ASSAY_COMMENT_FILE="c.md", ASSAY_HEAD_REPO="evil/r")
    assert proc.returncode == 0 and post.calls() == []
    assert "::notice::fork pull request: the token is read-only, the comment was not posted" in (
        proc.stdout
    )
    assert post.summary.read_text() == SUMMARY


def test_the_job_summary_is_capped_at_1_mib(tmp_path: Path) -> None:
    post = Post(tmp_path)
    big = "<!-- assay-pr-comment -->\n" + "a" * 60_000
    post.write("c.md", big)
    assert post.run(ASSAY_COMMENT_FILE="c.md", ASSAY_HEAD_REPO="evil/r").returncode == 0
    assert post.summary.read_text() == big  # the 65 536 limit of the file keeps it under the cap
    assert 'head -c 1048576 "$COMMENT"' in SCRIPT


def test_an_unknown_head_repo_is_treated_as_a_fork(tmp_path: Path) -> None:
    post = Post(tmp_path)
    post.write("c.md", SUMMARY)
    assert post.run(ASSAY_COMMENT_FILE="c.md", ASSAY_HEAD_REPO="").returncode == 0
    assert post.calls() == [] and post.summary.read_text() == SUMMARY


def test_outside_a_pull_request_nothing_is_posted(tmp_path: Path) -> None:
    post = Post(tmp_path)
    post.write("c.md", SUMMARY)
    proc = post.run(ASSAY_COMMENT_FILE="c.md", ASSAY_PR_NUMBER="")
    assert proc.returncode == 0 and post.calls() == []


# criterion 48
def test_a_403_on_the_summary_says_pull_requests_write_is_needed_exit_1(tmp_path: Path) -> None:
    for route in ("GET issues/7/comments", "POST issues/7/comments"):
        sub = tmp_path / route.replace(" ", "_").replace("/", "_")
        sub.mkdir()
        post = Post(sub, {"fail": {route: "403"}})
        post.write("c.md", SUMMARY)
        proc = post.run(ASSAY_COMMENT_FILE="c.md")
        assert proc.returncode == 1
        assert "::error::post-comment needs pull-requests: write" in proc.stdout


def test_another_api_error_on_the_summary_is_exit_1_with_the_reason(tmp_path: Path) -> None:
    post = Post(tmp_path, {"fail": {"POST issues/7/comments": "500"}})
    post.write("c.md", SUMMARY)
    proc = post.run(ASSAY_COMMENT_FILE="c.md")
    assert proc.returncode == 1 and "HTTP 500" in proc.stdout


# criterion 49
def test_the_sub_action_never_checks_out_runs_the_image_or_evals() -> None:
    text = (SUB / "action.yml").read_text(encoding="utf-8") + SCRIPT
    for word in ("checkout", "docker", "eval ", "uses:", "source ", "curl"):
        assert word not in text, word
    assert [s.get("shell") for s in SUB_ACTION["runs"]["steps"]] == ["bash"]
    assert (SUB / "post.sh").read_text().startswith("#!/bin/bash\n")


@pytest.mark.parametrize("action", [ROOT / "action.yml", SUB / "action.yml"])
def test_no_run_block_interpolates_an_expression_untrusted_text_goes_through_env(
    action: Path,
) -> None:
    steps = yaml.safe_load(action.read_text(encoding="utf-8"))["runs"]["steps"]
    for s in steps:
        if "run" in s:
            assert "${{" not in s["run"], s.get("name")
    # the only place a PR title, branch or body could come in is an input: all are env here
    assert "github.event.pull_request.title" not in action.read_text()
    assert "head_ref" not in action.read_text()


# criterion 50
def test_the_token_is_only_in_the_environment_of_the_posting_step_never_argv_or_logs(
    tmp_path: Path,
) -> None:
    step = SUB_ACTION["runs"]["steps"][0]
    assert step["env"]["GH_TOKEN"] == "${{ inputs.github-token }}"
    assert "GH_TOKEN" not in step["run"] and "github-token" not in step["run"]
    assert SUB_ACTION["inputs"]["github-token"]["default"] == "${{ github.token }}"
    assert not re.search(r"(echo|printf|>>?)[^\n]*GH_TOKEN", SCRIPT.split("scrub()")[0])
    assert "GH_TOKEN" not in SCRIPT.split("api()")[1], "only scrub() touches the token"
    post = Post(tmp_path, {"fail": {"POST issues/7/comments": "403"}, "leak": True})
    post.write("c.md", SUMMARY)
    post.write("r.json", review(item("aaaaaaaaaaaaaaaa")))
    proc = post.run(ASSAY_COMMENT_FILE="c.md", ASSAY_REVIEW_FILE="r.json")
    assert TOKEN not in combined(proc), "a token an error message carries is scrubbed"
    assert not any(c["token_in_argv"] for c in post.calls())
    for f in tmp_path.rglob("*"):
        if f.is_file() and f.name != "state.json":
            assert TOKEN not in f.read_text(errors="ignore"), f
    assert "set -x" not in SCRIPT and 'echo "$GH_TOKEN' not in SCRIPT


# ------------------------------------------------------------ hostile PR: invalid head YAML


def test_an_invalid_head_assay_yaml_makes_pr_comment_exit_2_and_the_note_is_posted(
    tmp_path: Path,
) -> None:
    pair(tmp_path, [jf("a")], [jf("a")])
    (tmp_path / "assay.yaml").write_text("comment: [unclosed\n  - : :\n")
    res = comment(tmp_path)
    assert res.exit_code == 2 and "assay.yaml is not valid YAML" in res.stderr
    # the sub-action posts a fixed note without reading any head config
    sub = tmp_path / "post"
    sub.mkdir()
    post = Post(sub)
    mine = {"id": 11, "user": {"login": "github-actions[bot]"},
            "body": "<!-- assay-pr-comment -->\nstale result"}  # fmt: skip
    state = post.data()
    state["issue_comments"] = [mine]
    post.state.write_text(json.dumps(state))
    proc = post.run(ASSAY_COMMENT_EXIT="2")
    assert proc.returncode == 0, combined(proc)
    assert writes(post) == [("PATCH", "repos/o/r/issues/comments/11")]
    body = post.data()["issue_comments"][0]["body"]
    assert body.startswith("<!-- assay-pr-comment -->\n")
    assert "## Assay: could not build the comment" in body
    assert "https://github.com/o/r/actions/runs/99" in body
    assert "stale result" not in body


def test_the_note_is_for_exit_2_only_and_a_fork_gets_it_in_the_job_summary(tmp_path: Path) -> None:
    post = Post(tmp_path)
    assert post.run(ASSAY_SCAN_EXIT="1").returncode == 0 and post.calls() == []
    assert post.run(ASSAY_SCAN_EXIT="0").returncode == 0 and post.calls() == []
    proc = post.run(ASSAY_SCAN_EXIT="2", ASSAY_HEAD_REPO="evil/r")
    assert proc.returncode == 0 and post.calls() == []
    assert "could not build the comment" in post.summary.read_text()
    proc = post.run(ASSAY_SCAN_EXIT="2", ASSAY_MARKER_ID="api")
    assert proc.returncode == 0
    created = next(c for c in post.calls() if c["method"] == "POST")["body"]["body"]
    assert created.startswith("<!-- assay-pr-comment:api -->\n")


def test_the_hostile_yaml_case_is_decided_in_the_action_the_job_fails_visibly(
    tmp_path: Path,
) -> None:
    # pr-comment exit 2 fails the comment step (see the step test above) and the final step still
    # exits with the scan code; the sub-action input names the exit codes it reacts to
    assert {"exit-code", "comment-exit-code"} <= set(SUB_ACTION["inputs"])
    assert "comment-exit-code" in ACTION["outputs"]


# ------------------------------------------------------------------------- assay config


def test_assay_config_show_lists_comment_keys_with_their_origin(
    tmp_path: Path, _assay_home: Path
) -> None:
    _assay_home.mkdir(parents=True)
    (_assay_home / "config.yaml").write_text("comment:\n  title: Home\n  min_severity: high\n")
    (tmp_path / "assay.yaml").write_text(
        "comment:\n  min_severity: low\n  mode: never\n  title: Repo\n"
    )
    res = CliRunner().invoke(app, ["config", "--show", "--json", "--repo", str(tmp_path)])
    assert res.exit_code == 0, res.output
    rows = json.loads(res.stdout)
    assert rows["comment.title"] == {"value": "Home", "origin": "global"}
    assert rows["comment.min_severity"] == {"value": "low", "origin": "repo"}
    assert rows["comment.mode"] == {"value": "always", "origin": "default"}, "repo cannot set it"
    assert rows["comment.max_inline"] == {"value": 10, "origin": "default"}
    assert rows["comment.include"]["origin"] == "default"
    plain = CliRunner().invoke(app, ["config", "--show", "--repo", str(tmp_path)])
    assert 'comment.min_severity = "low"  (repo)' in plain.stdout
