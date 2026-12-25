"""The pre-push hook: it stops a push when a check fails, and the checks never see git's own
variables. `uv` is a stand-in that writes down each call."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from tests.conftest import git

HOOK = Path(__file__).parent.parent / ".githooks" / "pre-push"
ZERO = "0" * 40
FAKE_UV = """#!/bin/sh
echo "$* GIT_DIR=${GIT_DIR-unset}" >> "$CALLS"
case "$*" in *"$FAIL_ON"*) exit 1 ;; esac
"""


def push(
    repo: Path, tmp_path: Path, shas: list[str], fail_on: str = "nothing"
) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    tools, calls = tmp_path / "tools", tmp_path / "calls"
    tools.mkdir()
    (tools / "uv").write_text(FAKE_UV)
    (tools / "uv").chmod(0o755)
    env = {
        "PATH": f"{tools}:{os.environ['PATH']}",
        "GIT_DIR": str(repo / ".git"),
        "CALLS": str(calls),
        "FAIL_ON": fail_on,
    }
    lines = "".join(f"refs/heads/x {sha} refs/heads/x {ZERO}\n" for sha in shas)
    done = subprocess.run(
        ["sh", str(HOOK)], cwd=repo, env=env, input=lines, capture_output=True, text=True
    )
    return done, calls.read_text().splitlines() if calls.exists() else []


def test_a_push_runs_lint_format_and_the_suite_without_gits_variables(
    git_repo: Path, tmp_path: Path
) -> None:
    done, calls = push(git_repo, tmp_path, [git(git_repo, "rev-parse", "HEAD")])
    assert done.returncode == 0, done.stderr
    assert calls == [
        "run --frozen ruff check . GIT_DIR=unset",
        "run --frozen ruff format --check . GIT_DIR=unset",
        "run --frozen pytest -q -n auto GIT_DIR=unset",
    ]
    assert "warning" not in done.stderr


@pytest.mark.parametrize("step", ["ruff check", "ruff format", "pytest"])
def test_a_failed_check_stops_the_push(git_repo: Path, tmp_path: Path, step: str) -> None:
    done, calls = push(git_repo, tmp_path, [git(git_repo, "rev-parse", "HEAD")], fail_on=step)
    assert done.returncode != 0
    assert step in calls[-1]


def test_deleting_a_branch_runs_nothing_and_a_mixed_push_runs_all(
    git_repo: Path, tmp_path: Path
) -> None:
    done, calls = push(git_repo, tmp_path, [ZERO])
    assert (done.returncode, calls) == (0, [])
    (tmp_path / "second").mkdir()
    done, calls = push(git_repo, tmp_path / "second", [ZERO, git(git_repo, "rev-parse", "HEAD")])
    assert done.returncode == 0 and len(calls) == 3


def test_a_commit_that_is_not_checked_out_is_not_pushed_unchecked(
    git_repo: Path, tmp_path: Path
) -> None:
    head = git(git_repo, "rev-parse", "HEAD")
    git(git_repo, "commit", "-q", "--allow-empty", "-m", "second")
    done, calls = push(git_repo, tmp_path, [git(git_repo, "rev-parse", "HEAD"), head])
    assert done.returncode == 1 and calls == []
    assert "not what is checked out" in done.stderr and "--no-verify" in done.stderr


def test_a_tag_of_the_commit_checked_out_is_checked(git_repo: Path, tmp_path: Path) -> None:
    git(git_repo, "tag", "-a", "v1", "-m", "v1")
    done, calls = push(git_repo, tmp_path, [git(git_repo, "rev-parse", "v1")])
    assert done.returncode == 0 and len(calls) == 3


def test_uncommitted_changes_are_said(git_repo: Path, tmp_path: Path) -> None:
    (git_repo / "config.ini").write_text("x = 2\n")
    done, _ = push(git_repo, tmp_path, [git(git_repo, "rev-parse", "HEAD")])
    assert "uncommitted changes" in done.stderr


def test_the_hook_can_be_executed() -> None:
    assert os.access(HOOK, os.X_OK)
