"""The files an event changed, read with `git` through the injected runner (criteria 1-4, 9).

Every call passes `-c core.fsmonitor=false`, `--no-ext-diff` and `--no-textconv`, and the runner
gives git an environment of `PATH` and `HOME` only, so no `GIT_*` variable of the caller reaches
it and nothing the repository's `.git/config` names is executed."""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path

from assay.git_safety import GIT, NO_DIFF_PROGRAMS
from assay.runner import Outcome, Runner

DIFF_FLAGS = ["--diff-filter=ACMR", *NO_DIFF_PROGRAMS]
ZEROS = re.compile(r"^0+$")
MAX_COMMITS = 1000


class GitError(Exception):
    """git failed or answered something unusable."""


class UnknownRevision(GitError):
    pass


def _git(runner: Runner, repo: Path, *args: str, timeout: float = 60) -> str:
    out: Outcome = runner([*GIT, *args], cwd=repo, timeout=timeout)
    if out.rc != 0:
        why = out.stderr.strip().splitlines()[-1] if out.stderr.strip() else f"git exited {out.rc}"
        raise GitError(why)
    return out.stdout


def _names(text: str) -> list[str]:
    return [n for n in text.split("\0") if n]


def commit_files(runner: Runner, repo: Path, rev: str = "HEAD") -> list[str]:
    """Added, copied, modified or renamed-to files of one commit. A merge (more than one parent)
    is the diff against its first parent: what it brought to the line it was made on (AD-103)."""
    parents = _git(runner, repo, "rev-list", "--parents", "-n", "1", rev).split()[1:]
    if len(parents) > 1:
        return range_files(runner, repo, f"{rev}^1", rev)
    return _names(
        _git(
            runner,
            repo,
            "diff-tree",
            "--root",
            "--no-commit-id",
            "--name-only",
            "-r",
            "-z",
            *DIFF_FLAGS,
            rev,
        )
    )


def range_files(runner: Runner, repo: Path, old: str, new: str) -> list[str]:
    return _names(_git(runner, repo, "diff", "--name-only", "-z", *DIFF_FLAGS, old, new))


def _has_commit(runner: Runner, repo: Path, sha: str) -> bool:
    out = runner([*GIT, "cat-file", "-e", f"{sha}^{{commit}}"], cwd=repo, timeout=30)
    return out.rc == 0


def push_files(runner: Runner, repo: Path, stdin: str) -> list[str]:
    """Files of every ref line `<ref> <local sha> <remote ref> <remote sha>` of a pre-push."""
    found: dict[str, None] = {}
    for line in stdin.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        local, remote = parts[1], parts[3]
        if ZEROS.match(local):  # deleting a branch: nothing to scan
            continue
        if not ZEROS.match(remote) and _has_commit(runner, repo, remote):
            names = range_files(runner, repo, remote, local)
        else:
            shas = _git(runner, repo, "rev-list", local, "--not", "--remotes").split()
            if len(shas) > MAX_COMMITS:
                raise GitError(f"{len(shas)} unpushed commits; too many to list")
            names = [n for sha in shas for n in commit_files(runner, repo, sha)]
        found.update(dict.fromkeys(names))
    return list(found)


def since_files(runner: Runner, repo: Path, rev: str) -> list[str]:
    out = runner([*GIT, "rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}"], cwd=repo)
    if out.rc != 0:
        raise UnknownRevision(f"unknown revision {rev!r}")
    return range_files(runner, repo, rev, "HEAD")


def files_for(
    event: str, runner: Runner, repo: Path, stdin: Callable[[], str], since: str | None
) -> list[str]:
    if event == "pre-push":
        return push_files(runner, repo, stdin())
    if event == "manual" and since is not None:
        return since_files(runner, repo, since)
    return commit_files(runner, repo, "HEAD")
