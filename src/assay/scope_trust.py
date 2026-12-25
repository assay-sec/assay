"""Trust of the repository's own `paths` block (paths-exclude-trust, AD-148 to AD-150).

In a pull request the scanned tree is the PR head, so its author writes `assay.yaml`. A `paths`
entry that narrows the scope hides files from every static tool: a false negative. These are pure
functions: which entries of the repository layer narrow the scan, how many files they hid, and the
ledger that says so.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from assay.config import PathsConfig
from assay.git_safety import GIT, NO_DIFF_PROGRAMS
from assay.model import CoverageEntry
from assay.runner import Runner
from assay.scope import (
    ASSAY_DIR,
    DEFAULT_INCLUDE,
    DEFAULT_SKIP,
    PRESETS,
    ResolvedPaths,
    Scope,
    build_scope,
    glob_regex,
    printable,
    restrict_scope,
    scoped_files,
)

SAMPLE = 10
NOT_IN_BASE = "not in the baseline run"
NO_FLAG = "--no-repo-scope"
NO_SCOPE = "baseline records no scope"


def narrowing(paths: PathsConfig | None) -> dict[str, list[str]]:
    """The entries of a repository `paths` block that can hide files (`scan` and `git_ignored`
    only widen; a preset that is on by default is not a choice of the file)."""
    if paths is None:
        return {}
    out: dict[str, list[str]] = {}
    include = list(paths.include) if paths.include is not None else []
    if include and tuple(include) != DEFAULT_INCLUDE:
        out["include"] = include
    if paths.exclude:
        out["exclude"] = list(paths.exclude)
    skip = [p for p in (paths.skip or []) if p not in DEFAULT_SKIP and p not in (paths.scan or [])]
    if skip:
        out["skip"] = skip
    return out


def apply(
    paths: PathsConfig | None, baseline: Mapping[str, Any] | None, *, drop_all: bool = False
) -> tuple[PathsConfig | None, list[dict[str, str]]]:
    """The repository block to use and the entries ignored, each `{key, value, reason}` (door 1).

    With `drop_all` (`--no-repo-scope`) every narrowing entry goes. With a baseline document, only
    an exclude glob, a skip preset or an include list the base run recorded stays; a baseline with
    no `scope` keeps none. With neither, the block is returned as it came."""
    if paths is None or (baseline is None and not drop_all):
        return paths, []
    recorded = baseline.get("scope") if baseline is not None else None
    base = recorded if isinstance(recorded, Mapping) and not drop_all else {}
    reason = NO_FLAG if drop_all else (NOT_IN_BASE if base else NO_SCOPE)
    base_exclude = {str(g) for g in base.get("exclude") or []}
    base_skip = {s.get("preset") for s in base.get("skipped") or [] if isinstance(s, Mapping)}
    base_include = {str(g) for g in base.get("include") or []}
    ignored: list[dict[str, str]] = []
    update: dict[str, Any] = {}
    for key, entries in narrowing(paths).items():
        if key == "include":
            if base and set(entries) == base_include:
                continue
            ignored += [{"key": key, "value": g, "reason": reason} for g in entries]
            update["include"] = None
            continue
        known = base_exclude if key == "exclude" else base_skip
        gone = [e for e in entries if e not in known]
        ignored += [{"key": key, "value": e, "reason": reason} for e in gone]
        if key == "exclude":
            update["exclude"] = [e for e in entries if e in known]
        else:
            update["skip"] = [x for x in paths.skip or [] if x not in gone]
    return (paths.model_copy(update=update) if update else paths), ignored


def warning(item: dict[str, str]) -> str:
    """The stderr line for one ignored entry (criterion 14)."""
    head = (
        f"assay: warning: the repository's assay.yaml paths.{item['key']} "
        f"{printable(item['value'])}"
    )
    if item["reason"] == NO_FLAG:
        return f"{head} is ignored by {NO_FLAG}"
    return f"{head} is {item['reason']}: ignored (the base branch must carry it first)"


def widened(paths: PathsConfig | None) -> PathsConfig | None:
    """The repository block with no narrowing: what the scan uses without the file's choices."""
    if paths is None:
        return None
    return PathsConfig(scan=paths.scan, git_ignored=paths.git_ignored)


def hidden_files(
    root: Path,
    is_git: bool,
    runner: Runner,
    scope: Scope,
    without: ResolvedPaths,
    restrict: Sequence[str] = (),
) -> tuple[int, list[str]]:
    """How many files the repository entries kept out (the scope without them, less this scope),
    and up to `SAMPLE` of them in path order."""
    wide = build_scope(
        root,
        is_git,
        runner,
        include=without.include,
        exclude=without.exclude,
        git_ignored=without.git_ignored,
        skip=without.skip,
    )
    if restrict:
        wide = restrict_scope(root, wide, restrict)
    here = set(scoped_files(root, scope))
    lost = sorted(p for p in scoped_files(root, wide) if p not in here)
    return len(lost), lost[:SAMPLE]


def ledger(
    kept: PathsConfig | None,
    ignored: list[dict[str, str]],
    hidden: tuple[int, list[str]] | None,
) -> dict[str, Any] | None:
    """`scope.repo` (door 2): only when the file narrows the scan or had an entry ignored."""
    held = narrowing(kept)
    if not held and not ignored:
        return None
    count, sample = hidden or (0, [])
    return {
        "narrowing": {k: held.get(k, []) for k in ("include", "exclude", "skip")},
        "files_hidden": count,
        "hidden_sample": sample,
        "ignored": ignored,
    }


UNREAD_TOOL = "scan-scope"
_DEFAULT_HIDDEN = {n: [re.compile(glob_regex(g)) for g in PRESETS[n]] for n in DEFAULT_SKIP}


def unread_changes(
    root: Path,
    runner: Runner,
    scope: Scope,
    held: dict[str, Any] | None,
    baseline: Mapping[str, Any],
) -> CoverageEntry | None:
    """A failed coverage line when the change adds or edits files the scan never reads (`held`, of
    `tracked_hidden`): a pull request could put a secret there and pass. Nothing changed when the
    baseline recorded the same digest. Else git compares with the commit of the baseline; when it
    cannot (the scan of a folder records no commit), every such file counts as changed."""
    before = (baseline.get("scope") or {}).get("tracked_hidden") or {}
    if held is None or before.get("digest") == held["digest"]:
        return None
    base = (baseline.get("target") or {}).get("commit")
    names, count = held["sample"], held["files"]
    if isinstance(base, str) and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", base):
        argv = [*GIT, "diff-index", "--cached", "-r", "-z", "--name-only", "--no-renames"]
        argv.append("--relative")  # the target can be a folder of the repository
        out = runner(
            [*argv, *NO_DIFF_PROGRAMS, "--diff-filter=d", base, "--"], cwd=root, timeout=120
        )
        if out.rc == 0:
            names = [p for p in sorted(out.stdout.split("\0")) if p and _hidden_by(p, scope)]
            count = len(names)
    if not count:
        return None
    shown = ", ".join(printable(n) for n in names[:SAMPLE])
    reason = f"{count} changed file(s) in folders the scan never reads: {shown}"
    return CoverageEntry(UNREAD_TOOL, "secret", "failed", reason)


def _hidden_by(path: str, scope: Scope) -> str | None:
    """`.assay/` (or a file of that name) or the default preset that hides `path`, or None."""
    if path == ASSAY_DIR or path.startswith(ASSAY_DIR + "/"):
        return ASSAY_DIR + "/"
    hiding = (n for n in scope.presets if any(r.match(path) for r in _DEFAULT_HIDDEN.get(n, ())))
    return next(hiding, None)


def tracked_hidden(root: Path, runner: Runner, scope: Scope) -> dict[str, Any] | None:
    """Tracked files of this tree that the scan never reads whatever any config says: `.assay/`
    (always out, AD-081) and the presets that are on by default (`worktrees`, AD-120). A pull
    request head can add a file there, so it is counted and named (AD-151): `{files, by, sample,
    digest}`, or None when git cannot list the tree or nothing is hidden this way. `digest` covers
    the names and the contents git holds. The target can be a folder of a repository."""
    top = root.resolve()
    if not any((folder / ".git").exists() for folder in (top, *top.parents)):
        return None  # plain files: git is not started
    out = runner([*GIT, "ls-files", "-s", "-z"], cwd=root, timeout=120)
    if out.rc != 0:
        return None
    by: dict[str, int] = {}
    sample: list[str] = []
    digest = hashlib.sha256()
    entries = (e.partition("\t") for e in out.stdout.split("\0") if e)
    for path, facts in sorted((path, facts) for facts, _, path in entries):
        key = _hidden_by(path, scope)
        if key is None:
            continue
        digest.update(f"{facts}\t{path}\0".encode("utf-8", "surrogateescape"))
        by[key] = by.get(key, 0) + 1
        if len(sample) < SAMPLE:
            sample.append(path)
    if not by:
        return None
    return {
        "files": sum(by.values()),
        "by": by,
        "sample": sample,
        "digest": digest.hexdigest(),
    }
