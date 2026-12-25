"""Which changed files a trigger scan names, and how (criteria 5 and 6). Pure."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

from assay.scope import GlobError, _escape_glob, check_glob

MAX_FILES = 200  # above this, scan the top-level paths that hold the files
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


@dataclass(frozen=True)
class ScopePaths:
    globs: tuple[str, ...]  # what `--restrict-to` gets
    files: int  # how many changed files the scope names (after skips)
    skipped: int  # names the scope cannot express
    collapsed: bool  # True when more than MAX_FILES changed


def nameable(path: str) -> bool:
    """False for a name the scope's glob syntax cannot carry literally."""
    if not path or path.startswith("!") or _CONTROL.search(path):
        return False
    return ".." not in path.split("/")


def _glob_of(path: str, *, directory: bool = False) -> str:
    escaped = _escape_glob(path)
    if directory:
        return f"{escaped}/**"
    # a name with no `/` would match at any depth: anchor it at the root
    return escaped if "/" in path else "/" + escaped


def scope_paths(files: Iterable[str]) -> ScopePaths:
    """Literal globs for `files`, or, above `MAX_FILES`, the first-level directories that hold
    them (files at the root stay one by one)."""
    unique = sorted(set(files))
    good = [f for f in unique if nameable(f)]
    skipped = len(unique) - len(good)
    if len(good) > MAX_FILES:
        tops: dict[str, None] = {}
        for f in good:
            head, sep, _ = f.partition("/")
            tops.setdefault(_glob_of(head, directory=True) if sep else _glob_of(f), None)
        globs = tuple(tops)
        collapsed = True
    else:
        globs = tuple(_glob_of(f) for f in good)
        collapsed = False
    ok: list[str] = []
    for g in globs:  # a last check with the scan's own validator, never trusted blindly
        try:
            ok.append(check_glob(g))
        except GlobError:
            skipped += 1
    return ScopePaths(tuple(ok), len(good), skipped, collapsed)
