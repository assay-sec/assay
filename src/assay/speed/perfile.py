"""Per-file result reuse for Semgrep and Opengrep (scan-speed-4 S1). Pure functions.

Assay runs Semgrep Community Edition (`engine_requested: OSS` in the JSON) and Opengrep without
cross-file analysis: Semgrep's docs place cross-file (interfile) analysis in Semgrep Pro, and
Opengrep gates it behind `--enable-interfile`. Assay never passes `--pro` or an interfile flag,
and `unsafe_flags` refuses both. The equivalence of a file's results with and without the other
files is proven here by test (a full and a per-file run give the same document), not assumed.

So when the whole-content key misses but an earlier run of the same family (tool version, argv
shape, rules identity, harden, Assay version) exists, the results of an unchanged file are those of
that run. The caller runs the engine on the changed and added files only (`narrowed_argv`) and
`merge` puts the two documents together.

Any doubt is a full run, with the reason: a config or ignore file changed, a path with glob
characters, too many files changed, a base that is not clean (a rule timeout, an error that names
no file), a changed path that is not a plain name, a narrowed run that reads another file than
the ones asked for or misses a changed file the stored run had scanned."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from assay.speed.health import rule_timeouts
from assay.speed.incremental import CONFIG_FILES
from assay.speed.key import CONFIG_NAMES

PER_FILE_TOOLS = ("opengrep", "semgrep")
MAX_CHANGED = 400  # more than this and a full run is as cheap as a long argv
_GLOB_CHARS = frozenset("*?[]{}!\\")
# a changed path reused file by file must be plain, so its anchored `--include` (gitignore syntax)
# matches exactly that file: no whitespace, control or pattern characters (judge F1 on #164)
_PLAIN_PATH = re.compile(r"[A-Za-z0-9._@+/=,-]+")
_IGNORING = CONFIG_NAMES | CONFIG_FILES
# the narrowed run lists every file its own `--include`s left out with this reason: not a read
NARROWING = "cli_include_flags_do_not_match"


@dataclass(frozen=True)
class Diff:
    changed: tuple[str, ...]  # present now and new or different from the base
    deleted: tuple[str, ...]  # in the base, gone now
    total: int  # files in the current manifest


def diff(base: Mapping[str, str], now: Mapping[str, str]) -> Diff:
    changed = tuple(sorted(p for p, h in now.items() if base.get(p) != h))
    deleted = tuple(sorted(p for p in base if p not in now))
    return Diff(changed, deleted, len(now))


def unsafe_flags(argv: Sequence[str]) -> str | None:
    """A flag that would make a file's result depend on other files, or a call that is not the
    scan of the whole tree."""
    if not argv or argv[-1] != ".":
        return "the call does not scan the whole tree"
    for arg in argv:
        if arg.startswith("--pro") or "interfile" in arg:
            return f"flag {arg} analyses across files"
    return None


def unsafe_change(d: Diff) -> str | None:
    """Why this change cannot be answered file by file; None when it can."""
    for path in (*d.changed, *d.deleted):
        if path.rsplit("/", 1)[-1] in _IGNORING:
            return f"scan configuration changed ({path})"
    if len(d.changed) > MAX_CHANGED or len(d.changed) * 2 > max(d.total, 1):
        return f"{len(d.changed)} of {d.total} files changed"
    if any(_GLOB_CHARS & set(p) or p.startswith("-") for p in d.changed):
        return "a changed path has glob characters"
    if any(not _PLAIN_PATH.fullmatch(p) for p in d.changed):
        return "a changed path is not a plain name"
    return None


def narrowed_argv(argv: Sequence[str], changed: Sequence[str]) -> list[str]:
    """`argv` reading only `changed`: every `--include` pair replaced by one anchored include per
    changed file (all of them satisfy the old includes, being in scope). The excludes stay."""
    body = list(argv[:-1])
    out: list[str] = []
    skip = False
    for arg in body:
        if skip:
            skip = False
            continue
        if arg == "--include":
            skip = True
            continue
        out.append(arg)
    for path in changed:
        out += ["--include", "/" + path]
    return [*out, "."]


def includes_of(argv: Sequence[str]) -> list[str]:
    return [argv[i + 1] for i, a in enumerate(argv[:-1]) if a == "--include"]


def _norm(path: object) -> str:
    return path.removeprefix("./") if isinstance(path, str) else ""


def _doc(text: str) -> dict[str, Any] | None:
    try:
        data = json.loads(text)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    paths = data.get("paths")
    if (
        not isinstance(data.get("results"), list)
        or not isinstance(data.get("errors"), list)
        or not isinstance(paths, dict)
        or not isinstance(paths.get("scanned"), list)
        or not isinstance(paths.get("skipped"), list)
    ):
        return None
    return data


def base_unclean(text: str) -> str | None:
    """Why a stored document may not serve as the base (AD-523: it must be timeout-free)."""
    data = _doc(text)
    if data is None:
        return "the stored output is not a complete engine document"
    if rule_timeouts(text):
        return "the stored output lost a rule to a timeout"
    if any(not isinstance(e, dict) or not _norm(e.get("path")) for e in data["errors"]):
        return "the stored output has an error that names no file"
    return None


def _skipped(data: Mapping[str, Any]) -> list[Any]:
    """`paths.skipped` of a narrowed run without the files its own `--include`s left out."""
    return [
        i
        for i in data["paths"]["skipped"]
        if not (isinstance(i, dict) and i.get("reason") == NARROWING)
    ]


def covers(fresh_text: str, changed: Sequence[str], base_text: str | None = None) -> bool:
    """The narrowed run read no other file than the ones asked for, and every asked file the
    stored run had scanned was read again: a changed file the narrowed run missed would lose its
    findings, so that is a full run."""
    data = _doc(fresh_text)
    if data is None:
        return False
    base = _doc(base_text) if base_text is not None else None
    before = {_norm(p) for p in base["paths"]["scanned"]} if base is not None else set()
    read = {_norm(p) for p in data["paths"]["scanned"]}
    if (set(changed) & before) - read:
        return False
    asked = set(changed)
    seen = {_norm(p) for p in data["paths"]["scanned"]}
    seen |= {_norm(i.get("path")) for i in _skipped(data) if isinstance(i, dict)}
    seen |= {_norm(r.get("path")) for r in data["results"] if isinstance(r, dict)}
    seen = {p for p in seen if p and p != ".git" and not p.startswith(".git/")}
    return seen <= asked


def merge(base_text: str, fresh_text: str | None, drop: set[str]) -> str | None:
    """The engine document of the whole tree: the base without the files in `drop` (changed or
    deleted), plus the narrowed run's document `fresh_text` (None: nothing was run). Results are
    in path order, the order inside a file kept. None when either document is not usable."""
    base = _doc(base_text)
    fresh = _doc(fresh_text) if fresh_text is not None else None
    if base is None or (fresh_text is not None and fresh is None):
        return None
    template = dict(fresh if fresh is not None else base)
    new = fresh or {"results": [], "errors": [], "paths": {"scanned": [], "skipped": []}}

    def keep(items: list[Any], key: str = "path") -> list[Any]:
        return [i for i in items if not isinstance(i, dict) or _norm(i.get(key)) not in drop]

    results = keep(base["results"]) + new["results"]
    results.sort(key=lambda r: _norm(r.get("path")) if isinstance(r, dict) else "")
    scanned = sorted(
        {p for p in base["paths"]["scanned"] if _norm(p) not in drop} | set(new["paths"]["scanned"])
    )
    skipped = keep(base["paths"]["skipped"]) + _skipped(new)
    skipped.sort(key=lambda i: _norm(i.get("path")) if isinstance(i, dict) else "")
    template["results"] = results
    template["errors"] = keep(base["errors"]) + new["errors"]
    template["paths"] = {**template["paths"], "scanned": scanned, "skipped": skipped}
    return json.dumps(template, ensure_ascii=False, separators=(",", ":"))
