"""Findings the scan of the base missed. Semgrep and Opengrep give up on a rule that takes too long
on a file, so the same file can have a finding in one scan and none in the other. Such a finding is
absent from the base and looks introduced by the change, although the change never touched the file.

Both engines read one file at a time here (see `assay.speed.perfile`), so the finding of a file
whose content is byte for byte the one of the base commit was there before. Nothing less proves it:
the file must be a regular file of the base commit with the same blob id, the rules must be the
same on both sides, and no scan configuration may differ. Any doubt leaves the finding introduced.
The finding stays in `findings.json`; only the new-only gate and the New list leave it out."""

from __future__ import annotations

import hashlib
import re
import tempfile
from collections.abc import Collection, Iterable, Mapping
from pathlib import Path
from typing import Any

from assay.git_safety import GIT, GitDirError, clean_source
from assay.runner import Runner
from assay.speed.incremental import CONFIG_FILES, ENGINES, rules_drift
from assay.speed.key import CONFIG_NAMES

FIELD = "missed_by_base"  # in `run.baseline`
_COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_REGULAR = ("100644", "100755")
_CONFIG = CONFIG_FILES | CONFIG_NAMES


def notice(count: int) -> str:
    return (
        f"{count} finding(s) in files identical to the base were missed by the scan of the base: "
        "not counted as new"
    )


def recorded(base: Mapping[str, Any], current: Mapping[str, Any]) -> frozenset[str]:
    """The ids `current` recorded against this very base commit; empty for any other base."""
    block = (current.get("run") or {}).get("baseline")
    commit = (base.get("target") or {}).get("commit")
    if not isinstance(block, Mapping) or not commit or block.get("commit") != commit:
        return frozenset()
    ids = block.get(FIELD)
    return frozenset(i for i in ids if isinstance(i, str)) if isinstance(ids, list) else frozenset()


def candidates(
    base: Mapping[str, Any], findings: Iterable[Mapping[str, Any]], ran: Collection[str]
) -> dict[str, str]:
    """`{finding id: path}` of the findings absent from the base that only per-file engines report,
    each of which ran on both sides (`ran`: the engines that ran now). Pure."""
    known = {f["id"] for f in base.get("findings", [])}
    both = {
        c.get("tool")
        for c in base.get("coverage", [])
        if c.get("status") == "ran" and c.get("tool") in ENGINES and c.get("tool") in ran
    }
    out: dict[str, str] = {}
    for f in findings:
        loc = f.get("location") or {}
        path = loc.get("path")
        if type(loc.get("line")) is not int:
            continue  # about the scan (files not analysed), not about the text of one file
        tools = {s.get("tool") for s in f.get("sources", [])}
        if f["id"] not in known and f.get("kind") == "sast" and path and tools and tools <= both:
            out[f["id"]] = str(path)
    return out


def _tree(repo: Path, commit: str, runner: Runner) -> dict[str, tuple[str, str]] | None:
    """`{path: (mode, blob id)}` of a commit, or None on a git error."""
    done = runner([*GIT, "-C", str(repo), "ls-tree", "-r", "-z", "--full-tree", commit], timeout=60)
    if done.rc != 0:
        return None
    out: dict[str, tuple[str, str]] = {}
    for line in done.stdout.split("\0"):
        meta, tab, path = line.partition("\t")
        fields = meta.split()
        if tab and len(fields) == 3:
            out[path] = (fields[0], fields[2])
    return out


def _same(root: Path, path: str, tree: Mapping[str, tuple[str, str]]) -> bool:
    """`path` in the working tree is the regular file the commit holds, byte for byte."""
    mode, oid = tree.get(path, ("", ""))
    file = root / path
    if mode not in _REGULAR:
        return False
    try:
        if file.resolve() != file or not file.is_file():  # a link on the way is another file
            return False
        data = file.read_bytes()
    except (OSError, RuntimeError):
        return False
    new = hashlib.sha256 if len(oid) == 64 else hashlib.sha1
    return new(b"blob %d\0" % len(data) + data).hexdigest() == oid


def missed_by_base(
    base: Mapping[str, Any],
    findings: Iterable[Mapping[str, Any]],
    target: Path,
    runner: Runner,
    options: Mapping[str, Any],
    assay_version: str,
    engine_versions: Mapping[str, str],
    ran: Collection[str],
) -> frozenset[str]:
    """The ids of the findings the scan of the base missed (see the module text)."""
    commit = str((base.get("target") or {}).get("commit") or "")
    found = candidates(base, findings, ran)
    if not found or not _COMMIT.fullmatch(commit):
        return frozenset()
    if rules_drift(base, options, assay_version, engine_versions) is not None:
        return frozenset()
    root = target.resolve()
    try:
        # the clean git directory: nothing the target's own git config names can run
        with (
            tempfile.TemporaryDirectory(prefix="assay-base-missed-") as tmp,
            clean_source(root, Path(tmp), "git", runner) as clean,
        ):
            before, head = _tree(clean, commit, runner), _tree(clean, "HEAD", runner)
    except (GitDirError, OSError):
        return frozenset()
    if before is None or head is None:
        return frozenset()
    config = {p for p in (*before, *head) if p.rsplit("/", 1)[-1] in _CONFIG}
    config |= {name for name in _CONFIG if (root / name).exists()}  # written but not committed
    if not all(_same(root, p, before) for p in config):
        return frozenset()
    same = {p for p in set(found.values()) if _same(root, p, before)}
    return frozenset(i for i, p in found.items() if p in same)
