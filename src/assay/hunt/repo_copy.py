"""What the hunt copies into the attack box: the repository minus what the scan left out of its
scope (AD-417).

The scan's own `Scope` decides (`Scope.in_scope`, AD-081, AD-120); this module rebuilds it from the
`scope` block the scan wrote into `findings.json`, walks the repository once and writes the kept
files into a tar. Git-ignored files stay in (the hunter reads `.env.example`-like files the scan
skipped as ignored), and `include` is not applied: narrowing a scan to one folder must not hide the
rest of the code from the hunter. Symlinks are kept as links and never followed."""

from __future__ import annotations

import os
import re
import tarfile
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from assay.scope import ASSAY_DIR, DEFAULT_SKIP, PRESETS, Scope, glob_regex

EXCLUDE_LABEL = "exclude"


@dataclass
class CopyStats:
    files: int = 0
    bytes: int = 0
    # label (preset name, `.assay`, `exclude`) -> files left out, or None when a whole directory
    # was left out unread: the skipped trees are never walked, only named (AD-417)
    left: dict[str, int | None] = field(default_factory=dict)


def scope_of(document: Mapping[str, Any] | None) -> Scope:
    """The scan's scope for the copy: the presets it skipped and its `exclude` globs, from the
    `scope` block of `findings.json`. A document without that block (an older scan) gets the
    default skip. Git-ignored files are never dropped here."""
    block = (document or {}).get("scope")
    if not isinstance(block, Mapping):
        return Scope(git_ignored="scan", presets=DEFAULT_SKIP)
    skipped = block.get("skipped")
    presets = tuple(
        p["preset"]
        for p in (skipped if isinstance(skipped, list) else [])
        if isinstance(p, Mapping) and p.get("preset") in PRESETS
    )
    exclude = block.get("exclude")
    globs = tuple(g for g in (exclude if isinstance(exclude, list) else []) if isinstance(g, str))
    counts = {
        p["preset"]: p["files"]
        for p in (skipped if isinstance(skipped, list) else [])
        if isinstance(p, Mapping) and p.get("preset") in presets and isinstance(p.get("files"), int)
    }
    try:
        return Scope(exclude=globs, git_ignored="scan", presets=presets, skipped_files=counts)
    except re.error:  # a glob the scan wrote that this version cannot read: fall back, never fail
        return Scope(git_ignored="scan", presets=presets, skipped_files=counts)


def _labeller(scope: Scope):
    presets = {n: [re.compile(glob_regex(g)) for g in PRESETS[n]] for n in scope.presets}

    def label(rel: str) -> str:
        if rel == ASSAY_DIR or rel.startswith(ASSAY_DIR + "/"):
            return ASSAY_DIR
        for name, regexes in presets.items():
            if any(r.match(rel) for r in regexes):
                return name
        return EXCLUDE_LABEL

    return label


def _plain(info: tarfile.TarInfo) -> tarfile.TarInfo:
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    return info


def build_tar(repo: Path, scope: Scope, dest: Path) -> CopyStats:
    """Write the in-scope files of `repo` into the tar at `dest` and say what was left out."""
    stats = CopyStats()
    label = _labeller(scope)

    def leave(rel: str, *, tree: bool = False) -> None:
        name = label(rel)
        if tree:
            stats.left[name] = None
        elif stats.left.get(name, 0) is not None:
            stats.left[name] = (stats.left.get(name) or 0) + 1

    with tarfile.open(dest, "w", format=tarfile.PAX_FORMAT) as tf:
        for dirpath, dirnames, filenames in os.walk(repo):
            rel_dir = Path(dirpath).relative_to(repo).as_posix()
            rel_dir = "" if rel_dir == "." else rel_dir + "/"
            kept: list[str] = []
            for name in sorted(dirnames):
                path = os.path.join(dirpath, name)
                rel = rel_dir + name
                if os.path.islink(path):
                    # a link to a directory is listed with the directories: keep it as a link
                    if scope.in_scope(rel) and scope.in_scope(rel + "/x"):
                        _add(tf, path, rel, stats)
                    else:
                        leave(rel)
                elif scope.in_scope(rel + "/x"):
                    kept.append(name)
                    _add(tf, path, rel, stats)
                else:
                    leave(rel + "/x", tree=True)
            dirnames[:] = kept
            for name in sorted(filenames):
                rel = rel_dir + name
                path = os.path.join(dirpath, name)
                if scope.in_scope(rel):
                    _add(tf, path, rel, stats)
                else:
                    leave(rel)
    for name in stats.left:  # the scan counted what each preset skipped: its number wins
        if name in scope.skipped_files:
            stats.left[name] = scope.skipped_files[name]
    return stats


def _add(tf: tarfile.TarFile, path: str, rel: str, stats: CopyStats) -> None:
    try:
        info = tf.gettarinfo(path, arcname=rel)
    except FileNotFoundError:  # vanished while the repository was being walked
        return
    if info is None or not (info.isreg() or info.isdir() or info.issym() or info.islnk()):
        return  # sockets, pipes and devices have no place in the box
    _plain(info)
    if info.isreg():
        with open(path, "rb") as fh:
            tf.addfile(info, fh)
        stats.files += 1
        stats.bytes += info.size
    else:
        tf.addfile(info)
        if not info.isdir():
            stats.files += 1


def human_bytes(n: int) -> str:
    if n < 1000:
        return f"{n} B"
    size = float(n)
    for unit in ("KB", "MB", "GB"):
        size /= 1000
        if size < 1000 or unit == "GB":
            break
    return f"{size:.1f} {unit}".replace(".0 ", " ")


def describe(stats: CopyStats) -> str:
    """The `copying repo into the box` line: what goes in, what the scope left out."""
    line = f"copying repo into the box: {human_bytes(stats.bytes)}, {stats.files:,} files"
    if not stats.left:
        return line + " (nothing left out by scope)"
    order = (*PRESETS, ASSAY_DIR, EXCLUDE_LABEL)
    names = ", ".join(
        name if stats.left[name] is None else f"{name} ({stats.left[name]:,} files)"
        for name in sorted(stats.left, key=order.index)
    )
    return f"{line} (left out by scope: {names})"
