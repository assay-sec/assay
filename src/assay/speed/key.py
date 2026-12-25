"""The cache key of a tool run (scan-speed door 2). Pure, apart from reading file bytes.

`key = sha256(canonical JSON {v, tool, tool_version, argv_shape, ruleset_id, scope_digest,
harden, content_digest, assay_version})`. A run is reused only when every one of them is equal:
the tool and its version, the closed argv (with the volatile paths and the thread share taken
out), the identity of the rules it loaded, the scope, the hardening mode, the bytes of every file
the tool can read and the Assay version of the adapter and parser."""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

KEY_VERSION = 1
# flags that change how fast a tool runs, never what it finds
THREAD_FLAGS = ("--jobs", "-j")
THREAD_PREFIXES = ("--threads=", "--jobs=")
# files a tool reads besides the code that its own config or ignore rules come from
CONFIG_NAMES = frozenset(
    {
        ".gitignore",
        ".semgrepignore",
        ".checkov.yaml",
        ".checkov.yml",
        ".kube-linter.yaml",
        ".kube-linter.yml",
        "zizmor.yml",
        "zizmor.yaml",
    }
)
_PRUNE = frozenset({".git", ".assay", "node_modules", ".venv", "venv", "__pycache__"})


def canonical(parts: Mapping[str, Any]) -> str:
    return json.dumps(parts, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def make_key(parts: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical({"v": KEY_VERSION, **parts}).encode("utf-8")).hexdigest()


def argv_shape(argv: Sequence[str], paths: Mapping[str, str]) -> list[str]:
    """`argv` without the thread share, and with each volatile path prefix (`paths`: real prefix
    to a fixed token, longest first) replaced, so a rerun in another temporary folder or on a
    clone in another place has the same shape."""
    out: list[str] = []
    skip = False
    ordered = sorted(paths.items(), key=lambda kv: -len(kv[0]))
    for arg in argv:
        if skip:
            skip = False
            continue
        if arg in THREAD_FLAGS:
            skip = True
            continue
        if arg.startswith(THREAD_PREFIXES):
            continue
        for prefix, token in ordered:
            if arg == prefix or arg.startswith(prefix.rstrip("/") + "/") or prefix in arg:
                arg = arg.replace(prefix, token)
        out.append(arg)
    return out


def _file_digest(path: Path) -> str | None:
    try:
        if path.is_symlink():  # never followed: the link text is the content
            return "link:" + os.readlink(path)
        with path.open("rb") as handle:
            return hashlib.file_digest(handle, "sha256").hexdigest()
    except OSError:
        return None


def path_identity(path: Path) -> str | None:
    """sha256 over a file, or over a folder's files by relative path; None when one is unreadable
    (the run is then not cached)."""
    if path.is_dir():
        lines: list[str] = []
        for dirpath, dirnames, filenames in os.walk(path):
            dirnames.sort()
            for name in sorted(filenames):
                full = Path(dirpath) / name
                digest = _file_digest(full)
                if digest is None:
                    return None
                lines.append(f"{full.relative_to(path).as_posix()}\0{digest}")
        return hashlib.sha256("\n".join(lines).encode()).hexdigest()
    return _file_digest(path)


def file_manifest(root: Path, files: Iterable[str]) -> dict[str, str] | None:
    """`{relative path: sha256}` of every scanned file, plus the config and ignore files a tool
    reads that the scope may leave out. None when a file cannot be read."""
    names = set(files)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _PRUNE]
        for name in filenames:
            if name in CONFIG_NAMES:
                rel = (Path(dirpath) / name).relative_to(root).as_posix()
                names.add(rel)
    found: dict[str, str] = {}
    for rel in sorted(names):
        digest = _file_digest(root / rel)
        if digest is None:
            if (root / rel).exists() or (root / rel).is_symlink():
                return None
            continue  # listed but gone: it cannot have been read either
        found[rel] = digest
    return found


def manifest_digest(manifest: Mapping[str, str]) -> str:
    lines = [f"{rel}\0{manifest[rel]}" for rel in sorted(manifest)]
    return hashlib.sha256("\n".join(lines).encode("utf-8", "surrogateescape")).hexdigest()


def content_digest(root: Path, files: Iterable[str]) -> str | None:
    """sha256 over the bytes of every scanned file (see `file_manifest`)."""
    manifest = file_manifest(root, files)
    return None if manifest is None else manifest_digest(manifest)
