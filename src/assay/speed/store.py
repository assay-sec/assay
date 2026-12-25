"""The result cache on disk (scan-speed door 2): `<cache>/tools/<tool>/<key>/{raw.out, meta.json}`.

`raw.out` is the JSON of one tool call (`rc`, `stdout`, `stderr`, or the SARIF of CodeQL) after
the run's `Redactor` has been over it: an output that holds a registered secret value is not
stored at all. `meta.json` records the key and the SHA-256 of `raw.out`; an entry whose key or
hash does not match is a miss and is replaced. Directories are `0700`, files `0600`, an entry is
written in a temporary folder and renamed into place, so two scans that write the same key leave
one intact entry and neither fails. Never read from the scanned target."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import tempfile
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from assay import __version__
from assay.home import DIR_MODE, FILE_MODE, cache_root
from assay.speed.key import KEY_VERSION

RAW = "raw.out"
META = "meta.json"
MAX_ENTRIES_PER_TOOL = 20  # the newest are kept; SARIF of a large tree is megabytes
# tools whose output may be cached: they print no secret value a scanner of secrets would, and
# the adapter parses the stored text again. The secret tools are never here.
CACHEABLE = ("checkov", "codeql", "kube-linter", "opengrep", "semgrep", "zizmor")
NEVER = ("gitleaks", "trufflehog")
_HEX64 = re.compile(r"[0-9a-f]{64}")  # every key and family is a SHA-256 hex digest


def tools_root(base: Path | None = None) -> Path:
    return (base if base is not None else cache_root()) / "tools"


def _private_dir(path: Path) -> None:
    path.mkdir(mode=DIR_MODE, parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        path.chmod(DIR_MODE)


@dataclass
class Store:
    """The cache of one scan. `off`: nothing is read or written (`--no-cache`)."""

    root: Path
    off: bool = False
    lock: threading.Lock = field(default_factory=threading.Lock)

    def entry(self, tool: str, key: str) -> Path:
        return self.root / tool / key

    def load(self, tool: str, key: str) -> dict[str, Any] | None:
        """The stored document, or None for a miss (absent, truncated, another key, bad hash)."""
        if self.off or tool not in CACHEABLE:
            return None
        folder = self.entry(tool, key)
        try:
            meta = json.loads((folder / META).read_text(encoding="utf-8"))
            raw = (folder / RAW).read_bytes()
            if (
                meta.get("key") != key
                or meta.get("v") != KEY_VERSION
                or meta.get("sha256") != hashlib.sha256(raw).hexdigest()
            ):
                return None
            doc = json.loads(raw.decode("utf-8"))
        except (OSError, ValueError, AttributeError):
            return None
        if isinstance(doc, dict):
            with contextlib.suppress(OSError):
                os.utime(folder, None)  # LRU touch so hot cache entries survive pruning
            return doc
        return None

    def link(self, tool: str, family: str, key: str) -> None:
        """Point the family (the key parts without the content) at its newest entry."""
        if self.off or tool not in CACHEABLE:
            return
        try:
            _private_dir(self.root / tool)
            tmp = Path(tempfile.mkdtemp(prefix=".link-", dir=self.root / tool))
            tmp.chmod(DIR_MODE)
            path = tmp / "p"
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, FILE_MODE)
            with os.fdopen(fd, "wb") as handle:
                handle.write(json.dumps({"v": KEY_VERSION, "key": key}).encode())
            os.replace(path, self.root / tool / f".family-{family}")
            shutil.rmtree(tmp, ignore_errors=True)
        except OSError:
            return

    def linked(self, tool: str, family: str) -> str | None:
        """The key the family points at, or None."""
        if self.off or tool not in CACHEABLE or not _HEX64.fullmatch(family):
            return None
        try:
            data = json.loads((self.root / tool / f".family-{family}").read_text("utf-8"))
        except (OSError, ValueError):
            return None
        key = data.get("key") if isinstance(data, dict) else None
        if not isinstance(key, str) or not _HEX64.fullmatch(key):
            return None
        return key if data.get("v") == KEY_VERSION else None

    def save(self, tool: str, key: str, doc: dict[str, Any], tool_version: str | None) -> bool:
        """Write the entry atomically; True when it is on disk afterwards."""
        if self.off or tool not in CACHEABLE:
            return False
        raw = json.dumps(doc, sort_keys=True).encode("utf-8")
        meta = {
            "v": KEY_VERSION,
            "key": key,
            "tool": tool,
            "tool_version": tool_version,
            "assay_version": __version__,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "bytes": len(raw),
        }
        final = self.entry(tool, key)
        try:
            _private_dir(self.root / tool)
            tmp = Path(tempfile.mkdtemp(prefix=f".{key[:12]}-", dir=self.root / tool))
            tmp.chmod(DIR_MODE)
            for name, data in ((RAW, raw), (META, json.dumps(meta, sort_keys=True).encode())):
                path = tmp / name
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, FILE_MODE)
                with os.fdopen(fd, "wb") as handle:
                    handle.write(data)
            try:
                os.rename(tmp, final)
            except OSError:  # another scan won, or an invalid entry sits there
                if self.load(tool, key) is not None:
                    shutil.rmtree(tmp, ignore_errors=True)
                    return True
                shutil.rmtree(final, ignore_errors=True)
                try:
                    os.rename(tmp, final)
                except OSError:
                    shutil.rmtree(tmp, ignore_errors=True)
                    return self.load(tool, key) is not None
        except OSError:
            return False
        self._prune(tool)
        return True

    def _prune(self, tool: str) -> None:
        with self.lock:
            tool_dir = self.root / tool
            try:
                folders = [p for p in tool_dir.iterdir() if p.is_dir() and p.name[0] != "."]
            except OSError:
                return
            if len(folders) <= MAX_ENTRIES_PER_TOOL:
                return
            folders.sort(key=lambda p: p.stat().st_mtime, reverse=True)
            for old in folders[MAX_ENTRIES_PER_TOOL:]:
                shutil.rmtree(old, ignore_errors=True)


def stats(root: Path) -> dict[str, dict[str, int]]:
    """`{tool: {entries, bytes}}` for every cacheable tool (zeros when it has none)."""
    out: dict[str, dict[str, int]] = {}
    for tool in CACHEABLE:
        entries = size = 0
        folder = root / tool
        if folder.is_dir():
            for entry in folder.iterdir():
                if entry.is_dir() and not entry.name.startswith("."):
                    entries += 1
                    size += sum(f.stat().st_size for f in entry.iterdir() if f.is_file())
        out[tool] = {"entries": entries, "bytes": size}
    return out


def clear(root: Path, tool: str | None = None) -> dict[str, dict[str, int]]:
    """Remove `tools/<tool>/` (or every tool's); returns what was removed, per tool."""
    before = stats(root)
    for name in (tool,) if tool is not None else CACHEABLE:
        shutil.rmtree(root / name, ignore_errors=True)
    return {t: v for t, v in before.items() if tool is None or t == tool}
