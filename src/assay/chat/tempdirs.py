"""The chat's temporary folders (`assay-chat-read-*` for the Gitleaks pass over a read,
`assay-chat-*` for a test session). Each gets an `expires` marker when it is created; a hard
kill leaves it behind, so the next `assay web` or `assay chat` reaps the ones past their
marker (or, with no marker, older than 24 hours)."""

from __future__ import annotations

import contextlib
import shutil
import tempfile
import time
from pathlib import Path

PREFIX = "assay-chat-"
MARKER = "expires"
TTL_S = 24 * 3600


def mark_expiry(folder: Path, now: float | None = None) -> None:
    """Write the epoch second after which `reap_stale` may remove `folder`."""
    stamp = (time.time() if now is None else now) + TTL_S
    (folder / MARKER).write_text(str(int(stamp)), encoding="utf-8")


def _expired(folder: Path, now: float) -> bool:
    try:
        return now >= float((folder / MARKER).read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        pass
    try:
        return now - folder.stat().st_mtime > TTL_S  # no usable marker
    except OSError:
        return False


def reap_stale(root: Path | None = None, now: float | None = None) -> list[str]:
    """Remove the stale chat folders under `root` (the system temp folder); their names."""
    base = Path(tempfile.gettempdir()) if root is None else root
    current = time.time() if now is None else now
    removed: list[str] = []
    try:
        candidates = sorted(base.glob(PREFIX + "*"))
    except OSError:
        return removed
    for folder in candidates:
        if folder.is_symlink() or not folder.is_dir() or not _expired(folder, current):
            continue
        shutil.rmtree(folder, ignore_errors=True)
        if not folder.exists():
            removed.append(folder.name)
    return removed


def new_dir(prefix: str = PREFIX) -> tempfile.TemporaryDirectory[str]:
    """A temporary folder that removes itself on exit and carries the `expires` marker."""
    folder = tempfile.TemporaryDirectory(prefix=prefix)
    with contextlib.suppress(OSError):
        mark_expiry(Path(folder.name))
    return folder
