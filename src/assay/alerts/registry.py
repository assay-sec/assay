"""The project registry under `~/.assay/projects/` (AD-261, door 1): the only module that reads or
writes it.

    projects/index.json                  one row per project
    projects/<slug>-<hash12>/snapshot.json
    projects/<slug>-<hash12>/alerts.json (later slices; `forget` removes the whole folder)

Files are `0600` and folders `0700`, written atomically (`home.write_private`) under one `flock`
on `projects/index.json.lock`. The key follows the scheme of `suppress.default_file`
(a test keeps the two equal)."""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import re
import shutil
import threading
import time
from collections.abc import Iterator, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from assay.config import UsageError
from assay.home import DIR_MODE, FILE_MODE, assay_home, write_private

INDEX = "index.json"
SNAPSHOT = "snapshot.json"
KEY_RE = re.compile(r"^[A-Za-z0-9._-]{1,60}-[0-9a-f]{12}$")
LOCK_WAIT_S = 10.0


def projects_dir() -> Path:
    return assay_home() / "projects"


def project_key(repo: Path) -> str:
    """`<slug>-<first 12 hex of sha256 of the resolved path>`, as `suppress.default_file`."""
    real = repo.resolve()
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", real.name)[:40].strip("-.") or "repo"
    return f"{slug}-{hashlib.sha256(str(real).encode('utf-8')).hexdigest()[:12]}"


def project_dir(key: str) -> Path:
    if not KEY_RE.fullmatch(key):
        raise UsageError(f"unknown project key: {key!r}")
    return projects_dir() / key


def _private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, DIR_MODE)


_HELD = threading.local()


@contextlib.contextmanager
def locked(wait: float = LOCK_WAIT_S) -> Iterator[None]:
    """An exclusive `flock` around a read-modify-write of the registry. The operating system
    drops it when the holder dies. Re-entrant in one thread (another thread or process waits)."""
    if getattr(_HELD, "depth", 0):
        _HELD.depth += 1
        try:
            yield
        finally:
            _HELD.depth -= 1
        return
    with _flock(wait):
        _HELD.depth = 1
        try:
            yield
        finally:
            _HELD.depth = 0


@contextlib.contextmanager
def _flock(wait: float) -> Iterator[None]:
    _private_dir(projects_dir())
    fd = os.open(projects_dir() / (INDEX + ".lock"), os.O_RDWR | os.O_CREAT, FILE_MODE)
    try:
        deadline = time.monotonic() + wait
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise UsageError("another write to the project registry is running") from None
                time.sleep(0.01)
        yield
    finally:
        os.close(fd)


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def read_index() -> list[dict[str, Any]]:
    """The rows, sorted by label then key. A missing or damaged file is an empty registry."""
    data = _read_json(projects_dir() / INDEX)
    rows = data.get("projects") if isinstance(data, Mapping) else None
    if not isinstance(rows, list):
        return []
    clean = [r for r in rows if isinstance(r, dict) and KEY_RE.fullmatch(str(r.get("key", "")))]
    return sorted(clean, key=lambda r: (str(r.get("label")), r["key"]))


def _write_index(rows: list[dict[str, Any]]) -> None:
    body = {"v": 1, "projects": sorted(rows, key=lambda r: r["key"])}
    write_private(projects_dir() / INDEX, json.dumps(body, indent=1, ensure_ascii=False) + "\n")


def read_snapshot(key: str) -> dict[str, Any] | None:
    data = _read_json(project_dir(key) / SNAPSHOT)
    return data if isinstance(data, dict) else None


def row_of(snapshot: Mapping[str, Any]) -> dict[str, Any]:
    project = snapshot["project"]
    return {
        "key": project["key"],
        "label": project["label"],
        "path": project["path"],
        "last_scan": project["last_scan"],
        "run_id": project["run_id"],
        "deps": len(snapshot["deps"]),
        "private_count": snapshot["private_count"],
    }


def write_snapshot(snapshot: dict[str, Any]) -> None:
    """Replace the project's snapshot and its index row; the row's `last_attempt` is cleared."""
    key = snapshot["project"]["key"]
    folder = project_dir(key)
    text = json.dumps(snapshot, separators=(",", ":"), ensure_ascii=False) + "\n"
    with locked():
        _private_dir(folder)
        write_private(folder / SNAPSHOT, text)
        rows = [r for r in read_index() if r["key"] != key]
        rows.append(row_of(snapshot))
        _write_index(rows)


def note_attempt(key: str) -> bool:
    """Criterion 7: keep the snapshot, set only `last_attempt` on the row. False when the project
    is not registered (nothing is written)."""
    with locked():
        rows = read_index()
        for row in rows:
            if row["key"] == key:
                row["last_attempt"] = datetime.now(UTC).isoformat(timespec="seconds")
                _write_index(rows)
                return True
    return False


def forget(key: str) -> bool:
    """Delete the project's folder and index row. False when the key is unknown."""
    folder = project_dir(key)
    with locked():
        rows = read_index()
        known = any(r["key"] == key for r in rows) or folder.is_dir()
        if not known:
            return False
        if folder.is_symlink():
            folder.unlink()
        else:
            shutil.rmtree(folder, ignore_errors=True)
        _write_index([r for r in rows if r["key"] != key])
    return True


def known(key: str) -> bool:
    return any(r["key"] == key for r in read_index())
