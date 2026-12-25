"""`.assay/trigger.lock`: one trigger scan per repository at a time (criterion 18)."""

from __future__ import annotations

import contextlib
import json
import os
import secrets
import socket
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path

from assay.home import refuse_links

LOCK_NAME = "trigger.lock"
STALE_FOREIGN_S = 3600  # a lock from another host: cannot ask its pid, so wait this long
CLAIM_STALE_S = 30  # the takeover claim lives for microseconds; an older one is a dead taker's


_HELD: set[Path] = set()  # lock files this process holds, for `release_held`


class Busy(Exception):
    def __init__(self, pid: int | None) -> None:
        super().__init__(f"another trigger scan is running (pid {pid}); skipped")
        self.pid = pid


def _alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def process_start(pid: int) -> str | None:
    """When `pid` started, as text that is stable for that process and differs for a later
    process that reuses the pid (None when it cannot be read)."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
        return "proc:" + stat.rsplit(")", 1)[1].split()[19]  # field 22, starttime in ticks
    except (OSError, IndexError):
        pass
    try:
        out = subprocess.run(
            ["ps", "-o", "lstart=", "-p", str(pid)],
            capture_output=True,
            text=True,
            timeout=5,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C"},
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    return " ".join(out.split()) or None


def _holder(path: Path) -> tuple[int | None, bool]:
    """(pid, still held): a lock of a dead process on this host is not held, and neither is one
    whose pid now belongs to a process that started at another time (a reused pid)."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        pid, host = int(data["pid"]), str(data["host"])
    except (OSError, ValueError, KeyError, TypeError):
        try:
            age = time.time() - path.stat().st_mtime
        except OSError:
            return None, False
        return None, age < 60  # a half-written lock is given a minute
    if host == socket.gethostname():
        if not _alive(pid):
            return pid, False
        recorded = data.get("start")
        now = process_start(pid) if recorded else None
        return pid, not (recorded and now and now != recorded)
    try:
        age = time.time() - path.stat().st_mtime
    except OSError:
        return pid, False
    return pid, age < STALE_FOREIGN_S


def _link_new(path: Path, body: bytes) -> bool:
    """Create `path` with `body` complete and exclusively (write a private file, hard-link it into
    place): True when this call created it, False when `path` already exists. A reader never sees
    a half-written lock."""
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{secrets.token_hex(4)}")
    fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(body)
        try:
            os.link(tmp, path)
        except FileExistsError:
            return False
        return True
    finally:
        with contextlib.suppress(OSError):
            tmp.unlink()


def _ino(path: Path) -> tuple[int, int] | None:
    try:
        st = path.stat()
    except OSError:
        return None
    return st.st_dev, st.st_ino


def _take_over(path: Path, body: bytes) -> bool:
    """Replace a lock judged stale. Only the holder of the one `.reap` claim may remove it, and
    it judges again under the claim, so a lock another process created since is never removed:
    there is no check-then-unlink window between two takers. True when the lock is now ours."""
    claim = path.with_name(path.name + ".reap")
    if not _link_new(claim, body):
        with contextlib.suppress(OSError):  # a claimer that died mid-way: drop it after 30 s
            if time.time() - claim.stat().st_mtime > CLAIM_STALE_S:
                claim.unlink()
        return False
    try:
        seen = _ino(path)
        if seen is not None:
            _, held = _holder(path)
            if held or _ino(path) != seen:
                return False
            with contextlib.suppress(FileNotFoundError):
                path.unlink()
        return _link_new(path, body)
    finally:
        with contextlib.suppress(OSError):
            claim.unlink()


@contextlib.contextmanager
def trigger_lock(repo: Path) -> Iterator[None]:
    """Hold the lock or raise `Busy` at once; never waits."""
    path = repo / ".assay" / LOCK_NAME
    refuse_links(path.parent)
    path.parent.mkdir(parents=True, exist_ok=True)
    me = os.getpid()
    body = json.dumps(
        {"pid": me, "host": socket.gethostname(), "start": process_start(me)}
    ).encode()
    for _ in range(3):
        if _link_new(path, body):
            break
        pid, held = _holder(path)
        if held:
            raise Busy(pid)
        if _take_over(path, body):
            break
    else:
        raise Busy(None)
    _HELD.add(path)
    try:
        yield
    finally:
        _HELD.discard(path)
        with contextlib.suppress(OSError):
            path.unlink()


def release_held() -> None:
    """For a process that must leave at once (a second signal): remove the locks it holds."""
    for path in list(_HELD):
        with contextlib.suppress(OSError):
            path.unlink()
    _HELD.clear()
