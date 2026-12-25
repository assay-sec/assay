"""One guarded reader for the files the false-positive layer learns from (`labels.json`,
`priors.json`; AD-133). They sit in the user's home, but anyone who can write there can put any
bytes in them, so a read never raises: a symbolic link, a file that is not regular, one over the
size limit, JSON that is deeply nested, repeats a key or holds a huge integer, all come back as one
warning and no data (fail closed), the pattern of the suppressions and the intel store."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Any

from assay.intel.jsonread import loads

MAX_DEPTH = 8  # labels and priors nest three levels; nothing legitimate goes past this


def _depth(value: Any, level: int = 1) -> int:
    if level > MAX_DEPTH:
        return level
    if isinstance(value, dict):
        return max((_depth(v, level + 1) for v in value.values()), default=level)
    if isinstance(value, list):
        return max((_depth(v, level + 1) for v in value), default=level)
    return level


def read_json(path: Path, what: str, max_bytes: int) -> tuple[Any, str | None]:
    """`(data, None)`, `(None, None)` for a file that does not exist, or `(None, warning)`."""
    name = path.name
    try:
        if path.is_symlink():
            return None, f"{what} ignored: {name} is a symbolic link"
        if not path.exists():
            return None, None
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        return None, f"{what} ignored: {name} does not read ({type(exc).__name__})"
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return None, f"{what} ignored: {name} is not a regular file"
        if info.st_size > max_bytes:  # the size is checked before any byte is read
            return None, f"{what} ignored: {name} is larger than {max_bytes // 1024} KiB"
        with os.fdopen(fd, "rb", closefd=False) as handle:
            blob = handle.read(max_bytes + 1)
    except OSError as exc:
        return None, f"{what} ignored: {name} does not read ({type(exc).__name__})"
    finally:
        os.close(fd)
    if len(blob) > max_bytes:
        return None, f"{what} ignored: {name} is larger than {max_bytes // 1024} KiB"
    try:
        data = loads(blob, strict_keys=True)
    except ValueError as exc:
        return None, f"{what} ignored: {name} does not read ({exc})"
    if data is None:
        return None, f"{what} ignored: {name} holds null"
    if _depth(data) > MAX_DEPTH:
        return None, f"{what} ignored: {name} is nested too deeply"
    return data, None


def version_is(data: Any, expected: int) -> bool:
    """`version` equals `expected` as an integer (`true` and `1.0` are not 1)."""
    return (
        isinstance(data, dict) and type(data.get("version")) is int and data["version"] == expected
    )
