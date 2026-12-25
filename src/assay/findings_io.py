"""The one path that writes `findings.json` (AD-210 to AD-214).

Every process that changes an existing `findings.json` (the hunter, the triage, explain-attack)
takes an exclusive `flock` on `<findings.json>.lock`, re-reads the CURRENT file, applies a pure
`mutate(document) -> document` that may change only the keys the writer owns, validates the
result against schema v1 and writes it atomically. A suppression, a state change or another
writer's keys made while a long model turn ran are therefore never reverted by a stale copy.

Reentrancy: the lock is held per thread; `lock()` may be entered again by the thread that holds it
(it then does not lock a second time). `locked_update()` called from inside a `mutate` is refused
with `RuntimeError`: the outer write would silently replace the inner one.
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import os
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path
from typing import Any

import jsonschema

from assay.config import UsageError
from assay.home import LinkedPath, refuse_linked_run, refuse_links
from assay.output import validate, write_atomic

LOCK_WAIT_S = 10.0
_NO_LOCKS = {errno.ENOLCK, errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS}
_state = threading.local()


class WriterOverreach(RuntimeError):
    """A `mutate` changed a key its writer does not own. Nothing was written."""


def lock_path(path: Path) -> Path:
    return path.with_name(path.name + ".lock")


def read_document(path: Path) -> dict[str, Any]:
    """The document at `path`, validated; a `UsageError` (exit 2) when it cannot be used."""
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise UsageError(f"cannot read {path}: {exc.strerror}") from exc
    except json.JSONDecodeError as exc:
        raise UsageError(f"{path} is not valid JSON: {exc.msg}") from exc
    try:
        validate(document)
    except jsonschema.ValidationError as exc:
        where = "/".join(str(p) for p in exc.absolute_path) or "(top level)"
        raise UsageError(
            f"{path} does not validate against findings.v1: {where}: {exc.message}"
        ) from exc
    return document


def _held() -> dict[str, int]:
    if not hasattr(_state, "held"):
        _state.held = {}
    return _state.held


@contextlib.contextmanager
def lock(path: Path, wait: float | None = None) -> Iterator[None]:
    """An exclusive lock on `<path>.lock` (created `0600` next to the file). Waits at most `wait`
    seconds (default `LOCK_WAIT_S`), then a `UsageError`. The operating system drops it when the
    holder dies. A filesystem without `flock` (some NFS mounts) is a `UsageError` too."""
    key = str(lock_path(path).resolve())
    held = _held()
    if held.get(key):
        held[key] += 1
        try:
            yield
        finally:
            held[key] -= 1
        return
    seconds = LOCK_WAIT_S if wait is None else wait
    try:
        refuse_linked_run(path)
        refuse_links(lock_path(path))
    except LinkedPath as exc:
        raise UsageError(str(exc)) from exc
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(lock_path(path), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        deadline = time.monotonic() + seconds
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise UsageError(
                        f"another write to {path.name} is running (waited {seconds:g} s); try again"
                    ) from None
                time.sleep(0.01)
            except OSError as exc:
                if exc.errno in _NO_LOCKS:
                    raise UsageError(
                        f"the filesystem of {path.parent} does not support file locks (NFS?); "
                        f"use a local directory for {path.name}"
                    ) from exc
                raise
        held[key] = 1
        try:
            yield
        finally:
            held.pop(key, None)
    finally:
        os.close(fd)


def _mode(path: Path) -> int | None:
    try:
        return path.stat().st_mode & 0o7777
    except OSError:
        return None


def _write(path: Path, document: dict[str, Any]) -> None:
    validate(document)
    text = json.dumps(document, indent=2, ensure_ascii=False) + "\n"
    write_atomic(path, text, mode=_mode(path))


def write_document(path: Path, document: dict[str, Any]) -> None:
    """Write a whole document under the lock. Only for the writer that CREATES the file (the scan,
    a hunt copy to `--out`), which owns every key; never for a change to an existing run."""
    with lock(path):
        _write(path, document)


def _segments(path: str) -> list[str]:
    return [s for s in path.replace("[", ".[").split(".") if s]


def _seg_ok(got: str, want: str) -> bool:
    if want == got:
        return True
    if want.startswith("[") and want.endswith("*]"):
        return got.startswith("[")  # `[*]` matches any keyed element
    return False


def _key_of(value: Any, field: str) -> str | None:
    return str(value[field]) if isinstance(value, dict) and field in value else None


_KEYED = {"findings": "id", "coverage": "tool"}


def changed_paths(before: Any, after: Any, prefix: str = "") -> set[str]:
    """Where `after` differs from `before`: dotted keys; the elements of `findings` and `coverage`
    are addressed by `id` and by `tool` (`findings[<id>].triage`), any other list is one leaf."""
    if isinstance(before, dict) and isinstance(after, dict):
        out: set[str] = set()
        for key in before.keys() | after.keys():
            name = f"{prefix}.{key}" if prefix else str(key)
            if key not in before or key not in after:
                out.add(name)
            elif key in _KEYED and not prefix and _keyed_ok(before[key], after[key], _KEYED[key]):
                out |= _keyed_diff(before[key], after[key], _KEYED[key], name)
            else:
                out |= changed_paths(before[key], after[key], name)
        return out
    return set() if before == after else {prefix}


def _keyed_ok(before: Any, after: Any, field: str) -> bool:
    return all(
        isinstance(side, list) and all(_key_of(x, field) is not None for x in side)
        for side in (before, after)
    )


def _keyed_diff(before: list[Any], after: list[Any], field: str, name: str) -> set[str]:
    """Elements grouped by key. A key held by one element on both sides is compared field by
    field; a key held by several (a repeated `tool`) is one unit that is changed or not."""
    old: dict[str, list[Any]] = {}
    new: dict[str, list[Any]] = {}
    for side, groups in ((before, old), (after, new)):
        for x in side:
            groups.setdefault(str(x[field]), []).append(x)
    out: set[str] = set()
    for key in old.keys() | new.keys():
        where = f"{name}[{key}]"
        if key not in old or key not in new:
            out.add(where)
        elif len(old[key]) == 1 and len(new[key]) == 1:
            out |= changed_paths(old[key][0], new[key][0], where)
        elif old[key] != new[key]:
            out.add(where)
    return out


def _owned(changed: str, owns: Sequence[str]) -> bool:
    got = _segments(changed)
    for pattern in owns:
        want = _segments(pattern)
        if len(got) >= len(want) and all(_seg_ok(g, w) for g, w in zip(got, want, strict=False)):
            return True
    return False


def locked_update(
    path: Path,
    mutate: Callable[[dict[str, Any]], dict[str, Any]],
    *,
    owns: Sequence[str] | None = None,
    redact: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    base: dict[str, Any] | None = None,
    wait: float | None = None,
) -> dict[str, Any]:
    """Under the lock: read the CURRENT `path` (or start from `base` when it is given, for a copy
    derived from another run), apply `mutate`, check that only `owns` changed (dotted paths,
    `findings[*].attack`, `coverage[triage]`, `run.exit_code`; a path owns everything below it),
    apply `redact`, validate and write atomically. Returns the document written. A failing
    `mutate`, an overreach or a document that does not validate leaves the file as it was."""
    if getattr(_state, "mutating", False):
        raise RuntimeError("locked_update() called from inside a mutate: the outer write wins")
    with lock(path, wait):
        before = json.loads(json.dumps(base)) if base is not None else read_document(path)
        snapshot = json.loads(json.dumps(before))
        _state.mutating = True
        try:
            after = mutate(before)
        finally:
            _state.mutating = False
        if owns is not None:
            extra = sorted(p for p in changed_paths(snapshot, after) if not _owned(p, owns))
            if extra:
                raise WriterOverreach(f"a writer changed keys it does not own: {extra[:5]}")
        if redact is not None:
            after = redact(after)
        _write(path, after)
        return after


__all__ = [
    "LOCK_WAIT_S",
    "WriterOverreach",
    "changed_paths",
    "lock",
    "lock_path",
    "locked_update",
    "read_document",
    "write_document",
]
