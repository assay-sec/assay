"""`assay alerts sources enable|disable` (S6, criterion 51, AD-265): a surgical edit of the
`alerts.source_state` block of `~/.assay/config.yaml`. Every other byte of the file (comments,
quoting, key order) is kept; the read-modify-write holds an exclusive lock and the write is atomic
with mode `0600`. A file that is not valid YAML, or a layout this editor cannot change without
guessing, is refused (`UsageError`, exit 2) and left untouched. The edit is checked by parsing the
result: it must equal the old document with only that one entry changed."""

from __future__ import annotations

import contextlib
import copy
import fcntl
import os
import re
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import yaml

from assay.config import UsageError
from assay.globalconfig import parse_global
from assay.home import write_private
from assay.jsonguard import yaml_load

LOCK_WAIT_S = 10.0
_ALERTS = re.compile(r"^alerts[ \t]*:(.*)$")
_KEY = re.compile(r"^([ \t]+)source_state[ \t]*:(.*)$")
_COMMENT = re.compile(r"^\s*(#.*)?$")


def _body(line: str) -> str:
    return line.rstrip("\r\n")


def _blank_or_comment(line: str) -> bool:
    return bool(_COMMENT.match(line))


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))


def _flow(states: dict[str, Any]) -> str:
    word = {True: "on", False: "off"}
    items = [f'{k}: "{word.get(v, v)}"' for k, v in states.items()]
    return "{" + ", ".join(items) + "}"


def _same(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """Equal documents, reading a bare YAML `on`/`off` (a boolean) as the string it means."""

    def norm(doc: dict[str, Any]) -> dict[str, Any]:
        doc = copy.deepcopy(doc)
        states = (doc.get("alerts") or {}).get("source_state")
        if isinstance(states, dict):
            doc["alerts"]["source_state"] = {
                k: {True: "on", False: "off"}.get(v, v) if isinstance(v, bool) else v
                for k, v in states.items()
            }
        return doc

    return norm(a) == norm(b)


def _parse(text: str, path: Path) -> dict[str, Any]:
    try:
        value = yaml_load(text)
    except (yaml.YAMLError, ValueError, RecursionError, UnicodeError) as exc:
        raise UsageError(f"{path} is not valid YAML; nothing changed") from exc
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise UsageError(f"{path}: must be a mapping")
    return value


def _expected(
    old: dict[str, Any], source_id: str, wanted: str | None, path: Path
) -> dict[str, Any]:
    new = copy.deepcopy(old)
    alerts = new.get("alerts")
    if alerts is not None and not isinstance(alerts, dict):
        raise UsageError(f"{path}: alerts must be a mapping")
    alerts = alerts or {}
    states = alerts.get("source_state")
    if states is not None and not isinstance(states, dict):
        raise UsageError(f"{path}: alerts.source_state must be a mapping")
    states = dict(states or {})
    if wanted is None:
        states.pop(source_id, None)
    else:
        states[source_id] = wanted
    if states:
        alerts["source_state"] = states
    else:
        alerts.pop("source_state", None)
    if alerts:
        new["alerts"] = alerts
    else:
        new.pop("alerts", None)
    return new


def edit(text: str, source_id: str, wanted: str | None, path: Path | None = None) -> str:
    """`text` with the one entry `source_id` set to `wanted` ("on" or "off") or removed (None)."""
    where = path or Path("config.yaml")
    old = _parse(text, where)
    expected = _expected(old, source_id, wanted, where)
    states = (expected.get("alerts") or {}).get("source_state") or {}
    lines = text.splitlines(keepends=True)
    out = _apply(lines, source_id, wanted, states, "alerts" in expected, where)
    result = "".join(out)
    try:
        same = _same(_parse(result, where), expected)
    except UsageError:
        same = False
    if not same:
        raise UsageError(
            f"{where}: cannot change alerts.source_state without rewriting the file; "
            "edit it by hand. Nothing changed."
        )
    return result


def _apply(
    lines: list[str],
    source_id: str,
    wanted: str | None,
    states: dict[str, Any],
    keep_alerts: bool,
    path: Path,
) -> list[str]:
    start = next((i for i, ln in enumerate(lines) if _ALERTS.match(_body(ln))), None)
    if start is None:
        if wanted is None:
            return lines
        tail = lines[-1] if lines else "\n"
        sep = [] if tail.endswith("\n") else ["\n"]
        return [*lines, *sep, "alerts:\n", "  source_state:\n", f'    {source_id}: "{wanted}"\n']
    inline = _ALERTS.match(_body(lines[start]))
    rest = (inline.group(1) if inline else "").strip()
    if rest and not rest.startswith("#"):
        raise UsageError(f"{path}: alerts is written inline; edit source_state by hand")
    end = len(lines)
    for i in range(start + 1, len(lines)):
        if not _blank_or_comment(lines[i]) and _indent(lines[i]) == 0:
            end = i
            break
    last = start
    for i in range(start + 1, end):
        if not _blank_or_comment(lines[i]):
            last = i
    block = range(start + 1, last + 1)
    key = next((i for i in block if _KEY.match(_body(lines[i]))), None)
    if key is None:
        if wanted is None:
            return lines
        first = next((i for i in block if not _blank_or_comment(lines[i])), None)
        pad = lines[first][: _indent(lines[first])] if first is not None else "  "
        add = [f"{pad}source_state:\n", f'{pad}{pad}{source_id}: "{wanted}"\n']
        head = lines[: last + 1]
        if head and not head[-1].endswith("\n"):
            head[-1] += "\n"
        return [*head, *add, *lines[last + 1 :]]
    found = _KEY.match(_body(lines[key]))
    assert found is not None
    pad, tail = found.group(1), found.group(2)
    kids_end = key
    for i in range(key + 1, last + 1):
        if not _blank_or_comment(lines[i]) and _indent(lines[i]) <= len(pad):
            break
        kids_end = i
    drop = not states
    value = tail.split(" #")[0].strip() if tail.strip() else ""
    if value.startswith("{"):
        if "}" not in value or kids_end != key:
            raise UsageError(f"{path}: source_state spans several lines; edit it by hand")
        if drop:
            new = []
        else:
            comment = re.search(r"\}\s*(#.*)$", _body(lines[key]))
            eol = lines[key][len(_body(lines[key])) :] or "\n"
            suffix = f"  {comment.group(1)}" if comment else ""
            new = [f"{pad}source_state: {_flow(states)}{suffix}{eol}"]
        return _finish(lines, key, kids_end, new, start, keep_alerts)
    if value:
        raise UsageError(f"{path}: source_state has an unexpected layout; edit it by hand")
    if drop:
        return _finish(lines, key, kids_end, [], start, keep_alerts)
    name = re.escape(source_id)
    entry = re.compile(rf"^([ \t]+['\"]?{name}['\"]?[ \t]*:[ \t]*)(\S.*?)((?:[ \t]+#.*)?)$")
    new = list(lines[key : kids_end + 1])
    for i in range(1, len(new)):
        match = entry.match(_body(new[i]))
        if match is None:
            continue
        if wanted is None:
            new[i] = ""
        else:
            eol = new[i][len(_body(new[i])) :]
            new[i] = f'{match.group(1)}"{wanted}"{match.group(3)}{eol}'
        return _finish(lines, key, kids_end, new, start, keep_alerts)
    if wanted is not None:
        first = next((ln for ln in new[1:] if not _blank_or_comment(ln)), None)
        child = first[: _indent(first)] if first is not None else pad + "  "
        # after the last entry, so a trailing comment stays where it was
        at = max((i for i in range(1, len(new)) if not _blank_or_comment(new[i])), default=0)
        if not new[at].endswith("\n"):
            new[at] += "\n"
        new.insert(at + 1, f'{child}{source_id}: "{wanted}"\n')
    return _finish(lines, key, kids_end, new, start, keep_alerts)


def _finish(
    lines: list[str], key: int, kids_end: int, new: list[str], start: int, keep_alerts: bool
) -> list[str]:
    out = [*lines[:key], *new, *lines[kids_end + 1 :]]
    if keep_alerts:
        return out
    # `alerts:` has nothing left but comments: drop the key line, keep the comments
    return [*out[:start], *out[start + 1 :]]


@contextlib.contextmanager
def locked(path: Path, wait: float = LOCK_WAIT_S) -> Iterator[None]:
    """An exclusive `flock` on `<config>.lock` (mode 0600); the system drops it when the holder
    dies."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path.with_name(path.name + ".lock"), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        deadline = time.monotonic() + wait
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise UsageError(f"another write to {path} is running; try again") from None
                time.sleep(0.02)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def set_state(path: Path, source_id: str, wanted: str, default: str) -> None:
    """Record the choice for `source_id` (nothing stored when it equals the row's default)."""
    with locked(path):
        try:
            text = path.read_bytes().decode("utf-8") if path.is_file() else ""
        except (OSError, UnicodeDecodeError) as exc:
            raise UsageError(f"cannot read {path}: {exc}") from exc
        new = edit(text, source_id, None if wanted == default else wanted, path)
        parse_global(yaml_load(new), path)  # refuse a file the next command could not read
        if new != text:
            write_private(path, new)
