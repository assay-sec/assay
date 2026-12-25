"""`alerts.json` of each project (AD-263, door 3): `~/.assay/projects/<key>/alerts.json`, `0600`,
written atomically under the registry lock (`registry.locked`). States: `new`, `seen`,
`dismissed`, `resolved`. `read` never raises (display); the write path uses `read_for_write`,
which never overwrites what it cannot read: a damaged file is moved to
`alerts.json.corrupt-<UTC>` and a malformed entry is kept in `alerts.json.rejected`, each with
one note."""

from __future__ import annotations

import json
import math
import os
import re
import sys
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from assay.alerts import match, registry
from assay.config import UsageError
from assay.home import FILE_MODE, write_private

FILE = "alerts.json"
STATES = ("new", "seen", "dismissed", "resolved")
ID_RE = re.compile(r"[0-9a-f]{12}")
MAX_REASON = 200


KEEP = ("id", "type", "state", "project", "ecosystem", "name", "version", "advisory")


def _score(value: Any) -> bool:
    return value is None or (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and 0 <= value <= 1
    )


def _epss_ok(entry: dict[str, Any]) -> bool:
    """`epss` is absent or `{"prev", "now"}` of finite numbers in 0..1; anything else would break
    the ranking, so such an entry is malformed like any other."""
    epss = entry.get("epss")
    return epss is None or (
        isinstance(epss, dict) and _score(epss.get("now")) and _score(epss.get("prev"))
    )


def _valid(entry: Any) -> bool:
    return (
        isinstance(entry, dict)
        and all(isinstance(entry.get(k), str) for k in KEEP)
        and bool(ID_RE.fullmatch(entry["id"]))
        and entry["state"] in STATES
        and _epss_ok(entry)
    )


def read(key: str) -> list[dict[str, Any]]:
    path = registry.project_dir(key) / FILE
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    rows = data.get("alerts") if isinstance(data, Mapping) else None
    if not isinstance(rows, list):
        return []
    good = [a for a in rows if _valid(a)]
    if any(isinstance(a, dict) and not _epss_ok(a) for a in rows):
        print(
            f"alerts: an entry of {key} has an invalid epss value and is ignored", file=sys.stderr
        )
    return good


def _aside(path: Any, suffix: str) -> Any:
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    target = path.with_name(f"{path.name}{suffix}{stamp}")
    n = 1
    while target.exists():
        n += 1
        target = path.with_name(f"{path.name}{suffix}{stamp}-{n}")
    os.replace(path, target)
    os.chmod(target, FILE_MODE)
    return target


def read_for_write(key: str, notes: list[str]) -> list[dict[str, Any]]:
    """The alerts about to be rewritten. Never loses what it cannot read: an unreadable or
    non-list file is moved aside (`alerts.json.corrupt-<UTC>`, `0600`) and a malformed entry is
    appended to `alerts.json.rejected` (a damaged sidecar is moved aside as
    `alerts.json.rejected.corrupt-<UTC>` first, never overwritten); one note each.
    Raises `UsageError` if a file cannot be moved or the sidecar cannot be written, so nothing
    is overwritten."""
    folder = registry.project_dir(key)
    path = folder / FILE
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = None
    rows = data.get("alerts") if isinstance(data, Mapping) else None
    if not isinstance(rows, list):
        try:
            moved = _aside(path, ".corrupt-")
        except OSError as exc:
            raise UsageError(f"cannot move the unreadable {path} aside: {exc}") from exc
        notes.append(
            f"alerts: {path.name} of {key} was unreadable; kept as {moved.name} "
            "(dismissals and seen states in it are not carried over)"
        )
        return []
    good = [a for a in rows if _valid(a)]
    bad = [a for a in rows if not _valid(a)]
    if bad:
        side = folder / (FILE + ".rejected")
        old: list[Any] = []
        if side.exists():
            try:
                loaded = json.loads(side.read_text(encoding="utf-8")).get("rejected")
                if not isinstance(loaded, list):
                    raise ValueError("no rejected list")
                old = loaded
            except (OSError, ValueError, AttributeError):
                try:
                    moved = _aside(side, ".corrupt-")
                except OSError as exc:
                    raise UsageError(f"cannot move the unreadable {side} aside: {exc}") from exc
                notes.append(
                    f"alerts: {side.name} of {key} was unreadable; kept as {moved.name} "
                    "(earlier rejected entries in it are not merged)"
                )
        body = {"v": 1, "rejected": old + bad}
        try:
            write_private(side, json.dumps(body, ensure_ascii=False) + "\n")
        except OSError as exc:
            raise UsageError(f"cannot write {side}: {exc.strerror or exc}") from exc
        notes.append(
            f"alerts: {len(bad)} malformed entr{'y' if len(bad) == 1 else 'ies'} of {key} "
            f"kept in {side.name}"
        )
    return good


def _write(key: str, alerts: list[dict[str, Any]]) -> None:
    folder = registry.project_dir(key)
    if not folder.is_dir():  # a project forgotten meanwhile: nothing to write into
        return
    body = {"v": 1, "alerts": sorted(alerts, key=lambda a: a["id"])}
    write_private(folder / FILE, json.dumps(body, separators=(",", ":"), ensure_ascii=False) + "\n")


def write_all(by_project: Mapping[str, list[dict[str, Any]]]) -> None:
    """Replace the alerts of each named project, under one lock."""
    with registry.locked():
        for key, alerts in by_project.items():
            _write(key, alerts)


def read_all() -> dict[str, list[dict[str, Any]]]:
    return {r["key"]: read(r["key"]) for r in registry.read_index()}


def read_all_for_write(notes: list[str]) -> dict[str, list[dict[str, Any]]]:
    return {r["key"]: read_for_write(r["key"], notes) for r in registry.read_index()}


def find(alert_id: str) -> tuple[str, dict[str, Any]] | None:
    if not ID_RE.fullmatch(alert_id):
        return None
    for key, alerts in read_all().items():
        for alert in alerts:
            if alert["id"] == alert_id:
                return key, alert
    return None


def new_count(key: str, now: datetime) -> int:
    return sum(match.effective_state(a, now) == "new" for a in read(key))


def set_state(
    alert_id: str,
    state: str,
    now: datetime,
    reason: str | None = None,
    until: str | None = None,
) -> dict[str, Any]:
    """Move one alert. `seen` only from `new` (a dismissed or resolved alert stays). `dismissed`
    keeps the reason and the optional `until` instant. Raises `UsageError` for an unknown id or a
    resolved alert that is dismissed."""
    if state not in ("seen", "dismissed"):
        raise UsageError(f"cannot set state {state!r}")
    with registry.locked():
        located = find(alert_id)
        if located is None:
            raise UsageError(f"unknown alert id: {alert_id} (see `assay alerts list`)")
        key = located[0]
        notes: list[str] = []
        alerts = read_for_write(key, notes)
        for note in notes:
            print(note, file=sys.stderr)
        target = next(a for a in alerts if a["id"] == alert_id)
        current = match.effective_state(target, now)
        if state == "seen":
            if current == "new":
                target["state"] = "seen"
                target.pop("dismissed", None)
        else:
            if current == "resolved":
                raise UsageError(f"alert {alert_id} is resolved; nothing to dismiss")
            info: dict[str, Any] = {"at": now.isoformat(timespec="seconds")}
            if reason:
                info["reason"] = reason[:MAX_REASON]
            if until:
                info["until"] = until
            target["state"] = "dismissed"
            target["dismissed"] = info
        _write(key, alerts)
        return target
