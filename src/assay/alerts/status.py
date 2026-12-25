"""The last result of each source (criterion 51): when it was tried, what happened, how many bytes
and items. One small file in the intel cache (`vulndb/alerts/sources-status.json`), written by
`assay alerts update` and read by `assay alerts sources`."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from assay.intel.store import Store
from assay.intel.text import clean

FILE = "sources-status.json"
UPDATE_FILE = "last-update.json"
RESULTS = ("fetched", "not-modified", "fresh", "failed")


def read(store: Store) -> dict[str, dict[str, Any]]:
    raw = store.read_aux(FILE)
    try:
        data = json.loads(raw) if raw else {}
    except ValueError:
        return {}
    rows = data.get("sources") if isinstance(data, dict) else None
    return {k: v for k, v in (rows or {}).items() if isinstance(k, str) and isinstance(v, dict)}


def record(store: Store, rows: dict[str, dict[str, Any]], now: datetime) -> None:
    """Merge `rows` (`{source id: {result, bytes, items, error}}`) into the file."""
    merged = read(store)
    for key, row in rows.items():
        merged[key] = {
            "at": now.isoformat(timespec="seconds"),
            "result": row["result"] if row.get("result") in RESULTS else "failed",
            "bytes": int(row.get("bytes") or 0),
            "items": int(row.get("items") or 0),
            "error": clean(row.get("error"), 200) or "",
        }
    body = json.dumps({"v": 1, "sources": merged}, sort_keys=True, separators=(",", ":"))
    store.put_aux(FILE, body.encode(), now.date())


def read_update(store: Store) -> dict[str, Any]:
    """`{"at": iso | None, "sources": {id: {"at", "ok", "items", "error"}}}`: `at` of a source is
    its last success, `ok` its last result; the overall `at` is the last update in which every
    requested source succeeded. `at` is None before the first update."""
    raw = store.read_aux(UPDATE_FILE)
    try:
        data = json.loads(raw) if raw else {}
    except ValueError:
        data = {}
    at = data.get("at") if isinstance(data, dict) else None
    rows = data.get("sources") if isinstance(data, dict) else None
    sources: dict[str, dict[str, Any]] = {}
    for key, row in (rows or {}).items():
        if isinstance(key, str) and isinstance(row, dict):
            when = row.get("at")
            sources[key] = {
                "at": clean(when, 40) if isinstance(when, str) else None,
                "ok": row.get("ok") is True,
                "items": row.get("items") if isinstance(row.get("items"), int) else 0,
                "error": clean(row.get("error"), 200) or "",
            }
    return {"at": clean(at, 40) if isinstance(at, str) else None, "sources": sources}


def record_update(
    store: Store, rows: dict[str, dict[str, Any]], now: datetime, all_ok: bool
) -> None:
    """After an update: a source that succeeded (`fetched`, `not-modified`, `fresh`) moves its
    `at` (`fresh` keeps the earlier one); a failed one keeps its `at` and stores the error. The
    overall `at` moves only when nothing that was asked for failed."""
    previous = read_update(store)
    stamp = now.isoformat(timespec="seconds")
    merged = dict(previous["sources"])
    for key, row in rows.items():
        good = row.get("result") in ("fetched", "not-modified", "fresh")
        before = merged.get(key, {}).get("at")
        merged[key] = {
            "at": stamp if good and row.get("result") != "fresh" else before,
            "ok": good,
            "items": int(row.get("items") or 0),
            "error": "" if good else clean(row.get("error"), 200) or "failed",
        }
    at = stamp if all_ok else previous["at"]
    body = json.dumps({"v": 1, "at": at, "sources": merged}, sort_keys=True, separators=(",", ":"))
    store.put_aux(UPDATE_FILE, body.encode(), now.date())
