"""The payload of the NOC wall (alert-panel S7, AD-294): one read-only answer for a screen that
stays open on a monitor. Built from the same stores as `alerts list` and `alerts news`; nothing
here writes, fetches or starts an update. Outside text is cleaned again, project paths and project
keys never leave (a project is a short `ref`, and its label only when `alerts.wall.show_labels`)."""

from __future__ import annotations

import sys
from datetime import datetime, timedelta
from typing import Any

from assay.alerts import match, news, refresh, store, views, wall_world
from assay.alerts import sources as catalogue
from assay.config import UsageError
from assay.globalconfig import load_global
from assay.intel.store import Store
from assay.intel.text import clean

TOP_ALERTS = 12
TICKER_ITEMS = 24
MAX_TILES = 48
MAX_CRITICAL = 100
MAX_SOURCES = 100
STALE_AFTER = timedelta(hours=24)
FUTURE_SKEW = timedelta(minutes=5)
LEVELS = ("ok", "notice", "attention", "critical")  # worst last
_HIGH = ("high", "critical")


def _global() -> Any:
    """The `alerts` block of the global config, or None (also when the file cannot be read)."""
    try:
        return load_global().alerts
    except UsageError as exc:
        print(f"assay: wall settings not read: {clean(str(exc), 200)}", file=sys.stderr)
        return None


def alert_level(alert: Any) -> str:
    """Criterion 58: red for malware or KEV, amber for advisory, action or end of life at high or
    critical severity, yellow for the rest of the open ones."""
    if alert.get("type") in ("malware", "kev"):
        return "critical"
    if alert.get("type") in ("advisory", "action", "eol") and alert.get("severity") in _HIGH:
        return "attention"
    return "notice"


def worst(levels: list[str]) -> str:
    return max(levels, key=LEVELS.index, default="ok")


def is_stale(last: dict[str, Any], at: datetime) -> bool:
    """Criterion 60: never updated, the last complete update is over 24 hours old, or its time is
    more than 5 minutes in the future (a wrong clock must not keep the wall green for ever)."""
    when = match.parse_ts(last.get("at"))
    return when is None or at - when > STALE_AFTER or when - at > FUTURE_SKEW


def wall_payload(at: datetime | None = None) -> dict[str, Any]:
    at = at or views.now()
    cfg = _global()
    show_labels = cfg.wall.show_labels if cfg else True
    names = views.labels()
    snaps = refresh.snapshots()
    live = sorted({s["project"]["key"] for s in snaps})
    refs = {k: f"p{i}" for i, k in enumerate(live, 1)}
    every = [a for rows in store.read_all().values() for a in rows]
    opened = [a for a in every if match.effective_state(a, at) in ("new", "seen")]
    ordered = match.ranked(opened)
    levels: dict[str, list[str]] = {}
    for a in opened:
        levels.setdefault(a["project"], []).append(alert_level(a))
    old = {s["key"] for s in match.stale(snaps, at)}
    tiles = [
        {
            "ref": refs[k],
            "n": i,
            "label": clean(names.get(k, ""), 80) if show_labels else "",
            "level": worst(levels.get(k, [])),
            "open": len(levels.get(k, [])),
            "stale": k in old,
        }
        for i, k in enumerate(live, 1)
    ]
    last = refresh.last_update()
    overrides = dict(cfg.source_state) if cfg else {}
    on = catalogue.enabled(overrides)
    rows = {r.id: r for r in on if r.fetcher == "news"}
    heads = [
        wall_world.headline(i, rows[i["source"]], refs, snaps)
        for i in news.load(Store(), list(rows.values()))
        if i["source"] in rows
    ]
    heads = [i for i in heads if i["title"]]
    stored = wall_world.kev_items(Store(), snaps, refs) + wall_world.osv_items(Store(), snaps, refs)
    items, left = wall_world.compose(heads, stored)
    every_item = sorted(heads + stored, key=lambda i: i["date"], reverse=True)
    ticker = [{"title": i["title"], "source": i["source"]} for i in every_item]
    health = last.get("sources", {})
    level = worst([alert_level(a) for a in opened])
    stale = is_stale(last, at)
    counters = match.counters(every, at)
    top = []
    for a in ordered[:TOP_ALERTS]:
        v = views.alert_view(dict(a), names, at)
        top.append(
            {
                "id": v["id"],
                "type": v["type"],
                "level": alert_level(a),
                "name": v["name"],
                "version": v["version"],
                "advisory": v["advisory"],
                "severity": v["severity"],
                "eol_date": (v["eol"] or {}).get("eol_date", ""),
                "ref": refs.get(a["project"], ""),
                "created": v["created"],
            }
        )
    return {
        "v": 1,
        "generated_at": at.isoformat(timespec="seconds"),
        "state": "stale" if stale else level,
        "level": level,
        "stale": stale,
        "counters": {
            "new": counters["new"],
            "malware": counters["malware"],
            "kev": counters["kev"],
            "epss": counters["epss"],
            "eol": counters["eol"],
            "projects": len(tiles),
            "stale_projects": len(old),
            "sources_enabled": len(on),
            "sources_failed": sum(1 for v in health.values() if not v.get("ok")),
        },
        "projects": tiles[:MAX_TILES],
        "projects_more": max(0, len(tiles) - MAX_TILES),
        "alerts": top,
        "alerts_more": max(0, len(ordered) - TOP_ALERTS),
        "critical": [
            {"id": a["id"], "ref": refs.get(a["project"], "")}
            for a in ordered
            if alert_level(a) == "critical"
        ][:MAX_CRITICAL],
        "feed": items,
        "feed_more": sum(left.values()),
        "feed_more_by_group": left,
        "ticker": ticker[:TICKER_ITEMS],
        "last_update": {"at": last.get("at")},
        "sources": [
            {
                "id": r.id,
                "name": clean(r.name, 60) or r.id,
                "group": r.group,
                "ok": health.get(r.id, {}).get("ok") is True,
            }
            for r in on[:MAX_SOURCES]
        ],
        "settings": {
            "show_labels": show_labels,
            "sound": bool(cfg.wall.sound) if cfg else False,
        },
    }
