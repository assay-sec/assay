"""What `alerts list --json` and `alerts affected --json` show, built once for every client: the
CLI, the web routes and the MCP tool (AD-089, AD-268). Pure reads: nothing here writes, fetches or
starts an update. Every outside text is cleaned again and every link is rebuilt from a validated
id."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from assay.alerts import eol, feeds, match, refresh, registry, store
from assay.alerts.validate import MAX_LABEL, clean_text
from assay.intel.ids import kind_of, normalize
from assay.intel.links import links_for_all
from assay.intel.store import Store
from assay.intel.text import clean

STATES = ("new", "seen", "dismissed", "resolved", "all")
LIST_CAP = 500  # the most alerts one web or MCP answer carries; `more` counts the rest


def now() -> datetime:
    return datetime.now(UTC)


def alert_view(alert: dict[str, Any], labels: dict[str, str], at: datetime) -> dict[str, Any]:
    """An alert as every output shows it: outside text cleaned again, links rebuilt from ids."""
    ids = [i for i in (normalize(x) for x in alert.get("ids") or [alert["advisory"]]) if i]
    end = _eol_view(alert, at)
    links = links_for_all(ids)
    if end and end["product"] in eol.SLUGS:  # the slug comes from the closed list, never the data
        slug = eol.SLUGS[end["product"]]
        links.append({"kind": "endoflife", "id": slug, "url": f"https://endoflife.date/{slug}"})
    return {
        "id": alert["id"],
        "type": alert["type"],
        "state": match.effective_state(alert, at),
        "project": alert["project"],
        "label": labels.get(alert["project"], ""),
        "ecosystem": clean(alert["ecosystem"], 60),
        "name": clean(alert["name"], 300),
        "version": clean(alert["version"], 128),
        "scope": "development" if alert.get("scope") == "d" else "production",
        "direct": {"d": True, "t": False}.get(alert.get("direct")),
        "advisory": normalize(alert["advisory"]) or "",
        "ids": ids,
        "summary": clean(alert.get("summary"), 200) or "",
        "severity": clean(alert.get("severity"), 20) or "unknown",
        "fixed": clean(alert.get("fixed"), 100),
        "floating": alert.get("floating") is True,
        "modified": clean(alert.get("modified"), 40),
        "created": clean(alert.get("created"), 40),
        "kev_added": clean(alert.get("kev_added"), 10),
        "epss": alert.get("epss") if isinstance(alert.get("epss"), dict) else None,
        "resolved_reason": clean(alert.get("resolved_reason"), 40),
        "resolved_at": clean(alert.get("resolved_at"), 40),
        "dismissed": alert.get("dismissed") if isinstance(alert.get("dismissed"), dict) else None,
        "eol": end,
        "links": links,
    }


def _eol_view(alert: dict[str, Any], at: datetime) -> dict[str, Any] | None:
    """The `eol` object of an end-of-life alert: product, cycle, date, days left (negative once
    past)."""
    raw = alert.get("eol")
    if alert.get("type") != "eol" or not isinstance(raw, dict):
        return None
    day = clean(raw.get("date"), 10) or ""
    try:
        left: int | None = (datetime.fromisoformat(day).date() - at.date()).days
    except ValueError:
        left = None
    return {
        "product": clean(alert.get("name"), 60) or "",
        "cycle": clean(raw.get("cycle"), 40) or "",
        "eol_date": day,
        "days_left": left,
    }


def labels() -> dict[str, str]:
    return {r["key"]: clean_text(r.get("label"), MAX_LABEL) for r in registry.read_index()}


def last_update() -> dict[str, Any]:
    """`{"at", "sources"}` from `alerts.refresh.last_update()`: the UTC time of the last complete
    update (None before the first one) and, per source, its last success, result, items, error."""
    return refresh.last_update()


def list_payload(
    state: str = "open",
    kind: str | None = None,
    project: str | None = None,
    floor: datetime | None = None,
    at: datetime | None = None,
    limit: int | None = None,
) -> dict[str, Any]:
    """The `alerts list --json` payload (without `v`). Counters and `stale` ignore the filters.
    `limit` caps the rows; `more` counts the ones left out (0 without a limit)."""
    at = at or now()
    names = labels()
    snaps = refresh.snapshots()
    every = [a for alerts in store.read_all().values() for a in alerts]
    shown = []
    omitted = 0
    for alert in every:
        current = match.effective_state(alert, at)
        wanted = (
            current in ("new", "seen") if state == "open" else state == "all" or current == state
        )
        if not wanted or (kind and alert["type"] != kind):
            continue
        if project and project not in (alert["project"], names.get(alert["project"])):
            continue
        made = match.parse_ts(alert.get("created"))
        if floor and (made is None or made < floor):
            omitted += current in ("new", "seen")  # never hidden silently
            continue
        shown.append(alert)
    ordered = match.ranked(shown)
    more = max(0, len(ordered) - limit) if limit is not None else 0
    if limit is not None:
        ordered = ordered[:limit]
    return {
        "alerts": [alert_view(dict(a), names, at) for a in ordered],
        "counters": match.counters(every, at),
        "stale": match.stale(snaps, at),
        "projects": len(snaps),
        "total": len(every),
        "damaged": match.damaged_dismissals(every),
        "more": more,
        "older_open_omitted": omitted,
        "last_update": last_update(),
    }


def affected_payload(advisory: str) -> dict[str, Any] | None:
    """The `alerts affected --json` payload for a valid id (None for an invalid one). From the
    local cache only; `answered` is false when the cache cannot say."""
    valid = normalize(advisory)
    if valid is None or kind_of(valid) not in ("cve", "ghsa", "mal", "osv"):
        return None
    snaps = refresh.snapshots()
    records = feeds.load_records(Store(), refresh.wanted_packages(snaps))
    known, rows = match.affected(snaps, records, valid)
    return {
        "advisory": valid,
        "answered": known,
        "cached": known,
        "projects_total": len(snaps),
        "projects_affected": len({r["project"] for r in rows}),
        "affected": rows,
        "links": links_for_all([valid]),
    }
