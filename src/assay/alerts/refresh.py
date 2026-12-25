"""`assay alerts update`: fetch the chosen sources, match them against every snapshot, store the
alerts (AD-262, AD-263). The only code path of the feature that uses the network, and it never
touches a `findings.json`."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from assay.alerts import eol, feeds, match, news, registry, status, store
from assay.alerts import sources as catalogue
from assay.intel.store import Store
from assay.intel.text import clean
from assay.supply_chain import osv
from assay.supply_chain.http import Http
from assay.supply_chain.model import GH_ACTIONS


@dataclass
class Summary:
    lines: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    failures: list[str] = field(default_factory=list)
    created: int = 0
    created_alerts: list[dict[str, Any]] = field(default_factory=list)
    resolved: int = 0
    unmatched: int = 0
    unmatched_examples: list[tuple[str, str, str]] = field(default_factory=list)
    bytes: int = 0
    projects: int = 0
    sources: list[dict[str, Any]] = field(default_factory=list)  # one row per source tried
    last_update: dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return not self.failures


def snapshots() -> list[dict[str, Any]]:
    out = []
    for row in registry.read_index():
        snap = registry.read_snapshot(row["key"])
        if snap is not None and isinstance(snap.get("project"), dict):
            out.append(snap)
    return out


def wanted_packages(snaps: list[dict[str, Any]]) -> dict[str, set[str]]:
    """`{ecosystem: normalised package names}` of every snapshot dependency and action."""
    out: dict[str, set[str]] = {}
    for snap in snaps:
        for dep in snap.get("deps") or []:
            out.setdefault(dep[0], set()).add(osv.norm_name(dep[0], dep[1]))
        for action in snap.get("actions") or []:
            out.setdefault(GH_ACTIONS, set()).add(osv.norm_name(GH_ACTIONS, action[0]))
    return out


def run(
    http: Http,
    now: datetime,
    sources: list[str],
    mode: str,
    announce: Callable[[str], None],
    force: bool = False,
    intel: Store | None = None,
    overrides: Mapping[str, str] | None = None,
) -> Summary:
    intel = intel or Store()
    summary = Summary()
    rows = catalogue.select(list(sources), overrides)
    fetchers = {r.fetcher for r in rows}
    results: dict[str, dict[str, Any]] = {}
    _news(http, intel, [r for r in rows if r.fetcher == "news"], now, force, summary, results)
    snaps = snapshots()
    summary.projects = len(snaps)
    if not snaps:
        summary.notes.append(
            "alerts: no projects yet: run `assay scan PATH` or `assay projects add PATH`"
        )
        status.record(intel, results, now)
        _stamp(intel, results, now, summary)
        return summary
    enabled_eco = {r.ecosystem for r in rows if r.fetcher == "osv"}
    wanted = {e: names for e, names in wanted_packages(snaps).items() if e in enabled_eco}
    today = now.date()
    parts: list[feeds.Outcome] = []
    for name in ("osv", "kev", "epss"):
        if name not in fetchers:
            continue
        if name == "osv":
            part = (
                feeds.osv_api(http, intel, snaps, today, announce)
                if mode == "api"
                else feeds.osv_local(http, intel, wanted, today, force, announce)
            )
        else:
            part = feeds.bulk(http, intel, name, now)
        parts.append(part)
        results[name] = _outcome_row(part, name)
        summary.sources.append({"id": name, **results[name]})
    for part in parts:
        summary.lines += part.lines
        summary.failures += part.failures
        summary.notes += part.notes
        summary.bytes += part.bytes
    eol_on = "eol" in fetchers
    if eol_on:
        _eol(http, intel, snaps, now, force, summary, results)
    records = feeds.load_records(intel, wanted)
    kev = feeds.load_kev(intel)
    prev = feeds.read_epss_state(intel)
    cves = match.matched_cves(snaps, records)
    scores = feeds.epss_scores(intel, cves)
    # keep the last known score of a CVE that is still matched but missing from today's file
    now_scores = {**{c: prev[c] for c in cves if c in prev}, **scores}
    with registry.locked():  # read -> evaluate -> write is one step (a dismiss waits)
        existing = store.read_all_for_write(summary.notes)
        plain = {k: [a for a in v if a.get("type") != "eol"] for k, v in existing.items()}
        old_eol = {k: [a for a in v if a.get("type") == "eol"] for k, v in existing.items()}
        result = match.evaluate(snaps, records, kev, prev, now_scores, plain, now)
        if eol_on:
            data = {
                slug: cached["cycles"]
                for slug in {eol.SLUGS[p] for p in eol.wanted(snaps)}
                if (cached := eol.read(intel, slug))
            }
            ended = eol.evaluate(snaps, data, old_eol, now)
            result.created += ended.created
            result.resolved += ended.resolved
        for key in result.alerts:
            more = ended.alerts.get(key, []) if eol_on else old_eol.get(key, [])
            result.alerts[key] = sorted([*result.alerts[key], *more], key=lambda a: a["id"])
        store.write_all(result.alerts)
    status.record(intel, results, now)
    epss_failed = any(f.startswith("intel: epss") for f in summary.failures)
    if "epss" in sources and not epss_failed:
        feeds.write_epss_state(intel, {c: v for c, v in now_scores.items() if c in cves}, today)
    summary.created = len(result.created)
    summary.created_alerts = list(result.created)
    summary.resolved = len(result.resolved)
    summary.unmatched = result.unmatched
    summary.unmatched_examples = result.unmatched_examples
    summary.lines.append(
        f"alerts  {summary.created} created, {summary.resolved} resolved, "
        f"unmatched ranges: {summary.unmatched}"
    )
    if summary.unmatched_examples:
        shown = "; ".join(f"{e} {n} {v}" for e, n, v in summary.unmatched_examples)
        summary.lines.append(
            f"  could not order a range for (ecosystem name version): {clean(shown, 400)}"
        )
    summary.lines.append(f"downloaded {feeds.mib(summary.bytes)}")
    _stamp(intel, results, now, summary)
    return summary


def last_update(store: Store | None = None) -> dict[str, Any]:
    """`{"at": UTC ISO time | None, "sources": {id: {"at", "ok", "items", "error"}}}`; `at` is None
    before the first update and moves only when no requested source failed."""
    return status.read_update(store or Store())


def _stamp(
    intel: Store, results: dict[str, dict[str, Any]], now: datetime, summary: Summary
) -> None:
    status.record_update(intel, results, now, summary.ok)
    summary.last_update = status.read_update(intel)
    if summary.ok:
        summary.lines.append(f"last update  {summary.last_update['at']}")


def _kb(n: int) -> str:
    return f"{n / 1024:.1f} KB"


def _outcome_row(part: feeds.Outcome, name: str) -> dict[str, Any]:
    failed = bool(part.failures)
    return {
        "result": "failed" if failed else "fetched",
        "bytes": part.bytes,
        "items": 0,
        "error": clean(part.failures[0], 200) if failed else "",
    }


def _news(
    http: Http,
    intel: Store,
    rows: list[catalogue.Source],
    now: datetime,
    force: bool,
    summary: Summary,
    results: dict[str, dict[str, Any]],
) -> None:
    for row in rows:
        res = news.fetch_source(http, intel, row, now, force)
        summary.bytes += res.bytes
        if res.status == "failed":
            summary.failures.append(res.error)
        line = f"news  {row.id:<20} {res.status:<12} {_kb(res.bytes):>9}  {res.items} items"
        summary.lines.append(line + (f"  {res.error}" if res.error else ""))
        results[row.id] = {
            "result": res.status,
            "bytes": res.bytes,
            "items": res.items,
            "error": res.error,
        }
        summary.sources.append({"id": row.id, **results[row.id]})


def _eol(
    http: Http,
    intel: Store,
    snaps: list[dict[str, Any]],
    now: datetime,
    force: bool,
    summary: Summary,
    results: dict[str, dict[str, Any]],
) -> None:
    done, unknown = eol.fetch_all(http, intel, eol.wanted(snaps), now, force)
    errors = [d.error for d in done if d.status == "failed"]
    summary.failures += errors
    size = sum(d.bytes for d in done)
    summary.bytes += size
    summary.lines.append(
        f"eol   {len(done)} products  {_kb(size)}  {sum(d.items for d in done)} cycles"
        + (f"  no data for {', '.join(unknown)}" if unknown else "")
    )
    results["endoflife"] = {
        "result": "failed" if errors else "fetched",
        "bytes": size,
        "items": sum(d.items for d in done),
        "error": errors[0] if errors else "",
    }
    summary.sources.append({"id": "endoflife", **results["endoflife"]})
