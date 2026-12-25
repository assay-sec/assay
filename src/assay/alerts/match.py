"""Which advisories hit which snapshot, and what that means for the alert store (AD-263). Pure:
no I/O, no clock (`now` is a parameter). The rules of criteria 17-25 and 27 live here.

An alert is advice only: nothing here reads or writes a `findings.json`, a severity or a gate."""

from __future__ import annotations

import hashlib
import re
import shlex
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from assay.alerts import order
from assay.intel import cvss, resolve
from assay.intel.ids import kind_of, normalize
from assay.intel.text import clean
from assay.supply_chain import osv
from assay.supply_chain.model import GH_ACTIONS
from assay.supply_chain.versions import compare

TYPES = (
    "malware",
    "kev",
    "advisory",
    "eol",
    "epss",
    "action",
)  # criterion 25, `eol` after advisory (S6)
OPEN_STATES = ("new", "seen", "dismissed")
STALE_DAYS = 30
EPSS_RISE = 0.20
EPSS_LINE = 0.50
MAX_EXAMPLES = 5
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
BASE_TYPES = ("malware", "advisory", "action")


def parse_ts(value: object) -> datetime | None:
    """An RFC 3339 stamp with a fraction of any length, or a bare date, as an aware datetime."""
    if not isinstance(value, str):
        return None
    text = value.strip().replace("Z", "+00:00")
    text = re.sub(r"(\.\d{6})\d+", r"\1", text)
    try:
        stamp = datetime.fromisoformat(text)
    except ValueError:
        return None
    return stamp if stamp.tzinfo else stamp.replace(tzinfo=UTC)


def alert_id(key: str, ecosystem: str, name: str, version: str, canonical: str, kind: str) -> str:
    raw = "|".join((key, ecosystem, name, version, canonical, kind))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


@dataclass
class Evaluation:
    alerts: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    created: list[dict[str, Any]] = field(default_factory=list)
    resolved: list[dict[str, Any]] = field(default_factory=list)
    unmatched: int = 0
    unmatched_examples: list[tuple[str, str, str]] = field(default_factory=list)


@dataclass
class _Hit:
    dep: tuple[str, str, str, str, str]  # ecosystem, name, version, scope, direct
    ids: list[str]
    records: list[Mapping[str, Any]]
    floating: bool


def _deps(snapshot: Mapping[str, Any]) -> list[tuple[str, str, str, str, str]]:
    out = [tuple(d) for d in snapshot.get("deps") or [] if isinstance(d, list) and len(d) == 5]
    out += [
        (GH_ACTIONS, a[0], a[1], "p", "d")
        for a in snapshot.get("actions") or []
        if isinstance(a, list) and len(a) == 3
    ]
    return out  # type: ignore[return-value]


def _index(
    advisories: Iterable[Mapping[str, Any]],
) -> dict[tuple[str, str], list[Mapping[str, Any]]]:
    out: dict[tuple[str, str], list[Mapping[str, Any]]] = {}
    for record in advisories:
        keys = set()
        for entry in record.get("affected") or []:
            pkg = entry.get("package") or {}
            keys.add(
                (
                    pkg.get("ecosystem", ""),
                    osv.norm_name(pkg.get("ecosystem", ""), pkg.get("name", "")),
                )
            )
        for key in keys:
            out.setdefault(key, []).append(record)
    return out


def _ids_of(record: Mapping[str, Any]) -> set[str]:
    out = {str(record.get("id"))}
    for alias in record.get("aliases") or []:
        valid = normalize(alias)
        if valid is not None and kind_of(valid) != "cwe":
            out.add(valid)
    return out


def _skip_strict(eco: str, version: str) -> bool:
    """A floating GitHub Actions tag or a ref that is no version (a branch, a SHA) has no exact
    order to ask for; the scan matcher already answers it."""
    if eco != GH_ACTIONS:
        return False
    return osv.is_floating_ref(eco, version) or not osv._is_version_ref(version)


def hits(
    snapshot: Mapping[str, Any], advisories: Iterable[Mapping[str, Any]], *, _index_of: Any = None
) -> tuple[list[_Hit], set[tuple[str, str, str, str]], list[tuple[str, str, str, str]]]:
    """`(hits, withdrawn, unmatched)` of one snapshot.

    Per dependency, the clusters of records (joined through shared ids and aliases) that affect
    its exact version; the `(ecosystem, name, version, id)` of withdrawn records on its packages;
    and how many records could not be judged."""
    index = _index_of if _index_of is not None else _index(advisories)
    found: list[_Hit] = []
    withdrawn: set[tuple[str, str, str, str]] = set()
    unmatched: dict[tuple[str, str, str, str], None] = {}
    for dep in _deps(snapshot):
        eco, name, version = dep[0], dep[1], dep[2]
        matched: list[tuple[Mapping[str, Any], str]] = []
        for record in index.get((eco, osv.norm_name(eco, name)), []):
            if record.get("withdrawn"):
                withdrawn |= {(eco, name, version, i) for i in _ids_of(record)}
                continue
            kind = osv.match_kind(dict(record), eco, name, version)
            key = (eco, name, version, str(record.get("id")))
            if order.listed(record, eco, name, version, osv.norm_name):
                kind = "exact"  # the advisory names this version: no comparator overrides it
            elif not _skip_strict(eco, version):
                verdict = order.affects(record, eco, name, version, osv.norm_name)
                if verdict is True:
                    kind = "exact"  # the scan comparator can mis-order it (`1.0.0-1`)
                elif verdict is False and not record.get("truncated"):
                    kind = None  # decided exactly (`1!1.0` is above `2.0`)
                else:
                    unmatched.setdefault(key, None)  # undecided: the scan answer stands
            if record.get("truncated") and not kind:
                unmatched.setdefault(key, None)  # data was cut: never "not affected"
            if kind:
                matched.append((record, kind))
        clusters: list[tuple[set[str], list[Mapping[str, Any]], bool]] = []
        for record, kind in matched:
            ids = _ids_of(record)
            joined = [c for c in clusters if c[0] & ids]
            rest = [c for c in clusters if not c[0] & ids]
            merged_ids, merged_records = set(ids), [record]
            floating = kind == "floating"
            for c in joined:
                merged_ids |= c[0]
                merged_records += c[1]
                floating = floating and c[2]
            clusters = [*rest, (merged_ids, merged_records, floating)]
        for ids, records, floating in clusters:
            found.append(_Hit(dep, sorted(ids), records, floating))
    return found, withdrawn, list(unmatched)


def matched_cves(
    snapshots: Iterable[Mapping[str, Any]], advisories: Iterable[Mapping[str, Any]]
) -> set[str]:
    """Every CVE id in the alias closure of an advisory that hits some snapshot: the CVEs whose
    EPSS score is worth keeping."""
    records = list(advisories)
    index = _index(records)
    out: set[str] = set()
    for snap in snapshots:
        for hit in hits(snap, records, _index_of=index)[0]:
            out |= {i for i in hit.ids if kind_of(i) == "cve"}
    return out


def _severity(records: Iterable[Mapping[str, Any]]) -> str:
    best = None
    for record in records:
        for entry in record.get("severity") or []:
            score = cvss.base_score(entry.get("score", "")) if isinstance(entry, Mapping) else None
            if score is not None and (best is None or score > best):
                best = score
    return cvss.severity_of(best) if best is not None else "unknown"


def _fixed(records: Iterable[Mapping[str, Any]], eco: str, name: str, version: str) -> str | None:
    wanted = osv.norm_name(eco, name)
    options: list[str] = []
    for record in records:
        for entry in record.get("affected") or []:
            pkg = entry.get("package") or {}
            if pkg.get("ecosystem") != eco or osv.norm_name(eco, pkg.get("name", "")) != wanted:
                continue
            for rng in entry.get("ranges") or []:
                options += [e["fixed"] for e in rng.get("events") or [] if "fixed" in e]
    later = sorted((o for o in options if compare(o, version) > 0), key=_cmp_key)
    return later[0] if later else None


def _cmp_key(value: str) -> Any:
    from functools import cmp_to_key

    return cmp_to_key(compare)(value)


def _kind(hit: _Hit) -> str:
    if any(i.startswith("MAL-") for i in hit.ids) or any(
        str(r.get("summary") or "").startswith("Malware in ") for r in hit.records
    ):
        return "malware"
    return "action" if hit.dep[0] == GH_ACTIONS else "advisory"


def _alert(key: str, hit: _Hit, kind: str, canonical: str, now: datetime) -> dict[str, Any]:
    eco, name, version, scope, direct = hit.dep
    modified = max(
        (str(r.get("modified")) for r in hit.records if parse_ts(r.get("modified"))),
        key=lambda s: parse_ts(s) or datetime.min.replace(tzinfo=UTC),
        default=None,
    )
    summary = next((s for r in hit.records if (s := clean(r.get("summary"), 200))), "")
    return {
        "id": alert_id(key, eco, name, version, canonical, kind),
        "type": kind,
        "state": "new",
        "project": key,
        "ecosystem": eco,
        "name": name,
        "version": version,
        "scope": scope,
        "direct": direct,
        "advisory": canonical,
        "ids": hit.ids,
        "summary": summary,
        "severity": _severity(hit.records),
        "modified": modified,
        "fixed": _fixed(hit.records, eco, name, version),
        "floating": hit.floating,
        "kev_added": None,
        "epss": None,
        "created": now.isoformat(timespec="seconds"),
    }


def _desired(
    key: str,
    snapshot: Mapping[str, Any],
    found: list[_Hit],
    kev: Mapping[str, str],
    epss_prev: Mapping[str, float],
    epss_now: Mapping[str, float],
    now: datetime,
) -> list[dict[str, Any]]:
    last_scan = parse_ts((snapshot.get("project") or {}).get("last_scan"))
    known = set(snapshot.get("known_ids") or [])
    out: list[dict[str, Any]] = []
    for hit in found:
        kind = _kind(hit)
        canonical = resolve.canonical_of(hit.ids)
        modified = max(
            (parse_ts(r.get("modified")) for r in hit.records),
            key=lambda d: d or datetime.min.replace(tzinfo=UTC),
        )
        reported = bool(known & set(hit.ids))
        new_since = modified is not None and last_scan is not None and modified > last_scan
        if not reported and (kind == "malware" or new_since):
            out.append(_alert(key, hit, kind, canonical, now))
        cves = [i for i in hit.ids if kind_of(i) == "cve"]
        for cve in cves:
            added = parse_ts(kev.get(cve))
            if added is not None and last_scan is not None and added.date() > last_scan.date():
                alert = _alert(key, hit, "kev", cve, now)
                alert["kev_added"] = kev[cve]
                out.append(alert)
                break
        for cve in cves:
            before, after = epss_prev.get(cve), epss_now.get(cve)
            if (
                before is not None
                and after is not None
                and (after - before >= EPSS_RISE - 1e-9 or (before < EPSS_LINE <= after))
            ):
                alert = _alert(key, hit, "epss", cve, now)
                alert["epss"] = {"prev": before, "now": after}
                out.append(alert)
                break
    return out


def _resolution(
    old: Mapping[str, Any],
    snapshot: Mapping[str, Any],
    found: list[_Hit],
    withdrawn: set[tuple[str, str, str, str]],
) -> str | None:
    """The reason an open alert is no longer valid, or None while it still is."""
    eco, name, version = old["ecosystem"], old["name"], old["version"]
    ids = set(old.get("ids") or [old["advisory"]])
    if any((eco, name, version, i) in withdrawn for i in ids):
        return "withdrawn"
    deps = _deps(snapshot)
    if not any(d[:3] == (eco, name, version) for d in deps):
        wanted = osv.norm_name(eco, name)
        same = any(d[0] == eco and osv.norm_name(d[0], d[1]) == wanted for d in deps)
        return "upgraded" if same else "removed"
    holds = any(h.dep[:3] == (eco, name, version) and ids & set(h.ids) for h in found)
    if old["type"] in BASE_TYPES and set(snapshot.get("known_ids") or []) & ids:
        return "reported_by_scan"
    return None if holds else "no_longer_affected"


def evaluate(
    snapshots: Iterable[Mapping[str, Any]],
    advisories: Iterable[Mapping[str, Any]],
    kev: Mapping[str, str],
    epss_prev: Mapping[str, float],
    epss_now: Mapping[str, float],
    existing: Mapping[str, list[dict[str, Any]]],
    now: datetime,
) -> Evaluation:
    """The alert set of every project after this update. Ids are a pure function of the data, so
    evaluating the same data twice creates nothing the second time (criterion 24)."""
    records = list(advisories)
    index = _index(records)
    out = Evaluation()
    for snap in snapshots:
        key = snap["project"]["key"]
        found, withdrawn, unmatched = hits(snap, records, _index_of=index)
        out.unmatched += len(unmatched)
        for eco, name, version, _ in unmatched:
            triple = (eco, name, version)
            if len(out.unmatched_examples) < MAX_EXAMPLES and triple not in out.unmatched_examples:
                out.unmatched_examples.append(triple)
        wanted = _desired(key, snap, found, kev, epss_prev, epss_now, now)
        old_list = list(existing.get(key, []))
        kept: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        for old in old_list:
            fresh = next((w for w in wanted if w["id"] == old["id"]), None)
            if fresh is None:  # an alias change can move the canonical id: keep the old alert
                fresh = next(
                    (
                        w
                        for w in wanted
                        if w["type"] == old["type"]
                        and w["name"] == old["name"]
                        and w["version"] == old["version"]
                        and set(w["ids"]) & set(old.get("ids") or [old["advisory"]])
                    ),
                    None,
                )
            if old["state"] == "resolved":
                if fresh is not None and fresh["id"] == old["id"]:
                    old = {**old, "state": "new"}
                    old.pop("resolved_reason", None)
                    old.pop("resolved_at", None)
                    out.created.append(old)
                else:
                    kept.append(old)
                    continue
            if fresh is not None:
                merged = {
                    **old,
                    **{
                        k: fresh[k]
                        for k in (
                            "summary",
                            "severity",
                            "fixed",
                            "modified",
                            "ids",
                            "floating",
                            "kev_added",
                            "epss",
                        )
                    },
                }
                kept.append(merged)
                seen_ids.add(old["id"])
                seen_ids.add(fresh["id"])
                continue
            reason = _resolution(old, snap, found, withdrawn)
            if reason is None:
                kept.append(old)
                seen_ids.add(old["id"])
            else:
                done = {
                    **old,
                    "state": "resolved",
                    "resolved_reason": reason,
                    "resolved_at": now.isoformat(timespec="seconds"),
                }
                kept.append(done)
                out.resolved.append(done)
        for w in wanted:
            if w["id"] not in seen_ids:
                kept.append(w)
                out.created.append(w)
                seen_ids.add(w["id"])
        out.alerts[key] = sorted(kept, key=lambda a: a["id"])
    return out


# ---- ranking, expiry and the summary lines ---------------------------------------------------


def effective_state(alert: Mapping[str, Any], now: datetime) -> str:
    """A dismissal with an `until` date in the past counts as `new` again."""
    if alert.get("state") == "dismissed":
        info = alert.get("dismissed")
        if info is not None and not isinstance(info, Mapping):
            return "new"  # a damaged dismissal record: not dismissed, and `list` says so
        until = parse_ts((info or {}).get("until"))
        if until is not None and until <= now:
            return "new"
    return str(alert.get("state"))


def damaged_dismissals(alerts: Iterable[Mapping[str, Any]]) -> int:
    """How many dismissed alerts carry a `dismissed` value that is not an object."""
    return sum(
        a.get("state") == "dismissed"
        and a.get("dismissed") is not None
        and not isinstance(a.get("dismissed"), Mapping)
        for a in alerts
    )


def rank_key(alert: Mapping[str, Any]) -> tuple[Any, ...]:
    """Criterion 25: type, production before development, direct before transitive, severity,
    EPSS, date (newest first)."""
    kind = alert.get("type")
    when = parse_ts(alert.get("modified") or alert.get("created")) or datetime.min.replace(
        tzinfo=UTC
    )
    return (
        TYPES.index(kind) if kind in TYPES else len(TYPES),
        0 if alert.get("scope") != "d" else 1,
        0 if alert.get("direct") == "d" else 1,
        -_SEVERITY_RANK.get(str(alert.get("severity")), 0),
        -float((alert.get("epss") or {}).get("now") or 0.0),
        -when.timestamp(),
        str(alert.get("id")),
    )


def ranked(alerts: Iterable[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    return sorted(alerts, key=rank_key)


def counters(alerts: Iterable[Mapping[str, Any]], now: datetime) -> dict[str, int]:
    """Open (`new`, `seen`) alerts by type, with the development-only ones counted apart."""
    mine = [a for a in alerts if effective_state(a, now) in ("new", "seen")]
    out = {"new": sum(effective_state(a, now) == "new" for a in mine), "open": len(mine)}
    for kind in TYPES:
        out[kind] = sum(a.get("type") == kind for a in mine)
    out["development_only"] = sum(a.get("scope") == "d" for a in mine)
    return out


def stale(snapshots: Iterable[Mapping[str, Any]], now: datetime) -> list[dict[str, Any]]:
    """Projects whose last full scan is over 30 days old, each with the command that rescans."""
    out = []
    for snap in snapshots:
        project = snap["project"]
        when = parse_ts(project.get("last_scan"))
        if when is not None and now - when > timedelta(days=STALE_DAYS):
            out.append(
                {
                    "key": project["key"],
                    "label": project.get("label"),
                    "last_scan": project.get("last_scan"),
                    "days": (now - when).days,
                    "command": f"assay scan {shlex.quote(str(project.get('path')))}",
                }
            )
    return out


def affected(
    snapshots: Iterable[Mapping[str, Any]],
    advisories: Iterable[Mapping[str, Any]],
    advisory_id: str,
) -> tuple[bool, list[dict[str, Any]]]:
    """Criterion 29: `(known, rows)` for one advisory id (or an alias of it): every project
    dependency its records affect. `known` is False when no cached record carries the id."""
    records = list(advisories)
    closure = {advisory_id}
    grew = True
    while grew:
        grew = False
        for record in records:
            ids = _ids_of(record)
            if ids & closure and not ids <= closure:
                closure |= ids
                grew = True
    if not any(advisory_id in _ids_of(r) for r in records):
        return False, []
    index = _index(records)
    rows: list[dict[str, Any]] = []
    for snap in snapshots:
        for hit in hits(snap, records, _index_of=index)[0]:
            if closure & set(hit.ids):
                eco, name, version, scope, direct = hit.dep
                project = snap["project"]
                rows.append(
                    {
                        "project": project["key"],
                        "label": project.get("label"),
                        "ecosystem": eco,
                        "name": name,
                        "version": version,
                        "scope": scope,
                        "direct": direct,
                        "fixed": _fixed(hit.records, eco, name, version),
                        "floating": hit.floating,
                    }
                )
    rows.sort(key=lambda r: (r["project"], r["ecosystem"], r["name"], r["version"]))
    return True, rows
