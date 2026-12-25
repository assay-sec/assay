"""The `finding.intel` block (door 1) from cached data. Pure: no disk, no network.

Everything a record says is reduced to strings, numbers and booleans, neutralised by
`assay.intel.text`; links come only from `assay.intel.links` over validated ids."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import date
from functools import cmp_to_key
from typing import Any

from assay.intel import cvss
from assay.intel.ids import kind_of, normalize
from assay.intel.links import links_for_all
from assay.intel.text import CWE_NAME_CAP, SUMMARY_CAP, clean
from assay.supply_chain.model import GH_ACTIONS
from assay.supply_chain.osv import _is_version_ref, affects, norm_name
from assay.supply_chain.versions import compare

BLOCK_VERSION = 1
MAX_ALIASES = 20
MAX_CVSS = 8
MAX_WALK = 60  # the closure stops growing past this many ids
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", re.ASCII)

Lookup = Callable[[str], "Mapping[str, Any] | None"]


@dataclass
class Data:
    """What the cache holds for one scan. `kev` and `epss` are None when the source is missing
    or failed its integrity check; their `*_date` is the manifest date and `*_sha` its first 12
    hex digits."""

    lookup: Lookup
    nvd: Lookup | None = None  # cached NVD records (S4), None when NVD was never used
    kev: Mapping[str, Mapping[str, Any]] | None = None
    epss: Mapping[str, tuple[float, float]] | None = None
    kev_date: date | None = None
    epss_date: date | None = None
    kev_sha: str = ""
    epss_sha: str = ""
    cwe: Mapping[str, str] | None = None  # CWE id -> name, None when the source is missing
    cwe_date: date | None = None
    cwe_sha: str = ""
    damaged: frozenset[str] = frozenset()  # sources in the manifest that failed their check
    today: date = field(default_factory=date.today)
    max_age_days: int = 7


def package_of(finding: Mapping[str, Any]) -> tuple[str | None, str | None, str | None]:
    """`(ecosystem, package, version)` as the finding states them; any may be None. Trivy
    findings (`sca`, `image`) carry no ecosystem."""
    loc = finding.get("location")
    loc = loc if isinstance(loc, dict) else {}
    eco = loc.get("ecosystem") if isinstance(loc.get("ecosystem"), str) else None
    name = loc.get("package") if isinstance(loc.get("package"), str) else None
    version = loc.get("version") or loc.get("installed_version")
    version = version if isinstance(version, str) and version else None
    if eco == GH_ACTIONS and name:
        name = "/".join(name.split("/")[:2])
    return eco, name or None, version


def closure(own: list[str], lookup: Lookup) -> list[str]:
    """The finding's own advisory ids, then every alias the cached records add, in discovery
    order. CWE ids are not advisories and stay out."""
    seen = [i for i in own if kind_of(i) != "cwe"]
    held = set(seen)
    for advisory in seen:  # the list grows while it is walked
        record = lookup(advisory)
        for alias in ((record or {}).get("aliases") or [])[:MAX_WALK]:
            valid = normalize(alias)
            if valid is not None and kind_of(valid) != "cwe" and valid not in held:
                seen.append(valid)
                held.add(valid)
            if len(seen) > MAX_WALK:
                return seen
    return seen


def canonical_of(ids: list[str]) -> str:
    for kind in ("cve", "ghsa"):
        for advisory in ids:
            if kind_of(advisory) == kind:
                return advisory
    return ids[0]


def _entries(
    records: list[Mapping[str, Any]], eco: str | None, name: str | None
) -> tuple[str | None, list[Mapping[str, Any]]]:
    """The `affected` entries of `records` for one package, and the ecosystem they settle: the
    finding's own, or (a Trivy finding has none) the one ecosystem the entries agree on."""
    if not name:
        return eco, []
    found: list[Mapping[str, Any]] = []
    for record in records:
        for entry in record.get("affected") or []:
            pkg = entry.get("package") or {}
            pkg_eco = str(pkg.get("ecosystem", ""))
            if eco is not None and pkg_eco != eco:
                continue
            if norm_name(pkg_eco, str(pkg.get("name", ""))) == norm_name(pkg_eco, name):
                found.append(entry)
    if eco is None:
        ecosystems = {e["package"]["ecosystem"] for e in found}
        if len(ecosystems) != 1:
            return None, []
        eco = next(iter(ecosystems))
    return eco, found


def _fixed(entries: list[Mapping[str, Any]]) -> list[str]:
    values: list[str] = []
    for entry in entries:
        for rng in entry.get("ranges") or []:
            for event in rng.get("events") or []:
                fixed = clean(event.get("fixed"), 100)
                if fixed and fixed not in values:
                    values.append(fixed)
    return values


def _comparable(entry: Mapping[str, Any]) -> bool:
    if entry.get("versions"):
        return True
    return any(
        r.get("type") in ("SEMVER", "ECOSYSTEM") and r.get("events")
        for r in entry.get("ranges") or []
    )


def affected_check(
    records: list[Mapping[str, Any]], eco: str | None, name: str | None, version: str | None
) -> str:
    """`yes`, `no` or `unknown` (criterion 15), by `supply_chain.osv.affects`, which runs
    `versions.in_range` on every range of the record's entry. A withdrawn record says nothing."""
    if not version or not name or any(r.get("withdrawn") for r in records):
        return "unknown"
    eco, entries = _entries(records, eco, name)
    if eco is None or not entries:
        return "unknown"
    if eco == GH_ACTIONS and not _is_version_ref(version):
        return "unknown"
    if any(affects(r, eco, name, version) for r in records):
        return "yes"
    return "no" if any(_comparable(e) for e in entries) else "unknown"


def _day(value: Any) -> str | None:
    return value if isinstance(value, str) and _DATE.fullmatch(value) else None


def _cvss(records: list[Mapping[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for record in records:
        for sev in record.get("severity") or []:
            vector = sev.get("score") if sev.get("type") in ("CVSS_V3", "CVSS_V4") else None
            version = cvss.version_of(vector) if isinstance(vector, str) else None
            if version is None or vector in seen:
                continue
            seen.add(vector)
            score = cvss.base_score(vector)
            out.append(
                {
                    "source": "osv",
                    "version": version,
                    "vector": vector,
                    "score": score,
                    "severity": cvss.severity_of(score) if score is not None else None,
                    "as_of": _day(record.get("fetched")),
                }
            )
    return out[:MAX_CVSS]


def _cwe_names(cwe_ids: list[str], data: Data) -> dict[str, str]:
    out: dict[str, str] = {}
    for cwe in cwe_ids:
        name = clean((data.cwe or {}).get(cwe), CWE_NAME_CAP)
        if name:
            out[cwe] = name
    return out


def build_cwe(own: list[str], data: Data) -> dict[str, Any] | None:
    """The block of a finding that has CWE ids and no advisory (criterion 34): `ids.cwe`,
    `cwe_names` and the CWE links, no CVE data. `found` when every name is cached, `partial`
    otherwise (a missing or damaged source), `offline_stale` when the list is older than
    `max_age_days`. `canonical` is the first CWE id."""
    cwe_ids = [i for i in own if kind_of(i) == "cwe"]
    if not cwe_ids:
        return None
    names = _cwe_names(cwe_ids, data)
    known = data.cwe is not None and data.cwe_date is not None
    if not names:
        status = "partial" if not known else "not_found"
    elif len(names) < len(cwe_ids):
        status = "partial"
    elif data.cwe_date is not None and (data.today - data.cwe_date).days > data.max_age_days:
        status = "offline_stale"
    else:
        status = "found"
    sources = (
        [{"name": "cwe", "fetched": data.cwe_date.isoformat(), "sha256": data.cwe_sha}]
        if names and data.cwe_date is not None
        else []
    )
    return {
        "v": BLOCK_VERSION,
        "status": status,
        "as_of": data.cwe_date.isoformat() if names and data.cwe_date else data.today.isoformat(),
        "canonical": cwe_ids[0],
        "ids": {k: (cwe_ids if k == "cwe" else []) for k in ("cve", "ghsa", "osv", "mal", "cwe")},
        "aliases": [],
        "links": links_for_all(cwe_ids),
        "cvss": [],
        "kev": None,
        "epss": None,
        "published": None,
        "modified": None,
        "withdrawn": False,
        "fixed_in": [],
        "affected_check": "unknown",
        "cwe_names": names,
        "same_as": [],
        "sources": sources,
    }


def _nvd_cvss(records: list[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The CVSS entries NVD gave, `source: "nvd"`, beside OSV's and never merged over them
    (criterion 38). A 3.x score is computed from the vector; a 4.0 score is NVD's own number."""
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for record in records:
        for entry in record.get("cvss") or []:
            vector = entry.get("vector")
            version = cvss.version_of(vector) if isinstance(vector, str) else None
            if version is None or vector in seen:
                continue
            seen.add(vector)
            score = cvss.base_score(vector)
            if score is None and isinstance(entry.get("score"), int | float):
                score = float(entry["score"]) if 0 <= entry["score"] <= 10 else None
            out.append(
                {
                    "source": "nvd",
                    "version": version,
                    "vector": vector,
                    "score": score,
                    "severity": cvss.severity_of(score) if score is not None else None,
                    "as_of": _day(record.get("fetched")),
                }
            )
    return out


def build(finding: Mapping[str, Any], own: list[str], data: Data) -> dict[str, Any] | None:
    """The intel block for a finding with the valid ids `own`; None when it has no advisory id."""
    ids = closure(own, data.lookup)
    if not ids:
        return None
    canonical = canonical_of(ids)
    records = [r for r in (data.lookup(i) for i in ids) if r]
    cwe_ids = [i for i in own if kind_of(i) == "cwe"]
    nvd_records = (
        [r for r in (data.nvd(i) for i in ids if kind_of(i) == "cve") if r]
        if data.nvd is not None
        else []
    )
    for record in [
        *records,
        *({"database_specific": {"cwe_ids": r.get("cwe_ids")}} for r in nvd_records),
    ]:
        for cwe in (record.get("database_specific") or {}).get("cwe_ids") or []:
            valid = normalize(cwe)
            if valid is not None and kind_of(valid) == "cwe" and valid not in cwe_ids:
                cwe_ids.append(valid)
    cves = [i for i in ids if kind_of(i) == "cve"]
    kev_entry = next((data.kev[c] for c in cves if data.kev is not None and c in data.kev), None)
    epss_row = (
        data.epss.get(canonical) if data.epss is not None and kind_of(canonical) == "cve" else None
    )
    eco, name, version = package_of(finding)
    fixed_eco, entries = _entries(records, eco, name)
    fixed = _fixed(entries)
    if finding.get("kind") in ("sca", "image"):
        loc = finding.get("location") if isinstance(finding.get("location"), dict) else {}
        raw = loc.get("fixed_version")
        for piece in raw.split(",") if isinstance(raw, str) else []:
            piece = clean(piece, 80)
            if piece and piece not in fixed:
                fixed.append(piece)
    fixed.sort(key=cmp_to_key(compare))
    # status
    own_advisories = [i for i in own if kind_of(i) not in ("cwe", None)]
    needed_missing = bool(cves) and (data.kev is None or data.epss is None)
    needed_missing = needed_missing or any(
        kind_of(i) != "cve" and data.lookup(i) is None for i in own_advisories
    )
    resolved = bool(records) or bool(nvd_records) or kev_entry is not None or epss_row is not None
    dates = [d for d in (_day(r.get("fetched")) for r in records) if d]
    sources: list[dict[str, Any]] = []
    if records:
        sources.append(
            {
                "name": "osv",
                "fetched": min(dates) if dates else None,
                "sha256": ",".join(sorted({str(r.get("sha256", "")) for r in records}))[:12],
            }
        )
    used: list[date] = [date.fromisoformat(d) for d in dates]
    nvd_dates = [d for d in (_day(r.get("fetched")) for r in nvd_records) if d]
    if nvd_records:
        sources.append(
            {
                "name": "nvd",
                "fetched": min(nvd_dates) if nvd_dates else None,
                "sha256": ",".join(sorted({str(r.get("sha256", "")) for r in nvd_records}))[:12],
            }
        )
        used += [date.fromisoformat(d) for d in nvd_dates]
    if cves and data.kev is not None and data.kev_date is not None:
        sources.append(
            {"name": "kev", "fetched": data.kev_date.isoformat(), "sha256": data.kev_sha}
        )
        used.append(data.kev_date)
    if cves and data.epss is not None and data.epss_date is not None:
        sources.append(
            {"name": "epss", "fetched": data.epss_date.isoformat(), "sha256": data.epss_sha}
        )
        used.append(data.epss_date)
    if not resolved:
        # a CVE whose KEV or EPSS file is damaged is `partial`: the data may exist, unread
        status = "partial" if cves and data.damaged else "not_found"
    elif needed_missing:
        status = "partial"
    elif any((data.today - d).days > data.max_age_days for d in used):
        status = "offline_stale"
    else:
        status = "found"
    primary = records[0] if records else {}
    nvd_primary = nvd_records[0] if nvd_records else {}
    block: dict[str, Any] = {
        "v": BLOCK_VERSION,
        "status": status,
        "as_of": min(used).isoformat() if used and resolved else data.today.isoformat(),
        "canonical": canonical,
        "ids": {
            k: [i for i in ids + cwe_ids if kind_of(i) == k]
            for k in ("cve", "ghsa", "osv", "mal", "cwe")
        },
        "aliases": [i for i in ids if i != canonical][:MAX_ALIASES],
        "links": links_for_all([canonical, *[i for i in ids if i != canonical][:MAX_ALIASES]])
        + links_for_all(cwe_ids),
        "cvss": [*_cvss(records), *_nvd_cvss(nvd_records)][:MAX_CVSS],
        "kev": None,
        "epss": None,
        "published": clean(primary.get("published") or nvd_primary.get("published"), 40),
        "modified": clean(primary.get("modified") or nvd_primary.get("modified"), 40),
        "withdrawn": any(bool(r.get("withdrawn")) for r in [*records, *nvd_records]),
        "fixed_in": (
            [{"ecosystem": fixed_eco or "unknown", "package": name, "versions": fixed}]
            if fixed and name
            else []
        ),
        "affected_check": affected_check(records, eco, name, version),
        "cwe_names": _cwe_names(cwe_ids, data),
        "same_as": [],
        "sources": sources,
    }
    if block["cwe_names"] and data.cwe_date is not None:
        block["sources"].append(
            {"name": "cwe", "fetched": data.cwe_date.isoformat(), "sha256": data.cwe_sha}
        )
    summary = clean(primary.get("summary"), SUMMARY_CAP)
    if summary:
        block["summary"] = summary
    if kev_entry is not None:
        added, due = _day(kev_entry.get("dateAdded")), _day(kev_entry.get("dueDate"))
        ransom = str(kev_entry.get("knownRansomwareCampaignUse", "")).lower()
        block["kev"] = {
            "listed": True,
            "added": added,
            "due": due,
            "ransomware": "known" if ransom == "known" else "unknown",
        }
    if epss_row is not None and data.epss_date is not None:
        block["epss"] = {
            "score": epss_row[0],
            "percentile": epss_row[1],
            "date": data.epss_date.isoformat(),
        }
    return block
