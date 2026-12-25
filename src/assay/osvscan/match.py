"""Rules that decide what an OSV record means for one locked dependency. Pure."""

from __future__ import annotations

import re
from typing import Any

from assay.intel import cvss
from assay.model import Finding, Source, finding_id
from assay.supply_chain import osv
from assay.supply_chain.model import Dependency
from assay.supply_chain.versions import compare

NAME = "osv"
MAX_ALIASES = 30
_CVE = re.compile(r"CVE-\d{4}-\d+")
_DB_SEVERITY = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "LOW": "low"}


def is_candidate(record: dict[str, Any], eco: str, name: str, version: str) -> bool:
    """Criterion 4: not withdrawn, not `MAL-` (supply-chain owns those), and the exact locked
    version inside one of the record's ranges or versions for the package."""
    if record.get("withdrawn") or str(record.get("id", "")).startswith("MAL-"):
        return False
    return osv.match_kind(record, eco, name, version) == "exact"


def alias_set(record: dict[str, Any]) -> list[str]:
    ids = [record["id"], *[a for a in record.get("aliases") or [] if isinstance(a, str)]]
    return list(dict.fromkeys(ids))


def canonical(record: dict[str, Any]) -> str:
    """Criterion 6: the lowest-sorted CVE of the record (its id included), else a GHSA, else the
    OSV id."""
    ids = alias_set(record)
    cves = sorted(i for i in ids if _CVE.fullmatch(i))
    if cves:
        return cves[0]
    ghsa = [i for i in ids if i.startswith("GHSA-")]
    if ghsa:
        return record["id"] if record["id"] in ghsa else sorted(ghsa)[0]
    return str(record["id"])


def severity_of(record: dict[str, Any]) -> str:
    """Criterion 7: the highest CVSS v3.x base score, else `database_specific.severity`, else
    medium."""
    best: float | None = None
    for entry in record.get("severity") or []:
        vector = entry.get("score") if isinstance(entry, dict) else None
        if not isinstance(vector, str):
            continue
        score = cvss.base_score(vector)
        if score is not None and (best is None or score > best):
            best = score
    if best is not None and best > 0:
        return cvss.severity_of(best)
    db = record.get("database_specific")
    label = db.get("severity") if isinstance(db, dict) else None
    if isinstance(label, str) and label.upper() in _DB_SEVERITY:
        return _DB_SEVERITY[label.upper()]
    return "medium"


def fix_version(record: dict[str, Any], eco: str, name: str, version: str) -> str | None:
    """Criterion 5: the smallest `fixed` event above the installed version in a range that
    matches it, or None."""
    wanted = osv.norm_name(eco, name)
    found: list[str] = []
    for entry in record.get("affected") or []:
        pkg = entry.get("package") or {}
        if pkg.get("ecosystem") != eco or osv.norm_name(eco, pkg.get("name", "")) != wanted:
            continue
        for rng in entry.get("ranges") or []:
            if rng.get("type") not in ("SEMVER", "ECOSYSTEM") or not osv._bounded(
                version, entry, rng
            ):
                continue
            for event in rng.get("events") or []:
                fixed = event.get("fixed")
                if (
                    isinstance(fixed, str)
                    and compare(fixed, version) > 0
                    and not is_candidate(record, eco, name, fixed)
                ):
                    found.append(fixed)
    if not found:
        return None
    best = found[0]
    for candidate in found[1:]:
        if compare(candidate, best) < 0:
            best = candidate
    return best


def _best(occurrences: list[Dependency]) -> Dependency:
    return sorted(
        occurrences,
        key=lambda d: (d.scope != "production", d.direct is not True, len(d.chain), d.path),
    )[0]


def finding_for(record: dict[str, Any], dep: Dependency) -> Finding:
    """One `sca` finding for a matched record on the dependency in one lockfile."""
    advisory = canonical(record)
    summary = str(record.get("summary") or "").strip()
    db = record.get("database_specific")
    cwe = db.get("cwe_ids") if isinstance(db, dict) else None
    return Finding(
        id=finding_id("sca", [dep.path, dep.name, advisory]),
        kind="sca",
        severity=severity_of(record),
        state="confirmed",
        title=f"{dep.name} {dep.version}: {summary or advisory}"[:300],
        rule_id=advisory,
        sources=[Source(NAME, record["id"])],
        location={
            "path": dep.path,
            "package": dep.name,
            "installed_version": dep.version,
            "fixed_version": fix_version(record, dep.ecosystem, dep.osv_name, dep.version),
        },
        cve=advisory,
        cwe=[c for c in (cwe or []) if isinstance(c, str)][:20],
        references={"aliases": alias_set(record)[:MAX_ALIASES]},
    )
