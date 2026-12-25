"""OSV as a second SCA source (osv-native): the supply-chain inventory matched against OSV by exact
version. No binary runs; the records come over HTTPS through the injected `Http` (or, offline,
from the local dumps). `MAL-` records, GitHub Actions and Docker images stay with supply-chain."""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from typing import Any

from assay import runlog
from assay.intel.store import Store
from assay.model import Finding
from assay.osvscan import match, offline, source
from assay.supply_chain import inventory
from assay.supply_chain.http import urllib_http
from assay.supply_chain.model import DOCKER, GH_ACTIONS, NO_OSV_ECOSYSTEM, Dependency
from assay.supply_chain.osv import AdvisoryError, norm_name
from assay.tools.base import ToolContext, ToolRun

NAME = "osv"
KIND = "sca"


def skip_reason(dep: Dependency) -> str | None:
    """Why a dependency is left to other tools, or None when `osv` asks about it."""
    if dep.ecosystem == GH_ACTIONS:
        return "GitHub Actions"
    if dep.ecosystem == DOCKER:
        return "Docker images"
    if dep.ecosystem in NO_OSV_ECOSYSTEM:
        return "no OSV ecosystem"
    if dep.local:
        return "local path"
    if not dep.public or dep.private_index:
        return "private source"
    if not dep.version:
        return "no version"
    return None


def _inventory(ctx: ToolContext) -> inventory.Inventory:
    for run in ctx.prior_runs:
        found = getattr(run, "inventory", None)
        if run.tool == "supply-chain" and found is not None:
            return found
    return inventory.build(ctx.target, ctx.scope)


def findings_from_records(
    groups: dict[source.Key, list[Dependency]],
    ids: dict[source.Key, list[str]],
    records: dict[str, dict[str, Any]],
) -> list[Finding]:
    """Criteria 4-7: one finding per matched record per lockfile occurrence."""
    out: list[Finding] = []
    for key, deps in sorted(groups.items()):
        eco, name, version = key
        for advisory_id in sorted(ids.get(key, [])):
            record = records.get(advisory_id)
            if record is None or not match.is_candidate(record, eco, name, version):
                continue
            seen: set[str] = set()
            for dep in sorted(deps, key=lambda d: d.path):
                if dep.path not in seen:
                    seen.add(dep.path)
                    out.append(match.finding_for(record, dep))
    return out


def _offline(
    groups: dict[source.Key, list[Dependency]], store: Store
) -> tuple[dict[source.Key, list[str]], dict[str, dict[str, Any]], str]:
    """Criteria 25, 26: the records of the local dumps for the ecosystems of the inventory; no
    request of any kind. A missing dump is a failure, never an empty `ran`."""
    names: dict[str, set[str]] = {}
    for eco, name, _version in groups:
        names.setdefault(eco, set()).add(name)
    records: dict[str, dict[str, Any]] = {}
    by_name: dict[tuple[str, str], list[str]] = {}
    oldest = None
    missing: list[str] = []
    for eco in sorted(names):
        found, fetched = offline.records_for(store, eco, names[eco])  # one read per dump
        if fetched is None:
            missing.append(eco)
            continue
        oldest = fetched if oldest is None or fetched < oldest else oldest
        for rid, record in found.items():
            records[rid] = record
            for entry in record.get("affected") or []:
                pkg = entry.get("package") or {}
                if pkg.get("ecosystem") == eco:
                    key = (eco, norm_name(eco, pkg.get("name", "")))
                    by_name.setdefault(key, []).append(rid)
    if missing:
        raise AdvisoryError(offline.MISSING.format(eco=", ".join(missing)))
    ids = {
        key: list(dict.fromkeys(by_name.get((key[0], norm_name(key[0], key[1])), [])))
        for key in groups
    }
    return ids, records, f"offline, db {oldest.isoformat() if oldest else 'none'}"


def run(ctx: ToolContext) -> ToolRun:
    result = ToolRun(NAME, [KIND])
    inv = _inventory(ctx)
    result.inventory = inv
    groups: dict[source.Key, list[Dependency]] = {}
    skipped: Counter[str] = Counter()
    for dep in inv.dependencies:
        why = skip_reason(dep)
        if why is not None:
            skipped[why] += 1
        else:
            groups.setdefault((dep.ecosystem, dep.osv_name, dep.version), []).append(dep)
    now = ctx.clock() if ctx.clock is not None else datetime.now(UTC)
    store = Store()
    mode = "offline" if ctx.osv_mode == "offline" else "online"
    label = mode
    try:
        if mode == "offline":
            ids, records, label = _offline(groups, store)
        else:
            http = ctx.http or urllib_http
            ids = source.query_ids(sorted(groups), http) if groups else {}
            wanted = sorted(
                {i for found in ids.values() for i in found if not i.startswith("MAL-")}
            )
            records, _fetched = source.get_records(wanted, http, store, now.date())
    except AdvisoryError as exc:
        return result.fail(str(exc))
    result.findings = findings_from_records(groups, ids, records)
    advisories = len({(f.location["path"], f.location["package"], f.cve) for f in result.findings})
    result.notes.append(f"{label}, {len(groups)} packages, {advisories} advisories")
    for why, count in sorted(skipped.items()):
        result.notes.append(f"skipped {count} {why}")
    runlog.emit(NAME, f"osv: {len(groups)} packages, {advisories} advisories")
    return result
