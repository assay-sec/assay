"""Outdated package & runtime drift report (`assay outdated`).

Reads a repository's lockfiles (via `supply_chain.inventory`) or an existing scan's
`supply-chain/inventory.json`, checks each public dependency against its registry (or cache with
`offline=True`), and computes semver drift (`major` / `minor` / `patch` / `current`), `libyear`,
deprecation/yank/staleness signals, and offline-cached EOL status for detected runtimes and
frameworks."""

from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

from assay.alerts import eol, products
from assay.intel.store import Store
from assay.supply_chain import inventory as sc_inventory
from assay.supply_chain.http import Http
from assay.supply_chain.model import (
    DOCKER,
    GH_ACTIONS,
    GO,
    NPM,
    PYPI,
    RUBYGEMS,
    Dependency,
)
from assay.supply_chain.policy import cache, check, registry, rules
from assay.supply_chain.policy.guard import GUARD, Guard
from assay.supply_chain.policy.registry import Facts, clean_text, parse_ts
from assay.supply_chain.versions import compare

VERSION = 1
DEFAULT_MAX_LOOKUPS = 300
DEFAULT_STALE_DAYS = 1095
DEFAULT_WORKERS = 6
BUDGET_S = 90.0

_NUM_PARTS = re.compile(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?")
_DRIFT_ORDER = {"major": 0, "minor": 1, "patch": 2, "unknown": 3, "current": 4}


@dataclass(frozen=True)
class PackageRow:
    ecosystem: str
    name: str
    installed: str
    latest: str | None
    drift: str  # "major" | "minor" | "patch" | "current" | "unknown"
    libyear: float | None
    installed_published: str | None
    latest_published: str | None
    deprecated: str | None
    yanked: bool
    stale: bool
    direct: bool | None
    scope: str
    path: str
    note: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ecosystem": self.ecosystem,
            "name": self.name,
            "installed": self.installed,
            "latest": self.latest,
            "drift": self.drift,
            "libyear": self.libyear,
            "installed_published": self.installed_published,
            "latest_published": self.latest_published,
            "deprecated": self.deprecated,
            "yanked": self.yanked,
            "stale": self.stale,
            "direct": self.direct,
            "scope": self.scope,
            "path": self.path,
            "note": self.note,
        }


def _numeric_tuple(version: str) -> tuple[int, int, int] | None:
    m = _NUM_PARTS.match(version.strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2) or 0), int(m.group(3) or 0))


def classify_drift(installed: str, latest: str | None) -> str:
    """Classify version drift between `installed` and `latest`."""
    if not latest:
        return "unknown"
    if compare(installed, latest) >= 0:
        return "current"
    a = _numeric_tuple(installed)
    b = _numeric_tuple(latest)
    if a is None or b is None:
        return "patch"
    if b[0] > a[0]:
        return "major"
    if b[1] > a[1]:
        return "minor"
    return "patch"


def compute_libyear(installed_ts: str | None, latest_ts: str | None) -> float | None:
    """Years elapsed between `installed_ts` and `latest_ts` (clamped at 0.0)."""
    if not installed_ts or not latest_ts:
        return None
    a = parse_ts(installed_ts)
    b = parse_ts(latest_ts)
    if a is None or b is None:
        return None
    delta_s = max(0.0, (b - a).total_seconds())
    return round(delta_s / (365.25 * 86400.0), 2)


def _deps_from_inventory_json(path: Path) -> list[Dependency]:
    data = json.loads(path.read_text(encoding="utf-8"))
    out: list[Dependency] = []
    for entry in data.get("dependencies") or []:
        if not isinstance(entry, dict):
            continue
        eco = entry.get("ecosystem")
        name = entry.get("name")
        version = entry.get("version")
        dep_path = entry.get("path") or ""
        if not (isinstance(eco, str) and isinstance(name, str) and isinstance(version, str)):
            continue
        out.append(
            Dependency(
                ecosystem=eco,
                name=name,
                version=version,
                path=str(dep_path),
                scope=str(entry.get("scope") or "production"),
                direct=entry.get("direct") if isinstance(entry.get("direct"), bool) else None,
                local=entry.get("local") is True,
                private_index=entry.get("private_index") is True,
                source=entry.get("source") if isinstance(entry.get("source"), str) else None,
            )
        )
    return out


def load_dependencies(target: Path) -> tuple[list[Dependency], Path | None]:
    """Load dependencies from a repo directory, a `findings.json`, or an `inventory.json`.
    Returns `(dependencies, repo_root_or_none)`."""
    if target.is_file():
        if target.name == "inventory.json":
            return _deps_from_inventory_json(target), None
        # findings.json -> sibling findings.run/supply-chain/inventory.json
        inv_path = target.with_suffix(".run") / "supply-chain" / "inventory.json"
        if inv_path.is_file():
            return _deps_from_inventory_json(inv_path), None
        raise ValueError(f"no supply-chain inventory found beside {target}")
    if target.is_dir():
        # Check if this is a `.assay/runs/<id>` directory with an inventory file
        run_inv = target / "findings.run" / "supply-chain" / "inventory.json"
        if run_inv.is_file() and (target / "findings.json").is_file():
            return _deps_from_inventory_json(run_inv), None
        inv = sc_inventory.build(target)
        return inv.dependencies, target
    raise ValueError(f"path does not exist: {target}")


def _pypi_project_facts(name: str, versions: list[str], http: Http) -> dict[str, Facts]:
    """Single GET to `https://pypi.org/pypi/<name>/json` returning Facts for each requested
    installed version plus `latest_version` and `latest_release`."""
    url = f"https://pypi.org/pypi/{quote(name, safe='')}/json"
    try:
        doc = registry.get_json(http, url, registry.PYPI_HOSTS, registry.MAX_BODY)
        if not isinstance(doc, dict):
            raise registry.FetchError("registry answer is not a PyPI project document")
    except registry.Removed:
        return {v: Facts(present=False) for v in versions}
    except registry.FetchError as exc:
        return {v: registry.failed(exc) for v in versions}

    info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
    latest_ver = info.get("version") if isinstance(info.get("version"), str) else None
    if latest_ver and registry.version_error(latest_ver) is not None:
        latest_ver = None
    releases = doc.get("releases") if isinstance(doc.get("releases"), dict) else {}

    def _release_info(ver: str) -> tuple[str | None, bool, str | None, bool]:
        files = releases.get(ver)
        if not isinstance(files, list):
            return None, False, None, False
        entries = [f for f in files if isinstance(f, dict)]
        stamps = [
            s
            for f in entries
            if isinstance(f.get("upload_time_iso_8601"), str) and (s := f["upload_time_iso_8601"])
        ]
        yanked = any(f.get("yanked") is True for f in entries)
        reason = next(
            (
                str(f.get("yanked_reason"))
                for f in entries
                if f.get("yanked") is True and isinstance(f.get("yanked_reason"), str)
            ),
            None,
        )
        return registry._extreme(stamps, min), yanked, reason, True

    latest_ts: str | None = None
    if latest_ver:
        latest_ts, _, _, _ = _release_info(latest_ver)
    if latest_ts is None:
        urls = [u for u in doc.get("urls") or [] if isinstance(u, dict)]
        stamps = [
            u["upload_time_iso_8601"]
            for u in urls
            if isinstance(u.get("upload_time_iso_8601"), str) and u["upload_time_iso_8601"]
        ]
        latest_ts = registry._extreme(stamps, min)

    out: dict[str, Facts] = {}
    for v in versions:
        pub, yanked, reason, found = _release_info(v)
        if not found:
            out[v] = Facts(
                present=False,
                latest_version=latest_ver,
                latest_release=latest_ts,
            )
            continue
        out[v] = Facts(
            published=pub,
            yanked=yanked,
            yanked_reason=clean_text(reason) if yanked and reason else None,
            latest_version=latest_ver,
            latest_release=latest_ts,
        )
    return out


def _go_outdated_facts(name: str, versions: list[str], http: Http) -> dict[str, Facts]:
    installed_map = registry.go_facts(name, versions, http)
    latest_ver, latest_facts, _why = check._latest_go(name, http)
    latest_ts = latest_facts.published if latest_facts is not None else None
    out: dict[str, Facts] = {}
    for v, facts in installed_map.items():
        if facts.error is not None:
            out[v] = facts
            continue
        out[v] = Facts(
            published=facts.published,
            latest_version=latest_ver,
            latest_release=latest_ts,
            present=facts.present,
        )
    return out


def _fetch_package(
    eco: str,
    name: str,
    versions: list[str],
    http: Http | None,
    cache_root: Path | None,
    now: datetime,
    offline: bool,
) -> tuple[dict[str, Facts], dict[str, str | None]]:
    """Return `(facts_by_installed_version, latest_published_by_version)` for one package."""
    cached_map: dict[str, Facts] = {}
    missing: list[str] = []
    for v in versions:
        c = cache.load(cache_root, eco, name, v, now) if cache_root is not None else None
        if c is not None and c.state_known and c.latest_version is not None:
            cached_map[v] = c
        else:
            missing.append(v)

    if offline or http is None:
        out: dict[str, Facts] = dict(cached_map)
        for v in missing:
            c = cache.load(cache_root, eco, name, v, now) if cache_root is not None else None
            out[v] = c if c is not None else Facts(error="not in cache (offline)")
        return out, {}

    if not missing:
        return cached_map, {}

    bad = registry.name_error(eco, name)
    if bad is not None:
        return {**cached_map, **{v: Facts(error=bad) for v in missing}}, {}

    latest_pub_map: dict[str, str | None] = {}
    if eco == NPM:
        fetched_all = registry.npm_facts(name, missing, http)
        fetched = {v: fetched_all.get(v, Facts(present=False)) for v in missing}
        for v, f in fetched.items():
            if f.latest_version and f.latest_version in fetched_all:
                latest_pub_map[v] = fetched_all[f.latest_version].published or f.latest_release
            else:
                latest_pub_map[v] = f.latest_release
    elif eco == PYPI:
        fetched = _pypi_project_facts(name, missing, http)
        for v, f in fetched.items():
            latest_pub_map[v] = f.latest_release
    elif eco == RUBYGEMS:
        fetched = registry.rubygems_facts(name, missing, http)
        for v, f in fetched.items():
            latest_pub_map[v] = f.latest_release
    elif eco == GO:
        fetched = _go_outdated_facts(name, missing, http)
        for v, f in fetched.items():
            latest_pub_map[v] = f.latest_release
    else:
        fetched = {v: Facts(error=f"no registry checker for {eco}") for v in missing}

    if cache_root is not None:
        for v, f in fetched.items():
            cache.store(cache_root, eco, name, v, f, now)
    return {**cached_map, **fetched}, latest_pub_map


def analyze(
    target: Path,
    *,
    http: Http | None = None,
    cache_root: Path | None = None,
    intel_store: Store | None = None,
    now: datetime | None = None,
    direct_only: bool = False,
    offline: bool = False,
    max_lookups: int = DEFAULT_MAX_LOOKUPS,
    stale_days: int = DEFAULT_STALE_DAYS,
) -> dict[str, Any]:
    """Inspect a project's dependencies for version drift, libyear, deprecation, and EOL."""
    now = now or datetime.now(UTC)
    deps, repo_root = load_dependencies(target)

    notes: list[str] = []
    # Keep best representative per (ecosystem, name, version)
    best: dict[tuple[str, str, str], Dependency] = {}
    docker_images: list[tuple[str, str]] = []
    for dep in deps:
        if dep.ecosystem == DOCKER:
            docker_images.append((dep.name, dep.version))
            continue
        if dep.ecosystem == GH_ACTIONS or dep.local or dep.private_index or dep.source:
            continue
        if direct_only and dep.direct is not True:
            continue
        key = (dep.ecosystem, dep.name, dep.version)
        prev = best.get(key)
        if prev is None or (
            dep.scope != "production",
            dep.direct is not True,
            dep.path,
        ) < (
            prev.scope != "production",
            prev.direct is not True,
            prev.path,
        ):
            best[key] = dep

    # Group by (ecosystem, name), prioritizing direct production deps
    by_pkg: dict[tuple[str, str], list[Dependency]] = {}
    for dep in best.values():
        by_pkg.setdefault((dep.ecosystem, dep.name), []).append(dep)

    ordered_pkgs = sorted(
        by_pkg.items(),
        key=lambda kv: (
            kv[0][0] not in registry.SUPPORTED,
            all(d.direct is not True for d in kv[1]),
            all(d.scope != "production" for d in kv[1]),
            kv[0][0],
            kv[0][1].lower(),
        ),
    )

    supported_pkgs = [item for item in ordered_pkgs if item[0][0] in registry.SUPPORTED]
    unsupported_ecos: dict[str, int] = {}
    for (eco, _name), group in ordered_pkgs:
        if eco not in registry.SUPPORTED:
            unsupported_ecos[eco] = unsupported_ecos.get(eco, 0) + len(group)
    for eco, count in sorted(unsupported_ecos.items()):
        notes.append(f"{eco}: {count} package(s) skipped (no registry checker yet)")

    to_query = supported_pkgs[:max_lookups]
    skipped = len(supported_pkgs) - len(to_query)
    if skipped > 0:
        notes.append(f"{skipped} package(s) over max_lookups ({max_lookups}) were not queried")

    guard = Guard(BUDGET_S)

    def _run_one(
        item: tuple[tuple[str, str], list[Dependency]],
    ) -> tuple[tuple[str, str], list[Dependency], dict[str, Facts], dict[str, str | None]]:
        (eco, name), group = item
        token = GUARD.set(guard)
        try:
            vers = [d.version for d in group]
            facts_map, latest_pub_map = _fetch_package(
                eco, name, vers, http, cache_root, now, offline
            )
            return (eco, name), group, facts_map, latest_pub_map
        finally:
            GUARD.reset(token)

    rows: list[PackageRow] = []
    if to_query:
        workers = 1 if offline else min(DEFAULT_WORKERS, len(to_query))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(_run_one, to_query))
        for (eco, name), group, facts_map, latest_pub_map in results:
            for dep in group:
                facts = facts_map.get(dep.version)
                if facts is None or facts.error is not None:
                    rows.append(
                        PackageRow(
                            ecosystem=eco,
                            name=name,
                            installed=dep.version,
                            latest=None,
                            drift="unknown",
                            libyear=None,
                            installed_published=None,
                            latest_published=None,
                            deprecated=None,
                            yanked=False,
                            stale=False,
                            direct=dep.direct,
                            scope=dep.scope,
                            path=dep.path,
                            note=facts.error if facts else "lookup failed",
                        )
                    )
                    continue
                latest_ver = facts.latest_version
                drift = classify_drift(dep.version, latest_ver)
                latest_pub = latest_pub_map.get(dep.version) or facts.latest_release
                ly = compute_libyear(facts.published, latest_pub) if drift != "current" else 0.0
                stale = bool(
                    stale_days > 0
                    and facts.latest_release
                    and rules.stale_signal(facts.latest_release, now, stale_days)
                )
                rows.append(
                    PackageRow(
                        ecosystem=eco,
                        name=name,
                        installed=dep.version,
                        latest=latest_ver,
                        drift=drift,
                        libyear=ly,
                        installed_published=facts.published,
                        latest_published=latest_pub,
                        deprecated=facts.deprecated,
                        yanked=bool(facts.yanked),
                        stale=stale,
                        direct=dep.direct,
                        scope=dep.scope,
                        path=dep.path,
                        note=None if facts.present else "version not served by registry",
                    )
                )

    rows.sort(
        key=lambda r: (
            _DRIFT_ORDER.get(r.drift, 9),
            -(r.libyear or 0.0),
            r.direct is not True,
            r.ecosystem,
            r.name.lower(),
        )
    )

    # Offline EOL check on runtimes + framework deps + Docker images
    eol_hits: list[dict[str, Any]] = []
    if intel_store is not None:
        detected: set[tuple[str, str]] = set()
        if repo_root is not None:
            detected |= products.from_repo(repo_root)
        detected |= products.from_dependencies((d.ecosystem, d.name, d.version) for d in deps)
        for img_name, img_ver in docker_images:
            found_img = products.from_image(img_name, img_ver)
            if found_img:
                detected.add(found_img)
        eol_hits = eol.check_products(detected, intel_store, now.date())

    counts = {k: 0 for k in ("major", "minor", "patch", "current", "unknown")}
    for r in rows:
        counts[r.drift] = counts.get(r.drift, 0) + 1
    total_libyear = round(sum(r.libyear for r in rows if r.libyear is not None), 2)

    return {
        "v": VERSION,
        "target": str(target),
        "summary": {
            "total": len(rows),
            "checked": len(rows) - counts["unknown"],
            "outdated": counts["major"] + counts["minor"] + counts["patch"],
            "major": counts["major"],
            "minor": counts["minor"],
            "patch": counts["patch"],
            "current": counts["current"],
            "unknown": counts["unknown"],
            "deprecated": sum(1 for r in rows if r.deprecated),
            "yanked": sum(1 for r in rows if r.yanked),
            "stale": sum(1 for r in rows if r.stale),
            "total_libyear": total_libyear,
            "eol": len(eol_hits),
        },
        "packages": [r.to_dict() for r in rows],
        "eol": eol_hits,
        "notes": notes,
    }


def render_text(report: dict[str, Any], *, all_packages: bool = False) -> str:
    """Human-readable terminal table for `assay outdated`."""
    s = report["summary"]
    lines = [
        f"Outdated dependencies ({report['target']})",
        (
            f"  checked: {s['checked']}/{s['total']} | outdated: {s['outdated']} "
            f"(major: {s['major']}, minor: {s['minor']}, patch: {s['patch']}) | "
            f"libyear: {s['total_libyear']:.2f}"
        ),
    ]
    extras = []
    if s["deprecated"]:
        extras.append(f"deprecated: {s['deprecated']}")
    if s["yanked"]:
        extras.append(f"yanked: {s['yanked']}")
    if s["stale"]:
        extras.append(f"stale: {s['stale']}")
    if s["eol"]:
        extras.append(f"eol runtimes/frameworks: {s['eol']}")
    if extras:
        lines.append("  signals: " + ", ".join(extras))

    shown = [
        p
        for p in report["packages"]
        if all_packages
        or p["drift"] in ("major", "minor", "patch")
        or p["deprecated"]
        or p["yanked"]
        or p["stale"]
    ]
    if shown:
        lines.append("")
        lines.append(
            f"  {'ECOSYSTEM':<10} {'PACKAGE':<28} {'INSTALLED':<14} {'LATEST':<14} "
            f"{'DRIFT':<8} {'LIBYR':<6} FLAGS"
        )
        for p in shown:
            flags = []
            if p["direct"] is True:
                flags.append("direct")
            if p["deprecated"]:
                flags.append("deprecated")
            if p["yanked"]:
                flags.append("yanked")
            if p["stale"]:
                flags.append("stale")
            ly = f"{p['libyear']:.2f}" if p["libyear"] is not None else "-"
            lines.append(
                f"  {p['ecosystem']:<10} {p['name'][:28]:<28} {p['installed'][:14]:<14} "
                f"{(p['latest'] or '-')[:14]:<14} {p['drift']:<8} {ly:<6} {', '.join(flags)}"
            )
    else:
        lines.append("  All checked dependencies are up to date.")

    if report["eol"]:
        lines.append("")
        lines.append("  End-of-life runtimes & frameworks (cached endoflife.date):")
        for item in report["eol"]:
            tag = "EOL" if item["status"] == "eol" else "EOL soon"
            lines.append(
                f"    - {item['product']} {item['version']} (cycle {item['cycle']}): "
                f"{tag} ({item['eol_date']})"
            )

    for note in report["notes"]:
        lines.append(f"  note: {note}")
    return "\n".join(lines) + "\n"
