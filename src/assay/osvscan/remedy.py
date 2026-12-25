"""The upgrade advice of a run (osv-native S2, AD-465): `sca` findings grouped per locked package,
the fix version, whether it is a major bump and a ranking. Pure; advice only: nothing here reads
or edits a manifest, runs a package manager or changes a finding, the gate or the exit code."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

from assay import suppress
from assay.model import SEVERITY_RANK
from assay.supply_chain.versions import compare

MAX_LINES = 10  # the terminal summary shows this many upgrades
Facts = Mapping[tuple[str, str, str], Mapping[str, Any]]  # (path, package, version) -> facts


def facts_from_dependencies(deps: Iterable[Any]) -> dict[tuple[str, str, str], dict[str, Any]]:
    """The ecosystem, `direct` and `chain` of each dependency, from `Dependency` objects."""
    return {
        (d.path, d.name, d.version): {
            "ecosystem": d.ecosystem,
            "direct": d.direct,
            "chain": d.chain,
        }
        for d in deps
    }


def facts_from_inventory(inventory: Any) -> dict[tuple[str, str, str], dict[str, Any]]:
    """The same from a run's `supply-chain/inventory.json` document (empty when unreadable)."""
    out: dict[tuple[str, str, str], dict[str, Any]] = {}
    entries = inventory.get("dependencies") if isinstance(inventory, dict) else None
    for d in entries if isinstance(entries, list) else []:
        if isinstance(d, dict) and all(
            isinstance(d.get(k), str) for k in ("path", "name", "version")
        ):
            out[(d["path"], d["name"], d["version"])] = {
                "ecosystem": d.get("ecosystem"),
                "direct": d.get("direct"),
                "chain": d.get("chain") or [],
            }
    return out


def _suffix(version: str) -> list[tuple[int, int, str]]:
    return [
        (1, int(t), "") if t.isdigit() else (0, 0, t)
        for t in re.findall(r"\d+|[A-Za-z]+", version.partition("+")[2])
    ]


def _above(a: str, b: str) -> bool:
    """`a` is later than `b`. `compare` ignores what follows `+`, where Debian counts its security
    updates (`2.36-9+deb12u4`): it decides between two versions that are equal otherwise."""
    order = compare(a, b)
    return order > 0 or (order == 0 and _suffix(a) > _suffix(b))


def advisory_fixes(installed: str, fixed: str | None) -> list[str]:
    """All fixed versions above `installed` in a comma-separated list, sorted ascending.
    Upper-bound constraints starting with `<` (e.g. `< 2.0.0`) are excluded."""
    found: list[str] = []
    for raw in (fixed or "").split(","):
        s = raw.strip()
        if not s or s.startswith("<"):
            continue
        part = s.lstrip(">=~! ").strip()  # Trivy's bundler ranges: `~> 2.9.3, >= 2.10.0`
        if part and _above(part, installed) and part not in found:
            found.append(part)
    # sort ascending using compare()
    out: list[str] = []
    for cand in found:
        idx = 0
        while idx < len(out) and not _above(out[idx], cand):
            idx += 1
        out.insert(idx, cand)
    return out


def advisory_fix(installed: str, fixed: str | None) -> str | None:
    """Criterion 14: the smallest fixed version above the installed one in a (comma) list."""
    options = advisory_fixes(installed, fixed)
    return options[0] if options else None


def version_for_all(advisories: Iterable[list[str]]) -> str | None:
    """The lowest version that has the fix of every advisory, as far as their lists tell; each one
    is its `advisory_fixes` (ascending, one entry per maintained branch). The highest first fix can
    sit on a branch where another advisory lists a later fix: 5.0.2 against `4.2.15, 5.0.7`, or
    8.0.1 against `7.5.10, 8.17.1`. The version then moves up to that fix."""
    held = [options for options in advisories if options]
    best: str | None = None
    for options in held:
        if best is None or _above(options[0], best):
            best = options[0]
    while best is not None:
        higher = next((v for options in held if (v := _later_fix(options, best))), None)
        if higher is None:
            break
        best = higher  # always a later version of a finite list, so this ends
    return best


def _later_fix(options: list[str], version: str) -> str | None:
    """The fix this advisory still needs at `version`: a later one of the same `major.minor`, or,
    when every fix it lists for that major is later, the lowest of them."""
    major, minor = [*_numbers(version), 0, 0][:2]
    places = [(v, [*_numbers(v), 0, 0][:2]) for v in options]
    branch = [v for v, at in places if at == [major, minor] and _above(v, version)]
    if branch:
        return branch[0]
    same_major = [v for v, at in places if at[0] == major]
    if same_major and all(_above(v, version) for v in same_major):
        return same_major[0]
    return None


def _numbers(version: str) -> list[int]:
    return [int(n) for n in re.findall(r"\d+", version)[:2]]


def is_major_bump(installed: str, fix: str | None) -> bool:
    """Criterion 15: the first numeric part grows; `0.x` to `0.y` with y > x also counts."""
    if not fix:
        return False
    a, b = [*_numbers(installed), 0, 0], [*_numbers(fix), 0, 0]
    return b[0] > a[0] or (a[0] == b[0] == 0 and b[1] > a[1])


def _advisory(finding: Mapping[str, Any]) -> str:
    refs = finding.get("references") or {}
    return str(refs.get("cve") or finding.get("rule_id") or finding.get("id"))


def build(
    findings: Iterable[Mapping[str, Any]], facts: Facts | None = None
) -> list[dict[str, Any]]:
    """Criteria 13-17: one item per (path, ecosystem, package, installed_version), ordered by the
    advisories it closes (desc), the highest severity, then the package name. `findings` are
    findings.json entries; the caller leaves out the ones a suppression silences."""
    facts = facts or {}
    groups: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for f in findings:
        loc = f.get("location") or {}
        package, installed, path = loc.get("package"), loc.get("installed_version"), loc.get("path")
        if f.get("kind") != "sca" or not all(
            isinstance(x, str) and x for x in (package, installed)
        ):
            continue
        known = facts.get((str(path), package, installed)) or {}
        eco = known.get("ecosystem") or "unknown"
        item = groups.setdefault(
            (str(path), eco, package, installed),
            {
                "fixes": {},
                "branches": {},
                "unfixed": [],
                "ids": [],
                "severity": "info",
                "known": known,
            },
        )
        advisory = _advisory(f)
        options = advisory_fixes(installed, loc.get("fixed_version"))
        if not options:
            if advisory not in item["fixes"] and advisory not in item["unfixed"]:
                item["unfixed"].append(advisory)
        else:
            if advisory in item["unfixed"]:
                item["unfixed"].remove(advisory)
            item["fixes"].setdefault(advisory, options[0])
            existing_branches = item["branches"].setdefault(advisory, [])
            for opt in options:
                if opt not in existing_branches:
                    existing_branches.append(opt)
        item["ids"].append(str(f["id"]))
        sev = f.get("severity") if f.get("severity") in SEVERITY_RANK else "info"
        if SEVERITY_RANK[sev] > SEVERITY_RANK[item["severity"]]:
            item["severity"] = sev
    items: list[dict[str, Any]] = []
    for (path, eco, package, installed), g in groups.items():
        fix_version = version_for_all(g["branches"].values())
        known = g["known"]
        chain = known.get("chain") or []
        direct = known.get("direct") if isinstance(known.get("direct"), bool) else None
        items.append(
            {
                "ecosystem": eco,
                "package": package,
                "path": path,
                "installed_version": installed,
                "fix_version": fix_version,
                "major_bump": is_major_bump(installed, fix_version),
                "fixes": sorted(g["fixes"]),
                "unfixed": sorted(g["unfixed"]),
                "finding_ids": sorted(set(g["ids"])),
                "max_severity": g["severity"],
                "direct": direct,
                "carried_by": str(chain[0]) if direct is False and chain else None,
            }
        )
    items.sort(
        key=lambda i: (
            -len(i["fixes"]),
            -SEVERITY_RANK[i["max_severity"]],
            i["package"],
            i["path"],
        )
    )
    return items


def line(item: Mapping[str, Any]) -> str:
    """Criterion 18: one line of the terminal, the report and `assay fixes`."""
    name, installed = item["package"], item["installed_version"]
    if item["fix_version"] is None:
        return f"  {name} {installed}: no fix for {len(item['unfixed'])}"
    extra = [f"fixes {len(item['fixes'])}"]
    if item["major_bump"]:
        extra.append("major")
    if item.get("carried_by"):
        extra.append(f"via {item['carried_by']}")
    return f"  {name} {installed} -> {item['fix_version']} ({', '.join(extra)})"


def header(items: list[Mapping[str, Any]]) -> str:
    upgrades = [i for i in items if i["fix_version"] is not None]
    closed = sum(len(i["fixes"]) for i in upgrades)
    total = sum(len(i["fixes"]) + len(i["unfixed"]) for i in items)
    return f"fix first ({len(upgrades)} upgrades close {closed} of {total} advisories):"


def summary_lines(items: list[Mapping[str, Any]], limit: int | None = MAX_LINES) -> list[str]:
    """The block of the scan summary (`limit` lines) or of `assay fixes` (`limit=None`); nothing
    when the run has no `sca` finding."""
    if not items:
        return []
    return [header(items), *[line(i) for i in items[:limit]]]


def build_live(
    findings: Iterable[Mapping[str, Any]], facts: Mapping[Any, Any]
) -> list[dict[str, Any]]:
    """`build` over the findings a suppression does not silence (AD-465)."""
    return build([f for f in findings if not suppress.is_suppressed(f)], facts)


def for_scan(findings: Iterable[Mapping[str, Any]], runs: Iterable[Any]) -> list[dict[str, Any]]:
    """The scan's upgrade list: `build_live` with the facts of the supply-chain inventory."""
    inventory = next((r.inventory for r in runs if r.inventory is not None), None)
    facts = facts_from_dependencies(inventory.dependencies) if inventory else {}
    return build_live(findings, facts)
