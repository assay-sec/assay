"""Findings for the process side of the supply chain (S2): an action referenced by a tag or a
branch instead of a commit SHA, and a base image not fixed by digest. Pure functions."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from assay.model import Finding, Source, finding_id
from assay.supply_chain.model import DEVELOPMENT, DOCKER, GH_ACTIONS, Dependency
from assay.supply_chain.osv import OtherVersions

UNPINNED_ACTION = "unpinned-action"
UNPINNED_IMAGE = "unpinned-image"


def _unpinned(dep: Dependency) -> str | None:
    if dep.local or dep.pinned is not False:
        return None
    if dep.ecosystem == GH_ACTIONS:
        return UNPINNED_ACTION
    if dep.ecosystem == DOCKER:
        return UNPINNED_IMAGE
    return None


def unpinned_findings(deps: list[Dependency]) -> list[Finding]:
    """One finding per (signal, name, ref): the same reference in several files counts once and
    lists the other files in `also_in`. Identity per door 2: ecosystem, name, ref, signal."""
    groups: dict[tuple[str, str, str, str], list[Dependency]] = {}
    for dep in deps:
        signal = _unpinned(dep)
        if signal:
            groups.setdefault((signal, dep.ecosystem, dep.name, dep.version), []).append(dep)
    out = []
    for (signal, eco, name, version), occ in sorted(groups.items()):
        occ.sort(key=lambda d: d.path)
        first = occ[0]
        what = "action" if signal == UNPINNED_ACTION else "image"
        fix = "a commit SHA" if signal == UNPINNED_ACTION else "a digest"
        location: dict[str, object] = {
            "ecosystem": eco,
            "package": name,
            "version": version,
            "scope": first.scope,
            "direct": True,
            "chain": [name],
            "path": first.path,
            "uses": first.uses,
        }
        others = sorted({d.path for d in occ if d.path != first.path})
        if others:
            location["also_in"] = others
        out.append(
            Finding(
                id=finding_id("supply-chain", [eco, name, version, signal]),
                kind="supply-chain",
                severity="low",
                state="needs_validation",
                title=f"{what} {first.uses} is not pinned to {fix}",
                rule_id=signal,
                sources=[Source("supply-chain", signal)],
                location=location,
                references={},
            )
        )
    return out


RECENT_DAYS = 90
MALICIOUS_VERSION_EXISTS = "malicious-version-exists"


def is_recent(published: str | None, now: datetime, days: int = RECENT_DAYS) -> bool:
    """Was the advisory published within the last `days` days (S4, criterion 19)?"""
    if not published:
        return False
    try:
        when = datetime.fromisoformat(published.replace("Z", "+00:00"))
    except ValueError:
        return False
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return timedelta(0) <= now - when <= timedelta(days=days)


def other_version_findings(others: list[OtherVersions], deps: list[Dependency]) -> list[Finding]:
    """One finding per package and advisory (criterion 20): the locked version is not in the
    MAL- record, other versions are. Identity per door 2: ecosystem, package, version, signal,
    plus the advisory; the version is the best occurrence's (production, direct)."""
    out = []
    for other in others:
        occ = [d for d in deps if d.ecosystem == other.ecosystem and d.osv_name == other.name]
        if not occ:
            continue
        best = sorted(
            occ, key=lambda d: (d.scope == DEVELOPMENT, d.direct is not True, len(d.chain), d.path)
        )[0]
        listed = ", ".join(other.versions[:10]) + (" ..." if len(other.versions) > 10 else "")
        key = [best.ecosystem, best.name, best.version, MALICIOUS_VERSION_EXISTS, other.advisory]
        location: dict[str, object] = {
            "ecosystem": best.ecosystem,
            "package": best.name,
            "version": best.version,
            "scope": best.scope,
            "direct": best.direct,
            "chain": list(best.chain),
            "path": best.path,
            "affected_versions": list(other.versions),
        }
        if best.hash:  # false-positive-reduction S1: the lockfile pins this version by a hash
            location["hash_locked"] = True
        out.append(
            Finding(
                id=finding_id("supply-chain", key),
                kind="supply-chain",
                severity="low",
                state="needs_validation",
                title=(
                    f"{best.name} has other malicious versions ({other.advisory}); "
                    f"{best.version} is not one of them"
                ),
                rule_id=MALICIOUS_VERSION_EXISTS,
                sources=[Source("supply-chain", MALICIOUS_VERSION_EXISTS)],
                location=location,
                evidence=f"do not update to: {listed}"[:500],
                references={"advisory": other.advisory, "advisory_published": other.published},
            )
        )
    return out
