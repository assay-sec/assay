"""Supply chain: inventory every lockfile, then match exact versions against malware advisories
(OSV `MAL-` records, and GitHub malware advisories when a token is in the environment).

No tool binary runs: the inventory reads files and the advisories come over HTTPS through the
injected `Http`. Nothing of the target is executed."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime

from assay import runlog
from assay.model import Finding, Source, finding_id
from assay.supply_chain import github, inventory, osv, process
from assay.supply_chain.code import cache, stage
from assay.supply_chain.code.jvm import NO_SOURCES
from assay.supply_chain.http import urllib_http
from assay.supply_chain.model import (
    COCOAPODS,
    DEVELOPMENT,
    GH_ACTIONS,
    NOT_PUBLIC_NOTE,
    Dependency,
)
from assay.supply_chain.osv import AdvisoryError, Match
from assay.supply_chain.policy import stage as policy_stage
from assay.tools.base import ToolContext, ToolRun

NAME = "supply-chain"
TOKEN_ENV = "GITHUB_TOKEN"  # noqa: S105 (the variable name, not a secret)
INVENTORY_PATH = "supply-chain/inventory.json"
REMOVED_RULE = "assay-removed-from-registry"


def _best(deps: list[Dependency]) -> Dependency:
    """The occurrence that explains the finding best: production, direct, shortest chain."""
    return sorted(
        deps,
        key=lambda d: (d.scope == DEVELOPMENT, d.direct is not True, len(d.chain), d.path),
    )[0]


def finding_for(match: Match, occurrences: list[Dependency]) -> Finding:
    dep = _best(occurrences)
    paths = sorted({d.path for d in occurrences})
    location: dict[str, object] = {
        "ecosystem": dep.ecosystem,
        "package": dep.name,
        "version": dep.version,
        "scope": dep.scope,
        "direct": dep.direct,
        "chain": list(dep.chain),
        "path": dep.path,
    }
    if len(paths) > 1:
        location["also_in"] = [p for p in paths if p != dep.path]
    if dep.ecosystem == GH_ACTIONS:
        title = f"action {dep.uses} is in a published advisory ({match.advisory})"
    else:
        title = f"{dep.name} {dep.version} is a known-malicious version ({match.advisory})"
    note = ""
    if match.floating:  # AD-161: a floating tag is advisory-level, never an exact-version match
        title = (
            f"action {dep.uses} is a floating tag and may resolve to a release in a published "
            f"advisory ({match.advisory})"
        )
        note = (
            f"{dep.version} is a floating tag, so the version it resolves to is unknown and no "
            "exact version matched this advisory; pin the action to a commit SHA or a full "
            "version and check it against the advisory"
        )
    return Finding(
        id=finding_id("supply-chain", [dep.ecosystem, dep.name, dep.version, match.advisory]),
        kind="supply-chain",
        severity="medium" if match.floating else "critical",
        state="needs_validation" if match.floating else "confirmed",
        title=title,
        rule_id=match.advisory,
        sources=[Source(NAME, match.advisory)],
        location=location,
        evidence=(f"{match.summary}; {note}" if match.summary else note)
        if match.floating
        else (match.summary or None),
        references={"advisory": match.advisory, "advisory_published": match.published},
    )


def _drop_duplicates(matches: list[Match]) -> list[Match]:
    """A GitHub advisory that OSV already returned (same package, id or alias) counts once."""
    seen: dict[tuple[str, str, str], set[str]] = {}
    for m in matches:
        if m.source == "osv":
            seen.setdefault((m.ecosystem, m.name, m.version), set()).update(
                {m.advisory, *m.aliases}
            )
    out = []
    for m in matches:
        ids = seen.get((m.ecosystem, m.name, m.version), set())
        if m.source == "github" and (m.advisory in ids or ids & set(m.aliases)):
            continue
        out.append(m)
    return out


def run(ctx: ToolContext) -> ToolRun:
    result = ToolRun(NAME, ["supply-chain"])
    inv = inventory.build(ctx.target, ctx.scope)
    result.artifacts[INVENTORY_PATH] = inv.dumps()
    result.inventory = inv
    result.raw_out = ""
    for entry in inv.lockfiles:
        if entry.status == "read":
            result.notes.append(f"lockfile read: {entry.path} ({entry.packages} packages)")
        else:
            result.notes.append(f"lockfile not readable: {entry.path} ({entry.reason})")
    for entry in inv.sources:
        if entry.status == "read":
            result.notes.append(f"ci/build file read: {entry.path} ({entry.packages} references)")
        else:
            result.notes.append(f"ci/build file not readable: {entry.path} ({entry.reason})")
    result.notes.extend(inv.notes)
    queryable = [d for d in inv.dependencies if d.queryable]
    for dep in inv.dependencies:
        if not dep.public:
            result.notes.append(
                f"{NOT_PUBLIC_NOTE}: {dep.ecosystem} {dep.name} {dep.version} ({dep.source})"
            )
    if any(d.ecosystem == COCOAPODS for d in inv.dependencies):
        result.notes.append("CocoaPods packages inventoried only: OSV has no CocoaPods ecosystem")
    result.findings.extend(process.unpinned_findings(inv.dependencies))
    runlog.emit(
        NAME,
        f"inventory: {len(inv.lockfiles)} lockfiles, {len(inv.dependencies)} dependencies "
        f"({len(queryable)} queryable)",
    )
    http = ctx.http or urllib_http
    token = ctx.env.get(TOKEN_ENV, "")
    matches: list[Match] = []
    others: list[osv.OtherVersions] = []
    try:
        if queryable:
            advisories = osv.scan(queryable, http)
            matches += advisories.matches
            others = advisories.others
            if token:
                ctx.redactor.add(token)
                matches += github.find_matches(queryable, http, token)
    except AdvisoryError as exc:
        return result.fail(str(exc))
    runlog.emit(NAME, f"advisories: {len(matches)} matches")
    if not token:
        result.notes.append(github.SKIP_NOTE)
    by_key: dict[tuple[str, str, str], list[Dependency]] = {}
    for dep in queryable:
        by_key.setdefault(dep.key(), []).append(dep)
    now = datetime.now(UTC)
    for m in _drop_duplicates(matches):
        found = finding_for(m, by_key[(m.ecosystem, m.name, m.version)])
        found.recent = process.is_recent(m.published, now)
        result.findings.append(found)
    result.findings.extend(process.other_version_findings(others, queryable))
    advised = {(m.ecosystem, m.name, m.version) for m in matches}
    # the dependency policy (registry metadata) and the code analysis (package downloads) read
    # different documents; they overlap and the policy results are placed where they always were
    policy_at = (len(result.findings), len(result.notes))
    policy_pool = ThreadPoolExecutor(max_workers=1) if ctx.dependency_policy is not None else None
    policy = (
        policy_pool.submit(_dependency_policy, ctx, inv, http, advised) if policy_pool else None
    )
    result.raw_out = json.dumps(
        {
            "queried": len({d.key() for d in queryable}),
            "matches": [m.advisory for m in matches],
        }
    )
    try:
        if ctx.code_analysis:
            runlog.emit(NAME, "code analysis started", event="start")
            with runlog.log_source(NAME):
                _code_analysis(ctx, inv, result, http, advised)
            runlog.emit(NAME, f"code analysis finished: {result.status}")
    finally:
        if policy is not None and policy_pool is not None:
            found, notes = policy.result()  # total: every step of `_dependency_policy` is guarded
            policy_pool.shutdown()
            result.findings[policy_at[0] : policy_at[0]] = found
            result.notes[policy_at[1] : policy_at[1]] = notes
    return result


def _dependency_policy(ctx, inv, http, advised) -> tuple[list[Finding], list[str]]:
    """Cooldown, deprecated, yanked and stale warnings (dependency-policy): advisory, `low`.
    Whatever goes wrong here is a note, never a failed scan and never a silent pass. Returns the
    findings and notes for the caller to place; it runs beside the code analysis."""
    try:
        runlog.emit(NAME, "dependency policy started", event="start")
        root = ctx.cache_dir or cache.default_root()
        now = ctx.clock() if ctx.clock is not None else datetime.now(UTC)
        outcome = policy_stage.run(
            inv.dependencies, ctx.dependency_policy, http, root, now, advised, target=ctx.target
        )
        runlog.emit(NAME, f"dependency policy finished: {len(outcome.findings)} findings")
        return list(outcome.findings), list(outcome.notes)
    except Exception as exc:  # advisory: never a reason to fail the stage
        note = f"dependency policy not checked: internal error ({type(exc).__name__})"
        return [], [note]


def removed_finding(dep: Dependency, occurrences: list[Dependency], reason: str) -> Finding:
    """A version the registry no longer serves and no advisory covers: unpublishing is a common
    sign of a takedown, so it is worth a look, not a verdict."""
    best = _best(occurrences)
    return Finding(
        id=finding_id("supply-chain", [dep.ecosystem, dep.name, dep.version, REMOVED_RULE]),
        kind="supply-chain",
        severity="low",
        state="needs_validation",
        title=f"{dep.name} {dep.version}: package version no longer available from the registry",
        rule_id=REMOVED_RULE,
        sources=[Source(NAME, REMOVED_RULE)],
        location={
            "ecosystem": dep.ecosystem,
            "package": dep.name,
            "version": dep.version,
            "scope": best.scope,
            "direct": best.direct,
            "chain": list(best.chain),
            "path": best.path,
        },
        evidence=f"{reason}; no advisory covers it, but registries remove malicious and "
        "compromised versions, so check why it is gone",
        references={"signal": REMOVED_RULE},
    )


def _code_analysis(
    ctx: ToolContext,
    inv: inventory.Inventory,
    result: ToolRun,
    http,
    advised: set[tuple[str, str, str]],
) -> None:
    """S3: download, verify and analyse the code of every package (see `supply_chain.code`)."""
    root = ctx.cache_dir or cache.default_root()
    deps = inv.dependencies
    results = stage.analyze(
        deps, http, ctx.runner, root, ctx.workdir, rule_workers=ctx.rule_workers
    )
    outcome = stage.to_outcome(results, deps)
    no_source = {r.dep.key() for r in results if r.status == "skipped" and r.reason == NO_SOURCES}
    if no_source:  # criterion 15a: the inventory says which packages came only compiled
        for d in deps:
            if d.key() in no_source:
                d.compiled = "source not available"
        result.artifacts[INVENTORY_PATH] = inv.dumps()
    removed = {r.dep.key(): r.reason or "" for r in results if r.status == "removed"}
    for d in deps:
        if d.key() in removed:
            d.removed = removed[d.key()]
    if removed:
        result.artifacts[INVENTORY_PATH] = inv.dumps()
        for r in results:  # the advisories already say what this version is
            if r.status == "removed" and r.dep.key() not in advised:
                occ = [d for d in deps if d.key() == r.dep.key()]
                result.findings.append(removed_finding(r.dep, occ, r.reason or ""))
    result.findings += outcome.findings
    result.artifacts.update(outcome.artifacts)
    result.notes += outcome.notes
    if outcome.mostly_failed():
        # advisory findings stay: only the status says the code analysis could not be trusted
        result.status = "failed"
        result.keep_findings = True
        result.reason = (
            f"analysis failed for {outcome.failed} of {outcome.total} packages ({outcome.cause()})"
        )
