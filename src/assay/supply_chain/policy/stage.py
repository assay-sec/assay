"""The scan side of the dependency policy: pick the distinct locked versions, read the cache, ask
each registry once per package (a pool of 8, at most `max_lookups` keys), apply `rules`, and
return findings plus ledger notes. Never raises into the scan and never reports an unanswered
lookup as clean: a package that was not checked is named in a note."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from assay.model import Finding, Source, finding_id
from assay.supply_chain.http import Http
from assay.supply_chain.model import DEVELOPMENT, GO, NPM, RUBYGEMS, Dependency
from assay.supply_chain.policy import cache, origin, registry, rules
from assay.supply_chain.policy.guard import GUARD, Guard
from assay.supply_chain.policy.registry import Facts, clean_text
from assay.supply_chain.policy.settings import DISABLED_NOTE, PolicySettings

TOOL = "supply-chain"
POOL = 8
MAX_FAILURE_NOTES = 10  # per-package "not checked" notes before the rest is one line
STALE_ECOSYSTEMS = frozenset({NPM, RUBYGEMS})
Key = tuple[str, str, str]
Fetch = Callable[[str, str, list[str], Http], dict[str, Facts]]


@dataclass
class Outcome:
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _best(deps: list[Dependency]) -> Dependency:
    """Production, direct, shortest chain (the occurrence that explains the finding best)."""
    return sorted(
        deps, key=lambda d: (d.scope == DEVELOPMENT, d.direct is not True, len(d.chain), d.path)
    )[0]


def _finding(signal: rules.Signal, eco: str, name: str, version: str, occ: list[Dependency]):
    dep = _best(occ)
    paths = sorted({d.path for d in occ})
    location: dict[str, object] = {
        "ecosystem": eco,
        "package": name,
        "version": version,
        "scope": dep.scope,
        "direct": dep.direct,
        "chain": list(dep.chain),
        "path": dep.path,
    }
    if len(paths) > 1:
        location["also_in"] = [p for p in paths if p != dep.path]
    suffix = " (development dependency)" if dep.scope == DEVELOPMENT else ""
    return Finding(
        id=finding_id("supply-chain", [eco, name, version, signal.rule_id]),
        kind="supply-chain",
        severity="low",
        state="needs_validation",
        title=f"{clean_text(name)} {clean_text(version)} {signal.title}{suffix}",
        rule_id=signal.rule_id,
        sources=[Source(TOOL, signal.rule_id)],
        location=location,
        evidence=signal.evidence,
        references={"signal": signal.rule_id},
    )


def _not_checked(key: Key, reason: str) -> str:
    eco, name, version = (clean_text(k) for k in key)
    return f"dependency policy not checked: {eco} {name} {version} ({clean_text(reason)})"


def _ordered(groups: dict[Key, list[Dependency]]) -> list[Key]:
    """The order a lookup cap cuts in, deterministic: production before development, direct
    before transitive, then ecosystem, name and version alphabetically."""

    def rank(key: Key) -> tuple:
        occ = groups[key]
        return (
            all(d.scope == DEVELOPMENT for d in occ),
            not any(d.direct is True for d in occ),
            *key,
        )

    return sorted(groups, key=rank)


def run(
    deps: list[Dependency],
    settings: PolicySettings,
    http: Http,
    root: Path,
    now: datetime,
    advised: set[Key],
    fetch: Fetch | None = None,
    target: Path | None = None,
    guard: Guard | None = None,
) -> Outcome:
    out = Outcome()
    out.notes.extend(
        f"dependency policy: ignored {label} in the repository config" for label in settings.ignored
    )
    if not settings.enabled:
        out.notes.append(DISABLED_NOTE)
        return out
    fetch = fetch or registry.fetch
    guard = guard or Guard(settings.total_seconds)
    npm = origin.NpmConfig(target)
    patterns = origin.go_patterns(settings.private_modules)
    groups: dict[Key, list[Dependency]] = defaultdict(list)
    skipped: dict[str, set[Key]] = defaultdict(set)
    private: set[Key] = set()
    for dep in deps:
        if dep.local:
            continue
        if dep.ecosystem not in registry.SUPPORTED:
            if dep.public:
                skipped[dep.ecosystem].add(dep.key())
        elif origin.queryable(dep, npm, patterns):
            groups[dep.key()].append(dep)
        else:
            private.add(dep.key())
    private -= set(groups)  # a version that is public in another lockfile is asked about once
    if private:
        out.notes.append(
            f"dependency policy not checked: {len(private)} packages ({origin.PRIVATE_NOTE}; "
            "their names are not sent to a public registry)"
        )
    for eco in sorted(skipped):
        out.notes.append(
            f"dependency policy not checked: {clean_text(eco)} "
            f"(no documented registry API verified), {len(skipped[eco])} packages"
        )
    facts = _collect(groups, settings, http, root, now, fetch, out, guard)
    _ecosystem_notes(groups, settings, out)
    for key in sorted(facts):
        eco, name, version = key
        found, unreadable = rules.signals_for(facts[key], now, settings)
        if unreadable:
            out.notes.append(_not_checked(key, unreadable))
        for signal in found:
            if signal.rule_id == rules.RECENT and key in advised:
                continue  # the advisory finding already says what this version is (criterion 5)
            out.findings.append(_finding(signal, eco, name, version, groups[key]))
    _stale(groups, facts, settings, now, out)
    out.findings.sort(key=lambda f: (f.rule_id, f.id))
    return out


def _ecosystem_notes(
    groups: dict[Key, list[Dependency]], settings: PolicySettings, out: Outcome
) -> None:
    """What this run cannot say about an ecosystem it does look at, once per run (criteria 17
    and 18): the ledger never lets a missing check read as a passed one."""
    present = {k[0] for k in groups}
    if settings.stale_days > 0:
        for eco in sorted(present - STALE_ECOSYSTEMS):
            out.notes.append(f"dependency policy: stale check not available for {eco}")
    if GO in present:
        out.notes.append(
            "dependency policy: withdrawn state not checked for Go "
            "(retraction and deprecation live in go.mod)"
        )


def _collect(
    groups: dict[Key, list[Dependency]],
    settings: PolicySettings,
    http: Http,
    root: Path,
    now: datetime,
    fetch: Fetch,
    out: Outcome,
    guard: Guard,
) -> dict[Key, Facts]:
    """The facts of every key: the cache where it is fresh, the registry otherwise (one request
    per package where the registry allows it), the cached publish time when the state could not
    be refreshed. A key with nothing usable has no entry (and a note)."""
    cached: dict[Key, Facts] = {}
    need: list[Key] = []
    for key in _ordered(groups):
        hit = cache.load(root, *key, now)
        if hit is not None:
            cached[key] = hit
        if hit is None or not hit.state_known:
            need.append(key)
    over = need[settings.max_lookups :]
    need = need[: settings.max_lookups]
    if over:
        first = clean_text(" ".join(over[0]))
        out.notes.append(
            f"dependency policy not checked: {len(over)} packages over the limit of "
            f"{settings.max_lookups} (the first one skipped: {first})"
        )
    facts: dict[Key, Facts] = {k: v for k, v in cached.items() if k not in need}
    for key in over:
        if key in cached:  # the publish time is still good for the cooldown
            facts[key] = cached[key]
    by_package: dict[tuple[str, str], list[str]] = defaultdict(list)
    for eco, name, version in need:
        by_package[(eco, name)].append(version)
    packages = sorted(by_package)
    with ThreadPoolExecutor(max_workers=POOL) as pool:
        answers = list(
            pool.map(lambda p: _safe_fetch(fetch, p[0], p[1], by_package[p], http, guard), packages)
        )
    failures: list[tuple[Key, Facts]] = []
    absent = 0
    for (eco, name), answer in zip(packages, answers, strict=True):
        wanted = set(by_package[(eco, name)])
        for version in by_package[(eco, name)]:
            key = (eco, name, version)
            got = answer.get(version) or Facts(error="the registry gave no answer")
            if got.error is not None:
                failures.append((key, got))
                if key in cached:
                    facts[key] = Facts(published=cached[key].published, state_known=False)
                continue
            if got.present:
                cache.store(root, eco, name, version, got, now)
                facts[key] = got
            else:
                absent += 1  # HTTP 404/410: the removed path owns it, no finding
        extras = [v for v in answer if v not in wanted][:MAX_EXTRA_CACHED]
        for version in extras:  # the one document told us every version's publish time
            if answer[version].error is None and answer[version].present:
                cache.store(root, eco, name, version, answer[version], now)
    _failure_notes(failures, absent, out)
    return facts


MAX_EXTRA_CACHED = 2000


def _failure_notes(failures: list[tuple[Key, Facts]], absent: int, out: Outcome) -> None:
    """The ledger of what was not checked: a line per package for the first few, then one line
    per reason with the count (the budget, a stopped host), never silence."""
    plain = [(k, f) for k, f in failures if f.kind not in ("budget", "host")]
    for key, got in plain[:MAX_FAILURE_NOTES]:
        out.notes.append(_not_checked(key, got.error or ""))
    if len(plain) > MAX_FAILURE_NOTES:
        out.notes.append(
            f"dependency policy not checked: {len(plain) - MAX_FAILURE_NOTES} more packages "
            "(registry did not answer; the first ones are listed above)"
        )
    budget = sum(1 for _, f in failures if f.kind == "budget")
    if budget:
        out.notes.append(
            f"dependency policy not checked: {budget} packages (the time budget of this run "
            "was used up)"
        )
    hosts = Counter(f.error for _, f in failures if f.kind == "host")
    for why, count in sorted(hosts.items(), key=lambda x: str(x[0])):
        out.notes.append(f"dependency policy not checked: {count} packages ({clean_text(why)})")
    if absent:
        out.notes.append(
            f"dependency policy: {absent} package versions are not served by the registry "
            "(HTTP 404/410 or absent from its document): not a clean result, see the removed rule"
        )


def _safe_fetch(fetch: Fetch, eco: str, name: str, versions: list[str], http: Http, guard: Guard):
    token = GUARD.set(guard)
    try:
        return fetch(eco, name, versions, http)
    except Exception as exc:  # a lookup bug is a "not checked", never a crash or a "clean"
        reason = f"internal error: {type(exc).__name__}"
        return {v: Facts(error=reason) for v in versions}
    finally:
        GUARD.reset(token)


def _stale(
    groups: dict[Key, list[Dependency]],
    facts: dict[Key, Facts],
    settings: PolicySettings,
    now: datetime,
    out: Outcome,
) -> None:
    """Criterion 16: once per package, on the best locked occurrence of the package."""
    if settings.stale_days <= 0:
        return
    packages: dict[tuple[str, str], list[Key]] = defaultdict(list)
    for key in facts:
        if key[0] in STALE_ECOSYSTEMS and facts[key].state_known:
            packages[(key[0], key[1])].append(key)
    for (eco, name), keys in sorted(packages.items()):
        stamps = [facts[k].latest_release for k in keys if facts[k].latest_release]
        parsed = [(t, s) for s in stamps if (t := registry.parse_ts(s)) is not None]
        latest = max(parsed)[1] if parsed else None
        signal = rules.stale_signal(latest, now, settings.stale_days)
        if signal is None:
            continue
        every = [d for k in groups if k[:2] == (eco, name) for d in groups[k]]
        if all(d.scope == DEVELOPMENT for d in every):
            continue  # AD-232: stale is a production-scope rule (a finished dev tool is not news)
        anchor = _best(every)
        out.findings.append(_finding(signal, eco, name, anchor.version, groups[anchor.key()]))
