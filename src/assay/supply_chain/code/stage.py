"""The code-analysis stage: run the pipeline over the inventory and build the findings.

`analyze(deps, ...)` is the engine (per package: cache, fetch, verify, extract, analyzers) and
`to_outcome` turns its results into findings, evidence files and ledger notes."""

from __future__ import annotations

import tempfile
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from assay.docker_log import carry_source
from assay.model import Finding, Source, finding_id
from assay.runner import Runner
from assay.supply_chain.code import (  # noqa: F401 (each module registers its fetchers and rules)
    apple,
    cache,
    dotnet,
    fetchers,
    guarddog,
    jvm,
    php,
    pub,
    rules,
)
from assay.supply_chain.code.api import (
    ANALYZERS,
    FETCHERS,
    MISMATCH,
    UNVERIFIED,
    Analyzer,
    FetchError,
    Job,
    Removed,
    Signal,
    Skip,
    TooLarge,
    Verification,
)
from assay.supply_chain.code.extract import ExtractError, extract, list_files
from assay.supply_chain.code.pool import RulePool
from assay.supply_chain.http import MAX_BODY, Http
from assay.supply_chain.model import DEVELOPMENT, Dependency

NAME = "supply-chain"
WORKERS = 8
EXCERPT_MAX = 2000
TEST_DIRS = frozenset({"test", "tests", "__tests__", "spec"})
TEST_NOTE = "in a test path of the package: lowered to low"
EVIDENCE_DIR = "supply-chain/evidence"
ANALYSIS_PATH = "supply-chain/analysis.json"


@dataclass
class PackageResult:
    dep: Dependency
    status: str  # analyzed | cached | failed | skipped | removed
    reason: str | None = None
    verification: Verification = field(default_factory=lambda: Verification(UNVERIFIED))
    signals: list[Signal] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)  # analyzers that did not run, with reason
    crashed: bool = False  # failed inside an analyzer, not on the download or the archive


def removed_reason(status: int) -> str:
    return f"removed from registry (HTTP {status})"


def _key(runner: Runner, analyzers: Sequence[Analyzer]) -> dict[str, str]:
    return {a.name: a.version(runner) for a in analyzers}


def _analyze_one(
    dep: Dependency,
    http: Http,
    runner: Runner,
    root: Path,
    work: Path,
    analyzers: Sequence[Analyzer],
    key: dict[str, str],
    pool: RulePool | None = None,
    unavailable: dict[str, str] | None = None,
) -> PackageResult:
    """`unavailable`: analyzers that said they cannot run on this machine, shared by the packages
    of one stage so each is asked once. Their result is not cached: another machine may run them."""
    unavailable = {} if unavailable is None else unavailable
    hit = cache.load(root, dep, key)
    if hit is not None:
        return PackageResult(dep, "cached", None, hit.verification, hit.signals, hit.skipped)
    if cache.load_oversize(root, dep, MAX_BODY):  # same version, same size: no new download
        return PackageResult(dep, "failed", f"download is {MAX_BODY} bytes or more")
    fetcher = FETCHERS[dep.ecosystem]
    try:
        download = fetcher.download(dep, http)
        verification = fetcher.verify(dep, download)
        with tempfile.TemporaryDirectory(dir=work, prefix="pkg-") as tmp:
            dest = Path(tmp) / "pkg"
            extract(download, dest)
            files = list_files(dest)
            job = Job(dep, dest, runner, download.wheel, files)
            signals: list[Signal] = []
            skipped: list[str] = []
            for a in analyzers:
                if not a.applies(dep.ecosystem) or key.get(a.name) == "missing":
                    if a.applies(dep.ecosystem):
                        skipped.append(f"{a.name} is not installed")
                    continue
                if a.name in unavailable:
                    skipped.append(f"{a.name}: {unavailable[a.name]}")
                    continue
                # the pure-Python file rules go to a worker process (AD-543): own interpreter lock
                if pool is not None and getattr(a, "pooled", False):
                    res = a.analyze_pooled(job, pool)
                else:
                    res = a.analyze(job)
                if res.skipped:
                    unavailable[a.name] = res.skipped
                    skipped.append(f"{a.name}: {res.skipped}")
                signals.extend(res.signals)
            signals = [
                Signal(s.rule, s.file, s.line, s.message, s.excerpt[:EXCERPT_MAX], s.source)
                for s in signals
            ]
            result = cache.Cached(verification, signals, skipped)
            if not any(a.name in unavailable for a in analyzers):
                cache.store(root, dep, key, result, dest)
    except Skip as exc:
        return PackageResult(dep, "skipped", str(exc))
    except Removed as exc:
        return PackageResult(dep, "removed", removed_reason(exc.status))
    except TooLarge as exc:
        cache.store_oversize(root, dep, MAX_BODY)
        return PackageResult(dep, "failed", str(exc))
    except (FetchError, ExtractError) as exc:
        return PackageResult(dep, "failed", str(exc))
    except Exception as exc:  # one bad package must not take the stage down
        return PackageResult(dep, "failed", f"{type(exc).__name__}: {exc}", crashed=True)
    return PackageResult(dep, "analyzed", None, verification, signals, skipped)


def analyze(
    deps: Sequence[Dependency],
    http: Http,
    runner: Runner,
    cache_root: Path,
    work: Path,
    workers: int = WORKERS,
    rule_workers: int = 0,
) -> list[PackageResult]:
    """One result per distinct (ecosystem, name, version, hash), in a stable order.
    `rule_workers` above 0 runs the pure-Python file rules in that many worker processes."""
    unique: dict[tuple[str, str, str, str | None], Dependency] = {}
    for d in deps:
        if d.ecosystem in FETCHERS and d.public:  # never fetch a private source as the public one
            unique.setdefault((*d.key(), d.hash), d)
    ordered = [unique[k] for k in sorted(unique, key=lambda k: tuple(str(x) for x in k))]
    work.mkdir(parents=True, exist_ok=True)
    analyzers = list(ANALYZERS)
    key = _key(runner, analyzers)

    unavailable: dict[str, str] = {}
    rule_pool = RulePool(rule_workers) if rule_workers > 0 else None

    def one(dep: Dependency) -> PackageResult:
        a = [x for x in analyzers if x.applies(dep.ecosystem)]
        return _analyze_one(dep, http, runner, cache_root, work, a, key, rule_pool, unavailable)

    try:
        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            return list(pool.map(carry_source(one), ordered))  # map keeps the input order
    finally:
        if rule_pool is not None:
            rule_pool.close()


@dataclass
class Outcome:
    findings: list[Finding] = field(default_factory=list)
    artifacts: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    failed: int = 0
    crashes: list[str] = field(default_factory=list)  # the reasons of the `crashed` ones
    total: int = 0  # packages that were attempted (skipped ones are not counted)

    def cause(self) -> str:
        """What the failed packages have in common, for the reason of a failed stage."""
        if len(self.crashes) * 2 > self.failed:
            return f"the analyzer failed: {self.crashes[0][:200]}"
        return "registry unreachable or archives refused"

    def mostly_failed(self) -> bool:
        return self.total > 0 and self.failed * 2 > self.total


def in_test_path(path: str) -> bool:
    """True when a directory of the path inside the package is a test directory."""
    return bool(set(path.replace("\\", "/").split("/")[:-1]) & TEST_DIRS)


def _best(deps: list[Dependency]) -> Dependency:
    return sorted(
        deps, key=lambda d: (d.scope == DEVELOPMENT, d.direct is not True, len(d.chain), d.path)
    )[0]


def _location(dep: Dependency, occurrences: list[Dependency]) -> dict[str, object]:
    best = _best(occurrences)
    return {
        "ecosystem": dep.ecosystem,
        "package": dep.name,
        "version": dep.version,
        "scope": best.scope,
        "direct": best.direct,
        "chain": list(best.chain),
        "path": best.path,
        "line": best.line,
    }


def to_outcome(results: list[PackageResult], all_deps: Sequence[Dependency]) -> Outcome:
    import json

    out = Outcome()
    by_key: dict[tuple[str, str, str], list[Dependency]] = {}
    for d in all_deps:
        by_key.setdefault(d.key(), []).append(d)
    report: list[dict[str, object]] = []
    gd_missing: set[str] = set()
    for r in results:
        dep = r.dep
        label = f"{dep.ecosystem} {dep.name} {dep.version}"
        entry: dict[str, object] = {
            "ecosystem": dep.ecosystem,
            "name": dep.name,
            "version": dep.version,
            "status": r.status,
        }
        if r.status == "skipped":
            out.notes.append(f"code analysis skipped: {label}: {r.reason}")
            entry["reason"] = r.reason
            report.append(entry)
            continue
        if r.status == "removed":  # not a failure, not attempted: the advisories speak for it
            out.notes.append(f"code analysis skipped: {label}: {r.reason}")
            entry["status"] = "skipped"
            entry["reason"] = r.reason
            report.append(entry)
            continue
        out.total += 1
        if r.status == "failed":
            out.failed += 1
            if r.crashed:
                out.crashes.append(r.reason or "")
            out.notes.append(f"analysis failed: {label}: {r.reason}")
            entry["reason"] = f"analysis failed: {r.reason}"
            report.append(entry)
            continue
        entry["verification"] = r.verification.status
        if r.verification.status == UNVERIFIED:
            out.notes.append(f"unverified: {label}: {r.verification.note}")
        gd_missing.update(s for s in r.skipped)
        occ = by_key.get(dep.key(), [dep])
        loc = _location(dep, occ)
        if r.verification.status == MISMATCH:
            out.findings.append(
                Finding(
                    id=finding_id(
                        "supply-chain", [dep.ecosystem, dep.name, dep.version, "hash-mismatch", ""]
                    ),
                    kind="supply-chain",
                    severity="critical",
                    state="confirmed",
                    title=f"{dep.name} {dep.version}: the downloaded package does not match the "
                    "lockfile hash",
                    rule_id="hash-mismatch",
                    sources=[Source(NAME, "hash-mismatch")],
                    location=loc,
                    evidence=f"lockfile {dep.hash} ({r.verification.note}) differs from the "
                    "official registry download",
                    references={"signal": "hash-mismatch"},
                )
            )
        seen: set[str] = set()
        for s in r.signals:
            fid = finding_id("supply-chain", [dep.ecosystem, dep.name, dep.version, s.rule, s.file])
            if fid in seen:
                continue
            seen.add(fid)
            where = f"{s.file}:{s.line}" if s.line else s.file
            noisy = s.source == "guarddog" and in_test_path(s.file)  # kept, but low
            text = f"{s.message}\n\n{where}\n\n{s.excerpt}".strip()
            out.artifacts[f"{EVIDENCE_DIR}/{fid}.txt"] = text[:EXCERPT_MAX] + "\n"
            out.findings.append(
                Finding(
                    id=fid,
                    kind="supply-chain",
                    severity="low" if noisy else "medium",
                    state="needs_validation",
                    title=f"{dep.name} {dep.version}: {s.rule} in {where}",
                    rule_id=s.rule,
                    sources=[Source(s.source if s.source != "assay" else NAME, s.rule)],
                    location={**loc, "file": s.file, "file_line": s.line},
                    evidence=f"{s.message} ({TEST_NOTE})" if noisy else s.message,
                    references={
                        "signal": s.rule,
                        "evidence": f"findings.run/{EVIDENCE_DIR}/{fid}.txt",
                    },
                )
            )
        entry["signals"] = len(r.signals)
        report.append(entry)
    for why in sorted(gd_missing):
        out.notes.append(f"code analysis partly skipped: {why}")
    out.artifacts[ANALYSIS_PATH] = json.dumps({"schema": 1, "packages": report}, indent=2) + "\n"
    return out
