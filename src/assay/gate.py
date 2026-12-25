"""The exit-code decision (criteria 10, 11, 8): 1 gate failed, 3 incomplete, 0 passed."""

from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from assay import base_missed
from assay.model import SEVERITY_RANK, CoverageEntry, Finding
from assay.moved import moved_findings

FAIL_ON_CHOICES = ("critical", "high", "medium", "low", "info", "never")
DEFAULT_FAIL_ON = "high"

EXIT_OK = 0
EXIT_GATE = 1
EXIT_USAGE = 2
EXIT_INCOMPLETE = 3


@dataclass(frozen=True)
class Verdict:
    code: int
    reason: str


def _verified_credential(f: Finding) -> bool:
    return f.kind == "secret" and f.state == "confirmed"


@dataclass(frozen=True)
class Baseline:
    """The run a pull request is compared with: the folder name of the run and its document."""

    id: str
    document: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Introduced:
    """What the current run brings that the baseline did not have (door 2 of pr-feedback)."""

    ids: frozenset[str]
    incomplete: tuple[str, ...] = ()  # base tools that failed or were skipped but ran now
    moved: int = 0  # findings recognised by `snippet_fp` as the base's, at another line
    # dynamic-trust (AD-271): base findings of a tool that ran then and did not run now: ids, and
    # `(tool, severity, verified credential)` for the gate
    not_rechecked: tuple[str, ...] = ()
    stale: tuple[tuple[str, str, bool], ...] = ()


def _live(document: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    return [f for f in document.get("findings", []) if f.get("state") != "rejected"]


def _ran_now_not_then(base: Mapping[str, Any], current: Mapping[str, Any]) -> set[tuple[str, str]]:
    """`(tool, kind)` pairs the baseline could not cover that the current run did."""
    ran = {
        (c.get("tool"), c.get("kind"))
        for c in current.get("coverage", [])
        if c.get("status") == "ran"
    }
    return {
        (c.get("tool"), c.get("kind"))
        for c in base.get("coverage", [])
        if c.get("status") in ("failed", "skipped") and (c.get("tool"), c.get("kind")) in ran
    } - {
        (c.get("tool"), c.get("kind")) for c in base.get("coverage", []) if c.get("status") == "ran"
    }


def _not_ran_now(base: Mapping[str, Any], current: Mapping[str, Any]) -> set[tuple[Any, Any]]:
    """`(tool, kind)` pairs that `ran` in the base and are not `ran` in the current run (skipped,
    failed or missing)."""
    ran_now = {
        (c.get("tool"), c.get("kind"))
        for c in current.get("coverage", [])
        if c.get("status") == "ran"
    }
    return {
        (c.get("tool"), c.get("kind"))
        for c in base.get("coverage", [])
        if c.get("status") == "ran" and (c.get("tool"), c.get("kind")) not in ran_now
    }


def _incremental_scanned(current: Mapping[str, Any]) -> tuple[bool, set[str]]:
    """`(active, scanned_paths)` when `current` ran Semgrep/Opengrep incrementally."""
    speed = (current.get("run") or {}).get("speed")
    if not isinstance(speed, Mapping) or speed.get("incremental") is not True:
        return False, set()
    detail = speed.get("incremental_detail")
    paths = detail.get("paths") if isinstance(detail, Mapping) else None
    return True, {str(p) for p in paths} if isinstance(paths, list) else set()


def not_rechecked(
    base: Mapping[str, Any], current: Mapping[str, Any]
) -> list[tuple[Mapping[str, Any], str]]:
    """dynamic-trust FN-01: the live base findings that the current run cannot call fixed because
    a tool they came from ran in the base and did not run now (or ran incrementally and did not
    scan the finding's file). A finding the current run has again, or has moved, is not listed.
    Returns `(finding, tool)` pairs."""
    lost = _not_ran_now(base, current)
    inc_active, inc_paths = _incremental_scanned(current)
    if not lost and not inc_active:
        return []
    live_now = _live(current)
    present = {f["id"] for f in live_now}
    moved = {old["id"] for old in moved_findings(_live(base), live_now).values()}
    inc_engines = frozenset({"semgrep", "opengrep"})
    out: list[tuple[Mapping[str, Any], str]] = []
    for f in _live(base):
        if f["id"] in present or f["id"] in moved:
            continue
        tools = sorted(
            {
                str(s.get("tool"))
                for s in f.get("sources", [])
                if (s.get("tool"), f.get("kind")) in lost
            }
        )
        if not tools and inc_active:
            loc_path = str((f.get("location") or {}).get("path") or "")
            if loc_path and loc_path not in inc_paths:
                tools = sorted(
                    {
                        str(s.get("tool"))
                        for s in f.get("sources", [])
                        if str(s.get("tool")) in inc_engines
                    }
                )
        if tools:
            out.append((f, tools[0]))
    return out


def stale_text(stale: Iterable[tuple[str, str, bool]]) -> str:
    """`N finding(s) of <tool> not re-checked: <tool> did not run in this scan`, one clause per
    tool, in tool order."""
    counts: dict[str, int] = {}
    for tool, _severity, _verified in stale:
        counts[tool] = counts.get(tool, 0) + 1
    return "; ".join(
        f"{n} finding(s) of {tool} not re-checked: {tool} did not run in this scan"
        for tool, n in sorted(counts.items())
    )


def introduced(base: Mapping[str, Any], current: Mapping[str, Any]) -> Introduced:
    """The live findings of `current` that the live findings of `base` did not have: an `id`
    absent from the base, a severity that rose, a secret that became `confirmed`, or a finding of
    a tool the base could not run (safe failure). A finding the scan recorded as missed by the
    base (`assay.base_missed`) is not one of them. Both are findings documents."""
    before = {f["id"]: f for f in _live(base)}
    gaps = _ran_now_not_then(base, current)
    moves = moved_findings(_live(base), _live(current))
    missed = base_missed.recorded(base, current)
    out: set[str] = set()
    moved = 0
    for f in _live(current):
        old = before.get(f["id"])
        if old is None and f["id"] in moves:
            old = moves[f["id"]]
            moved += 1
        if old is None and f["id"] in missed:
            continue
        if (
            old is None
            or SEVERITY_RANK[f["severity"]] > SEVERITY_RANK[old["severity"]]
            or (
                f.get("kind") == "secret"
                and f.get("state") == "confirmed"
                and old.get("state") != "confirmed"
            )
            or any((s.get("tool"), f.get("kind")) in gaps for s in f.get("sources", []))
        ):
            out.add(f["id"])
            if f["id"] in moves:
                moved -= 1  # a moved finding that got worse is introduced, not moved
    incomplete = tuple(sorted({tool for tool, _ in gaps if tool}))
    kept = sorted(not_rechecked(base, current), key=lambda pair: pair[0]["id"])
    return Introduced(
        frozenset(out),
        incomplete,
        moved,
        tuple(f["id"] for f, _ in kept),
        tuple(
            (tool, f["severity"], f.get("kind") == "secret" and f.get("state") == "confirmed")
            for f, tool in kept
        ),
    )


STATIC_ONLY = "static scan only (--static-only)"
UNTRUSTED_RECIPE = "untrusted recipe"  # dynamic-trust (AD-270)
NO_RECIPE = "no run recipe"
NO_SOCKET = "docker socket not mounted"
NOTHING_RAN = "scan incomplete: no tool ran"
# why a tool never started. Any other reason is a tool that looked and had nothing to read (no
# workflow file, no agent file), which is an answer
NOT_STARTED = frozenset(
    {
        "disabled",
        "disabled by --only",
        NO_RECIPE,
        NO_SOCKET,
        STATIC_ONLY,
        UNTRUSTED_RECIPE,
    }
)


def _nothing_ran(coverage: Sequence[CoverageEntry]) -> bool:
    return bool(coverage) and all(
        c.status == "skipped" and c.reason in NOT_STARTED for c in coverage
    )


def decide(
    findings: Iterable[Finding],
    coverage: Iterable[CoverageEntry],
    fail_on: str,
    new_vs: str | None = None,
    stale: Sequence[tuple[str, str, bool]] = (),
) -> Verdict:
    """`new_vs` names the baseline when `findings` are only the ones the run introduced. `stale`
    (dynamic-trust, AD-271): `(tool, severity, verified credential)` of base findings that a tool
    which did not run could not re-check; one at or above `fail_on` fails the gate (exit 1)."""
    coverage = list(coverage)
    live = [f for f in findings if f.state != "rejected"]
    failed = sorted({c.tool for c in coverage if c.status == "failed"})
    blocking: list[Finding] = []
    if fail_on != "never":
        limit = SEVERITY_RANK[fail_on]
        blocking = [
            f for f in live if SEVERITY_RANK[f.severity] >= limit or _verified_credential(f)
        ]
    scope = f" (new-only vs {new_vs})" if new_vs is not None else ""
    new = "new " if new_vs is not None else ""
    note = stale_text(stale)
    stale_blocking = fail_on != "never" and any(
        verified or SEVERITY_RANK[severity] >= SEVERITY_RANK[fail_on]
        for _tool, severity, verified in stale
    )
    if stale_blocking:
        parts = []
        if blocking:
            parts.append(f"{len(blocking)} {new}finding(s) at or above {fail_on}")
        parts.append(note)
        reason = f"gate failed{scope}: " + "; ".join(parts)
        if failed:
            reason += f"; also incomplete: {', '.join(failed)} failed"
        return Verdict(EXIT_GATE, reason)
    verdict = _decide(blocking, failed, _nothing_ran(coverage), fail_on, scope, new)
    if note:
        return Verdict(verdict.code, f"{verdict.reason}; {note}")
    return verdict


def _decide(
    blocking: list[Finding], failed: list[str], idle: bool, fail_on: str, scope: str, new: str
) -> Verdict:
    if blocking:
        verified = sum(1 for f in blocking if _verified_credential(f))
        reason = f"gate failed{scope}: {len(blocking)} {new}finding(s) at or above {fail_on}"
        if verified:
            reason += f", {verified} verified credential(s)"
        if failed:
            reason += f"; also incomplete: {', '.join(failed)} failed"
        return Verdict(EXIT_GATE, reason)
    if failed:
        return Verdict(EXIT_INCOMPLETE, f"scan incomplete: {', '.join(failed)} failed")
    if idle:
        return Verdict(EXIT_INCOMPLETE, NOTHING_RAN)
    if fail_on == "never":
        return Verdict(EXIT_OK, "gate passed (--fail-on never)")
    return Verdict(EXIT_OK, f"gate passed{scope}: no {new}finding at or above {fail_on}")


def annotate(verdict: Verdict, suppressed: int, expired: Iterable[tuple[str, str]] = ()) -> Verdict:
    """Door 4: ` (N suppressed)` and, for an expired suppression that makes the gate count a
    finding again, `; N expired suppression(s): sup-... (until DAY)`. The code never changes."""
    reason = verdict.reason
    if suppressed:
        reason += f" ({suppressed} suppressed)"
    expired = list(expired)
    if expired:
        listed = ", ".join(f"{sup} (until {until})" for sup, until in expired)
        reason += f"; {len(expired)} expired suppression(s): {listed}"
    return Verdict(verdict.code, reason)


def decide_new_only(
    findings: Iterable[Finding],
    coverage: Iterable[CoverageEntry],
    fail_on: str,
    baseline: Baseline,
    missed: Collection[str] = (),
) -> tuple[Verdict, Introduced]:
    """`decide` over only the findings the run introduced; the coverage is the whole run's.
    `missed`: ids of findings the scan of this baseline missed (`assay.base_missed`)."""
    findings, coverage = list(findings), list(coverage)
    commit = (baseline.document.get("target") or {}).get("commit")
    current = {
        "findings": [f.to_json() for f in findings],
        "coverage": [c.to_json() for c in coverage],
        "run": {"baseline": {"commit": commit, base_missed.FIELD: sorted(missed)}},
    }
    new = introduced(baseline.document, current)
    subset = [f for f in findings if f.id in new.ids]
    return decide(subset, coverage, fail_on, new_vs=baseline.id, stale=new.stale), new


def decide_recorded(
    findings: Iterable[Finding],
    coverage: Iterable[CoverageEntry],
    fail_on: str,
    baseline_id: str,
    new_ids: Iterable[str],
    not_rechecked: Sequence[tuple[str, str, bool]] = (),
) -> Verdict:
    """`decide` over the findings a document already records as introduced
    (`run.baseline.new_ids`), for a re-gate that has no baseline document at hand."""
    wanted = set(new_ids)
    subset = [f for f in findings if f.id in wanted]
    return decide(subset, list(coverage), fail_on, new_vs=baseline_id, stale=not_rechecked)
