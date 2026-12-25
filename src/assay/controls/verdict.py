"""The per-control verdict (pure): one `ControlResult` per catalogue entry, always (criteria 21,
28).

Inputs are the check result of the entry, the CodeQL and Semgrep findings of the same run that map
to the control, which of those tools ran, whether the control is enabled and the accepted entry (if
any, already trusted and unexpired). Nothing here reads a file."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import date

from assay.controls import KIND, LEVEL, NAME, STANDARD
from assay.controls.catalogue import PROBE, PROBE_REASON, Entry
from assay.controls.mapped_rules import rule_matches
from assay.controls.model import CheckResult, ControlResult, Evidence
from assay.model import Finding, Source, finding_id
from assay.tools.zap import EVIDENCE_MAX

INCOMPLETE_RULE = "controls-incomplete-analysis"
NOT_ENABLED = "not enabled (add the id to controls.enabled)"


@dataclass(frozen=True)
class Accept:
    id: str
    reason: str
    expires: date
    source: str  # "global" or "base"

    def to_json(self) -> dict[str, str]:
        return {"reason": self.reason, "expires": self.expires.isoformat(), "source": self.source}


def tool_evidence(entry: Entry, findings: Iterable[Finding]) -> list[Evidence]:
    """CodeQL and Semgrep findings of this run that detect the same control (one source of truth):
    the evidence cites the finding id."""
    out: list[Evidence] = []
    if not entry.mapped:
        return out
    for f in findings:
        if f.kind != "sast" or not f.rule_id:
            continue
        tool = next((s.tool for s in f.sources if s.tool in entry.mapped_tools), None)
        if tool is None:
            continue
        if rule_matches(entry.mapped, f.rule_id):
            out.append(
                Evidence(
                    f.location.get("path"),
                    f.location.get("line"),
                    None,
                    tool,
                    f.rule_id,
                    f.id,
                )
            )
    return out


def decide(
    entry: Entry,
    check: CheckResult | None,
    *,
    error: str | None = None,
    tool_hits: Sequence[Evidence] = (),
    tools_ran: Mapping[str, bool] | None = None,
    enabled: bool = True,
    accept: Accept | None = None,
) -> ControlResult:
    tools_ran = tools_ran or {}
    res = ControlResult(
        entry.id,
        entry.asvs,
        entry.level,
        entry.title,
        entry.kind,
        "unknown",
        None,
        [],
        severity=entry.severity,
    )
    if not enabled:
        res.reason = NOT_ENABLED
        return res
    if entry.kind == PROBE:
        res.reason = PROBE_REASON
        return res
    if error is not None:
        res.reason = f"check error: {error}"
        return res
    own_failed = check is not None and check.status == "failed"
    if own_failed or tool_hits:
        res.status = "failed"
        res.evidence = (list(check.evidence) if own_failed and check else []) + list(tool_hits)
        res.rule = (check.rule if own_failed and check else None) or entry.rule
        res.detail = check.detail if own_failed and check else None
        res.reason = (check.reason if own_failed and check else None) or (
            f"{tool_hits[0].tool} reports {tool_hits[0].rule}"
        )
        if accept is not None:
            res.accepted = accept.to_json()
        return res
    if check is None:
        res.reason = "no detector for this control"
        return res
    if check.status == "passed":
        missing = [t for t in entry.mapped_tools if entry.mapped and not tools_ran.get(t)]
        absence_only = not check.evidence
        if absence_only and entry.mapped and len(missing) == len(entry.mapped_tools):
            res.reason = f"{' and '.join(missing)} did not run"
            return res
        res.status = "passed"
        res.evidence = list(check.evidence)
        res.reason = check.reason
        if absence_only and missing and entry.mapped:
            res.reason = f"{check.reason}; {' and '.join(missing)} did not run"
        return res
    res.reason = check.reason or "no verdict"
    return res


def valid_accept(accepted: Sequence[Accept], control_id: str, today: date) -> Accept | None:
    """The accept entry of the control that has not expired (the entry holds on its last day)."""
    for a in accepted:
        if a.id == control_id and a.expires >= today:
            return a
    return None


def expired_accepts(accepted: Sequence[Accept], today: date) -> list[Accept]:
    return [a for a in accepted if a.expires < today]


def counts(results: Sequence[ControlResult]) -> dict[str, int]:
    out = {"passed": 0, "failed": 0, "unknown": 0, "accepted": 0}
    for r in results:
        if r.accepted is not None:
            out["accepted"] += 1
        else:
            out[r.status] += 1
    return out


def block(results: Sequence[ControlResult]) -> dict[str, object]:
    """The `controls` block of findings.json (door 1)."""
    return {
        "standard": STANDARD,
        "level": LEVEL,
        "counts": counts(results),
        "results": [r.to_json() for r in results],
    }


def unknown_reasons(results: Sequence[ControlResult]) -> list[tuple[str, int]]:
    c = Counter(r.reason or "no reason" for r in results if r.status == "unknown")
    return sorted(c.items(), key=lambda kv: (-kv[1], kv[0]))


def summary_notes(results: Sequence[ControlResult]) -> list[str]:
    """`controls: 12 passed, 3 failed, 21 unknown` (with accepted when there are any), the unknown
    reasons grouped, and the level-2 entries listed apart."""
    c = counts(results)
    line = f"controls: {c['passed']} passed, {c['failed']} failed, {c['unknown']} unknown"
    if c["accepted"]:
        line += f", {c['accepted']} accepted"
    out = [line]
    reasons = unknown_reasons(results)
    if reasons:
        out.append("controls unknown: " + "; ".join(f"{r} ({n})" for r, n in reasons))
    l2 = [r for r in results if r.level == 2]
    if l2:
        out.append(
            "controls ASVS level 2 (listed apart): "
            + ", ".join(f"{r.id} {'accepted' if r.accepted else r.status}" for r in l2)
        )
    return out


def accepted_notes(results: Sequence[ControlResult], expired: Sequence[Accept] = ()) -> list[str]:
    """Always printed: every accepted control with its reason, expiry and source."""
    out = [
        f"controls accepted: {r.id} reason: {r.accepted['reason']} "
        f"expires: {r.accepted['expires']} source: {r.accepted['source']}"
        for r in results
        if r.accepted is not None
    ]
    out += [
        f"controls accept expired: {a.id} expired {a.expires.isoformat()} ({a.source}); "
        "the control counts again"
        for a in expired
    ]
    return out


def finding_for(r: ControlResult) -> Finding | None:
    """One `sast` finding for a failed, not accepted control whose own check failed (a failure that
    only a CodeQL or Semgrep finding reports is that tool's finding: a single source of truth)."""
    if r.status != "failed" or r.accepted is not None:
        return None
    own = [e for e in r.evidence if e.tool == NAME]
    if not own:
        return None
    first = own[0]
    where = first.url_path if first.line is None else first.line
    rule = r.rule or ""
    ev = r.detail or r.reason
    ev = ev[:EVIDENCE_MAX] if ev else ev  # the schema's maxLength
    return Finding(
        id=finding_id(KIND, [rule, r.id, first.path, where]),
        kind=KIND,
        severity=r.severity,
        state="needs_validation",
        title=f"{r.title}: not met ({r.asvs})",
        rule_id=rule,
        sources=[Source(NAME, rule)],
        location={"path": first.path or ".", "line": first.line},
        evidence=ev,
        references={"control": r.id, "asvs": r.asvs},
    )


def incomplete_finding(reasons: Sequence[str]) -> Finding:
    return Finding(
        id=finding_id(KIND, [INCOMPLETE_RULE, ".", None]),
        kind=KIND,
        severity="low",
        state="needs_validation",
        title="The controls stage could not read or finish part of the analysis: "
        "some controls may be unknown or missing",
        rule_id=INCOMPLETE_RULE,
        sources=[Source(NAME, INCOMPLETE_RULE)],
        location={"path": ".", "line": None},
        evidence="; ".join(reasons)[:EVIDENCE_MAX],
    )
