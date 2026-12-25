"""The re-gate of a document the hunt changed (moved out of `run.py`, which the review standard
keeps under 1000 lines): the recorded policy, suppressions and baseline apply again."""

from __future__ import annotations

from typing import Any

from assay import base_missed, suppress
from assay.controls.advisory import is_advisory
from assay.gate import (
    Baseline,
    Verdict,
    annotate,
    decide,
    decide_new_only,
    decide_recorded,
    introduced,
)
from assay.model import SEVERITY_RANK, CoverageEntry, Finding, Source
from assay.noise import policy as noise_policy


def gate_verdict(document: dict[str, Any], fail_on: str, baseline: Baseline | None = None):
    """The re-gate over a document. With the S7 policy recorded in `run.noise.policy` (set only by
    the home config or the flag), the findings it leaves out are left out again and the reason
    says how many."""
    verdict = _gate_verdict(document, fail_on, baseline)
    policy = (document["run"].get("noise") or {}).get("policy")
    if (
        isinstance(policy, dict)
        and policy.get("ignored")
        and policy.get("gate_ignore_below") in noise_policy.ACCEPTED
    ):
        verdict = Verdict(
            verdict.code,
            verdict.reason + noise_policy.suffix(policy["ignored"], policy["gate_ignore_below"]),
        )
    return verdict


def _policy_of(
    document: dict[str, Any], findings: list[Finding], baseline: Baseline | None, fail_on: str
) -> set[str]:
    """The ids the recorded policy leaves out now (the record is updated)."""
    summary = document["run"].get("noise")
    policy = summary.get("policy") if isinstance(summary, dict) else None
    if not isinstance(policy, dict):
        return set()
    below = policy.get("gate_ignore_below")
    if below not in noise_policy.ACCEPTED:  # a hand-edited document never widens the policy
        return set()
    live = {f.id for f in findings}
    recorded = document["run"].get("baseline")
    if baseline is not None:
        live &= introduced(baseline.document, document).ids
    elif isinstance(recorded, dict) and isinstance(recorded.get("new_ids"), list):
        live &= set(recorded["new_ids"])
    ids = noise_policy.ignored_ids(document["findings"], below, live, fail_on)
    noise_policy.record(document, below, ids)
    return ids


def _gate_verdict(document: dict[str, Any], fail_on: str, baseline: Baseline | None = None):
    findings = [
        Finding(
            f["id"],
            f["kind"],
            f["severity"],
            f["state"],
            f["title"],
            f.get("rule_id"),
            [Source(s["tool"], s.get("rule_id")) for s in f["sources"]],
            f["location"],
            cwe=list((f.get("references") or {}).get("cwe") or []),
            suppression=f.get("suppression"),
            snippet_fp=f.get("snippet_fp"),
        )
        for f in document["findings"]
        if not is_advisory(f, document.get("controls"))  # controls are advisory unless gated
    ]
    coverage = [
        CoverageEntry(c["tool"], c["kind"], c["status"], c.get("reason"))
        for c in document["coverage"]
    ]
    # criterion 37: the recorded mark decides; the file is not read and the date not judged again
    all_findings = findings
    findings = suppress.counted(all_findings)
    recorded = document["run"].get("baseline")
    expired: list[tuple[str, str]] = []
    if fail_on != "never":
        limit = SEVERITY_RANK[fail_on]
        expired = sorted(
            {
                (f.suppression["id"], f.suppression.get("until") or "never")
                for f in all_findings
                if suppress.mark_state(f) == "expired" and SEVERITY_RANK[f.severity] >= limit
            }
        )
    suppressed = len(all_findings) - len(findings)
    ignored = _policy_of(document, findings, baseline, fail_on)
    if ignored:  # S7: the policy the scan recorded, applied again to what the run now holds
        findings = [f for f in findings if f.id not in ignored]
    if baseline is not None:
        missed = base_missed.recorded(baseline.document, document)
        verdict, new = decide_new_only(findings, coverage, fail_on, baseline, missed)
        if isinstance(recorded, dict):
            recorded["introduced"] = len(new.ids)
            recorded["new_ids"] = sorted(new.ids)
            if "moved" in recorded:
                recorded["moved"] = new.moved
        return annotate(verdict, suppressed)
    if isinstance(recorded, dict) and isinstance(recorded.get("new_ids"), list):
        # a document written by `scan --baseline` keeps its new-only gate (door 2)
        verdict = decide_recorded(
            findings,
            coverage,
            fail_on,
            str(recorded.get("id", "")),
            recorded["new_ids"],
            not_rechecked=_recorded_not_rechecked(recorded),
        )
        recorded["introduced"] = len(set(recorded["new_ids"]) & {f.id for f in findings})
        return annotate(verdict, suppressed)
    return annotate(decide(findings, coverage, fail_on), suppressed, expired)


def _recorded_not_rechecked(recorded: dict[str, Any]) -> list[tuple[str, str, bool]]:
    """The `(tool, severity, verified)` triples `scan --baseline` stored for base findings a tool
    could not re-check (dynamic-trust, AD-271); malformed entries are skipped."""
    items = recorded.get("not_rechecked_gate")
    if not isinstance(items, list):
        return []
    return [
        (str(i[0]), str(i[1]), bool(i[2]))
        for i in items
        if isinstance(i, list) and len(i) == 3 and str(i[1]) in SEVERITY_RANK
    ]
