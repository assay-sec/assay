"""Merge the probes' results into the `controls` block and the findings (pure, criteria 32, 34,
36). The static verdict is never weakened by a probe: a probe `passed` fills an `unknown` control
and adds evidence to a decided one, a probe `failed` turns `unknown` or `passed` into `failed`
(a probe contradicts a static pass), and a static `failed` stays `failed` whatever a probe saw
(a limiter outside the repository is for the accept list, not for a quiet override)."""

from __future__ import annotations

import copy
import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from assay.controls import KIND, NAME
from assay.controls.catalogue import BY_ID, CATALOGUE, PROBE
from assay.controls.probes import METHOD, judge
from assay.controls.probes.replay import Replayed, ReplayNote
from assay.controls.probes.runner import ProbeOutcome
from assay.model import Finding, Source, finding_id

PROBE_DIR = "controls/probes"
LEDGER_FILE = f"{PROBE_DIR}/ledger.json"
NOT_REPLAYED = "replay did not run"


@dataclass
class Merged:
    block: dict[str, Any]
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    artifacts: dict[str, str] = field(default_factory=dict)
    candidates: list[tuple[str, judge.ProbeResult, str]] = field(default_factory=list)


def zap_evidence(findings: Iterable[Finding]) -> dict[str, list[Finding]]:
    """The ZAP findings of the run that observe a control's gap (ids in `judge.ZAP_CONTROL`)."""
    out: dict[str, list[Finding]] = {}
    for f in findings:
        if f.kind != "dast" or not any(s.tool == "zap" for s in f.sources):
            continue
        control = judge.ZAP_CONTROL.get(str(f.rule_id))
        if control is not None:
            out.setdefault(control, []).append(f)
    return out


def fid_of(r: judge.ProbeResult) -> str:
    return finding_id("dast", [r.rule, r.control, None, r.endpoint])


def counts(results: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    out = {"passed": 0, "failed": 0, "unknown": 0, "accepted": 0}
    for r in results:
        out["accepted" if r.get("accepted") else str(r["status"])] += 1
    return out


def _evidence(r: judge.ProbeResult, fid: str | None) -> dict[str, Any]:
    return {
        "path": None,
        "line": None,
        "url_path": r.endpoint,
        "tool": NAME,
        "rule": r.rule,
        "finding_id": fid,
    }


def method_of(entry_kind: str, before: str, status: str, probed: bool) -> str:
    """`probe`, `static` or `both` (door 1 addition): who decided the row."""
    if entry_kind == PROBE:
        return METHOD
    if not probed:
        return "static"
    return "both" if before != "unknown" else METHOD


def apply(
    block: Mapping[str, Any] | None,
    outcome: ProbeOutcome | None,
    replayed: Replayed | None = None,
    zap: Iterable[Finding] = (),
    skipped: str | None = None,
) -> Merged:
    """The new block (a copy), the probe findings, the ledger lines and the artifacts."""
    new = copy.deepcopy(dict(block)) if block else {}
    rows: list[dict[str, Any]] = list(new.get("results") or [])
    merged = Merged(new)
    if not rows:
        return merged
    by_id = {r["id"]: r for r in rows}
    before = {r["id"]: r["status"] for r in rows}
    skipped = skipped or (outcome.skipped if outcome else None)
    probed: set[str] = set()
    zaps = zap_evidence(zap)
    results = [] if outcome is None else outcome.results
    finding_only = [r for r in results if r.extra.get("finding_only")]
    decisive = [r for r in results if not r.extra.get("finding_only")]
    # several endpoints can answer for one control: one that could not be decided keeps the row
    # `unknown` (its reason) even when another endpoint passed; a failure on any one fails it
    undecided = {r.control for r in decisive if r.status == "unknown"}
    for res in decisive:
        row = by_id.get(res.control)
        if row is None or row.get("accepted"):
            continue
        probed.add(res.control)
        fid = fid_of(res) if res.status == "failed" and res.rule else None
        if res.status == "failed":
            if row["status"] != "failed":
                row["status"] = "failed"
                row["reason"] = res.reason
            row["evidence"].append(_evidence(res, fid))
        elif res.status == "passed":
            if row["status"] == "unknown" and res.control not in undecided:
                row["status"], row["reason"] = "passed", res.reason
            row["evidence"].append(_evidence(res, None))
            if before[res.control] == "failed":
                merged.notes.append(
                    f"probes: {res.control} {res.reason}, but the static check failed it; "
                    "accept the control with a reason if a gateway does the limiting"
                )
        elif row["status"] == "unknown":
            row["reason"] = res.reason
        else:
            merged.notes.append(f"probes: {res.control} unknown: {res.reason}")
    for cid, hits in zaps.items():
        row = by_id.get(cid)
        if row is None or row.get("accepted"):
            continue
        probed.add(cid)
        if row["status"] != "failed":
            row["status"] = "failed"
            row["reason"] = f"zap reports {hits[0].rule_id}"
        row["evidence"] += [
            {
                "path": None,
                "line": None,
                "url_path": h.location.get("url") and _path(h),
                "tool": "zap",
                "rule": h.rule_id,
                "finding_id": h.id,
            }
            for h in hits[:5]
        ]
    if skipped:
        for row in rows:
            if BY_ID[row["id"]].kind == PROBE and row["status"] == "unknown":
                row["reason"] = f"skipped: {skipped}"
        merged.notes.append(f"probes: skipped: {skipped}")
    for row in rows:
        entry = BY_ID.get(row["id"])
        if entry is not None:
            row["method"] = method_of(
                entry.kind, before[row["id"]], row["status"], row["id"] in probed
            )
    new["counts"] = counts(rows)
    new["results"] = rows
    ran = outcome is not None and not skipped
    new["probes"] = {
        "ran": ran,
        "skipped": skipped,
        "requests": len(outcome.ledger) if outcome else 0,
    }
    if outcome is not None and outcome.ledger:
        merged.artifacts[LEDGER_FILE] = json.dumps(outcome.ledger, indent=1)
    if outcome is not None:
        merged.notes.extend(outcome.notes)
    merged.findings, merged.candidates = _findings(
        decisive + finding_only, rows, set(zaps), replayed, merged
    )
    return merged


def _path(f: Finding) -> str:
    from urllib.parse import urlsplit

    return urlsplit(str(f.location.get("url") or "")).path or "/"


def _findings(
    results: Sequence[judge.ProbeResult],
    rows: Sequence[Mapping[str, Any]],
    zap_controls: set[str],
    replayed: Replayed | None,
    merged: Merged,
) -> tuple[list[Finding], list[tuple[str, judge.ProbeResult, str]]]:
    by_id = {r["id"]: r for r in rows}
    out: list[Finding] = []
    cands: list[tuple[str, judge.ProbeResult, str]] = []
    for res in results:
        if res.status != "failed" or not res.rule:
            continue
        row = by_id.get(res.control)
        # a finding-only result (enumeration) only references its control: accepting that
        # control never drops the finding, and nothing is marked accepted for it
        if row is None or (row.get("accepted") and not res.extra.get("finding_only")):
            continue
        if res.control in zap_controls and not res.needs_replay:
            continue  # ZAP already reports the same observation: one finding, not two
        fid = fid_of(res)
        state, note = "needs_validation", None
        if res.needs_replay:
            cands.append((fid, res, res.severity or "medium"))
            if replayed is not None and fid in replayed.notes:
                got: ReplayNote = replayed.notes[fid]
                state = "confirmed" if got.confirmed else "needs_validation"
                note = got.note
            else:
                note = NOT_REPLAYED
        elif res.extra.get("no_replay"):
            note = str(res.extra["no_replay"])  # stays needs_validation: it cannot be re-proved
        ev = f"{res.detail}" + (f"; {note}" if note else "")
        poc = None
        if res.needs_replay:
            where = f"{PROBE_DIR}/poc-{fid}.sh"
            poc = {"path": where, "replayed": state == "confirmed"}
            if replayed is not None:
                merged.artifacts[where] = replayed.pocs.get(fid, "")
                if fid in replayed.logs:
                    merged.artifacts[f"{PROBE_DIR}/replay-{fid}.log"] = replayed.logs[fid]
        meta = BY_ID[res.control]
        headline = (
            res.extra.get("title")
            or res.rule.removeprefix("controls-").replace("-", " ").capitalize()
        )
        out.append(
            Finding(
                id=fid,
                kind="dast",
                severity=res.severity or meta.severity,
                state=state,
                title=f"{headline}: {meta.title} ({meta.asvs})",
                rule_id=res.rule,
                sources=[Source(NAME, res.rule)],
                location={
                    "method": "GET"
                    if res.extra.get("access_replay") or res.rule == judge.RULE_GIT
                    else "POST",
                    "url": res.endpoint,
                    "param": None,
                },
                evidence=ev[:500],
                poc=poc,
                references={"control": res.control, "asvs": meta.asvs},
            )
        )
        merged.notes.append(
            f"probes: {res.rule} {state} on {res.endpoint}" + (f" ({note})" if note else "")
        )
    return out, cands


__all__ = ["CATALOGUE", "KIND", "Merged", "apply", "zap_evidence"]
