"""finding-evidence S6 (AD-480): the evidence block of each occurrence in report.html. The same
object as `assay finding --json` (`assay.insight.evidence`), trimmed for a file that is opened in
a browser tab: bodies at 4 096 characters (the evidence builder's default), timelines at their
last 50 steps, and at most `REPORT_MAX` bytes of evidence in all. Over the cap the timelines go
first, then the tool and flow detail, then the evidence of the last occurrences, and
`evidence_note` says so; the Proof sections of the occurrences that remain are never cut further."""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import date
from pathlib import Path
from typing import Any

REPORT_MAX = 8 * 1024 * 1024
KEEP = ("proof", "tool", "flow", "advisory", "trajectory")


def _trim(evidence: Mapping[str, Any]) -> dict[str, Any] | None:
    """The parts the report shows: proof, tool, flow and the timeline cut at 50 steps; what the
    page shows elsewhere in the report (gaps, signals, advisory) is left out."""
    out = {k: evidence[k] for k in KEEP if k in evidence}
    tool = out.get("tool")
    if isinstance(tool, dict) and not tool.get("matched") and not tool.get("stored_evidence"):
        del out["tool"]  # nothing recorded: no block, so a plain finding renders as before
    if not out:
        return None
    traj = out.get("trajectory")
    if isinstance(traj, dict) and (traj.get("total") or 0) > len(traj.get("steps") or []):
        out["trajectory"] = {**traj, "steps_cut": True}  # the builder keeps the last 50 steps
    out["cut"] = _was_cut(out)
    return out


def _was_cut(out: Mapping[str, Any]) -> bool:
    proof = out.get("proof") or {}
    for e in proof.get("exchanges") or []:
        if e["resp_body"].get("cut"):
            return True
    for key in ("poc", "replay_log"):
        if (proof.get(key) or {}).get("truncated"):
            return True
    tool = out.get("tool") or {}
    for key in ("request", "response"):
        if (tool.get(key) or {}).get("cut"):
            return True
    return bool((out.get("trajectory") or {}).get("steps_cut"))


def _size(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=False))


def attach_evidence(
    groups: list[dict[str, Any]],
    findings: list[Mapping[str, Any]],
    run_folder: Path,
    today: date | None,
) -> dict[str, Any] | None:
    """Put `evidence_detail` on each occurrence that has any; returns the note for the report
    header when something was dropped to stay under the cap, else None."""
    from assay.insight.evidence import build_evidence  # insight reads report.data: no cycle

    by_id = {f["id"]: f for f in findings if isinstance(f.get("id"), str)}
    held: list[dict[str, Any]] = []
    for g in groups:
        for o in g["occurrences"] + g["extra"]:
            f = by_id.get(o["id"])
            if f is None:
                continue
            trimmed = _trim(build_evidence(run_folder, f, today=today))
            if trimmed is not None:
                o["evidence_detail"] = trimmed
                held.append(o)
    total = sum(_size(o["evidence_detail"]) for o in held)
    note: dict[str, Any] = {}
    if total > REPORT_MAX:
        for o in held:
            o["evidence_detail"].pop("trajectory", None)
        note["timelines"] = True
        total = sum(_size(o["evidence_detail"]) for o in held)
    if total > REPORT_MAX:
        for o in held:
            for key in ("tool", "flow"):
                o["evidence_detail"].pop(key, None)
        note["details"] = True
        total = sum(_size(o["evidence_detail"]) for o in held)
    if total > REPORT_MAX:
        omitted = 0
        for o in reversed(held):
            if total <= REPORT_MAX:
                break
            total -= _size(o["evidence_detail"])
            del o["evidence_detail"]
            omitted += 1
        note["omitted"] = omitted
    return note or None
