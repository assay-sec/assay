"""The numbers of `assay fp report` (S1, criteria 13 and 16): counts per hint, kind and signal,
the collapsed share and the supply-chain line. A run without `finding.noise` is classified in
memory (nothing is written), so an older run can be measured. Pure."""

from __future__ import annotations

import copy
from collections.abc import Mapping
from typing import Any

from assay.noise.engine import HINTS, classify_document, has_noise
from assay.noise.supply_chain import is_exact_match


def build_report(document: Mapping[str, Any]) -> dict[str, Any]:
    """Counts of the live (not `rejected`) findings of a findings document."""
    computed = not has_noise(document)
    doc: Mapping[str, Any] = document
    if computed:
        work = copy.deepcopy(dict(document))
        classify_document(work)
        doc = work
    live = [f for f in doc.get("findings", []) if f.get("state") != "rejected"]
    by_hint = dict.fromkeys(HINTS, 0)
    by_kind: dict[str, dict[str, int]] = {}
    by_signal: dict[str, int] = {}
    for f in live:
        block = f["noise"]
        by_hint[block["hint"]] += 1
        row = by_kind.setdefault(f["kind"], {"total": 0, **dict.fromkeys(HINTS, 0)})
        row["total"] += 1
        row[block["hint"]] += 1
        for s in block["signals"]:
            by_signal[s["code"]] = by_signal.get(s["code"], 0) + 1
    total = len(live)
    sc = [f for f in live if f["kind"] == "supply-chain"]
    matched = [f for f in sc if is_exact_match(f)]
    kept = [f for f in matched if f["noise"]["hint"] == "likely_real"]
    return {
        "computed_now": computed,
        "total": total,
        "by_hint": by_hint,
        "by_kind": dict(sorted(by_kind.items())),
        "collapsed": by_hint["likely_noise"],
        "shown": total - by_hint["likely_noise"],
        "collapsed_share": round(by_hint["likely_noise"] / total, 4) if total else 0.0,
        "by_signal": dict(sorted(by_signal.items())),
        "supply_chain": {
            "total": len(sc),
            "likely_noise": sum(1 for f in sc if f["noise"]["hint"] == "likely_noise"),
            "malicious_matched": len(matched),
            "malicious_kept": len(kept),
        },
        "floor_collapsed": sum(
            1 for f in live if f["noise"]["floor"] and f["noise"]["hint"] == "likely_noise"
        ),
        "critical_collapsed": sum(
            1 for f in live if f["severity"] == "critical" and f["noise"]["hint"] == "likely_noise"
        ),
        "confirmed_collapsed": sum(
            1 for f in live if f["state"] == "confirmed" and f["noise"]["hint"] == "likely_noise"
        ),
    }


def supply_chain_line(report: Mapping[str, Any]) -> str:
    sc = report["supply_chain"]
    return (
        f"supply-chain: {sc['likely_noise']}/{sc['total']} likely noise, "
        f"malicious matches kept: {sc['malicious_kept']}/{sc['malicious_matched']}"
    )


def render_report(report: Mapping[str, Any]) -> str:
    lines = []
    if report["computed_now"]:
        lines.append("run has no noise data: scan again (classified now, nothing was written)")
    share = report["collapsed_share"] * 100
    lines.append(
        f"total {report['total']}: shown {report['shown']}, "
        f"collapsed {report['collapsed']} ({share:.1f}%)"
    )
    lines.append("hints: " + ", ".join(f"{h} {report['by_hint'][h]}" for h in HINTS))
    lines.append("by kind:")
    for kind, row in report["by_kind"].items():
        cells = ", ".join(f"{h} {row[h]}" for h in HINTS)
        lines.append(f"  {kind:<13}{row['total']:>5}  ({cells})")
    lines.append("signals:")
    for code, n in report["by_signal"].items():
        lines.append(f"  {code:<25}{n}")
    if not report["by_signal"]:
        lines.append("  none")
    lines.append(supply_chain_line(report))
    return "\n".join(lines)
