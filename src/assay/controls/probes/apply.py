"""Glue between the DAST stage result and the controls run: merges the probe results and the
ZAP evidence into the controls run's block, findings, notes and artifacts (criteria 32, 34, 36)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from assay.controls import NAME
from assay.controls.probes import merge
from assay.controls.verdict import incomplete_finding


def _summary(counts: dict[str, int]) -> str:
    line = f"controls: {counts['passed']} passed, {counts['failed']} failed, "
    line += f"{counts['unknown']} unknown"
    return line + (f", {counts['accepted']} accepted" if counts["accepted"] else "")


def merge_probes(runs: Sequence[Any], dynamic: Any) -> None:
    """Update the `controls` run in place. Runs for every scan that made a controls block, so the
    additive `method` and `probes` keys are always there; without a DAST stage `probes.ran` is
    false and the probe-only controls keep their `unknown` reason."""
    ctl = next((r for r in runs if r.tool == NAME and r.controls is not None), None)
    if ctl is None:
        return
    result = getattr(dynamic, "probes", None)
    zap = [f for r in dynamic.runs if r.tool == "zap" and r.status == "ran" for f in r.findings]
    outcome = result.outcome if result is not None else None
    replayed = result.replayed if result is not None else None
    final = merge.apply(ctl.controls, outcome, replayed, zap, result.skipped if result else None)
    ctl.controls = final.block
    ctl.unfiltered.extend(final.findings)  # kind `dast`: kept whatever the static kinds say
    ctl.notes.extend(final.notes)
    ctl.notes.extend(result.notes if result is not None else [])  # access-probes lines
    ctl.artifacts.update(final.artifacts)
    ctl.notes[:] = [
        _summary(final.block["counts"]) if n.startswith("controls: ") and " passed, " in n else n
        for n in ctl.notes
    ]
    if outcome is not None and outcome.incomplete:
        ctl.notes.append("controls incomplete: " + "; ".join(outcome.incomplete))
        ctl.unfiltered.append(incomplete_finding(outcome.incomplete))
