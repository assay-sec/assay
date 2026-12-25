"""Adapter of the `controls` stage (app-controls S3a): a static read of the scoped files against
the closed catalogue. No binary runs; nothing is built, installed, executed or fetched."""

from __future__ import annotations

from datetime import UTC, datetime

from assay import runlog
from assay.controls import KIND, NAME, SKIP_REASON
from assay.controls.stage import analyze, build_repo, prior_findings, tools_ran_from
from assay.controls.trust import Settings
from assay.controls.verdict import incomplete_finding
from assay.tools.base import ToolContext, ToolRun


def run(ctx: ToolContext) -> ToolRun:
    result = ToolRun(NAME, [KIND])
    repo = build_repo(ctx.target, ctx.scope)
    if not repo.files:
        runlog.emit(NAME, f"skipped: {SKIP_REASON}")
        return result.skip(SKIP_REASON)
    settings = ctx.controls if isinstance(ctx.controls, Settings) else Settings()
    now = ctx.clock() if ctx.clock is not None else datetime.now(UTC)
    analysis = analyze(
        repo,
        prior_findings(ctx.prior_runs),
        tools_ran_from(ctx.prior_runs),
        settings,
        now.astimezone(UTC).date(),
    )
    result.notes.extend(analysis.notes)
    result.findings.extend(analysis.findings)
    if analysis.incomplete:
        result.notes.append("controls incomplete: " + "; ".join(analysis.incomplete))
        result.unfiltered.append(incomplete_finding(analysis.incomplete))
    result.controls = analysis.block
    counts = analysis.block["counts"]
    runlog.emit(NAME, f"controls: {counts}")  # type: ignore[arg-type]
    return result
