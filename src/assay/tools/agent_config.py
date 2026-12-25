"""Agent-config: a static read of the repository's AI-agent files (MCP configs, skills, agent
definitions, instruction files, agent permission and hook settings).

No tool binary runs and nothing is fetched or resolved: the stage reads files only (AD-200)."""

from __future__ import annotations

from assay import runlog
from assay.agent_config import INVENTORY_PATH, KIND, NAME, SKIP_REASON, policy
from assay.agent_config.analyze import analyze
from assay.tools.base import ToolContext, ToolRun


def run(ctx: ToolContext) -> ToolRun:
    result = ToolRun(NAME, [KIND])
    analysis = analyze(ctx.target, ctx.scope, register=ctx.redactor.add)
    if analysis.empty:
        runlog.emit(NAME, f"skipped: {SKIP_REASON}")
        return result.skip(SKIP_REASON)
    result.notes.extend(f.note() for f in analysis.files)
    allow = ctx.agent_policy
    if allow is not None and allow.active:
        result.notes.append(allow.note())
        analysis.findings.extend(policy.check(allow, analysis.components))
    result.notes.extend(analysis.notes)
    result.findings.extend(analysis.findings)
    result.artifacts[INVENTORY_PATH] = _dumps(analysis)
    runlog.emit(
        NAME,
        f"inventory: {len(analysis.files)} agent files, {len(analysis.components)} components, "
        f"{len(analysis.findings)} findings",
    )
    return result


def _dumps(analysis) -> str:
    import json

    return json.dumps(analysis.to_json(), indent=2, ensure_ascii=False) + "\n"
