"""The upgrade list of one run, for `assay fixes` and the dashboard (osv-native, AD-467): the
`remediation` of its findings.json, or, for a run written before it existed, computed from its
findings (and its supply-chain inventory when the run folder has one). Advice only."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from assay import remediation
from assay.config import UsageError
from assay.osvscan import remedy
from assay.output import run_dir_for
from assay.runs import read_document

NO_UPGRADES = "no dependency upgrades needed for this run"


def _inventory_facts(findings: Path) -> dict[tuple[str, str, str], dict[str, Any]]:
    try:
        raw = json.loads((run_dir_for(findings) / "supply-chain" / "inventory.json").read_text())
    except (OSError, ValueError):
        return {}
    return remedy.facts_from_inventory(raw)


def load(findings: Path) -> dict[str, Any]:
    """`{run, items, computed}` for the findings.json at `findings`; `computed` is `scan` when the
    run carries its own list and `read` when it is computed here. `UsageError` when unreadable."""
    document = read_document(findings)
    stored = document.get("remediation")
    if isinstance(stored, list):
        items, computed = stored, "scan"
    else:
        live = remedy.build_live(document.get("findings") or [], _inventory_facts(findings))
        items, computed = live, "read"
    enriched = [remediation.enrich_item(i) for i in items]
    return {"run": findings.resolve().parent.name, "items": enriched, "computed": computed}


def render(payload: dict[str, Any], *, commands: bool = False) -> str:
    items = payload["items"]
    if not items:
        return NO_UPGRADES
    if not commands:
        lines = remedy.summary_lines(items, None)
        return "\n".join(lines) if lines else NO_UPGRADES
    lines = [remedy.header(items)]
    for item in items:
        lines.append(remedy.line(item))
        cmd = item.get("command")
        if cmd:
            lines.append(f"    run: {cmd}")
        override = item.get("override")
        if override:
            lines.append(f"    override: {override}")
    return "\n".join(lines)


def resolve(arg: str | None, repo: Path) -> Path:
    """The findings.json of `arg`: a run id, run folder, findings.json or scanned folder; the
    newest run of `repo` when `arg` is None. `UsageError` when there is none."""
    from assay.runs import default_run_id, resolve_findings_arg, resolve_run, resolve_run_arg

    if arg is None:
        newest = default_run_id(repo)
        found = resolve_run(repo, newest) if newest else None
        if found is None:
            raise UsageError(f"no run in {repo / '.assay' / 'runs'}")
        return found
    try:
        return resolve_run_arg(arg, repo)
    except UsageError:
        path = Path(arg).expanduser()
        if path.is_dir():
            return resolve_findings_arg(path)
        raise
