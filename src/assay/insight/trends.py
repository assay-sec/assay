"""The trend series: one point per run, derived from each `findings.json`, never stored
(web-redesign door 4). `rejected` findings are left out of every count."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from assay.cli_clean import clean
from assay.config import UsageError
from assay.insight.cache import DOCS
from assay.report.groups import KINDS
from assay.runs import GATE_NAMES, SEVERITIES, is_scoped, resolve_run, run_ids, skipped_of

MAX_RUNS = 50


def trend_point(run_id: str, doc: dict[str, Any]) -> dict[str, Any]:
    live = [f for f in doc.get("findings", []) if f.get("state") != "rejected"]
    counts = dict.fromkeys(SEVERITIES, 0)
    kinds = dict.fromkeys(KINDS, 0)
    for f in live:
        if f.get("severity") in counts:
            counts[f["severity"]] += 1
        if f.get("kind") in kinds:
            kinds[f["kind"]] += 1
    run = doc.get("run") or {}
    commit = (doc.get("target") or {}).get("commit")
    return {
        "id": run_id,
        "date": run.get("finished_at"),
        "commit": str(commit)[:7] if commit else None,
        "total": len(live),
        "counts": counts,
        "kinds": kinds,
        "gate": GATE_NAMES.get(run.get("exit_code"), "incomplete"),
    } | skipped_of(doc)


def build_trends(repo: Path, limit: int = MAX_RUNS) -> dict[str, Any]:
    """The `limit` most recent runs (1 to 50), oldest first. A run whose `findings.json` cannot
    be read is skipped; `truncated` says that older runs were left out."""
    if not 1 <= limit <= MAX_RUNS:
        raise UsageError(f"limit must be between 1 and {MAX_RUNS}")
    points: list[dict[str, Any]] = []
    truncated = False
    for run_id in run_ids(repo):  # newest first
        path = resolve_run(repo, run_id)
        if path is None:
            continue
        try:
            doc = DOCS.read(path)
        except UsageError:
            continue
        if is_scoped(doc):  # triggers: a few files would read as a drop in the trend
            continue
        if len(points) == limit:
            truncated = True
            break
        points.append(trend_point(run_id, doc))
    points.reverse()
    return {"runs": points, "truncated": truncated}


def render_trends(trends: dict[str, Any]) -> str:
    """One line per run: `id  date  commit  total  C/H/M/L/I  gate`."""
    lines = []
    for p in trends["runs"]:
        split = "/".join(str(p["counts"][s]) for s in SEVERITIES)
        lines.append(
            f"{p['id']}  {p['date'] or '-'}  {p['commit'] or '-'}  {p['total']}  {split}  "
            f"{p['gate']}"
        )
    return clean("\n".join(lines))
