"""The run a trigger scan is compared with (criterion 10)."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from assay.config import UsageError
from assay.gate import Baseline
from assay.runs import is_scoped, read_document, resolve_run, run_ids


def unusable(doc: Mapping[str, Any]) -> bool:
    """No tool ran: every tool in the coverage failed or was skipped, so the run proves nothing.
    A run with partial coverage stays usable (AD-105); `gate.introduced` counts the findings of
    the gaps as new. A run with no coverage entries at all carries no evidence either way."""
    coverage = doc.get("coverage") or []
    return bool(coverage) and not any(c.get("status") == "ran" for c in coverage)


def pick_baseline(repo: Path) -> Baseline | None:
    """The newest run with a readable `findings.json`, a `finished_at`, no `run.trigger.scoped`
    and at least one tool that ran (partial coverage is fine): a manual or scheduled full run.
    Older runs never fill in for a newer one that qualifies."""
    for run_id in run_ids(repo):  # newest first
        path = resolve_run(repo, run_id)
        if path is None:
            continue
        try:
            doc = read_document(path)
        except UsageError:
            continue
        if not doc["run"].get("finished_at") or is_scoped(doc) or unusable(doc):
            continue
        return Baseline(run_id, doc)
    return None
