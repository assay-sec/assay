"""hunt-tasks S4 (AD-403): what the task states add to the outputs of a hunt: the `cells` of
`coverage.json`, the `--json` key `tasks`, the ledger block and the `# task` header of
`commands.log`. Pure over the rows of `taskrun.document` (a dict per task), so the live run and a
saved `tasks.json` read the same way. Advisory: no finding, state or gate reads any of it."""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from assay.hunt import taskrun
from assay.hunt.tasks import FREE_ID, Task

JSON_ITEMS = 50
STATE_KEYS = ("tested", "clean", "not_tested")


def header(task: Task) -> str:
    """Criterion 60: the line before each task's commands in `hunt/commands.log`."""
    if task.kind == "free":
        return f"# task {FREE_ID}"
    where = " ".join(x for x in (task.method, task.path or task.finding) if x)
    return f"# task {task.id} {task.cls or ''} {where}".replace("  ", " ").rstrip()


def read(hunt_dir: Path) -> dict[str, Any] | None:
    """Criterion 58: `hunt/tasks.json` when it is there, a schema this code knows and well formed;
    else None, and the reader prints nothing for it."""
    try:
        doc = json.loads((hunt_dir / taskrun.TASKS_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(doc, dict) or doc.get("schema") != taskrun.SCHEMA:
        return None
    rows = doc.get("tasks")
    if not isinstance(rows, list) or not all(isinstance(r, dict) and "id" in r for r in rows):
        return None
    return doc


def counts(doc: dict[str, Any]) -> dict[str, Any]:
    """The numbers of the ledger block and `--json`: the queued tasks (the free task is not a
    planned one) by state, and the `not_tested` reasons."""
    queued = [r for r in doc["tasks"] if r.get("kind") != "free"]
    reasons: dict[str, int] = {}
    for r in queued:
        if r.get("state") == "not_tested" and r.get("reason"):
            reasons[r["reason"]] = reasons.get(r["reason"], 0) + 1
    return {
        "mode": doc["mode"],
        "planned": len(queued),
        **{k: sum(1 for r in queued if r.get("state") == k) for k in STATE_KEYS},
        "reasons": dict(sorted(reasons.items())),
    }


def ledger_block(doc: dict[str, Any]) -> dict[str, Any]:
    """Criterion 56."""
    return counts(doc)


def json_block(doc: dict[str, Any]) -> dict[str, Any]:
    """Criterion 55: `ran` is the tasks that started (a slice was granted)."""
    block = counts(doc)
    ran = sum(1 for r in doc["tasks"] if (r.get("budget") or {}).get("steps") is not None)
    return {
        "mode": block["mode"],
        "planned": block["planned"],
        "ran": ran,
        **{k: block[k] for k in STATE_KEYS},
        "reasons": block["reasons"],
        "plan_digest": doc["plan_digest"],
        "items": [
            {k: r.get(k) for k in ("id", "kind", "class", "state", "reason", "spent")}
            for r in doc["tasks"][:JSON_ITEMS]
        ],
    }


def ledger_entries(doc: dict[str, Any]) -> dict[str, Any]:
    """The hunter ledger entry's `tasks` block, plus `context` when there is any."""
    sums = taskrun.context_sums(doc["tasks"])
    return {"tasks": ledger_block(doc), **({"context": sums} if sums else {})}


def json_entries(doc: dict[str, Any]) -> dict[str, Any]:
    """The `--json` hunter keys: `tasks`, plus `context` when there is any."""
    sums = taskrun.context_sums(doc["tasks"])
    return {"tasks": json_block(doc), **({"context": sums} if sums else {})}


def cells(rows: Iterable[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Criterion 53: the cells of each path (exact URL path, as `coverage.json` keys it)."""
    out: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        path = (r.get("target") or {}).get("path")
        if not path:
            continue
        out.setdefault(path, []).append(
            {
                "class": r.get("class"),
                "task": r["id"],
                "state": r["state"],
                "reason": r.get("reason"),
                "evidence": list(r.get("evidence") or []),
            }
        )
    return out


def live_paths(recording: Iterable[dict[str, Any]] | None) -> list[str] | None:
    """Criterion 54: one entry per exchange labelled `live` or `task:*` (the free task's
    included), never `setup`; None when the run is not recorded."""
    if recording is None:
        return None
    return [
        str(e["path"])
        for e in recording
        if e.get("label") == "live" or str(e.get("label")).startswith("task:")
    ]
