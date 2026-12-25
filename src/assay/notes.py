"""Notes: the user's mark on a finding (`accepted` or `false_positive`, with a text), kept in
`<target>/.assay/notes.json` by finding id. A note never changes `state`, severity or the gate
(AD-007); it is shown next to the finding in the report, the dashboard and the terminal summary."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from assay.config import UsageError
from assay.home import LinkedPath, refuse_links
from assay.output import write_atomic
from assay.redact import mask_secrets
from assay.report.data import make_redactor
from assay.runs import read_document, resolve_run, run_ids

STATUSES = ("accepted", "false_positive")
MAX_TEXT = 1000
NOTES_NAME = "notes.json"


def mask_text(text: str) -> str:
    """The redactor and Assay's own masking pass: a note never keeps a credential."""
    return mask_secrets(make_redactor().text(text))


def notes_path(repo: Path) -> Path:
    return repo / ".assay" / NOTES_NAME


def load_notes(path: Path) -> dict[str, dict[str, Any]]:
    """The notes file, or {} when it is missing or unreadable (a note is never a reason to fail)."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {
        k: {**v, "text": mask_text(v["text"])}  # masked on the way out too (an older file)
        for k, v in data.items()
        if isinstance(v, dict) and v.get("status") in STATUSES and isinstance(v.get("text"), str)
    }


def notes_for_findings(findings: Path) -> dict[str, dict[str, Any]]:
    """The notes of the target a run folder belongs to (`<target>/.assay/runs/<run>/`); {} for a
    findings.json kept elsewhere (`--out`)."""
    run = findings.parent
    if run.parent.name == "runs" and run.parent.parent.name == ".assay":
        return load_notes(run.parent.parent / NOTES_NAME)
    return {}


def finding_known(repo: Path, finding_id: str) -> bool:
    for run_id in run_ids(repo):
        found = resolve_run(repo, run_id)
        if found is None:
            continue
        try:
            doc = read_document(found)
        except UsageError:
            continue
        if any(f.get("id") == finding_id for f in doc.get("findings", [])):
            return True
    return False


def set_note(
    repo: Path,
    finding_id: str,
    status: str,
    text: str,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> dict[str, Any]:
    """Write the note. UsageError (CLI exit 2, HTTP 422) for a bad status, an empty or too long
    text, or a finding that is in no run of the target. The text is masked first."""
    if status not in STATUSES:
        raise UsageError(f"status must be one of: {', '.join(STATUSES)}")
    text = mask_text(text).strip()
    if not text:
        raise UsageError("a note needs a text")
    if len(text) > MAX_TEXT:
        raise UsageError(f"the note text is longer than {MAX_TEXT} characters")
    if not finding_known(repo, finding_id):
        raise UsageError(f"unknown finding {finding_id!r}: it is in no run of {repo}/.assay/runs/")
    path = notes_path(repo)
    try:
        refuse_links(path.parent)
    except LinkedPath as exc:
        raise UsageError(str(exc)) from exc
    notes = load_notes(path)
    note = {"status": status, "text": text, "at": now().astimezone(UTC).isoformat()}
    notes[finding_id] = note
    write_atomic(path, json.dumps(notes, indent=2, ensure_ascii=False, sort_keys=True) + "\n")
    return note


def render_notes(notes: Mapping[str, Mapping[str, Any]]) -> str:
    if not notes:
        return "no notes"
    return "\n".join(f"{fid}  {n['status']}  {n['text']}" for fid, n in sorted(notes.items()))


def summary_lines(
    document: Mapping[str, Any], notes: Mapping[str, Mapping[str, Any]], limit: int = 20
) -> list[str]:
    """Terminal summary lines for the notes that match a finding of this run."""
    hits = [(f, notes[f["id"]]) for f in document.get("findings", []) if f.get("id") in notes]
    if not hits:
        return []
    counts = ", ".join(f"{sum(1 for _, n in hits if n['status'] == s)} {s}" for s in STATUSES)
    lines = [f"notes: {len(hits)} findings marked by you ({counts})"]
    for f, n in hits[:limit]:
        lines.append(f"  {n['status']:<15}{f['severity']:<9}{f['id']}  {f['title']} - {n['text']}")
    if len(hits) > limit:
        lines.append(f"  ... {len(hits) - limit} more (assay notes list)")
    return lines
