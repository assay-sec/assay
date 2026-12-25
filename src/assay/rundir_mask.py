"""Masking what the target printed (the scan's `Redactor` only knows values the tools found).

Before the run directory is finalized: credential-looking URL query parameters are masked in the
target's logs and `dast/urls.txt`, then the same Gitleaks pass the hunt uses (`hunt.secrets`)
registers every secret the run directory reveals, and every file is rewritten masked. Without
the binary the scan still runs and the ledger says so."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from assay import runlog
from assay.hunt import secrets
from assay.redact import Redactor, mask_query_secrets, query_secret_values
from assay.runner import Runner


def _target_files(directory: Path) -> list[Path]:
    files = sorted((directory / "target").glob("*.log"))
    files.append(directory / "dast" / "urls.txt")
    return [f for f in files if f.is_file()]


def mask_run_dir(runner: Runner, directory: Path, redactor: Redactor, dynamic: Any) -> list[str]:
    """Returns the notes for the ledger (empty when masking was complete). Without dynamic output
    the only thing to sweep is `logs/*.jsonl`: lines written before the `Redactor` learned a
    value are masked again here, in a static-only scan too."""
    notes: list[str] = []
    swept = dynamic is not None and bool(dynamic.target_logs or dynamic.zap_urls is not None)
    if swept:
        for path in _target_files(directory):
            text = path.read_text(encoding="utf-8", errors="replace")
            redactor.add(*query_secret_values(text))
            masked = mask_query_secrets(text)
            if masked != text:
                path.write_text(masked, encoding="utf-8")
        notes = secrets.sweep(runner, directory, redactor)
    logs = directory / runlog.LOGS_DIR
    if logs.is_dir() and any(logs.glob("*.jsonl")):
        if not swept:  # the whole-directory pass above already read the logs
            note = secrets.register_from(runner, logs, redactor)
            if note and note not in notes:
                notes.append(note)
        runlog.rewrite_masked(logs, redactor)
    return notes


def note_masking_limits(document: dict[str, Any], notes: list[str]) -> None:
    """The dynamic stage's coverage entries carry the note when masking was limited."""
    if not notes:
        return
    hit = False
    for entry in document["coverage"]:
        if entry["kind"] in ("dast", "image") and entry["status"] != "skipped":
            hit = True
            for note in notes:
                if note not in entry.setdefault("notes", []):
                    entry["notes"].append(note)
    if not hit:  # a static-only scan: the first tool that ran carries the note
        runlog.note_ledger(document, notes)
