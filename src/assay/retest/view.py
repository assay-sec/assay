"""Criteria 21-25: what the readers (`assay finding`, `assay history`) show of the retests of a
finding. `.assay/` is untrusted input (AD-095): a result file that is not a regular file of this
Assay (signed, schema 1, closed lists, the right finding) is skipped without a word."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from assay.retest import reasons, store

MAX_SHOWN = 5
MAX_BYTES = 64 * 1024
_AT = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:[+-]\d\d:\d\d|Z)?$")


def _valid(doc: Any, finding_id: str) -> bool:
    if not isinstance(doc, dict) or doc.get("schema") != store.SCHEMA:
        return False
    if doc.get("finding") != finding_id or doc.get("result") not in reasons.RESULTS:
        return False
    reason = doc.get("reason")
    if doc["result"] == reasons.CANNOT_CONFIRM:
        if reason not in reasons.REASONS:
            return False
    elif reason is not None:
        return False
    for key in ("runs", "passed"):
        value = doc.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 5:
            return False
    same = (
        (doc.get("target") or {}).get("same_commit")
        if isinstance(doc.get("target"), dict)
        else None
    )
    if same is not None and not isinstance(same, bool):
        return False
    return isinstance(doc.get("at"), str) and bool(_AT.match(doc["at"])) and store.verified(doc)


def _read(path: Path, finding_id: str) -> dict[str, Any] | None:
    try:
        if path.parent.is_symlink() or path.is_symlink() or not path.is_file():
            return None
        if path.stat().st_size > MAX_BYTES:
            return None
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not _valid(doc, finding_id):
        return None
    target = doc.get("target") if isinstance(doc.get("target"), dict) else {}
    return {
        "result": doc["result"],
        "reason": doc["reason"],
        "runs": doc["runs"],
        "passed": doc["passed"],
        "at": doc["at"],
        "same_commit": target.get("same_commit"),
    }


def read_results(repo: Path, finding_id: str, limit: int = MAX_SHOWN) -> list[dict[str, Any]]:
    """The newest valid results of a finding, newest first, at most `limit`."""
    if not store.ID_RE.match(finding_id):
        return []
    base = store.retests_dir(repo) / finding_id
    try:
        if base.is_symlink() or not base.is_dir():
            return []
        folders = sorted(
            (p for p in base.iterdir() if p.is_dir()), key=lambda p: p.name, reverse=True
        )
    except OSError:
        return []
    found: list[dict[str, Any]] = []
    for folder in folders:
        row = _read(folder / "result.json", finding_id)
        if row is not None:
            found.append(row)
        if len(found) == limit:
            break
    return found


def line(row: dict[str, Any]) -> list[str]:
    """Criterion 22: the text lines of one result."""
    out = [f"retest: {row['result']} ({row['passed']} of {row['runs']} runs, {row['at'][:10]})"]
    if row["result"] in (reasons.FIXED, reasons.CANNOT_CONFIRM):
        out.append("  (not a scan: findings.json is unchanged)")
    return out
