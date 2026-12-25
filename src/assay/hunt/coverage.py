"""The hunter coverage matrix (AD-325): which endpoints the scan knew and the hunter never reached.
Built only from facts a tool wrote: `dast/urls.txt` (the scan), the recorder's live exchanges and
the candidates' stored locations, never from model text or the commands log. Advisory: it changes no
finding, state or gate verdict (criterion 38). Pure, plus one reader and one writer."""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from assay.hunt.candidate import Candidate
from assay.redact import Redactor

ATTEMPTED, NOT_ATTEMPTED, NOT_RECORDED = "attempted", "not_attempted", "not_recorded"
NOT_ATTEMPTED_JSON_MAX = 50  # criterion 36
NO_URL_LIST = "no scan url list"


def path_of(url_or_path: str) -> str:
    """The coverage key: the exact URL path, query removed (assumption: simplest rule to check)."""
    return urlsplit(url_or_path.strip()).path or "/"


def known_paths(urls_text: str | None) -> list[str] | None:
    """The distinct paths of `dast/urls.txt` in file order, or None when the file is missing."""
    if urls_text is None:
        return None
    seen: dict[str, None] = {}
    for line in urls_text.splitlines():
        if line.strip():
            seen.setdefault(path_of(line), None)
    return list(seen)


def build(
    urls_text: str | None,
    live_paths: list[str] | None,
    candidates: Iterable[Candidate],
    cells: dict[str, list[dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    """The matrix. `live_paths` has one entry per recorded live exchange, or is None when the run
    was not recorded (an https target): rows then say `not_recorded`, never `not_attempted`.
    `cells` (hunt-tasks, criterion 53) are the tasks' states by path.
    `known` counts the known paths, `attempted` those among them with one or more requests."""
    known = known_paths(urls_text)
    recorded = live_paths is not None
    requests: dict[str, int] = {}
    for p in live_paths or []:
        requests[path_of(p)] = requests.get(path_of(p), 0) + 1
    classes: dict[str, list[str]] = {}
    for c in candidates:
        loc = c.location
        if "url" in loc:
            cwes = classes.setdefault(path_of(loc["url"]), [])
            if c.cwe not in cwes:
                cwes.append(c.cwe)
    order = list(known or [])
    order += [p for p in requests if p not in (known or [])]
    order += [p for p in classes if p not in order]
    order += [p for p in (cells or {}) if p not in order]
    rows: list[dict[str, Any]] = []
    for p in order:
        n = requests.get(p, 0)
        status = ATTEMPTED if n else NOT_ATTEMPTED
        if not recorded:
            status = NOT_RECORDED
        rows.append(
            {
                "path": p,
                "known": p in (known or []),
                "requests": n,
                "classes": sorted(classes.get(p, [])),
                "status": status,
                **({"cells": cells[p]} if cells and p in cells else {}),
            }
        )
    known_rows = [r for r in rows if r["known"]]
    missed = [r["path"] for r in known_rows if r["status"] == NOT_ATTEMPTED]
    return {
        "recorded": recorded,
        "url_list": known is not None,
        "note": None if known is not None else NO_URL_LIST,
        "known": len(known_rows),
        "attempted": sum(1 for r in known_rows if r["status"] == ATTEMPTED),
        "not_attempted": len(missed),
        "not_attempted_paths": missed[:NOT_ATTEMPTED_JSON_MAX],
        "rows": rows,
    }


def summary(matrix: dict[str, Any]) -> str:
    """Criterion 36: the summary line."""
    if not matrix["recorded"]:
        return "  coverage: not recorded (the target is not http)"
    if not matrix["url_list"]:
        return f"  coverage: {NO_URL_LIST}, {len(matrix['rows'])} paths recorded"
    return (
        f"  coverage: {matrix['known']} endpoints known, {matrix['attempted']} attempted, "
        f"{matrix['not_attempted']} not attempted"
    )


def counts(matrix: dict[str, Any]) -> dict[str, Any]:
    """What `--json` and the ledger carry: the numbers and the first 50 not attempted paths."""
    return {
        "recorded": matrix["recorded"],
        "url_list": matrix["url_list"],
        "known": matrix["known"],
        "attempted": matrix["attempted"],
        "not_attempted": matrix["not_attempted"],
        "not_attempted_paths": list(matrix["not_attempted_paths"]),
    }


def read_urls(run_dir: Path) -> str | None:
    path = run_dir / "dast" / "urls.txt"
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return None


def write(hunt_dir: Path, matrix: dict[str, Any], redactor: Redactor) -> None:
    hunt_dir.mkdir(parents=True, exist_ok=True)
    text = json.dumps(redactor.walk(matrix), indent=2, ensure_ascii=False) + "\n"
    (hunt_dir / "coverage.json").write_text(text, encoding="utf-8")


def write_recordings(
    hunt_dir: Path, exchanges: list[dict[str, Any]] | None, redactor: Redactor
) -> None:
    """`hunt/recordings/<label>.jsonl`: the exchanges per run label (`live` for the session)."""
    if exchanges is None:
        return
    out = hunt_dir / "recordings"
    out.mkdir(parents=True, exist_ok=True)
    by_label: dict[str, list[dict[str, Any]]] = {}
    for item in exchanges:
        by_label.setdefault(str(item.get("label") or "live").replace(":", "_"), []).append(item)
    for label, items in by_label.items():
        lines = [json.dumps(redactor.walk(i), ensure_ascii=False) for i in items]
        (out / f"{label}.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
