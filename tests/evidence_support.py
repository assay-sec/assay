"""A recorded hunter run for the finding-evidence tests: the juice-shop SQL injection
`5fbda7ce27e02e07` (real files, trimmed) copied under `findings.run/hunt/` of a run folder."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from tests.web_support import RUN_B, document, write_run

FIXTURE = Path(__file__).parent / "fixtures" / "evidence" / "hunt"
SQLI = "5fbda7ce27e02e07"
RUN = RUN_B


def hunter_finding(**kw: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": SQLI,
        "kind": "dast",
        "severity": "high",
        "state": "needs_validation",
        "title": "SQL injection in GET /rest/products/search (parameter q)",
        "rule_id": None,
        "sources": [{"tool": "hunter", "rule_id": None}],
        "location": {
            "method": "GET",
            "url": "http://juice-shop:3000/rest/products/search",
            "param": "q",
        },
        "references": {"cve": None, "cwe": ["CWE-89"]},
        "evidence": "The q parameter is concatenated into a SQL query; a quote breaks it.",
        "poc": {
            "path": f"findings.run/hunt/pocs/{SQLI}.sh",
            "replayed": True,
            "runs": 3,
            "passed": 3,
            "reliability": "full",
            "oracle": {"result": "corroborated", "check": "sql_error_signature", "detail": None},
            "quotes": {
                "result": "not_found",
                "checked": 1,
                "found": 0,
                "not_found": 1,
                "not_assessed": 0,
                "items": [
                    {
                        "method": "GET",
                        "path": "/rest/products/search",
                        "state": "not_found",
                        "detail": None,
                    }
                ],
            },
        },
        "grounding": {
            "v": 1,
            "advisory": {
                "status": "supported",
                "confidence": "medium",
                "gaps": ["single_tool", "no_source"],
            },
        },
        "noise": {
            "v": 1,
            "hint": "likely_real",
            "score": 75,
            "signals": [
                {"code": "poc_replayed", "effect": "real", "weight": 25, "reason": "replayed"}
            ],
            "floor": "poc_replayed",
            "duplicate_of": None,
        },
    }
    base.update(kw)
    return base


def make_hunt_repo(tmp_path: Path, findings: list[dict[str, Any]] | None = None) -> Path:
    """A repo whose one run holds the hunter finding and the recorded hunt files."""
    repo = tmp_path / "repo"
    repo.mkdir(parents=True)
    path = write_run(repo, RUN, document(findings if findings is not None else [hunter_finding()]))
    shutil.copytree(FIXTURE, path.parent / "findings.run" / "hunt")
    return repo


def hunt_dir(repo: Path) -> Path:
    return repo / ".assay" / "runs" / RUN / "findings.run" / "hunt"


def write_recording(repo: Path, name: str, records: list[dict[str, Any]]) -> None:
    out = hunt_dir(repo) / "recordings"
    out.mkdir(parents=True, exist_ok=True)
    (out / name).write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
