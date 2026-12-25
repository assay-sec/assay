"""Regression tests for Wave 1 CI/CD, Action, incremental scan, and SARIF fixes."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from assay import gate, sarif
from assay.config import OPT_IN_TOOLS, default_tools
from assay.speed import budget, incremental


def _finding(fid: str, path: str, tool: str = "semgrep") -> dict[str, Any]:
    return {
        "id": fid,
        "kind": "sast",
        "severity": "high",
        "state": "needs_validation",
        "title": "SQL injection",
        "rule_id": "python.sqli",
        "location": {"path": path, "line": 10},
        "sources": [{"tool": tool}],
        "references": {"cwe": ["CWE-89"]},
    }


def test_codeql_is_opt_in_so_default_quickstart_succeeds() -> None:
    assert "codeql" in OPT_IN_TOOLS
    assert "codeql" not in default_tools()


def test_incremental_holds_unchanged_base_findings_as_not_rechecked() -> None:
    base = {
        "coverage": [{"tool": "semgrep", "kind": "sast", "status": "ran"}],
        "findings": [
            _finding("f-unchanged", "src/unchanged.py"),
            _finding("f-changed", "src/changed.py"),
        ],
    }
    current = {
        "run": {
            "speed": {
                "incremental": True,
                "incremental_detail": {
                    "active": True,
                    "files": 1,
                    "paths": ["src/changed.py"],
                },
            }
        },
        "coverage": [{"tool": "semgrep", "kind": "sast", "status": "ran"}],
        "findings": [],
    }
    held = gate.not_rechecked(base, current)
    assert [(f["id"], t) for f, t in held] == [("f-unchanged", "semgrep")]


def test_incremental_decision_records_paths() -> None:
    dec = incremental.Decision(active=True, reason="", base="abc123", files=("a.py", "b.py"))
    payload = dec.to_json()
    assert payload["files"] == 2
    assert payload["paths"] == ["a.py", "b.py"]


def test_sarif_adds_cwe_tags_and_avoids_bogus_container_uri(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    doc: dict[str, Any] = {
        "run": {"assay_version": "0.1.0", "exit_code": 1},
        "target": {"source": "/src", "commit": "deadbeef"},
        "coverage": [],
        "tools": {},
        "findings": [_finding("f1", "src/app.py")],
    }
    monkeypatch.delenv("GITHUB_SERVER_URL", raising=False)
    monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)
    out = sarif.to_sarif(doc)
    rule = out["runs"][0]["tool"]["driver"]["rules"][0]
    assert "external/cwe/cwe-89" in rule["properties"]["tags"]
    prov = out["runs"][0]["versionControlProvenance"][0]
    assert "repositoryUri" not in prov

    monkeypatch.setenv("GITHUB_SERVER_URL", "https://github.com")
    monkeypatch.setenv("GITHUB_REPOSITORY", "assay-sec/assay")
    out2 = sarif.to_sarif(doc)
    assert out2["runs"][0]["versionControlProvenance"][0]["repositoryUri"] == (
        "https://github.com/assay-sec/assay"
    )


def test_budget_cgroup_cores_caps_default_jobs(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(budget, "_cgroup_cores", lambda: 2)
    monkeypatch.setattr(budget.os, "cpu_count", lambda: 64)
    assert budget.default_jobs() == 1
    monkeypatch.setattr(budget, "_cgroup_cores", lambda: 4)
    assert budget.default_jobs() == 3
