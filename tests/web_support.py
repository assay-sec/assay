"""Helpers for the web-mode tests: a repository with runs and an authenticated test client."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from starlette.testclient import TestClient

from assay.web.app import create_app
from assay.web.deps import WebDeps
from assay.web.security import Auth, cookie_name

PORT = 41234
ORIGIN = f"http://127.0.0.1:{PORT}"
RUN_A = "2026-11-18T10-00-00Z"
RUN_B = "2026-11-19T10-00-00Z"


def fid(n: int) -> str:
    return f"{n:016x}"


def finding(n: int, severity: str = "high", **kw: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": fid(n),
        "kind": "sast",
        "severity": severity,
        "state": "needs_validation",
        "title": f"title {n}",
        "rule_id": "rule.x",
        "sources": [{"tool": "semgrep", "rule_id": "rule.x"}],
        "location": {"path": f"src/f{n}.py", "line": n},
        "references": {"cve": None, "cwe": []},
    }
    base.update(kw)
    return base


def document(findings: list[dict[str, Any]], exit_code: int = 1) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "run": {
            "assay_version": "0.1.0",
            "started_at": "2026-11-19T10:00:00+00:00",
            "finished_at": "2026-11-19T10:05:00+00:00",
            "exit_code": exit_code,
            "exit_reason": "gate failed" if exit_code else "passed",
        },
        "target": {"source": "/work/app", "commit": "abc1234def", "ref": None},
        "tools": [{"name": "semgrep", "version": "1"}],
        "findings": findings,
        "coverage": [{"tool": "semgrep", "kind": "sast", "status": "ran", "reason": None}],
    }


def write_run(repo: Path, run_id: str, doc: dict[str, Any]) -> Path:
    folder = repo / ".assay" / "runs" / run_id
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "findings.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def make_repo(tmp_path: Path) -> Path:
    """A repository with two runs: A has findings 1 (high) and 2 (low); B has 1 (critical) and 3."""
    repo = tmp_path / "repo"
    repo.mkdir(parents=True)
    write_run(repo, RUN_A, document([finding(1, "high"), finding(2, "low")]))
    write_run(repo, RUN_B, document([finding(1, "critical"), finding(3, "medium")], exit_code=0))
    return repo


def make_client(
    repo: Path, deps: WebDeps | None = None, authed: bool = True
) -> tuple[TestClient, Auth]:
    auth = Auth()
    app = create_app(repo, PORT, auth, deps)
    client = TestClient(app, base_url=ORIGIN)
    if authed:
        client.cookies.set(cookie_name(PORT), auth.exchange(auth.token) or "")
    return client, auth


def post_headers() -> dict[str, str]:
    return {"Origin": ORIGIN}


# -- the chat (web-mode S3-S5): a scripted driver in place of a model --------------------------

HUNT_YAML = """hunt:
  driver: claude-code
  model: sonnet
  max_minutes: 5
  max_steps: 10
  max_usd: 0.5
"""
SECRET = "sk-ant-api03-SUPERSECRETVALUE1234567890"


def write_hunt_config(repo: Path, extra: str = "") -> None:
    (repo / "assay.yaml").write_text(HUNT_YAML + extra, encoding="utf-8")
    (repo / "src").mkdir(exist_ok=True)
    (repo / "src" / "app.py").write_text("print('hello')\n", encoding="utf-8")
