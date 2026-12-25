"""Shared helpers for the suppressions tests: a scan whose only tool returns the findings the
test chooses, a fixed clock, and the CLI runner. Every test runs under a temporary
`ASSAY_HOME` (conftest)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from typer.testing import CliRunner

from assay.cli import app
from assay.config import ScanOptions
from assay.model import Finding, Source
from assay.suppress import default_file
from assay.tools.base import ToolRun
from tests.conftest import CliRun, FakeRunner, run_cli

NOW = datetime(2026, 11, 20, 12, 0, tzinfo=UTC)
TODAY = NOW.date()
LEAK = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"[:36]
CLI = CliRunner()


def day(offset: int) -> str:
    return (TODAY + timedelta(days=offset)).isoformat()


def make_finding(
    n: int,
    severity: str = "high",
    kind: str = "sca",
    state: str = "confirmed",
    rule: str | None = None,
    path: str = "package-lock.json",
    title: str | None = None,
) -> Finding:
    return Finding(
        id=f"{n:016x}",
        kind=kind,
        severity=severity,
        state=state,
        title=title or f"finding {n}",
        rule_id=rule or f"RULE-{n}",
        sources=[Source("trivy", rule or f"RULE-{n}")],
        location={"path": path},
    )


def fake_static(findings: list[Finding]) -> list:
    def run(_ctx):
        return ToolRun("trivy", ["sca", "secret"], findings=list(findings))

    return [("trivy", ["sca", "secret"], run)]


def scan(
    repo: Path,
    findings: list[Finding],
    now: datetime = NOW,
    **opts: object,
) -> CliRun:
    options = ScanOptions(target=str(repo), tools=["trivy"], **opts)  # type: ignore[arg-type]
    return run_cli(
        options,
        FakeRunner({}),
        static_tools=fake_static(findings),
        now=lambda: now,
    )


def latest_document(repo: Path) -> dict:
    runs = sorted((repo / ".assay" / "runs").iterdir())
    return json.loads((runs[-1] / "findings.json").read_text(encoding="utf-8"))


def make_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "proj"
    repo.mkdir()
    (repo / "a.txt").write_text("x\n")
    return repo


def suppress(repo: Path, *args: str, yes: bool = True):
    argv = ["suppress", *args]
    if args[0] == "add" and yes and "--yes" not in args:
        argv.append("--yes")
    if args[0] in ("add", "list", "remove", "expire-check") and "--repo" not in args:
        argv += ["--repo", str(repo)]
    return CLI.invoke(app, argv)


def add_finding(repo: Path, f: Finding, *extra: str, status: str = "accepted"):
    return suppress(
        repo,
        "add",
        "--finding",
        f.id,
        "--status",
        status,
        "--reason",
        "reviewed by the team",
        *extra,
    )


def entries(repo: Path) -> list[dict]:
    path = default_file(repo)
    return json.loads(path.read_text(encoding="utf-8"))["entries"] if path.exists() else []
