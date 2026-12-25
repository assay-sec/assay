"""`assay trends`, `assay overview` and `assay finding` (web-redesign criteria 35 to 37 and 61,
AD-089): the dashboard reads the same functions. Exit 0, or 2 for a bad option, an unknown run
or finding or a repository with no run (`assay trends` prints an empty list instead). Text
output replaces control characters."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import typer

from assay.config import UsageError
from assay.gate import EXIT_USAGE
from assay.insight import (
    MAX_RUNS,
    build_finding_detail,
    build_history,
    build_overview,
    build_trends,
    render_finding,
    render_history,
    render_overview,
    render_trends,
)
from assay.runs import default_run_id, resolve_run, resolve_run_arg

REPO_HELP = "The repository whose .assay/ holds the runs (default: current directory)."


def _fail(message: str) -> typer.Exit:
    print(f"assay: error: {message}", file=sys.stderr)
    return typer.Exit(EXIT_USAGE)


def trends_command(
    repo: Path = typer.Option(Path("."), "--repo", help=REPO_HELP),
    limit: int = typer.Option(MAX_RUNS, "--limit", help="How many recent runs, 1 to 50."),
    as_json: bool = typer.Option(False, "--json", help="Machine-readable output."),
) -> None:
    """The findings of each run over time, oldest first: one line per run (id, date, commit,
    total, critical/high/medium/low/info, gate). Rejected findings are not counted. Exit 0, or 2
    for a --limit outside 1..50."""
    if not 1 <= limit <= MAX_RUNS:
        raise _fail(f"--limit must be between 1 and {MAX_RUNS}")
    trends = build_trends(repo.resolve(), limit)
    typer.echo(json.dumps(trends, indent=2) if as_json else render_trends(trends))


def overview_command(
    run: str | None = typer.Argument(
        None, help="A run id, run folder or findings.json (default: the latest run)."
    ),
    repo: Path = typer.Option(Path("."), "--repo", help=REPO_HELP),
    as_json: bool = typer.Option(False, "--json", help="Machine-readable output."),
) -> None:
    """The gate, the severity counts with the change against the previous run, the coverage and
    the top risky items of one run. Exit 0, or 2 for an unknown run or no run in the repository."""
    root = repo.resolve()
    try:
        if run is None:
            newest = default_run_id(root)
            if newest is None:
                raise UsageError(f"no run in {root / '.assay' / 'runs'}")
            findings = resolve_run(root, newest)
            assert findings is not None
        else:
            findings = resolve_run_arg(run, root)
        overview = build_overview(root, findings)
    except UsageError as exc:
        raise _fail(str(exc)) from exc
    typer.echo(json.dumps(overview, indent=2) if as_json else render_overview(overview))


def finding_command(
    finding_id: str = typer.Argument(..., help="The finding id (see `assay overview`)."),
    run: str | None = typer.Option(
        None, "--run", help="A run id, run folder or findings.json (default: the latest run)."
    ),
    repo: Path = typer.Option(Path("."), "--repo", help=REPO_HELP),
    as_json: bool = typer.Option(False, "--json", help="Machine-readable output."),
    full: bool = typer.Option(
        False, "--full", help="Show each recorded body in full (up to 64 KiB) and every step."
    ),
) -> None:
    """One finding with its evidence, the other findings of the run with the same rule (up to 20)
    and its history across the 50 most recent runs. Exit 0, or 2 for an unknown run or finding."""
    root = repo.resolve()
    try:
        if run is None:
            newest = default_run_id(root)
            if newest is None:
                raise UsageError(f"no run in {root / '.assay' / 'runs'}")
            findings = resolve_run(root, newest)
            assert findings is not None
        else:
            findings = resolve_run_arg(run, root)
        detail = build_finding_detail(
            root, findings, finding_id, with_evidence=True, full=full, all_steps=full
        )
    except UsageError as exc:
        raise _fail(str(exc)) from exc
    typer.echo(json.dumps(detail, indent=2) if as_json else render_finding(detail, full))


def history_command(
    repo: Path = typer.Option(Path("."), "--repo", help=REPO_HELP),
    limit: int = typer.Option(MAX_RUNS, "--limit", help="How many recent runs, 1 to 50."),
    as_json: bool = typer.Option(False, "--json", help="Machine-readable output."),
) -> None:
    """How the findings evolve over the runs, oldest first: one line per run (id, date, commit,
    total, critical/high/medium/low/info, gate, +new -fixed =persistent) and one line per finding
    (status, first and last run seen, runs present, severity, id, title). Advisory and read-only:
    suppressed, noise and rejected findings are listed and marked, never dropped; a finding absent
    from a run whose tools did not re-run is `unverified`, not fixed. Exit 0 (also with no run),
    or 2 for a --limit outside 1..50."""
    if not 1 <= limit <= MAX_RUNS:
        raise _fail(f"--limit must be between 1 and {MAX_RUNS}")
    history = build_history(repo.resolve(), limit)
    if not history["runs"]:
        print("assay: no run to show a history of", file=sys.stderr)
    typer.echo(json.dumps(history, indent=2) if as_json else render_history(history))
