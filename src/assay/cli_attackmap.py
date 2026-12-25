"""`assay attack` (attack-map S2, door 4): the MITRE ATT&CK tactic matrix of a run, from the
techniques its findings carry or, for an older run, computed on read from their CWEs. Display
only. Exit 0, or 2 for an unknown run."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import typer

from assay import fixes
from assay.attackmap import matrix
from assay.config import UsageError
from assay.gate import EXIT_USAGE


def attack_command(
    run: str | None = typer.Argument(
        None,
        help="A run id, run folder, findings.json or scanned folder (default: the latest run).",
    ),
    repo: Path = typer.Option(
        Path("."), "--repo", help="The repository whose .assay/ holds the runs."
    ),
    as_json: bool = typer.Option(False, "--json", help="Machine-readable output."),
) -> None:
    """Tactics in ATT&CK kill-chain order, each with its techniques and the number of findings,
    then `unmapped: N` (a CWE with no technique) and `no CWE: M`. Needs `assay intel update
    --source cwe --source capec --source attack` for runs scanned before it. Exit 0, or 2 for
    an unknown run."""
    try:
        payload = matrix.load(fixes.resolve(run, repo.resolve()))
    except UsageError as exc:
        print(f"assay: error: {exc}", file=sys.stderr)
        raise typer.Exit(EXIT_USAGE) from exc
    typer.echo(json.dumps(payload, indent=2) if as_json else matrix.render(payload))
