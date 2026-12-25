"""`assay fixes` (osv-native, AD-467): the ranked dependency upgrades of a run. Advice only:
nothing is edited and no package manager runs. Exit 0, or 2 for an unknown run or a bad folder."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import typer

from assay import fixes
from assay.config import UsageError
from assay.gate import EXIT_USAGE


def fixes_command(
    run: str | None = typer.Argument(
        None,
        help="A run id, run folder, findings.json or scanned folder (default: the latest run).",
    ),
    repo: Path = typer.Option(
        Path("."), "--repo", help="The repository whose .assay/ holds the runs."
    ),
    as_json: bool = typer.Option(False, "--json", help="Machine-readable output."),
    commands: bool = typer.Option(
        False,
        "--commands",
        "-c",
        help="Include copy-pasteable upgrade commands and transitive override snippets.",
    ),
) -> None:
    """The dependency upgrades that close the most advisories, one line per package:
    `<package> <installed> -> <fix> (fixes N[, major][, via <direct dependency>])`. Read from the
    run's `remediation`, or computed from its findings for an older run. Exit 0, or 2 for an
    unknown run."""
    try:
        payload = fixes.load(fixes.resolve(run, repo.resolve()))
    except UsageError as exc:
        print(f"assay: error: {exc}", file=sys.stderr)
        raise typer.Exit(EXIT_USAGE) from exc
    typer.echo(
        json.dumps(payload, indent=2) if as_json else fixes.render(payload, commands=commands)
    )
