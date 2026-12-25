"""`assay retest <finding_id>`: replay the stored PoC of an earlier finding with no model."""

from __future__ import annotations

from pathlib import Path

import typer

from assay.cli_insight import REPO_HELP


def retest_command(
    finding_id: str = typer.Argument(..., help="The finding id (see `assay overview`)."),
    run: str | None = typer.Option(
        None,
        "--run",
        help="A run id, run folder or findings.json (default: the newest run holding the id "
        "with a stored PoC).",
    ),
    repo: Path = typer.Option(Path("."), "--repo", help=REPO_HELP),
    config: Path | None = typer.Option(
        None, "--config", help="assay.yaml with the `run` recipe (default: the repo's)."
    ),
    runs: int | None = typer.Option(
        None, "--runs", help="PoC runs on fresh targets, 1 to 5 (default: hunt.replay_runs, 3)."
    ),
    as_json: bool = typer.Option(False, "--json", help="One JSON object on stdout."),
) -> None:
    """Experimental. Start the target from the repository as it is now and replay the stored PoC
    of a finding (no model), then record still_reproducible, fixed or cannot_confirm beside the
    run in `.assay/retests/`. The run is never changed. Exit 0 fixed, 1 still reproducible, 2
    usage error, 3 cannot confirm."""
    from assay.retest.run import run_retest

    raise typer.Exit(
        run_retest(finding_id, repo, run=run, config=config, runs=runs, as_json=as_json)
    )
