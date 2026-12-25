"""`assay notes set|list` and `assay diff` (web-mode criterion 34, AD-089): the dashboard calls the
same functions. Exit 0, or 2 for an unknown run or finding, a bad status or an empty text."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import typer

from assay.config import UsageError
from assay.gate import EXIT_USAGE
from assay.notes import STATUSES, load_notes, notes_path, render_notes, set_note
from assay.runs import diff_files, render_diff, resolve_run_arg

notes_app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Mark findings as accepted or false_positive, in <repo>/.assay/notes.json. "
    "A note never changes the gate; use assay suppress.",
)

REPO_HELP = "The repository whose .assay/ holds the runs and notes (default: current directory)."


def _fail(message: str) -> typer.Exit:
    print(f"assay: error: {message}", file=sys.stderr)
    return typer.Exit(EXIT_USAGE)


@notes_app.command("set")
def set_(
    finding_id: str = typer.Argument(..., help="The finding id (stable between runs)."),
    status: str = typer.Argument(..., help=" or ".join(STATUSES)),
    text: str = typer.Option(..., "--text", help="Why (kept in notes.json, masked)."),
    repo: Path = typer.Option(Path("."), "--repo", help=REPO_HELP),
    as_json: bool = typer.Option(False, "--json", help="Machine-readable output."),
) -> None:
    """Write the note. It never changes state, severity or the gate exit code: a note never
    changes the gate; use assay suppress."""
    try:
        note = set_note(repo.resolve(), finding_id, status, text)
    except UsageError as exc:
        raise _fail(str(exc)) from exc
    if as_json:
        typer.echo(json.dumps({finding_id: note}, indent=2))
    else:
        typer.echo(f"{finding_id}  {note['status']}  {note['text']}")


@notes_app.command("list")
def list_(
    repo: Path = typer.Option(Path("."), "--repo", help=REPO_HELP),
    as_json: bool = typer.Option(False, "--json", help="Machine-readable output."),
) -> None:
    """List the notes."""
    notes = load_notes(notes_path(repo.resolve()))
    typer.echo(json.dumps(notes, indent=2, sort_keys=True) if as_json else render_notes(notes))


def diff_command(
    base: str = typer.Argument(..., help="The earlier run: id, run folder or findings.json."),
    current: str = typer.Argument(..., help="The later run: id, run folder or findings.json."),
    repo: Path = typer.Option(Path("."), "--repo", help=REPO_HELP),
    as_json: bool = typer.Option(False, "--json", help="Machine-readable output."),
) -> None:
    """Compare two runs by finding id: what entered, what left, what changed severity. Exit 0,
    or 2 for an unknown run."""
    try:
        diff = diff_files(
            resolve_run_arg(base, repo.resolve()), resolve_run_arg(current, repo.resolve())
        )
    except UsageError as exc:
        raise _fail(str(exc)) from exc
    typer.echo(json.dumps(diff, indent=2) if as_json else render_diff(diff))
