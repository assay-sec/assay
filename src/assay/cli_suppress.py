"""`assay suppress add|list|remove|expire-check` (suppressions, AD-108). The only writer of a
suppression is a command the user runs: it asks on a terminal and needs `--yes` elsewhere. Exit 0,
1 (`expire-check` found an expired suppression) or 2 (any refusal)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import typer

from assay import suppress
from assay.config import UsageError
from assay.gate import EXIT_GATE, EXIT_USAGE

suppress_app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Accept a risk or mark a false positive so the gate stops counting it, in "
    "~/.assay/suppressions/ (never read from the scanned repository).",
)

REPO_HELP = "The repository whose .assay/ holds the runs (default: current directory)."
FILE_HELP = "Use this suppression file instead of the one under ~/.assay/suppressions/."


def _fail(message: str) -> typer.Exit:
    print(f"assay: error: {message}", file=sys.stderr)
    return typer.Exit(EXIT_USAGE)


def _is_tty() -> bool:
    return sys.stdin.isatty()


def _file(repo: Path, file: Path | None) -> Path | None:
    if file is not None:
        suppress.check_outside(file, repo)
    return file


@suppress_app.command("add")
def add(
    finding: str | None = typer.Option(None, "--finding", help="A finding id."),
    rule: str | None = typer.Option(None, "--rule", help="A rule id (not for critical findings)."),
    path: str | None = typer.Option(
        None, "--path", help="A gitignore-style glob (not for critical findings)."
    ),
    status: str = typer.Option(..., "--status", help=" or ".join(suppress.STATUSES)),
    reason: str = typer.Option(
        "", "--reason", help="Why, 10 to 500 characters (kept in the file, masked)."
    ),
    until: str | None = typer.Option(
        None, "--until", help="YYYY-MM-DD, or `never` (only for a false positive on one finding)."
    ),
    owner: str | None = typer.Option(None, "--owner", help="Who decided (default: your user)."),
    repo: Path = typer.Option(Path("."), "--repo", help=REPO_HELP),
    suppressions: Path | None = typer.Option(None, "--suppressions", help=FILE_HELP),
    yes: bool = typer.Option(False, "--yes", help="Do not ask (required without a terminal)."),
    as_json: bool = typer.Option(False, "--json", help="Machine-readable output."),
) -> None:
    """Write a suppression. It changes the gate: the matching findings stop failing --fail-on
    until the date, and stay listed. A verified credential is never suppressed."""
    given = [(k, v) for k, v in (("finding", finding), ("rule", rule), ("path", path)) if v]
    try:
        if len(given) != 1:
            raise UsageError("give exactly one of --finding, --rule or --path")
        repo = repo.resolve()
        prepared = suppress.prepare_add(
            repo,
            given[0][0],
            given[0][1],
            status,
            reason,
            until,
            owner,
            file=_file(repo, suppressions),
            now=suppress.utc_now(),
        )
        entry = prepared.entry
        until_text = entry["until"] or "never"
        extra = (
            f"matches {prepared.matches_latest} finding(s) in the latest run"
            if prepared.matches_latest is not None
            else None
        )
        if not yes:
            if not _is_tty():
                raise UsageError("confirmation needed: pass --yes")
            shown = (
                f'{entry["id"]} "{suppress.escape_text(prepared.title)}" ({prepared.severity})'
                if prepared.title is not None
                else f"{entry['id']} {suppress.escape_text(suppress.scope_label(entry))}"
            )
            if extra:
                typer.echo(extra)
            if not typer.confirm(f"Suppress {shown} until {until_text}", default=False):
                typer.echo("not written")
                raise typer.Exit(0)
        suppress.add_entry(repo, prepared)
    except UsageError as exc:
        raise _fail(str(exc)) from exc
    for warning in prepared.warnings:
        print(f"assay: warning: {warning}", file=sys.stderr)
    if as_json:
        typer.echo(
            json.dumps({**entry, "replaced": prepared.replaced, "matches": prepared.matches_latest})
        )
        return
    typer.echo(
        f"{entry['id']}  {entry['status']}  {suppress.escape_text(suppress.scope_label(entry))}  "
        f"until {until_text}" + ("  replaced" if prepared.replaced else "")
    )
    if extra:
        typer.echo(extra)


def render(rows: list[dict]) -> str:
    if not rows:
        return "no suppressions"
    lines = []
    for r in rows:
        stale = "stale" if r["matches"] == 0 else f"matches {r['matches']}"
        lines.append(
            f"{r['id']}  {r['status']}  {suppress.escape_text(suppress.scope_label(r))}  "
            f"{r['state']}  until {r['until'] or 'never'}  {stale}  "
            f"owner {suppress.escape_text(r['owner']) or '-'}  "
            f"{json.dumps(suppress.escape_text(r['reason']), ensure_ascii=False)}"
        )
    return "\n".join(lines)


def _rows(repo: Path, file: Path | None) -> tuple[list[dict], str]:
    repo = repo.resolve()
    file = _file(repo, file)
    rows, loaded = suppress.listing(repo, file, suppress.utc_now())
    if loaded.fatal is not None:
        print(f"suppressions ignored: {loaded.fatal}", file=sys.stderr)
    for warning in loaded.warnings:
        print(warning, file=sys.stderr)
    return rows, "file" if file is not None else "home"


@suppress_app.command("list")
def list_(
    repo: Path = typer.Option(Path("."), "--repo", help=REPO_HELP),
    suppressions: Path | None = typer.Option(None, "--suppressions", help=FILE_HELP),
    as_json: bool = typer.Option(False, "--json", help="Machine-readable output."),
) -> None:
    """List the suppressions of the repository with their state and how many findings of the
    latest run each matches (0 is `stale`)."""
    try:
        rows, source = _rows(repo, suppressions)
    except UsageError as exc:
        raise _fail(str(exc)) from exc
    typer.echo(
        json.dumps({"entries": rows, "source": source}, indent=2) if as_json else render(rows)
    )


@suppress_app.command("remove")
def remove(
    sup_id: str = typer.Argument(..., help="The suppression id (sup-...)."),
    repo: Path = typer.Option(Path("."), "--repo", help=REPO_HELP),
    suppressions: Path | None = typer.Option(None, "--suppressions", help=FILE_HELP),
) -> None:
    """Delete a suppression: the next scan counts its findings again."""
    try:
        repo = repo.resolve()
        suppress.remove_entry(repo, sup_id, _file(repo, suppressions))
    except UsageError as exc:
        raise _fail(str(exc)) from exc
    typer.echo(f"removed {sup_id}")


@suppress_app.command("expire-check")
def expire_check(
    within: int = typer.Option(
        suppress.EXPIRING_DAYS, "--within", help="List suppressions expiring in this many days."
    ),
    repo: Path = typer.Option(Path("."), "--repo", help=REPO_HELP),
    suppressions: Path | None = typer.Option(None, "--suppressions", help=FILE_HELP),
    as_json: bool = typer.Option(False, "--json", help="Machine-readable output."),
) -> None:
    """Exit 1 when a suppression has expired, 0 otherwise; the ones expiring within --within
    days are listed and do not fail."""
    try:
        if not 1 <= within <= 365:
            raise UsageError("--within must be between 1 and 365")
        rows, _ = _rows(repo, suppressions)
    except UsageError as exc:
        raise _fail(str(exc)) from exc
    expired, expiring = suppress.expire_check(rows, within, suppress.utc_now())
    if as_json:
        typer.echo(
            json.dumps({"expired": expired, "expiring": expiring, "within_days": within}, indent=2)
        )
    else:
        for r in expired:
            typer.echo(
                f"expired   {r['id']}  {suppress.escape_text(suppress.scope_label(r))}  "
                f"until {r['until']}"
            )
        for r in expiring:
            typer.echo(
                f"expiring  {r['id']}  {suppress.escape_text(suppress.scope_label(r))}  "
                f"until {r['until']}"
            )
        if not expired and not expiring:
            typer.echo("no expired or expiring suppressions")
    raise typer.Exit(EXIT_GATE if expired else 0)
