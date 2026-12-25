"""`assay projects list | show | add | forget` (AD-089, AD-261): the registry of scanned projects
under `~/.assay/projects/`. Exit 0 done; 2 usage (unknown key, no run to read)."""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import typer

from assay.alerts import capture, registry, snapshot, store
from assay.alerts.validate import MAX_LABEL, MAX_PATH, clean_text
from assay.config import UsageError
from assay.gate import EXIT_USAGE

projects_app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="The projects assay scanned on this machine, kept privately in ~/.assay/projects/ "
    "(dependency names and versions of public packages; never the git remote or lockfile paths).",
)

KEY_HELP = "A project key, as `assay projects list` prints it."


def registered_ecosystems() -> list[str]:
    """The OSV ecosystems of the inventories of every registered project that OSV publishes a
    dump for (the default of `assay intel update --source osv-db`)."""
    from assay.osvscan.offline import DUMPABLE

    seen: set[str] = set()
    for row in registry.read_index():
        snap = registry.read_snapshot(row["key"])
        for dep in (snap or {}).get("deps") or []:
            if isinstance(dep, list) and dep and isinstance(dep[0], str):
                seen.add(dep[0])
    return [eco for eco in DUMPABLE if eco in seen]


def _fail(message: str) -> typer.Exit:
    print(f"assay: error: {message}", file=sys.stderr)
    return typer.Exit(EXIT_USAGE)


def _emit(payload: dict[str, Any]) -> None:
    print(json.dumps({"v": 1, **payload}, indent=2, ensure_ascii=False))


def _row(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "key": row["key"],
        "label": clean_text(row.get("label"), MAX_LABEL),
        "path": clean_text(row.get("path"), MAX_PATH),
        "last_scan": row.get("last_scan"),
        "deps": row.get("deps", 0),
        "private_count": row.get("private_count", 0),
        "alerts_new": store.new_count(row["key"], datetime.now(UTC)),
    }


def _known(key: str) -> dict[str, Any]:
    try:
        rows = [r for r in registry.read_index() if r["key"] == key]
    except UsageError as exc:
        raise _fail(str(exc)) from exc
    if not rows:
        raise _fail(f"unknown project key: {key} (see `assay projects list`)")
    return rows[0]


@projects_app.command("list")
def list_command(as_json: bool = typer.Option(False, "--json", help="Print JSON.")) -> None:
    """List the registered projects."""
    rows = [_row(r) for r in registry.read_index()]
    if as_json:
        _emit({"projects": rows})
        return
    if not rows:
        print("no projects yet: run `assay scan PATH` or `assay projects add PATH`")
        return
    for r in rows:
        print(
            f"{r['key']}  {r['label']}  last scan {r['last_scan'] or 'unknown'}  "
            f"{r['deps']} deps, {r['private_count']} private  {r['path']}"
        )


@projects_app.command("show")
def show_command(
    key: str = typer.Argument(..., help=KEY_HELP),
    as_json: bool = typer.Option(False, "--json", help="Print JSON."),
) -> None:
    """Show one project: its snapshot counts by ecosystem and the private-package count."""
    row = _known(key)
    snap = registry.read_snapshot(key)
    if snap is None:
        raise _fail(f"the snapshot of {key} is missing: run `assay scan {row.get('path')}`")
    out = {
        "project": _row(row),
        "ecosystems": snapshot.counts_by_ecosystem(snap),
        "private_count": snap.get("private_count", 0),
        "actions": len(snap.get("actions") or []),
        "images": len(snap.get("images") or []),
        "known_ids": len(snap.get("known_ids") or []),
        "commit": (snap.get("project") or {}).get("commit"),
        "run_id": (snap.get("project") or {}).get("run_id"),
        "last_attempt": row.get("last_attempt"),
    }
    if as_json:
        _emit(out)
        return
    shown = _row(row)
    print(f"{key}: {shown['label']} ({shown['path']})")
    print(f"last full scan: {row.get('last_scan')}")
    for eco, count in out["ecosystems"].items():
        print(f"  {eco}: {count}")
    print(f"private packages not stored: {out['private_count']}")
    print(
        f"actions: {out['actions']}  images: {out['images']}  known advisories: {out['known_ids']}"
    )


@projects_app.command("add")
def add_command(
    path: Path = typer.Argument(..., help="A repository that has a full run."),
    as_json: bool = typer.Option(False, "--json", help="Print JSON."),
) -> None:
    """Register a project from its latest full run, without scanning."""
    repo = path.expanduser()
    if not repo.is_dir():
        raise _fail(f"not a directory: {path}")
    try:
        snap = capture.from_latest_run(repo)
        registry.write_snapshot(snap)
    except UsageError as exc:
        raise _fail(str(exc)) from exc
    row = _row(registry.row_of(snap))
    if as_json:
        _emit({"project": row})
    else:
        print(f"registered {row['key']} ({row['deps']} deps, {row['private_count']} private)")


@projects_app.command("forget")
def forget_command(
    key: str = typer.Argument(..., help=KEY_HELP),
    yes: bool = typer.Option(False, "--yes", help="Delete. Without it, only say what would go."),
    as_json: bool = typer.Option(False, "--json", help="Print JSON."),
) -> None:
    """Delete a project's folder and index row (its snapshot and, later, its alerts)."""
    row = _known(key)
    target = registry.project_dir(key)
    if not yes:
        if as_json:
            _emit({"deleted": False, "key": key, "would_delete": str(target)})
        else:
            print(f"would delete {target} and the index row of {_row(row)['label']}; add --yes")
        return
    registry.forget(key)
    if as_json:
        _emit({"deleted": True, "key": key})
    else:
        print(f"forgot {key}")
