"""`assay memory list|show|forget|edit|add` (global-config criterion 15). Exit 0, or 2 for an
unknown id or a refused item. These commands are explicit user actions: they work even when
`memory.enabled` is false (that switch stops the runs from reading and writing memories)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import typer

from assay.config import UsageError
from assay.gate import EXIT_USAGE
from assay.memory import rules
from assay.memory.rules import Memory, MemoryError_
from assay.memory.service import MemoryUse, add_note, edit_memory, memory_use, repo_id

memory_app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Review what Assay learned in ~/.assay/memory/.",
)


def _fail(message: str) -> typer.Exit:
    print(f"assay: error: {message}", file=sys.stderr)
    return typer.Exit(EXIT_USAGE)


def _use(repo: Path | None) -> MemoryUse:
    try:
        use = memory_use(str(repo or Path.cwd()))
    except UsageError as exc:
        raise _fail(str(exc)) from exc
    use.enabled = True
    return use


def _get(use: MemoryUse, memory_id: str) -> Memory:
    found = use.store.get(memory_id)
    if found is None:
        raise _fail(f"no memory with id {memory_id!r}")
    return found


def _line(m: Memory) -> str:
    return f"{m.id}  {rules.describe(m)[2:]}" + ("  (global)" if m.global_ else "")


@memory_app.command("list")
def list_(
    kind: str | None = typer.Option(None, "--kind", help=f"One of {', '.join(rules.KINDS)}."),
    repo: Path | None = typer.Option(None, "--repo", help="Only memories from this repository."),
    rule: str | None = typer.Option(None, "--rule", help="Only memories about this rule id."),
    as_json: bool = typer.Option(False, "--json", help="Machine-readable output."),
) -> None:
    """List the memories, newest first."""
    if kind is not None and kind not in rules.KINDS:
        raise _fail(f"unknown kind {kind!r}; use {', '.join(rules.KINDS)}")
    use = _use(None)
    items = use.store.all()
    if kind:
        items = [m for m in items if m.kind == kind]
    if repo:
        items = [m for m in items if m.source.get("repo") == repo_id(str(repo))]
    if rule:
        items = [m for m in items if m.scope.get("rule") == rule]
    items.sort(key=lambda m: (m.created_at, m.id), reverse=True)
    if as_json:
        typer.echo(json.dumps([m.to_json() for m in items], indent=2))
    else:
        for m in items:
            typer.echo(_line(m))


@memory_app.command()
def show(memory_id: str = typer.Argument(..., help="Memory id.")) -> None:
    """Print one memory as JSON."""
    typer.echo(json.dumps(_get(_use(None), memory_id).to_json(), indent=2))


@memory_app.command()
def forget(memory_id: str = typer.Argument(..., help="Memory id.")) -> None:
    """Delete one memory."""
    use = _use(None)
    _get(use, memory_id)
    use.store.forget(memory_id)
    typer.echo(f"forgot {memory_id}")


@memory_app.command()
def edit(
    memory_id: str = typer.Argument(..., help="Memory id."),
    text: str | None = typer.Option(None, "--text", help="New text (checked again, 500 chars)."),
    global_: bool | None = typer.Option(
        None, "--global/--no-global", help="Make the item valid across repositories (or not)."
    ),
) -> None:
    """Edit the text of a note, or its scope across repositories."""
    use = _use(None)
    memory = _get(use, memory_id)
    use.repo_dir = Path(memory.source["repo"]) if memory.source.get("repo") else None
    if use.repo_dir is not None and not use.repo_dir.is_dir():
        use.repo_dir = None
    try:
        edit_memory(use, memory, text=text, global_=global_)
    except MemoryError_ as exc:
        raise _fail(str(exc)) from exc
    typer.echo(_line(memory))


@memory_app.command()
def add(
    kind: str = typer.Option(..., "--kind", help="false_positive, accepted or preference."),
    text: str = typer.Option(..., "--text", help="The note (up to 500 characters, no code)."),
    rule: str | None = typer.Option(None, "--rule", help="Rule id the note is about."),
    glob: str | None = typer.Option(None, "--glob", help="Generic path glob it applies to."),
    package: str | None = typer.Option(None, "--package", help="Package it is about."),
    repo: Path | None = typer.Option(None, "--repo", help="Source repository (default: cwd)."),
    global_: bool = typer.Option(False, "--global", help="Valid across repositories."),
) -> None:
    """Add a note of your own."""
    use = _use(repo)
    try:
        memory = add_note(
            use, kind, text, rule=rule, path_glob=glob, package=package, global_=global_
        )
    except MemoryError_ as exc:
        raise _fail(str(exc)) from exc
    assert memory is not None
    typer.echo(_line(memory))
