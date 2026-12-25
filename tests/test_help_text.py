"""T-03 quick-safety (e): every command has a help line in `assay --help`."""

from __future__ import annotations

import click
import typer.main

from assay.cli import app


def command_helps() -> list[tuple[str, str]]:
    root = typer.main.get_command(app)
    found: list[tuple[str, str]] = []

    def walk(group: click.Command, prefix: str) -> None:
        for name, sub in group.commands.items():  # type: ignore[attr-defined]
            path = f"{prefix} {name}".strip()
            found.append((path, (sub.help or sub.short_help or "").strip()))
            if isinstance(sub, click.Group):
                walk(sub, path)

    walk(root, "")  # type: ignore[arg-type]
    return found


def test_u4_every_command_has_a_help_line() -> None:
    missing = [path for path, text in command_helps() if not text]
    assert missing == []


def test_u4_scan_has_a_help_line() -> None:
    assert dict(command_helps())["scan"]
