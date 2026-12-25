"""docs/commands.md names every command of the CLI."""

from pathlib import Path

from typer.main import get_command

from assay.cli import app

PAGE = Path(__file__).resolve().parent.parent / "docs" / "commands.md"


def test_every_command_is_on_the_commands_page() -> None:
    text = PAGE.read_text(encoding="utf-8")
    shown = {name for name, c in get_command(app).commands.items() if not c.hidden}
    assert {name for name in shown if f"`assay {name}" not in text} == set()
