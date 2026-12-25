"""T-03 quick-safety (b): a crash is not a failed gate."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest
import typer.main

from assay import cli
from assay.cli import app, main

GET_COMMAND = typer.main.get_command  # the tests replace the attribute


def run_main(argv: list[str]) -> int:
    with pytest.raises(SystemExit) as stop:
        main(argv)
    assert isinstance(stop.value.code, int)
    return stop.value.code


@pytest.mark.parametrize("flag", ["--out", "--sarif", "--rdjson"])
def test_u1_an_output_path_that_is_a_directory_is_a_usage_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], flag: str
) -> None:
    target = tmp_path / "t"
    target.mkdir()
    folder = tmp_path / "already-a-folder"
    folder.mkdir()
    code = run_main(["scan", str(target), flag, str(folder)])
    err = capsys.readouterr().err
    assert code == 2
    assert "Traceback" not in err
    assert err.strip().count("\n") == 0 and flag in err and "directory" in err


def test_u1_the_out_help_says_it_is_a_file() -> None:
    scan = typer.main.get_command(app).commands["scan"]  # type: ignore[attr-defined]
    out = next(p for p in scan.params if p.name == "out")
    assert "file" in (out.help or "").lower()


def boom_command(exc: BaseException) -> Callable[..., object]:
    """A real typer command: typer ships its own copy of click, so a `click.Command` would raise an
    `Abort` that the program never sees."""
    boom = typer.Typer(add_completion=False)

    @boom.command("boom")
    def callback() -> None:
        raise exc

    return GET_COMMAND(boom)


def test_u1_an_unexpected_exception_exits_4_with_one_line(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("ASSAY_DEBUG", raising=False)
    monkeypatch.setattr(typer.main, "get_command", lambda _app: boom_command(ValueError("odd")))
    code = run_main([])
    err = capsys.readouterr().err
    assert code == 4
    assert err.strip().count("\n") == 0 and "internal error" in err and "ValueError: odd" in err
    assert "Traceback" not in err


def test_u1_the_traceback_shows_only_under_assay_debug(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("ASSAY_DEBUG", "1")
    monkeypatch.setattr(typer.main, "get_command", lambda _app: boom_command(ValueError("odd")))
    assert run_main([]) == 4
    assert "Traceback" in capsys.readouterr().err


def test_u1_the_internal_error_line_masks_a_secret(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    monkeypatch.setattr(
        typer.main, "get_command", lambda _app: boom_command(RuntimeError(f"token={secret}"))
    )
    assert run_main([]) == 4
    assert secret not in capsys.readouterr().err


def test_u1_exit_and_interrupt_keep_their_codes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(typer.main, "get_command", lambda _app: boom_command(KeyboardInterrupt()))
    assert run_main([]) == 130
    monkeypatch.setattr(typer.main, "get_command", lambda _app: boom_command(typer.Exit(3)))
    assert run_main([]) == 3
    monkeypatch.setattr(typer.main, "get_command", lambda _app: boom_command(SystemExit(7)))
    assert run_main([]) == 7


def test_u1_the_internal_error_code_is_4() -> None:
    assert cli.EXIT_INTERNAL == 4
