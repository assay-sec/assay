"""The question both wizards ask about scope presets (AD-120): scan the test folders? and which
other preset to skip. Only the answer is written; nothing is skipped without one."""

from __future__ import annotations

import typer

from assay.scope import PRESETS, GlobError, check_presets

OPTIONAL = tuple(p for p in PRESETS if p not in ("tests", "worktrees"))


def parse_presets(raw: str) -> list[str]:
    """`"tests, docs"` becomes `["tests", "docs"]`; `none` or blank is empty; else `GlobError`."""
    names = [x.strip() for x in raw.split(",") if x.strip() and x.strip() != "none"]
    return check_presets(names)


def ask_skip(current: list[str]) -> list[str]:
    """The presets to skip after asking: tests first (a yes/no), then the others (a list).
    `worktrees` is not asked: it is skipped by default and `--scan worktrees` brings it back."""
    scan_tests = typer.confirm(
        "Scan test folders (tests/, __tests__/, *.spec.*, fixtures/ ...)?",
        default="tests" not in current,
    )
    typer.echo(f"  Other folders can be skipped too: {', '.join(OPTIONAL)}.")
    while True:
        raw = typer.prompt(
            "Presets to skip (comma separated, none: skip nothing)",
            default=", ".join(p for p in current if p in OPTIONAL) or "none",
        )
        try:
            others = parse_presets(str(raw))
            break
        except GlobError as exc:
            typer.echo(f"  invalid: {exc}", err=True)
    return ([] if scan_tests else ["tests"]) + [p for p in others if p != "tests"]
