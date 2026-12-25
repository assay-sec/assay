"""`assay dependency-check <ecosystem> <name> [version] [--json]` (AD-089, AD-226): the pre-install
question for one package, the same answer `assay mcp` gives to `dependency_check`. Exit 1 when a
signal was found (`block`, `caution`), 0 when no signal at all was found, 3 when nothing could be
decided (a lookup did not answer, or a check does not exist), 2 for a usage error."""

from __future__ import annotations

import json
import sys

import typer

from assay.config import UsageError
from assay.gate import EXIT_USAGE
from assay.supply_chain.policy import check


def dependency_check_command(
    ecosystem: str = typer.Argument(..., help="An OSV ecosystem name: npm, PyPI, Go, RubyGems..."),
    name: str = typer.Argument(..., help="The package name."),
    version: str | None = typer.Argument(None, help="The version; default: the newest release."),
    as_json: bool = typer.Option(False, "--json", help="Print the answer as JSON."),
) -> None:
    """Ask, before adding a dependency: is it known malicious, published less than the cooldown
    ago, deprecated or yanked, or unmaintained? Read-only, no model. A lookup that failed is
    `unknown`, never `no_signal`."""
    try:
        answer = check.run(ecosystem, name, version)
    except check.InvalidInput as exc:
        print(f"assay: error: {exc.code}: {exc.message}", file=sys.stderr)
        raise typer.Exit(EXIT_USAGE) from exc
    except UsageError as exc:
        print(f"assay: error: {exc}", file=sys.stderr)
        raise typer.Exit(EXIT_USAGE) from exc
    typer.echo(json.dumps(answer, indent=2) if as_json else check.render(answer))
    raise typer.Exit(check.exit_code(answer))
