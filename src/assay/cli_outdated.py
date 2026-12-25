"""`assay outdated [path]` CLI command: check dependency version drift, libyear, deprecation,
and cached runtime/framework EOL status."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import typer

from assay import outdated
from assay.gate import EXIT_GATE, EXIT_OK, EXIT_USAGE
from assay.home import assay_home
from assay.intel.store import Store
from assay.supply_chain.code.cache import default_root
from assay.supply_chain.http import urllib_http


def outdated_command(
    path: Path = typer.Argument(
        Path("."),
        help="Repository directory, findings.json, or inventory.json (default: current directory).",
    ),
    direct_only: bool = typer.Option(
        False, "--direct-only", help="Check only direct dependencies."
    ),
    all_packages: bool = typer.Option(
        False, "--all", help="Include up-to-date packages in text output."
    ),
    offline: bool = typer.Option(
        False, "--offline", help="Use only the local policy cache; make no registry requests."
    ),
    as_json: bool = typer.Option(False, "--json", help="Print the report as JSON."),
    fail_on_major: bool = typer.Option(
        False, "--fail-on-major", help="Exit 1 if any checked dependency is a major version behind."
    ),
    fail_on_eol: bool = typer.Option(
        False, "--fail-on-eol", help="Exit 1 if any detected runtime or framework is EOL."
    ),
    max_libyear: float | None = typer.Option(
        None, "--max-libyear", help="Exit 1 if total libyear exceeds this threshold."
    ),
    max_lookups: int = typer.Option(
        outdated.DEFAULT_MAX_LOOKUPS,
        "--max-lookups",
        min=1,
        max=2000,
        help="Maximum packages to query per run (direct dependencies first).",
    ),
) -> None:
    """Report outdated packages (major/minor/patch drift, libyear, deprecated/yanked/stale) and
    cached EOL runtimes or frameworks."""
    try:
        store: Store | None = None
        try:
            intel_dir = assay_home() / "intel"
            if intel_dir.is_dir():
                store = Store(intel_dir)
        except OSError:
            store = None
        report = outdated.analyze(
            path,
            http=None if offline else urllib_http,
            cache_root=default_root(),
            intel_store=store,
            direct_only=direct_only,
            offline=offline,
            max_lookups=max_lookups,
        )
    except (ValueError, OSError) as exc:
        print(f"assay: error: {exc}", file=sys.stderr)
        raise typer.Exit(EXIT_USAGE) from exc

    if as_json:
        typer.echo(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        typer.echo(outdated.render_text(report, all_packages=all_packages), nl=False)

    s = report["summary"]
    failed = (
        (fail_on_major and s["major"] > 0)
        or (fail_on_eol and s["eol"] > 0)
        or (max_libyear is not None and s["total_libyear"] > max_libyear)
    )
    raise typer.Exit(EXIT_GATE if failed else EXIT_OK)
