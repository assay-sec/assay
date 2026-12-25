"""`assay cache stats | clear` (scan-speed S2, AD-089): the result cache of the slow static tools,
under `$ASSAY_CACHE_DIR/tools/` or `~/.assay/cache/tools/`. Exit 0 done; 2 usage (an unknown
tool name). `--json` prints `{"v": 1, ...}`."""

from __future__ import annotations

import json
import sys

import typer

from assay.gate import EXIT_USAGE
from assay.speed.store import CACHEABLE, clear, stats, tools_root

cache_app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="The result cache of Semgrep, Opengrep, CodeQL, zizmor, Checkov and kube-linter. "
    "`assay scan --no-cache` skips it for one run.",
)


def _print(tools: dict[str, dict[str, int]], root: str, as_json: bool, label: str) -> None:
    entries = sum(v["entries"] for v in tools.values())
    size = sum(v["bytes"] for v in tools.values())
    if as_json:
        print(
            json.dumps(
                {"v": 1, "path": root, "tools": tools, "entries": entries, "bytes": size},
                indent=2,
            )
        )
        return
    print(f"{label} {root}")
    for name, value in tools.items():
        print(f"  {name:<12} {value['entries']:>3} entries  {value['bytes']:>10} bytes")
    print(f"  total        {entries:>3} entries  {size:>10} bytes")


@cache_app.command("stats", help="Entries and bytes per tool. Exit 0.")
def stats_command(
    as_json: bool = typer.Option(False, "--json", help="Print JSON."),
) -> None:
    root = tools_root()
    _print(stats(root), str(root), as_json, "cache:")


@cache_app.command("clear", help="Remove cached results (all, or one --tool). Exit 0; 2 usage.")
def clear_command(
    tool: str | None = typer.Option(None, "--tool", help=f"One of: {', '.join(CACHEABLE)}."),
    as_json: bool = typer.Option(False, "--json", help="Print JSON."),
) -> None:
    if tool is not None and tool not in CACHEABLE:
        print(
            f"assay: error: unknown tool {tool!r}; one of {', '.join(CACHEABLE)}", file=sys.stderr
        )
        raise typer.Exit(EXIT_USAGE)
    root = tools_root()
    _print(clear(root, tool), str(root), as_json, "removed from")
