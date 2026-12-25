"""`assay inventory` (agent-config S4): what AI-agent components a repository declares, from the
same
readers as the scan stage. Static: it reads files and writes nothing. Exit 0, or 2 for a usage
error (a path that is not a directory, a bad `--format`, an unreadable `--mcp-allow` file).

Unlike a scan it also reads what the repository's `.gitignore` ignores (an agent's
`.claude/settings.local.json` is normally ignored, and still configures the agent)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import typer

from assay.agent_config import inventory, policy
from assay.agent_config.analyze import analyze
from assay.gate import EXIT_USAGE
from assay.redact import Redactor, token_values
from assay.runner import run_binary
from assay.scope import DEFAULT_SKIP, build_scope

FORMATS = ("text", "cyclonedx")


def _fail(message: str) -> typer.Exit:
    print(f"assay: error: {message}", file=sys.stderr)
    return typer.Exit(EXIT_USAGE)


def inventory_command(
    path: Path = typer.Argument(
        Path("."), help="The directory to read (default: the current one)."
    ),
    as_json: bool = typer.Option(False, "--json", help="Print the inventory as JSON."),
    fmt: str = typer.Option(
        "text", "--format", help="text (default) or cyclonedx (a CycloneDX 1.6 JSON BOM)."
    ),
    mcp_allow: Path | None = typer.Option(
        None,
        "--mcp-allow",
        help="An allowlist file outside the directory: each server is marked allowed or not.",
    ),
) -> None:
    """List the MCP servers, skills, agents, commands, hooks, permissions and instruction files
    a repository declares (an AI-BOM). Reads files only; never runs or fetches anything."""
    if fmt not in FORMATS:
        raise _fail(f"unknown --format {fmt!r}; use one of {', '.join(FORMATS)}")
    if as_json and fmt != "text":
        raise _fail("--json and --format cyclonedx are exclusive: --format cyclonedx is JSON")
    if not path.is_dir():
        raise _fail(f"not a directory: {path}")
    allow = None
    if mcp_allow is not None:
        try:
            entries, enforce = policy.load_file(mcp_allow, path)
        except policy.PolicyError as exc:
            raise _fail(str(exc)) from exc
        allow = policy.build(None, entries, enforce=bool(enforce))
    scope = build_scope(path, False, run_binary, git_ignored="scan", skip=DEFAULT_SKIP)
    analysis = analyze(path, scope)
    if allow is not None:
        for comp in analysis.components:
            if comp.type == "mcp-server":
                comp.details["allowed"] = any(policy.allowed(e, comp) for e in allow.entries)
    if fmt == "cyclonedx":
        doc = inventory.cyclonedx(analysis, project=path.resolve().name or "repository")
        text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    elif as_json:
        text = json.dumps(analysis.to_json(), indent=2, ensure_ascii=False) + "\n"
    else:
        text = inventory.render_text(analysis)
    print(Redactor(token_values(text)).text(text), end="")  # a server can be named like a token
