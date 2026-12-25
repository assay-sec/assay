"""Glue between a scan (or a stored run) and the registry (AD-261). `skip_reason` is pure; the
rest reads the run and calls `registry`. Nothing here may fail a scan: `after_scan` turns any
error into one stderr line."""

from __future__ import annotations

import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any, TextIO

from assay import runs
from assay.alerts import products, registry, snapshot, validate
from assay.config import ScanOptions, UsageError, trigger_scoped
from assay.output import run_dir_for
from assay.tools.base import ToolRun

INVENTORY = "supply-chain/inventory.json"
TOOL = "supply-chain"


def skip_reason(opts: ScanOptions, *, registry_on: bool, in_container: bool) -> str | None:
    """Why this scan writes nothing under `~/.assay/projects/` (criterion 6), or None."""
    if opts.no_registry:
        return "--no-registry"
    if not registry_on:
        return "alerts.registry is false"
    if opts.untrusted_repo_config:
        return "--untrusted-repo-config"
    if opts.baseline is not None:
        return "--baseline"
    if opts.trigger is not None and trigger_scoped(opts.trigger):
        return "a trigger scan limited to changed files"
    if opts.restrict_to:
        return "--restrict-to"
    if in_container:
        return "inside a container"
    return None


def _run_id(out: Path) -> str | None:
    if out.name == "findings.json" and runs.RUN_ID_RE.fullmatch(out.parent.name):
        return out.parent.name
    return None


def _build(
    repo: Path,
    inventory: dict[str, Any],
    document: dict[str, Any],
    run_id: str | None,
    compose: str | None = None,
) -> dict[str, Any]:
    real = repo.resolve()
    return snapshot.build(
        inventory,
        document,
        key=registry.project_key(real),
        label=real.name,
        path=str(real),
        run_id=run_id,
        runtimes=products.from_repo(real, compose=compose),
    )


def _inventory_state(tool_runs: Sequence[ToolRun]) -> tuple[str | None, str]:
    """The inventory text when the supply-chain tool ran, else (None, why)."""
    mine = [r for r in tool_runs if r.tool == TOOL]
    for run in mine:
        if run.status == "ran" and INVENTORY in run.artifacts:
            return run.artifacts[INVENTORY], ""
    if not mine:
        return None, "supply-chain was not selected"
    return None, mine[0].reason or mine[0].status


def after_scan(
    opts: ScanOptions,
    document: dict[str, Any],
    tool_runs: Sequence[ToolRun],
    out: Path,
    *,
    registry_on: bool,
    in_container: bool,
    stderr: TextIO | None = None,
) -> None:
    """Criteria 1, 6 and 7. Any error is one stderr line; the scan's exit code never changes."""
    stderr = stderr or sys.stderr
    try:
        if skip_reason(opts, registry_on=registry_on, in_container=in_container):
            return
        repo = Path(opts.target).expanduser()
        if not repo.is_dir():
            return  # a git URL: no local project to point back at
        text, why = _inventory_state(tool_runs)
        if text is None:
            registry.note_attempt(registry.project_key(repo.resolve()))
            print(f"assay: project snapshot not refreshed: supply-chain {why}", file=stderr)
            return
        recipe = getattr(opts, "recipe", None)
        compose = getattr(recipe, "compose", None)
        compose = compose if isinstance(compose, str) else None
        registry.write_snapshot(_build(repo, json.loads(text), document, _run_id(out), compose))
    except Exception as exc:
        print(f"assay: project registry not updated: {type(exc).__name__}: {exc}", file=stderr)


def from_latest_run(repo: Path) -> dict[str, Any]:
    """`assay projects add`: the snapshot of the latest full run of `repo`, without scanning.
    UsageError (exit 2) when there is none."""
    run_id = runs.default_run_id(repo)
    findings = runs.resolve_run(repo, run_id) if run_id else None
    if findings is None:
        raise UsageError(f"no run of {repo} found: run `assay scan {repo}` first")
    document = runs.read_document(findings)
    inventory = run_dir_for(findings) / INVENTORY
    if runs.is_scoped(document) or not inventory.is_file():
        raise UsageError(
            f"the latest run of {repo} has no supply-chain inventory (or only a few files "
            f"were scanned): run `assay scan {repo}` first"
        )
    try:
        if inventory.stat().st_size > validate.MAX_INVENTORY_BYTES:
            raise UsageError(f"{inventory} is too large to register (over 64 MB)")
        parsed = json.loads(inventory.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise UsageError(f"cannot read {inventory}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise UsageError(f"{inventory} is not an inventory")
    try:
        return _build(repo, parsed, document, run_id)
    except validate.Refused as exc:
        raise UsageError(f"refused: the run of {repo} is not a valid inventory: {exc}") from exc
