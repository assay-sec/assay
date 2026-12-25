"""`assay sbom` (sbom-licences S1, AD-311): a CycloneDX 1.6 or SPDX 2.3 package SBOM from the
inventory Assay already builds. Reads files only: no binary, no network. Exit 0, or 2 for a usage
error (a path that is not a directory or a run, an unknown `--format`, an `--out` without a parent
folder). A lockfile that cannot be read is a note on stderr, never a failure."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import typer

from assay import runs, sbom
from assay.gate import EXIT_USAGE
from assay.supply_chain import inventory
from assay.supply_chain.model import Dependency

INVENTORY = Path("supply-chain") / "inventory.json"
MAX_INVENTORY_BYTES = 50 * 1024 * 1024
NO_INVENTORY = "run has no supply-chain inventory (scan with the supply-chain tool)"


def _fail(message: str) -> typer.Exit:
    print(f"assay: error: {message}", file=sys.stderr)
    return typer.Exit(EXIT_USAGE)


def _run_folder(arg: str) -> Path | None:
    """The run folder `arg` names (a folder with findings.json, a findings.json or a run id)."""
    path = Path(arg).expanduser()
    if path.is_file() and path.name == "findings.json":
        return path.parent
    if path.is_dir() and (path / "findings.json").is_file():
        return path
    if not path.exists():
        found = runs.resolve_run(Path("."), arg)
        if found is not None:
            return found.parent
    return None


def _recorded(folder: Path) -> list[Dependency]:
    file = folder / INVENTORY
    if file.is_symlink() or not file.is_file():
        raise _fail(NO_INVENTORY)
    try:
        if file.stat().st_size > MAX_INVENTORY_BYTES:
            raise _fail("run inventory is over 50 MB")
        data: Any = json.loads(file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise _fail(f"run inventory unreadable: {exc}") from exc
    rows = data.get("dependencies") if isinstance(data, dict) else None
    out = []
    for d in rows if isinstance(rows, list) else []:
        if not isinstance(d, dict):
            continue
        if isinstance(d.get("ecosystem"), str) and isinstance(d.get("name"), str):
            version, where = str(d.get("version") or ""), str(d.get("path") or "")
            out.append(Dependency(d["ecosystem"], d["name"], version, where))
    return out


def sbom_command(
    target: str = typer.Argument(".", metavar="[PATH|RUN]", help="A directory, or a run."),
    fmt: str = typer.Option("cyclonedx-json", "--format", help="cyclonedx-json or spdx-json."),
    out: Path | None = typer.Option(None, "--out", help="Write the SBOM here."),
    as_json: bool = typer.Option(False, "--json", help="Print a summary as JSON."),
    name: str | None = typer.Option(
        None, "--name", help="The project name in the SBOM (default: project)."
    ),
) -> None:
    """Write a package SBOM (CycloneDX 1.6 JSON by default, or SPDX 2.3 JSON) from the lockfiles
    of a directory or the inventory of a scan run. Reads files only; runs nothing."""
    if fmt not in sbom.FORMATS:
        raise _fail(f"unknown --format {fmt!r}; use one of {', '.join(sbom.FORMATS)}")
    if out is not None and not out.resolve().parent.is_dir():
        raise _fail(f"--out folder does not exist: {out.parent}")
    path = Path(target).expanduser()
    folder = _run_folder(target)
    if folder is not None:
        deps = _recorded(folder)
    elif path.is_dir():
        inv = inventory.build(path)
        for entry in inv.lockfiles:
            if entry.status != "read":
                print(f"note: lockfile not read: {entry.path} ({entry.reason})", file=sys.stderr)
        deps = inv.dependencies
    else:
        raise _fail(f"not a directory or a run: {target}")
    project = (name or "").strip() or "project"  # a neutral name: no local folder name in a file
    build = sbom.cyclonedx if fmt == "cyclonedx-json" else sbom.spdx
    doc = build(deps, project)
    text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    count = len(doc["components"] if fmt == "cyclonedx-json" else doc["packages"])
    if out is not None:
        try:
            out.write_text(text, encoding="utf-8")
        except OSError as exc:
            raise _fail(f"cannot write {out}: {exc}") from exc
    skipped = sbom.skipped_count(deps)
    if skipped:
        print(f"note: {skipped} components without a purl", file=sys.stderr)
    if as_json:
        summary = {
            "format": fmt,
            "components": count,
            "skipped": skipped,
            "out": str(out) if out is not None else None,
        }
        print(json.dumps(summary))
    elif out is not None:
        print(f"sbom: {count} components -> {out}")
    else:
        print(text, end="")
