"""`assay pr-check` (pr-checks S1, AD-138): the body of a GitHub Check run for a pull request,
from a run and an optional baseline run. It never calls the network, reads no configuration of
the scanned repository and never decides the gate. Exit 0, or 2 for an unreadable run or
baseline, an invalid flag value or an `--out` that cannot be written."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import typer

from assay.cli_pr import REPO_HELP
from assay.config import UsageError
from assay.gate import EXIT_USAGE
from assay.pr_check import (
    DEFAULT_MAX_ANNOTATIONS,
    DEFAULT_MIN_SEVERITY,
    DEFAULT_NAME,
    MAX_ANNOTATIONS,
    build,
    check_max_annotations,
    check_min_severity,
    check_name,
)
from assay.runs import default_run_id, load_baseline, read_document, resolve_run, resolve_run_arg


def _fail(message: str) -> typer.Exit:
    print(f"assay: error: {message}", file=sys.stderr)
    return typer.Exit(EXIT_USAGE)


def _write(path: Path, text: str) -> None:
    tmp = path.with_name(f".{path.name}.tmp")
    try:
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, path)
    except OSError as exc:
        tmp.unlink(missing_ok=True)
        raise UsageError(f"cannot write {path}: {exc.strerror or exc}") from exc


def pr_check_command(
    run: str | None = typer.Argument(
        None, help="A run id, run folder or findings.json (default: the latest run of --repo)."
    ),
    baseline: str | None = typer.Option(
        None, "--baseline", help="The run to compare with: only new findings are annotated."
    ),
    repo: Path = typer.Option(Path("."), "--repo", help=REPO_HELP),
    out: Path | None = typer.Option(None, "--out", help="Write the check JSON here."),
    as_json: bool = typer.Option(False, "--json", help="Print the check JSON."),
    blocking: bool = typer.Option(
        False,
        "--blocking",
        help="Opt in: a failed gate is conclusion failure (default: neutral, advisory).",
    ),
    name: str = typer.Option(DEFAULT_NAME, "--name", help="The name of the check."),
    min_severity: str = typer.Option(
        DEFAULT_MIN_SEVERITY,
        "--min-severity",
        help="Lowest severity annotated; the rest is counted in the summary.",
    ),
    max_annotations: int = typer.Option(
        DEFAULT_MAX_ANNOTATIONS,
        "--max-annotations",
        help=f"Most annotations written, 1 to {MAX_ANNOTATIONS}; the rest is counted.",
    ),
) -> None:
    """The Check run body for a pull request: a conclusion (success, neutral, or failure with
    --blocking), a summary and one annotation per new finding with a file, in pages a workflow
    step posts 50 at a time. Post it with `assay/post-check`; assay does not. Exit 0, or 2 for
    a usage error."""
    root = repo.resolve()
    try:
        for flag, check, value in (
            ("--name", check_name, name),
            ("--min-severity", check_min_severity, min_severity),
            ("--max-annotations", check_max_annotations, max_annotations),
        ):
            try:
                check(value)  # type: ignore[operator]
            except ValueError as exc:
                raise UsageError(f"{flag} {exc}") from exc
        if out is None and not as_json:
            raise UsageError("give --out FILE or --json")
        if run is None:
            newest = default_run_id(root)
            if newest is None:
                raise UsageError(f"no run in {root / '.assay' / 'runs'}")
            findings = resolve_run(root, newest)
            assert findings is not None
        else:
            findings = resolve_run_arg(run, root)
        base = load_baseline(baseline, root) if baseline is not None else None
        try:
            model = build(
                read_document(findings),
                base,
                name=name,
                blocking=blocking,
                min_severity=min_severity,
                max_annotations=max_annotations,
            )
        except ValueError as exc:
            raise UsageError(f"{findings}: {exc}") from exc
        text = json.dumps(model, indent=2) + "\n"
        if out is not None:
            _write(out, text)
    except UsageError as exc:
        raise _fail(str(exc)) from exc
    if as_json and out is None:
        typer.echo(text, nl=False)
