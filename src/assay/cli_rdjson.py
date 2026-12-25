"""`assay rdjson` (AD-258, AD-259): a written run as reviewdog's `rdjson` or `rdjsonl`. It never
calls the network, reads no file of the scanned repository and never decides the gate. Exit 0, or
2 for an unreadable run or baseline, an invalid flag, no `--out` and no `--json`, or an `--out`
that cannot be written."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import typer

from assay.cli_pr import REPO_HELP
from assay.config import UsageError
from assay.gate import EXIT_USAGE, introduced
from assay.rdjson import FORMATS, build, left_out_text, recorded_new_ids, write_diagnostics
from assay.runs import default_run_id, load_baseline, read_document, resolve_run, resolve_run_arg


def _fail(message: str) -> typer.Exit:
    print(f"assay: error: {message}", file=sys.stderr)
    return typer.Exit(EXIT_USAGE)


def rdjson_command(
    run: str | None = typer.Argument(
        None, help="A run id, run folder or findings.json (default: the latest run of --repo)."
    ),
    baseline: str | None = typer.Option(
        None, "--baseline", help="The run to compare with: only new findings are written."
    ),
    all_findings: bool = typer.Option(
        False, "--all", help="Write every kept finding, also when the run recorded a baseline."
    ),
    repo: Path = typer.Option(Path("."), "--repo", help=REPO_HELP),
    out: Path | None = typer.Option(None, "--out", help="Write the rdjson (or rdjsonl) here."),
    fmt: str = typer.Option("rdjson", "--format", help="rdjson (one object) or rdjsonl (lines)."),
    as_json: bool = typer.Option(False, "--json", help="Print a summary object."),
) -> None:
    """A run as reviewdog's Reviewdog Diagnostic Format, for `reviewdog -f=rdjson` (or
    `-f=rdjsonl`): one diagnostic per finding with a file, severity critical/high ERROR, medium
    WARNING, low/info INFO. Rejected, suppressed and likely-noise findings, findings with no file
    and (with a baseline) findings that are not new are left out and counted. Post it with
    reviewdog; assay does not. Exit 0, or 2 for a usage error."""
    root = repo.resolve()
    try:
        if fmt not in FORMATS:
            raise UsageError(f"--format must be one of {', '.join(FORMATS)}")
        if out is None and not as_json:
            raise UsageError("give --out FILE or --json")
        if all_findings and baseline is not None:
            raise UsageError("--all and --baseline cannot be used together")
        if run is None:
            newest = default_run_id(root)
            if newest is None:
                raise UsageError(f"no run in {root / '.assay' / 'runs'}")
            findings = resolve_run(root, newest)
            assert findings is not None
        else:
            findings = resolve_run_arg(run, root)
        document = read_document(findings)
        new_ids = None
        if baseline is not None:
            base = load_baseline(baseline, root)
            new_ids = introduced(base.document, document).ids
        elif not all_findings:
            new_ids = recorded_new_ids(document)
        diagnostics, left = build(document, new_ids)
        if out is not None:
            try:
                write_diagnostics(out, diagnostics, fmt)
            except OSError as exc:
                raise UsageError(f"cannot write {out}: {exc.strerror or exc}") from exc
    except UsageError as exc:
        raise _fail(str(exc)) from exc
    summary = {
        "v": 1,
        "format": fmt,
        "path": str(out) if out is not None else None,
        "diagnostics": len(diagnostics),
        "left_out": left,
    }
    if as_json:
        typer.echo(json.dumps(summary))
    elif left:
        print(
            f"assay: rdjson: {len(diagnostics)} written, left out: {left_out_text(left)}",
            file=sys.stderr,
        )
