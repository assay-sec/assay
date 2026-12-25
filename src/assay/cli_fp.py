"""`assay fp report` (false-positive-reduction S1, AD-119). Measurement only: it reads a run and
writes nothing. Exit 0, or 2 for an unknown or unreadable run."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import typer

from assay import noise_labels, noise_learn
from assay.cli_clean import clean
from assay.config import UsageError
from assay.gate import EXIT_USAGE
from assay.insight.cache import DOCS
from assay.noise import guard as noise_guard
from assay.noise import propose as propose_mod
from assay.noise.report import build_report, render_report
from assay.runs import default_run_id, resolve_run, resolve_run_arg, run_ids

fp_app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Measure the advisory noise signals of a run (nothing is deleted or hidden by them).",
)
REPO_HELP = "The repository whose .assay/ holds the runs (default: current directory)."


def _fail(message: str) -> typer.Exit:
    print(f"assay: error: {message}", file=sys.stderr)
    return typer.Exit(EXIT_USAGE)


@fp_app.command("report")
def report(
    run: str | None = typer.Option(
        None, "--run", help="A run id, run folder or findings.json (default: the latest run)."
    ),
    repo: Path = typer.Option(Path("."), "--repo", help=REPO_HELP),
    as_json: bool = typer.Option(False, "--json", help="Machine-readable output."),
    bench: bool = typer.Option(
        False,
        "--bench",
        help="Zero-loss guard on the recorded benchmark scans: no expected finding may be "
        "likely noise. Scans nothing; a case with no recorded scan is listed, not passed.",
    ),
    bench_out: Path = typer.Option(
        Path("bench-out"), "--bench-out", help="With --bench: where `assay bench` wrote its scans."
    ),
    cases_dir: Path = typer.Option(
        Path("benchmark"), "--cases-dir", help="With --bench: the directory of cases."
    ),
    sample: int | None = typer.Option(
        None, "--sample", help="Print N random likely-noise findings with their reasons."
    ),
    seed: int = typer.Option(0, "--seed", help="With --sample: the seed (same seed, same list)."),
) -> None:
    """Findings per noise hint, kind and signal, how many are collapsed as likely noise, and the
    supply-chain line with the malicious matches kept. A run scanned before this feature is
    classified in memory. Exit 0; 1 when a finding with a floor is likely noise, or (with --bench)
    when an expected benchmark finding is; 2 for an unknown run or no run."""
    root = repo.resolve()
    code = 0
    out: dict[str, Any] = {}
    text: list[str] = []
    try:
        if bench:
            guard = _bench_guard(cases_dir, bench_out)
            out["bench"], bench_text = guard[0], guard[1]
            text.extend(bench_text)
            code = max(code, guard[2])
        if run is not None or not bench:
            findings = _latest_path(root) if run is None else resolve_run_arg(run, root)
            document = DOCS.read(findings)
            data = build_report(document)
            out["report"] = data
            text.append(render_report(data))
            if data["floor_collapsed"]:
                text.append("a finding with a floor is likely noise: this is a bug, report it")
                code = max(code, 1)
            if sample is not None or noise_labels.labels_of(root):
                extra = _sample_and_precision(document, root, sample, seed)
                if extra:
                    out["sample"] = extra
                    text.extend(_render_sample(extra))
    except UsageError as exc:
        raise _fail(str(exc)) from exc
    typer.echo(
        json.dumps(out if bench else out["report"] | _extra(out), indent=2)
        if as_json
        else clean("\n".join(text))
    )
    if code:
        raise typer.Exit(code)


def _extra(out: dict[str, Any]) -> dict[str, Any]:
    return {"sample": out["sample"]} if "sample" in out else {}


def _bench_guard(cases_dir: Path, bench_out: Path) -> tuple[dict[str, Any], list[str], int]:
    from assay.bench import recorded_exit, recorded_guard, render_recorded

    results = recorded_guard(cases_dir, bench_out)
    kept, canary_line = noise_guard.canary_ok()
    lines = [*render_recorded(results), canary_line]
    data = {
        "cases": {
            r.name: (r.guard.to_json() if r.guard else {"skipped": r.reason}) for r in results
        },
        "canary_kept": kept,
    }
    return data, lines, recorded_exit(results, kept)


def _latest_path(root: Path) -> Path:
    newest = default_run_id(root)
    findings = resolve_run(root, newest) if newest else None
    if findings is None:
        raise UsageError(f"no run in {root / '.assay' / 'runs'}")
    return findings


MIN_LABELS_FOR_PRECISION = 100
DEFAULT_SAMPLE = 40


def _sample_and_precision(
    document: dict[str, Any], root: Path, sample: int | None, seed: int
) -> dict[str, Any]:
    """S5 (criterion 48): a seeded sample of likely-noise findings for the owner to label, and,
    from 100 labels on, the precision of `likely_noise` on the labelled ones (recorded hint)."""
    import random

    live = noise_guard.noise_view(document)
    noisy = sorted((f for f in live if f["noise"]["hint"] == "likely_noise"), key=lambda f: f["id"])
    out: dict[str, Any] = {}
    if sample is not None:
        size = DEFAULT_SAMPLE if sample <= 0 else sample
        picked = random.Random(seed).sample(noisy, min(size, len(noisy)))  # noqa: S311 - a seeded sample
        out["seed"] = seed
        out["findings"] = [
            {
                "id": f["id"],
                "kind": f["kind"],
                "severity": f["severity"],
                "title": f["title"],
                "reasons": [s["reason"] for s in f["noise"]["signals"]],
            }
            for f in picked
        ]
    labels = noise_labels.labels_of(root)
    if len(labels) >= MIN_LABELS_FOR_PRECISION:
        marked = [labels[f["id"]]["label"] for f in noisy if f["id"] in labels]
        real_among = marked.count("real")
        out["labelled"] = len(labels)
        out["precision"] = round(marked.count("noise") / len(marked), 4) if marked else None
        out["real_among_likely_noise"] = real_among
    return out


def _render_sample(extra: dict[str, Any]) -> list[str]:
    lines = []
    for f in extra.get("findings", []):
        lines.append(f"sample {f['id']} {f['kind']} {f['severity']} {f['title']}")
        lines.extend(f"  - {r}" for r in f["reasons"])
    if "precision" in extra:
        p = extra["precision"]
        lines.append(f"precision of likely_noise: {'n/a' if p is None else f'{p:.2f}'}")
        lines.append(f"real findings among likely_noise: {extra['real_among_likely_noise']}")
    return lines


def _latest_document(root: Path) -> dict[str, Any]:
    newest = default_run_id(root)
    findings = resolve_run(root, newest) if newest else None
    if findings is None:
        raise UsageError(f"no run in {root / '.assay' / 'runs'}")
    return dict(DOCS.read(findings))


def _find_finding(root: Path, finding_id: str) -> dict[str, Any]:
    """The finding `finding_id` in the newest run of the repository that holds it."""
    for run_id in run_ids(root):
        path = resolve_run(root, run_id)
        if path is None:
            continue
        for f in DOCS.read(path).get("findings", []):
            if f.get("id") == finding_id:
                return dict(f)
    raise UsageError(f"unknown finding {finding_id!r} in the runs of {root}")


def _is_tty() -> bool:
    return sys.stdin.isatty()


@fp_app.command("label")
def label(
    finding_id: str = typer.Argument(..., help="A finding id of an earlier run."),
    mark: str | None = typer.Argument(None, help="real or noise."),
    reason: str = typer.Option("", "--reason", help="Why (at most 500 characters, masked)."),
    remove: bool = typer.Option(False, "--remove", help="Delete the label of the finding."),
    repo: Path = typer.Option(Path("."), "--repo", help=REPO_HELP),
    yes: bool = typer.Option(False, "--yes", help="Do not ask (required without a terminal)."),
) -> None:
    """Mark a finding real or noise. Writes only ~/.assay/noise/labels.json; the finding, the
    gate and findings.json do not change. A finding with a floor is never labelled noise.
    Exit 0, or 2 for an unknown id, a bad label or reason, or a floor finding labelled noise."""
    root = repo.resolve()
    try:
        if remove:
            if not noise_labels.remove(root, finding_id):
                raise UsageError(f"no label on {finding_id}")
            typer.echo(f"{finding_id} unlabelled")
            return
        if mark not in noise_labels.LABELS:
            raise UsageError(f"label must be one of: {', '.join(noise_labels.LABELS)}")
        found = _find_finding(root, finding_id)
        block = found.get("noise")
        floor = block.get("floor") if isinstance(block, dict) else None
        if mark == "noise" and floor:
            raise UsageError(
                f"{floor} findings are never labelled noise: use assay suppress add with a reason"
            )
        if not yes:
            if not _is_tty():
                raise UsageError("confirmation needed: pass --yes")
            if not typer.confirm(f"Label {finding_id} {mark}", default=False):
                typer.echo("not written")
                raise typer.Exit(0)
        noise_labels.put(root, finding_id, mark, reason or None, noise_labels.rule_of(found))
    except UsageError as exc:
        raise _fail(str(exc)) from exc
    typer.echo(f"{finding_id} {mark}")


priors_app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="The weak per-rule priors learned from your own marks (home only, resettable).",
)
fp_app.add_typer(priors_app, name="priors")


@priors_app.command("show")
def priors_show(as_json: bool = typer.Option(False, "--json", help="Machine-readable output.")):
    """Print every rule of ~/.assay/noise/priors.json with its counts. Exit 0."""
    rules, warning = noise_learn.load_priors()
    if warning:
        print(f"assay: warning: {warning}", file=sys.stderr)
    if as_json:
        typer.echo(json.dumps({"rules": rules, "warning": warning}, indent=2))
        return
    if not rules:
        typer.echo("no priors (run: assay fp priors rebuild)")
        return
    for r in rules:
        typer.echo(
            f"{r['tool']:<12} {clean(r['rule_id'])}  noise {r['noise']}, real {r['real']}, "
            f"marked {r['marked']}"
        )


@priors_app.command("rebuild")
def priors_rebuild(as_json: bool = typer.Option(False, "--json", help="Machine-readable.")):
    """Count your suppressions (false positive) and labels per (tool, rule) and write the priors.
    A rule with fewer than 5 marks is not written. Reads only ~/.assay/. Exit 0."""
    doc, warnings = noise_learn.rebuild()
    for w in warnings:
        print(f"assay: warning: {w}", file=sys.stderr)
    path = noise_learn.write_priors(doc)
    if as_json:
        typer.echo(json.dumps(doc, indent=2))
        return
    typer.echo(
        f"{len(doc['rules'])} rule(s) from {doc['from']['suppressions']} suppression(s) and "
        f"{doc['from']['labels']} label(s): {path}"
    )


@priors_app.command("reset")
def priors_reset(yes: bool = typer.Option(False, "--yes", help="Do not ask.")):
    """Delete ~/.assay/noise/priors.json after confirmation; the next scan carries no prior
    signal. Exit 0."""
    if not yes:
        if not _is_tty():
            raise _fail("confirmation needed: pass --yes")
        if not typer.confirm("Delete the priors", default=False):
            typer.echo("not deleted")
            raise typer.Exit(0)
    typer.echo("priors deleted" if noise_learn.reset_priors() else "no priors")


@fp_app.command("propose")
def propose(
    repo: Path = typer.Option(Path("."), "--repo", help=REPO_HELP),
    as_json: bool = typer.Option(False, "--json", help="Machine-readable output."),
) -> None:
    """Print `assay suppress add` commands for noise that repeats (5 live findings of one rule
    and path class, all likely noise, 5 of them labelled noise by you). It writes nothing and runs
    nothing: you run a command to apply it. Exit 0, or 2 when there is no run."""
    root = repo.resolve()
    try:
        document = _latest_document(root)
    except UsageError as exc:
        raise _fail(str(exc)) from exc
    items = propose_mod.proposals(document, noise_labels.labels_of(root), root)
    typer.echo(
        json.dumps({"proposals": items}, indent=2) if as_json else clean(propose_mod.render(items))
    )
