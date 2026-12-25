"""`assay explain-attack <run>` (exploit-narrative S1, AD-178 to AD-183). A model reads the code of
selected `sast` and `iac` findings and writes a narrated attack scenario that nobody runs; the
result is stored as `finding.attack`, labelled unverified. Advisory: nothing here changes the gate,
a severity, a state or an id.

Exit 0 when it finished (also when some findings got a reason instead of a narrative), 1 when the
driver failed, 2 for a usage error (unknown run or finding, a bad flag, no usable `hunt` block)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

import typer

from assay.attack import rules
from assay.attack import view as attack_view
from assay.cli_clean import clean
from assay.config import UsageError
from assay.gate import EXIT_USAGE
from assay.insight.finding import intel_lines, mask_payload
from assay.runs import default_run_id, resolve_run, resolve_run_arg

if TYPE_CHECKING:  # scan-speed S5: `assay.attack.run` pulls in the model SDKs (0.8 s)
    from assay.attack.run import AttackDeps, Result
    from assay.hunt.run import HuntFlags


def deps_factory() -> AttackDeps:
    """The real dependencies (tests replace this with a fake-driver factory)."""
    from assay.attack.run import AttackDeps

    return AttackDeps()


REPO_HELP = "The repository whose .assay/ holds the runs (default: current directory)."


def _resolve(run: str, root: Path) -> Path:
    if run == "latest":
        newest = default_run_id(root)
        found = resolve_run(root, newest) if newest else None
        if found is None:
            raise UsageError(f"no run in {root / '.assay' / 'runs'}")
        return found
    return resolve_run_arg(run, root)


def _where(finding: dict[str, Any]) -> str:
    loc = finding.get("location") or {}
    path = str(loc.get("path") or loc.get("file") or loc.get("url") or loc.get("image") or "-")
    return f"{path}:{loc['line']}" if loc.get("line") else path


def _references(finding: dict[str, Any]) -> list[str]:
    refs = finding.get("references")
    if not isinstance(refs, dict):
        return []
    return [
        v for v in refs.values() if isinstance(v, str) and v.startswith(("http://", "https://"))
    ]


def render(document: dict[str, Any], result: Result, run_name: str) -> str:
    """The text report: one block per annotated finding, the sca and supply-chain advisory lines
    already on the finding, then the summary."""
    out: list[str] = []
    by_id = {f["id"]: f for f in document["findings"]}
    for finding_id, block in sorted(result.annotations.items()):
        finding = by_id[finding_id]
        out.append(f"{finding_id}  {finding['kind']}  {finding['severity']}  {_where(finding)}")
        out.append(f"  {finding['title']}")
        out += ["  " + line for line in attack_view.lines(block)]
        if finding["kind"] in ("sca", "supply-chain"):
            out += ["  " + line for line in intel_lines(finding)]
            out += [f"  reference: {url}" for url in _references(finding)]
        if block.get("reason") == "not_exploitable_from_code":
            out.append("  the finding was not lowered, hidden or changed")
    for finding_id, why in sorted(result.skipped.items()):
        out.append(f"{finding_id}  skipped: the finding is {why}, so it was not narrated")
    s = result.summary
    out.append(
        f"explain-attack: {s['narrated']} narrated, {s['not_narrated']} not narrated "
        f"({', '.join(f'{k} {v}' for k, v in s['by_reason'].items()) or 'none'}) in run {run_name}"
    )
    if s.get("skipped_existing"):
        out.append(f"{s['skipped_existing']} finding(s) already narrated were kept (use --refresh)")
    if "model" in s:
        cost = "unknown" if s.get("cost_usd") is None else f"${s['cost_usd']:.4f}"
        out.append(f"driver {s['driver']}, model {s['model']}, cost {cost}")
    out += [f"note: {n}" for n in result.notes]
    if result.reason:
        out.append(f"stopped: {result.reason}")
    out.append("advisory only: nothing was run; no severity, state, gate or exit code changed")
    return clean("\n".join(out))


def execute(
    run: str,
    root: Path,
    deps: AttackDeps,
    ids: tuple[str, ...] = (),
    kind: str | None = None,
    max_n: int = rules.DEFAULT_MAX,
    refresh: bool = False,
    source: Path | None = None,
    flags: HuntFlags | None = None,
    as_json: bool = False,
) -> int:
    """The command's body (also the library entry the tests drive with a fake driver). Prints and
    returns the exit code: 0, 1 (the driver failed) or 2."""
    from assay.attack.run import run_attack
    from assay.hunt.run import HuntFlags
    from assay.supply_chain.triage import check_settings

    flags = flags or HuntFlags()
    try:
        if not 1 <= max_n <= rules.MAX_ALLOWED:
            raise UsageError(f"--max must be between 1 and {rules.MAX_ALLOWED}")
        if kind is not None and kind not in rules.KINDS:
            raise UsageError(f"--kind must be one of: {', '.join(rules.KINDS)}")
        findings_path = _resolve(run, root)
        text = json.loads(findings_path.read_text(encoding="utf-8"))
        target = Path(str(text.get("target", {}).get("source", ""))).expanduser()
        settings = check_settings(str(target), flags.config, flags, deps, repo=root, task="attack")
        tree = source.resolve() if source is not None else (target if target.is_dir() else None)
        result = run_attack(findings_path, settings, deps, tree, ids, kind, max_n, refresh)
        document = json.loads(findings_path.read_text(encoding="utf-8"))
    except (UsageError, OSError, ValueError) as exc:
        print(f"assay: error: {clean(str(exc))}", file=sys.stderr)
        return EXIT_USAGE
    if as_json:
        by_id = {f["id"]: f for f in document["findings"]}
        payload = {
            "run": findings_path.parent.name,
            **{
                k: result.summary[k]
                for k in ("selected", "narrated", "not_narrated", "by_reason", "cost_usd")
                if k in result.summary
            },
            "notes": result.notes,
            "skipped": [{"id": i, "reason": w} for i, w in sorted(result.skipped.items())],
            "kept": [{"id": i, "dropped_reason": w} for i, w in sorted(result.kept.items())],
            "findings": [
                {"id": i, "kind": by_id[i]["kind"], "attack": attack_view.safe(b)}
                for i, b in sorted(result.annotations.items())
            ],
        }
        typer.echo(json.dumps(mask_payload(payload), indent=2))
    else:
        typer.echo(render(document, result, findings_path.parent.name))
    return result.code


def explain_attack_command(
    run: str = typer.Argument(..., help="A run id, run folder or findings.json (or `latest`)."),
    repo: Path = typer.Option(Path("."), "--repo", help=REPO_HELP),
    finding: list[str] = typer.Option([], "--finding", help="Only this finding id (repeatable)."),
    kind: str | None = typer.Option(
        None, "--kind", help="Only findings of this kind (sast and iac get a narrative)."
    ),
    max_n: int = typer.Option(
        rules.DEFAULT_MAX, "--max", help=f"Findings sent to the model, 1 to {rules.MAX_ALLOWED}."
    ),
    refresh: bool = typer.Option(False, "--refresh", help="Narrate again what already has one."),
    source: Path | None = typer.Option(
        None, "--source", help="The source tree to read (default: the run's own target)."
    ),
    config: Path | None = typer.Option(None, "--config", help="assay.yaml with the hunt block."),
    driver: str | None = typer.Option(None, "--driver", help="hunt.driver."),
    model: str | None = typer.Option(None, "--model", help="hunt.model."),
    max_usd: float | None = typer.Option(None, "--max-usd", help="hunt.max_usd."),
    max_minutes: float | None = typer.Option(None, "--max-minutes", help="hunt.max_minutes."),
    max_steps: int | None = typer.Option(None, "--max-steps", help="hunt.max_steps."),
    as_json: bool = typer.Option(False, "--json", help="Machine-readable output."),
) -> None:
    """Experimental. Write a narrated, never-executed attack scenario for the sast and iac
    findings of a run and store it on each finding as `attack` (status unverified: narrated, not
    reproduced). A finding with no narrative says why. Secret, sca and supply-chain findings get
    no narrative. Advisory: no severity, state, gate or exit code changes. Exit 0, 1 (the driver
    failed) or 2."""
    from assay.hunt.run import HuntFlags

    flags = HuntFlags(
        config=config,
        driver=driver,
        model=model,
        max_usd=max_usd,
        max_minutes=max_minutes,
        max_steps=max_steps,
    )
    code = execute(
        run, repo.resolve(), deps_factory(), tuple(finding), kind, max_n, refresh, source, flags,
        as_json,
    )  # fmt: skip
    if code:
        raise typer.Exit(code)
