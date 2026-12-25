"""`assay controls list | show | catalogue` (app-controls S3c, AD-089). Read-only: it reads the
`controls` block of a stored run (or, for `catalogue`, the closed catalogue in code) and changes
nothing. Exit 0 done; 2 usage (unknown run, control or flag, a run without the block). Every text
that came from the run goes through `intel.text.clean` before it is printed; `--json` prints the
stored values as JSON with every non-ASCII character escaped."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

import typer

from assay.config import UsageError
from assay.controls import STANDARD
from assay.controls import view as cv
from assay.controls.catalogue import BY_ID, CATALOGUE
from assay.gate import EXIT_USAGE
from assay.intel.text import clean
from assay.runs import default_run_id, read_document, resolve_run, resolve_run_arg

controls_app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="The ASVS controls a run checked (advisory: nothing here changes a finding or a gate). "
    "Turn the stage on with `assay scan --tools controls`.",
)
REPO_HELP = "The repository whose .assay/ holds the runs (default: current directory)."
RUN_HELP = "A run id, run folder or findings.json (default: the latest run)."
NO_BLOCK = "this run has no controls block: run assay scan --tools controls first"
LEVELS = ("1", "2", "all")
ID_RE = re.compile(r"^(?:CTRL-)?V\d{1,3}\.\d{1,3}\.\d{1,3}(?:-\d{1,3})?$")


def _fail(message: str) -> typer.Exit:
    print(f"assay: error: {message}", file=sys.stderr)
    return typer.Exit(EXIT_USAGE)


def _emit(payload: dict[str, Any]) -> None:
    print(json.dumps({"v": 1, **payload}, indent=2))


def _block(run: str | None, option: str | None, repo: Path) -> dict[str, Any]:
    chosen = run if run is not None else option
    if run is not None and option is not None and run != option:
        raise UsageError("give the run once: either RUN or --run")
    root = repo.resolve()
    if chosen is None:
        newest = default_run_id(root)
        found = resolve_run(root, newest) if newest else None
        if found is None:
            raise UsageError(f"no run in {root / '.assay' / 'runs'}")
    else:
        found = resolve_run_arg(chosen, root)
    document = read_document(found)
    block = document.get("controls")
    if block is None:
        raise UsageError(NO_BLOCK)
    if not isinstance(block, dict) or not isinstance(block.get("results"), list):
        raise UsageError("the controls block of this run cannot be read")
    if len(block["results"]) > cv.MAX_CONSIDERED:
        raise UsageError(
            f"controls: block too large ({len(block['results'])} results; "
            f"limit {cv.MAX_CONSIDERED}), not read"
        )
    return block


def _label(r: dict[str, Any]) -> str:
    if r["accepted_failed"]:
        return "accepted (failed check)"
    if r["accept_expired"]:
        return f"failed (accept expired {r['accept_expired']})"
    return str(r["shown"])


def _accept_line(r: dict[str, Any]) -> str:
    a = r["accepted"]
    return f"accepted: {a['reason']} (expires {a['expires'] or '-'}, source {a['source'] or '-'})"


def _row(r: dict[str, Any]) -> list[str]:
    head = f"{r['id']:<16} {r['asvs']:<8} L{r['level']} {cv.CTL_SYMBOL[r['shown']]} "
    out = [f"{head}{_label(r):<9} {r['title']}"]
    if r["reason"] and r["shown"] != "passed":
        out.append(f"    {'failed check: ' if r['accepted_failed'] else ''}{r['reason']}")
    if r["accepted"]:
        out.append(f"    {_accept_line(r)}")
    for e in r["evidence"][:3]:
        if e["where"]:
            tool = " / ".join(x for x in (e["tool"], e["rule"]) if x)
            out.append(f"    evidence: {e['where']}" + (f" ({tool})" if tool else ""))
    if r["evidence_more"]:
        out.append(f"    +{r['evidence_more']} more evidence entries")
    return out


@controls_app.command("list")
def list_command(
    run: str | None = typer.Argument(None, help=RUN_HELP),
    run_option: str | None = typer.Option(None, "--run", help=RUN_HELP),
    repo: Path = typer.Option(Path("."), "--repo", help=REPO_HELP),
    level: str = typer.Option("all", "--level", help="1, 2 or all."),
    status: str | None = typer.Option(
        None, "--status", help="passed, failed, unknown or accepted."
    ),
    as_json: bool = typer.Option(False, "--json", help="Machine-readable output."),
) -> None:
    """One row per control result of a run, level 1 first, with the unknown reasons grouped and
    the level 2 entries apart. `--json` prints the stored `controls` block (its `results` cut by
    the filters, `skipped_unreadable` the entries that are not a result).
    Exit 0, or 2 for a bad flag, an unknown run or a run without the block."""
    if level not in LEVELS:
        raise _fail("--level must be one of: 1, 2, all")
    if status is not None and status not in cv.SHOWN:
        raise _fail("--status must be one of: " + ", ".join(cv.SHOWN))
    try:
        block = _block(run, run_option, repo)
    except UsageError as exc:
        raise _fail(str(exc)) from exc

    def keep(r: dict[str, Any]) -> bool:
        return (level == "all" or str(r["level"]) == level) and (
            status is None or r["shown"] == status
        )

    pairs = [(raw, cv.result_view(raw)) for raw in block["results"]]
    kept = [(raw, r) for raw, r in pairs if r is not None and keep(r)]
    if as_json:
        skipped = sum(1 for _, r in pairs if r is None)
        _emit({**block, "results": [raw for raw, _ in kept], "skipped_unreadable": skipped})
        return
    shown = cv.view(block)
    assert shown is not None and not shown["invalid"]
    n = shown["counts"]
    print(f"{shown['standard']} level 1: " + ", ".join(f"{n[k]} {k}" for k in cv.SHOWN))
    if shown["accepted_failed"]:
        print(f"{shown['accepted_failed']} failed check(s) accepted")
    print(cv.coverage_line())
    rows = [r for _, r in kept]
    l1, l2 = [r for r in rows if r["level"] == 1], [r for r in rows if r["level"] != 1]
    for r in l1:
        print("\n".join(_row(r)))
    if l2:
        print("\nAlso checked (ASVS L2, not part of the level 1 count)")
        for r in l2:
            print("\n".join(_row(r)))
    if not rows:
        print("no control matches the filters")
    groups = [g for g in shown["unknown_groups"] if status in (None, "unknown")]
    if groups and level != "2":
        print("\nUnknown, grouped by reason")
        for g in groups:
            print(f"  {g['reason']} ({g['count']}): {', '.join(g['ids'])}")
    if shown["unreadable"]:
        print(f"\n{shown['unreadable']} result(s) in the block could not be read")


@controls_app.command("show")
def show_command(
    control_id: str = typer.Argument(..., help="CTRL-V6.3.1-1 or the bare ASVS id V6.3.1."),
    run: str | None = typer.Argument(None, help=RUN_HELP),
    run_option: str | None = typer.Option(None, "--run", help=RUN_HELP),
    repo: Path = typer.Option(Path("."), "--repo", help=REPO_HELP),
    as_json: bool = typer.Option(False, "--json", help="Machine-readable output."),
) -> None:
    """One control result with its status, reason, evidence, tool, rule and, for a probe, the
    replay command. `--json` always prints a `results` list (a bare ASVS id can match several).
    Exit 0, or 2 for an unknown control or run, or a run without the block."""
    wanted = control_id.strip()
    shown_id = clean(wanted, 80) or ""
    if not ID_RE.fullmatch(wanted):
        raise _fail(f"unknown control: {shown_id}")
    try:
        block = _block(run, run_option, repo)
    except UsageError as exc:
        raise _fail(str(exc)) from exc
    bare = not wanted.startswith("CTRL-") and "-" not in wanted
    hits = []
    for raw in block["results"]:
        r = cv.result_view(raw)
        if r is not None and (r["asvs"] == wanted if bare else r["id"] == wanted):
            hits.append((raw, r))
    if not hits:
        known = wanted in BY_ID or any(e.asvs == wanted for e in CATALOGUE)
        if known:
            raise _fail(f"control {shown_id} is in the catalogue but not in this run")
        raise _fail(f"unknown control: {shown_id}")
    if as_json:
        _emit({"results": [raw for raw, _ in hits]})
        return
    for _, r in hits:
        entry = BY_ID.get(r["id"])
        print(f"{r['id']}  ASVS {r['asvs']}  level {r['level']}")
        print(f"title:  {r['title']}")
        print(f"status: {cv.CTL_SYMBOL[r['shown']]} {_label(r)}")
        if r["status"] != r["shown"]:
            print(f"        (check result: {r['status']})")
        if r["reason"]:
            print(f"reason: {r['reason']}")
        if r["accepted"]:
            print(_accept_line(r))
        if entry is not None:
            print(f"check:  {entry.kind}, rule {entry.rule}")
        if r["method"]:
            print(f"method: {r['method']}")
        if not r["evidence"]:
            print("evidence: none")
        for e in r["evidence"]:
            print(f"evidence: {e['where'] or '-'}")
            tool = " / ".join(x for x in (e["tool"], e["rule"]) if x)
            if tool:
                print(f"  tool and rule: {tool}")
            if e["finding_id"]:
                print(f"  finding: {e['finding_id']} (assay finding {e['finding_id']})")
            if e["replay"]:
                print(f"  replay: {e['replay']}")
        if r["method"] in ("probe", "both") and not any(e["replay"] for e in r["evidence"]):
            print("replay: not recorded in this run")
        if len(hits) > 1:
            print()


@controls_app.command("catalogue")
def catalogue_command(
    as_json: bool = typer.Option(False, "--json", help="Machine-readable output."),
) -> None:
    """The closed catalogue (no run needed): id, ASVS id, level, title, check kind, default
    severity and the gate default. Exit 0."""
    if as_json:
        _emit(
            {
                "standard": STANDARD,
                "controls": [
                    {
                        "id": e.id,
                        "asvs": e.asvs,
                        "level": e.level,
                        "title": e.title,
                        "kind": e.kind,
                        "severity": e.severity,
                        "gate": e.gate,
                    }
                    for e in CATALOGUE
                ],
            }
        )
        return
    print(f"{STANDARD}: {len(CATALOGUE)} controls ({cv.coverage_line()})")
    for e in CATALOGUE:
        print(
            f"{e.id:<16} {e.asvs:<8} L{e.level} {e.kind:<7} {e.severity:<7} "
            f"gate:{'on' if e.gate else 'off'}  {e.title}"
        )
