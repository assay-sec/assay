"""`assay report`: read, group, optionally write fix guides, render in one format, write.
Exit 0 generated, 2 usage, 3 generated but `--fix-guide` did not cover every group."""

from __future__ import annotations

import contextlib
import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any, TextIO

from assay import runlog
from assay.config import UsageError
from assay.gate import EXIT_INCOMPLETE, EXIT_USAGE
from assay.notes import notes_for_findings
from assay.output import refuse_linked_output, run_dir_for
from assay.redact import Redactor
from assay.report.data import _mask as mask_data
from assay.report.data import build_report_data, load_findings, make_redactor
from assay.report.formats import HTML, NAMES, render
from assay.report.groups import build_groups
from assay.report.markdown import parse_guide
from assay.report.render import render_html

if TYPE_CHECKING:
    from assay.hunt.run import HuntFlags
    from assay.report.guide import GuideDeps


@contextlib.contextmanager
def _guide_log(findings: Path, stderr: TextIO):
    """The fix-guide work is logged into the run's `logs/` when the run has a run directory."""
    run_dir = run_dir_for(findings)
    if not run_dir.is_dir():
        yield
        return
    with runlog.session(run_dir, "fix-guide", None, stderr):
        runlog.emit("fix-guide", "fix guides started", event="start")
        yield
        runlog.emit("fix-guide", "fix guides finished", event="end", rc=0)


GUIDES_NAME = "guides.json"


def write_guides(folder: Path, lang: str, guides: dict[str, str], errors: dict[str, str]) -> None:
    """Keep the fix guides of the last `--fix-guide` beside findings.json (web-mode S2)."""
    from assay.output import write_atomic

    text = json.dumps({"lang": lang, "guides": guides, "errors": errors}, ensure_ascii=False)
    with contextlib.suppress(OSError):
        write_atomic(folder / GUIDES_NAME, text + "\n")


def read_guides(folder: Path) -> tuple[dict[str, Any], dict[str, str]]:
    """The saved guides (parsed for the page) and the reasons for the groups that have none."""
    try:
        data = json.loads((folder / GUIDES_NAME).read_text(encoding="utf-8"))
        return (
            {k: parse_guide(v) for k, v in data["guides"].items()},
            {k: str(v) for k, v in data.get("errors", {}).items()},
        )
    except (OSError, ValueError, KeyError, AttributeError):
        return {}, {}


def default_out(findings: Path, fmt: str = HTML) -> Path:
    return findings.parent / NAMES[fmt]


def run_report(
    findings: Path,
    out: Path | None = None,
    lang: str = "en",
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    fix_guide: HuntFlags | None = None,
    refresh: bool = False,
    guide_deps: GuideDeps | None = None,
    redactor: Redactor | None = None,
    fixable_only: bool = False,
    fmt: str = HTML,
) -> int:
    """`out` is a file, or `-` for stdout (then nothing else is printed there)."""
    stdout, stderr = stdout or sys.stdout, stderr or sys.stderr
    from assay.report.i18n import check_lang

    try:
        check_lang(lang)
        target = out or default_out(findings, fmt)
        if out is None:
            refuse_linked_output(findings, target)
        elif fix_guide is not None:
            refuse_linked_output(findings)
        to_stdout = str(target) == "-"
        if fix_guide is not None and fmt != HTML:
            raise UsageError("--fix-guide needs --format html")
        if not to_stdout and target.resolve() == findings.resolve():
            raise UsageError(f"--out {target} is the findings file; it would be overwritten")
        document = load_findings(findings)
        view_note = None
        if fixable_only:  # AD-291: a view, never a deletion; findings.json is untouched
            from assay.insight.priority import has_fix, is_dependency

            # only dependency and image findings can have a fixed version: every other kind stays
            gone = [f for f in document["findings"] if is_dependency(f) and not has_fix(f)]
            gone_ids = {id(f) for f in gone}
            kept = [f for f in document["findings"] if id(f) not in gone_ids]
            document = {**document, "findings": kept}
            per_kind: dict[str, int] = {}
            for f in gone:
                per_kind[str(f.get("kind"))] = per_kind.get(str(f.get("kind")), 0) + 1
            kinds = ", ".join(f"{n} {k}" for k, n in sorted(per_kind.items()))
            view_note = (
                f"fixable-only view: left out {len(gone)} image/dependency findings without a "
                f"fixed version{f' ({kinds})' if kinds else ''}; every other kind is kept, and all "
                "of them are still in findings.json and in the report without --fixable-only"
            )
        result = None
        if fix_guide is not None:
            from assay.report.guide import GuideDeps, cache_dir_for, generate_guides
            from assay.supply_chain.triage import check_settings

            guide_deps = guide_deps or GuideDeps()
            # criterion 20: the `hunt` block must resolve, or exit 2 before any driver exists
            settings = check_settings(
                document["target"]["source"],
                fix_guide.config,
                fix_guide,
                guide_deps,
                task="fix-guide",
            )
            source = Path(document["target"]["source"]).expanduser()
            from assay.memory.service import brief_block, ledger_note, memory_use

            use = memory_use(
                document["target"]["source"],
                fix_guide.config,
                fix_guide.no_memory,
                guide_deps.runner,
                guide_deps.env,
            )
            block, used = brief_block(use, document)

            def say(message: str) -> None:
                print(f"assay: {message}", file=stderr)
                runlog.emit("fix-guide", message)

            with _guide_log(findings, stderr):
                result = generate_guides(
                    build_groups(document["findings"], lang),
                    settings,
                    lang,
                    source if source.is_dir() else None,
                    guide_deps.cache_root or cache_dir_for(findings),
                    guide_deps,
                    refresh,
                    str(source.resolve()) if source.is_dir() else document["target"]["source"],
                    block,
                    say=say,
                )
                for key, reason in result.errors.items():
                    runlog.emit("fix-guide", f"group {key}: {reason}", event=None, level="warn")
            if used and result.generated:
                result.notes.append(ledger_note(used))
        redactor = redactor or make_redactor()
        data = build_report_data(
            document,
            findings,
            lang,
            guides={k: parse_guide(v) for k, v in result.guides.items()} if result else None,
            guide_errors=result.errors if result else None,
            redactor=redactor,
            notes=notes_for_findings(findings),
        )
        try:
            if result is not None:  # the dashboard shows the guides of the last `--fix-guide`
                write_guides(findings.parent, lang, result.guides, result.errors)
            if view_note:
                data = {**data, "view_note": view_note}
            left = ""
            if fmt == HTML:
                body = render_html(data)
            else:
                body, left = render(fmt, mask_data(document, redactor), data)
            if to_stdout:
                stdout.write(body)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(body, encoding="utf-8")
        except OSError as exc:
            raise UsageError(f"cannot write {target}: {exc.strerror}") from exc
    except UsageError as exc:
        print(f"assay: error: {exc}", file=stderr)
        return EXIT_USAGE
    if left:
        print(f"assay: report {fmt}: left out: {left}", file=stderr)
    if to_stdout:
        return 0
    print(f"report: {target}", file=stdout)
    if view_note:
        print(f"report: {view_note}", file=stdout)
    if result is None:
        return 0
    print(
        f"fix guides: {result.generated} generated, {result.cached} cached, "
        f"{len(result.errors)} not generated, "
        + (f"cost ${result.cost_usd:.4f}" if result.cost_known else "cost unknown"),
        file=stdout,
    )
    for line in result.ledger:
        print(f"ledger: {line}", file=stdout)
    for note in result.notes:
        print(f"assay: note: {note}", file=stderr)
    return EXIT_INCOMPLETE if result.errors else 0
