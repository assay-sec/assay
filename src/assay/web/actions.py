"""Actions of the dashboard (S2): a new scan, `--triage` and `--fix-guide`. Each one calls the same
function the CLI calls; the allow-list of scan options is a pure function."""

from __future__ import annotations

import io
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from assay.config import ScanOptions, UsageError, check_fail_on, parse_tools
from assay.report.i18n import LANGS
from assay.runner import Outcome, Runner
from assay.web.deps import WebDeps
from assay.web.tasks import Task

# criterion 30: nothing else is accepted (never the target, a config path, `out` or a URL)
SCAN_OPTIONS = ("tools", "fail_on", "no_verification", "html", "lang")


@dataclass
class ScanRequest:
    tools: list[str] | None = None
    fail_on: str | None = None
    no_verification: bool = False
    html: bool = False
    lang: str | None = None


def parse_scan_request(body: Any) -> ScanRequest:
    """The validated options of `POST /api/scans`; UsageError (HTTP 422) for anything else."""
    if body is None:
        body = {}
    if not isinstance(body, Mapping):
        raise UsageError("the body must be a JSON object")
    extra = sorted(set(body) - set(SCAN_OPTIONS))
    if extra:
        raise UsageError(
            f"option {extra[0]!r} is not allowed; the dashboard accepts only: "
            + ", ".join(SCAN_OPTIONS)
        )
    req = ScanRequest()
    tools = body.get("tools")
    if tools is not None:
        if isinstance(tools, str):
            tools = [tools]
        if not isinstance(tools, list) or not all(isinstance(t, str) for t in tools):
            raise UsageError("tools must be a list of tool names")
        req.tools = parse_tools(",".join(tools))
    if body.get("fail_on") is not None:
        if not isinstance(body["fail_on"], str):
            raise UsageError("fail_on must be a string")
        req.fail_on = check_fail_on(body["fail_on"])
    for key in ("no_verification", "html"):
        if key in body:
            if not isinstance(body[key], bool):
                raise UsageError(f"{key} must be true or false")
            setattr(req, key, body[key])
    if body.get("lang") is not None:
        if body["lang"] not in LANGS:
            raise UsageError(f"lang must be one of: {', '.join(LANGS)}")
        req.lang = body["lang"]  # used when `html` is true, ignored otherwise
    return req


class CancellableRunner:
    """Wraps a Runner: once the task is cancelled the next tool call raises KeyboardInterrupt, so
    the scan stops between tools and `run_scan` cleans the unfinished run folder (criterion 8)."""

    def __init__(self, base: Runner, task: Task) -> None:
        self.base, self.task = base, task

    def __call__(self, argv: Sequence[str], **kwargs: Any) -> Outcome:
        if self.task.cancelled.is_set():
            raise KeyboardInterrupt
        return self.base(argv, **kwargs)


def scan_task(repo: Path, req: ScanRequest, deps: WebDeps) -> Callable[[Task], int]:
    def run(task: Task) -> int:
        from assay.cli import run_scan
        from assay.scan import Deps

        opts = ScanOptions(target=str(repo))
        given: set[str] = set()
        if req.tools is not None:
            opts.tools = req.tools
            given.add("tools")
        if req.fail_on is not None:
            opts.fail_on = req.fail_on
            given.add("fail_on")
        opts.verification = not req.no_verification
        scan_deps = replace(deps.scan_deps or Deps(), runner=CancellableRunner(deps.runner, task))

        def progress(name: str, run_: Any) -> None:
            task.emit("tool", name=name, status=run_.status)

        out, err = io.StringIO(), io.StringIO()
        code = run_scan(
            opts,
            given,
            deps=scan_deps,
            stdout=out,
            stderr=err,
            progress=progress,
            html_lang=(req.lang or "en") if req.html else None,
        )
        if err.getvalue().strip():
            task.emit("log", text=err.getvalue().strip())
        if opts.out is not None and opts.keep_latest:
            task.result["run_id"] = opts.out.parent.name
        return code

    return run


def precheck_hunt(kind: str, repo: Path, deps: WebDeps) -> None:
    """The merged config (repo file, global file, defaults) must resolve a driver; UsageError
    (HTTP 422) otherwise. Nothing starts before this passes."""
    from assay.hunt.run import HuntFlags
    from assay.supply_chain.triage import TriageDeps, check_settings

    if kind == "triage":
        check_settings(str(repo), None, HuntFlags(), deps.triage_deps or TriageDeps())
    else:
        from assay.report.guide import GuideDeps

        check_settings(
            str(repo), None, HuntFlags(), deps.guide_deps or GuideDeps(), task="fix-guide"
        )


def triage_task(repo: Path, findings: Path, deps: WebDeps) -> Callable[[Task], int]:
    def run(task: Task) -> int:
        from assay.hunt.run import HuntFlags
        from assay.memory.service import memory_use
        from assay.supply_chain.code.cache import default_root
        from assay.supply_chain.triage import TriageDeps, check_settings, run_triage

        td = deps.triage_deps or TriageDeps()
        settings = check_settings(str(repo), None, HuntFlags(), td)
        out, err = io.StringIO(), io.StringIO()
        task.emit("tool", name="triage", status="running")
        code = run_triage(
            findings,
            settings,
            td,
            None,
            None,
            out,
            err,
            td.cache_root or default_root(),
            memory_use(str(repo), None, False, deps.runner),
        )
        task.emit("log", text=(out.getvalue() + err.getvalue()).strip())
        task.result["run_id"] = findings.parent.name
        return code

    return run


def fix_guide_task(repo: Path, findings: Path, lang: str, deps: WebDeps) -> Callable[[Task], int]:
    def run(task: Task) -> int:
        from assay.hunt.run import HuntFlags
        from assay.report.run import run_report

        out, err = io.StringIO(), io.StringIO()
        task.emit("tool", name="fix-guide", status="running")
        code = run_report(findings, None, lang, out, err, HuntFlags(), False, deps.guide_deps)
        task.emit("log", text=(out.getvalue() + err.getvalue()).strip())
        task.result["run_id"] = findings.parent.name
        return code

    return run
