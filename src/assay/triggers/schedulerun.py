"""`assay schedule run REPO` (S5, criterion 76): the full static scan the system scheduler calls.

Like the hook it runs `assay scan` as a child with a fixed argv (no `--restrict-to`, no hunt, no
triage, no fix guide, never the repository's recipe), compared with the newest full run."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TextIO

from assay.config import UsageError
from assay.gate import EXIT_INCOMPLETE, EXIT_USAGE
from assay.globalconfig import load_global
from assay.runs import read_document, resolve_run
from assay.triggers import report, retention
from assay.triggers.baseline import pick_baseline
from assay.triggers.lock import Busy, trigger_lock
from assay.triggers.spawn import SpawnResult, default_prefix, run_scan_process, scan_argv

SCAN_TIMEOUT = 6 * 3600.0


@dataclass
class RunDeps:
    prefix: list[str] = field(default_factory=default_prefix)
    spawn: Callable[..., SpawnResult] = run_scan_process
    load_global: Callable[[], object] = load_global
    timeout: float = SCAN_TIMEOUT


def run_schedule(
    repo: Path,
    deps: RunDeps | None = None,
    as_json: bool = False,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    deps, stdout, stderr = deps or RunDeps(), stdout or sys.stdout, stderr or sys.stderr

    def say(text: str) -> None:
        print(text, file=stderr)

    result: dict[str, object] = {
        "event": "schedule",
        "repo": str(repo),
        "paths": 0,
        "skipped_paths": 0,
        "baseline": None,
        "run": None,
        "new": 0,
        "by_severity": dict.fromkeys(report.SEVERITIES, 0),
        "top": [],
        "suppressed": 0,
        "expired": 0,
        "blocked": False,
        "reason": None,
    }

    def finish(code: int, reason: str | None = None) -> int:
        result["reason"] = reason
        if as_json:
            print(json.dumps(result), file=stdout)
        return code

    repo = repo.expanduser().resolve()
    if not repo.is_dir():
        say(f"assay: error: {repo} is not a directory")
        return finish(EXIT_USAGE, "usage")
    try:
        cfg = deps.load_global()
    except UsageError as exc:
        say(f"assay: error: {exc}")
        return finish(EXIT_USAGE, str(exc))
    try:
        with trigger_lock(repo):
            base = pick_baseline(repo)
            if base is None:
                say(report.NO_BASELINE)
            argv = scan_argv(
                deps.prefix, repo, [], base.id if base else None, "schedule", history=True
            )
            spawned = deps.spawn(argv, repo, deps.timeout, "schedule")
            pruned = retention.auto_prune(repo, retention.SCHEDULED, cfg) if spawned.run_id else 0
    except Busy as exc:
        say(f"assay: {exc}")
        return finish(0, "skipped")
    except OSError as exc:
        say(f"assay: error: cannot run the scan: {exc.strerror or exc}")
        return finish(EXIT_INCOMPLETE, "error")
    if pruned:
        say(f"assay: pruned {pruned} old run(s)")
    if spawned.timed_out:
        say(f"assay: scan timed out after {deps.timeout:g} s; no result")
        return finish(EXIT_INCOMPLETE, "timed out")
    findings = resolve_run(repo, spawned.run_id) if spawned.run_id else None
    if findings is None:
        why = spawned.stderr_tail or f"the scan exited {spawned.rc} and wrote no run"
        say(f"assay: error: {why}")
        return finish(EXIT_USAGE if spawned.rc == 2 else EXIT_INCOMPLETE, why)
    try:
        doc = read_document(findings)
    except UsageError as exc:
        say(f"assay: error: {exc}")
        return finish(EXIT_INCOMPLETE, str(exc))
    files = len({(f.get("location") or {}).get("path") for f in doc.get("findings", [])} - {None})
    summary = report.summarize(doc, base, spawned.run_id, files)
    result.update(summary)
    for line in report.render(summary):
        say(line)
    if warning := report.baseline_warning(doc, base):
        say(warning)
    failed = sorted(
        {c.get("tool") for c in doc.get("coverage", []) if c.get("status") == "failed"} - {None}
    )
    if failed or doc["run"].get("exit_code") == EXIT_INCOMPLETE:
        why = f"coverage incomplete ({', '.join(map(str, failed)) or 'a tool failed'})"
        say(f"assay: {why}")
        return finish(EXIT_INCOMPLETE, why)
    return finish(0)
