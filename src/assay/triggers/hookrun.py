"""`assay hook run` (S1): scan the files an event changed and say what is new.

Fail open: with `--from-hook` every problem becomes one `assay: <why>; not blocking` line and exit
0. The only exit 1 is `triggers.block_on` (or `--block-on`) on a pre-push that introduced a finding
at or above it."""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import TextIO

from assay.config import UsageError
from assay.gate import EXIT_INCOMPLETE, EXIT_USAGE
from assay.globalconfig import load_global
from assay.model import SEVERITY_RANK
from assay.runner import Runner, run_binary
from assay.runs import read_document, resolve_run
from assay.triggers import report, retention
from assay.triggers.baseline import pick_baseline
from assay.triggers.changed import GitError, UnknownRevision, files_for
from assay.triggers.lock import Busy, trigger_lock
from assay.triggers.paths import scope_paths
from assay.triggers.spawn import SpawnResult, default_prefix, run_scan_process, scan_argv

DEFAULT_TIMEOUT = 60
EVENTS = ("pre-push", "post-commit", "manual")


@dataclass
class HookOptions:
    event: str
    repo: Path
    since: str | None = None
    from_hook: bool = False
    timeout: float | None = None
    block_on: str | None = None
    as_json: bool = False


@dataclass
class HookDeps:
    runner: Runner = run_binary
    prefix: list[str] = field(default_factory=default_prefix)
    stdin: Callable[[], str] = lambda: sys.stdin.buffer.read().decode("utf-8", errors="replace")
    env: Mapping[str, str] = field(default_factory=lambda: os.environ)
    spawn: Callable[..., SpawnResult] = run_scan_process
    load_global: Callable[[], object] = load_global


def run_hook(
    opts: HookOptions,
    deps: HookDeps | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Criterion 16: from a hook nothing but a configured block is a non-zero exit, so any
    exception becomes `assay: <why>; not blocking` and exit 0."""
    err = stderr or sys.stderr
    try:
        return _run_hook(opts, deps, stdout, stderr)
    except Exception as exc:
        if not opts.from_hook:
            raise
        why = " ".join(f"{type(exc).__name__}: {exc}".split())[:200]
        print(f"assay: {why}; not blocking", file=err)
        return 0


def _run_hook(
    opts: HookOptions,
    deps: HookDeps | None,
    stdout: TextIO | None,
    stderr: TextIO | None,
) -> int:
    deps, stdout, stderr = deps or HookDeps(), stdout or sys.stdout, stderr or sys.stderr
    if deps.env.get("ASSAY_HOOK") == "0":  # criterion 19: before git, before anything
        return 0

    def say(text: str) -> None:
        print(text, file=stderr)

    def fail(code: int, why: str) -> int:
        """Criterion 16: from a hook every problem is a line and exit 0."""
        if opts.from_hook:
            say(f"assay: {why}; not blocking")
            return 0
        say(f"assay: error: {why}")
        return code

    result: dict[str, object] = {
        "event": opts.event,
        "repo": str(opts.repo),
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
        if opts.as_json:
            print(json.dumps(result), file=stdout)
        return code

    if opts.event not in EVENTS:
        return finish(*(fail(EXIT_USAGE, f"unknown event {opts.event!r}"), "usage"))
    try:
        cfg = deps.load_global()
    except UsageError as exc:
        return finish(fail(EXIT_USAGE, str(exc)), str(exc))
    triggers = getattr(cfg, "triggers", None)
    block_on = opts.block_on or (triggers.block_on if triggers else None)
    timeout = opts.timeout or (triggers.timeout if triggers and triggers.timeout else None)
    timeout = float(timeout or DEFAULT_TIMEOUT)
    if block_on is not None and block_on not in SEVERITY_RANK:
        return finish(fail(EXIT_USAGE, f"unknown --block-on {block_on!r}"), "usage")
    if not 5 <= timeout <= 600:
        return finish(fail(EXIT_USAGE, "--timeout must be between 5 and 600"), "usage")

    repo = opts.repo.resolve()
    if not repo.is_dir():
        return finish(fail(EXIT_USAGE, f"{opts.repo} is not a directory"), "usage")
    try:
        files = files_for(opts.event, deps.runner, repo, deps.stdin, opts.since)
    except UnknownRevision as exc:
        return finish(fail(EXIT_USAGE, str(exc)), str(exc))
    except GitError as exc:
        return finish(fail(EXIT_USAGE, f"git failed: {exc}"), str(exc))
    chosen = scope_paths(files)
    result["paths"], result["skipped_paths"] = chosen.files, chosen.skipped
    if chosen.skipped:
        say(f"assay: skipped {chosen.skipped} path(s) the scope cannot name")
    if not chosen.globs:  # criterion 3: no scan, no run
        say("assay: nothing to scan")
        return finish(0, "nothing to scan")
    if chosen.collapsed:
        say(f"assay: {chosen.files} changed files; scanning {len(chosen.globs)} top-level paths")

    kind = f"hook-{opts.event}"
    try:
        with trigger_lock(repo):
            base = pick_baseline(repo)
            if base is None:
                say(report.NO_BASELINE)
            argv = scan_argv(deps.prefix, repo, chosen.globs, base.id if base else None, kind)
            spawned = deps.spawn(argv, repo, timeout, kind)
            pruned = retention.auto_prune(repo, retention.SCOPED, cfg) if spawned.run_id else 0
    except Busy as exc:
        say(f"assay: {exc}")
        return finish(0, str(exc))
    except OSError as exc:
        return finish(fail(EXIT_INCOMPLETE, f"cannot run the scan: {exc.strerror or exc}"), "error")

    if pruned:
        say(f"assay: pruned {pruned} old run(s)")
    if spawned.timed_out:  # criterion 17: always exit 0
        say(f"assay: scan timed out after {timeout:g} s; no result")
        return finish(0, "timed out")
    findings = resolve_run(repo, spawned.run_id) if spawned.run_id else None
    if findings is None:
        why = spawned.stderr_tail or f"the scan exited {spawned.rc} and wrote no run"
        return finish(fail(EXIT_USAGE if spawned.rc == 2 else EXIT_INCOMPLETE, why), why)
    try:
        doc = read_document(findings)
    except UsageError as exc:
        return finish(fail(EXIT_INCOMPLETE, str(exc)), str(exc))

    summary = report.summarize(doc, base, spawned.run_id, chosen.files)
    result.update(summary)
    result["skipped_paths"] = chosen.skipped
    for line in report.render(summary):
        say(line)
    if warning := report.baseline_warning(doc, base):
        say(warning)
    n_block = report.blocking(opts.event, block_on, summary)
    if n_block and block_on is not None:
        result["blocked"] = True
        reason = report.blocked_line(n_block, block_on)
        say(reason)
        return finish(1, reason)
    failed = sorted(
        {c.get("tool") for c in doc.get("coverage", []) if c.get("status") == "failed"} - {None}
    )
    if failed or (doc["run"].get("exit_code") == EXIT_INCOMPLETE):
        why = f"coverage incomplete ({', '.join(map(str, failed)) or 'a tool failed'})"
        return finish(fail(EXIT_INCOMPLETE, why), why)
    return finish(0)
