"""`assay watch` (S4, criteria 52-65): rescan the files that change, in the foreground.

Polling only, no dependency: a snapshot of `(mtime_ns, size)` for the files of
`git ls-files --cached --others --exclude-standard`, taken every `--interval` seconds. The rules
that decide when a batch fires (`Batch`) and what changed (`diff`) are pure; the clock, the sleep,
the snapshot and the scan are injected so tests need no real time."""

from __future__ import annotations

import json
import os
import signal
import sys
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO

from assay.config import UsageError
from assay.gate import EXIT_INCOMPLETE, EXIT_USAGE
from assay.globalconfig import load_global
from assay.insight.overview import live_findings
from assay.runner import Runner, run_binary
from assay.runs import read_document, resolve_run
from assay.triggers import report, retention
from assay.triggers.baseline import pick_baseline
from assay.triggers.changed import GitError, _git
from assay.triggers.hookfile import HookError, locate
from assay.triggers.lock import Busy, release_held, trigger_lock
from assay.triggers.paths import scope_paths
from assay.triggers.spawn import (
    SpawnResult,
    abort_active,
    default_prefix,
    run_scan_process,
    scan_argv,
)

DEFAULT_INTERVAL = 2.0
DEFAULT_DEBOUNCE = 3.0
MAX_WAIT = 30.0  # a batch fires this long after its first change, however busy the tree is
MAX_FILES = 50_000
MAX_FAILURES = 5
SCAN_TIMEOUT = 600.0
IGNORED = (".assay/", ".git/")

Snapshot = dict[str, tuple[int, int]]


class TooManyFiles(Exception):
    pass


def ignored(path: str) -> bool:
    return any(path.startswith(p) for p in IGNORED) or path in (".assay", ".git")


def take_snapshot(
    runner: Runner, repo: Path, stat: Callable[[Path], os.stat_result] = os.lstat
) -> Snapshot:
    """`(mtime_ns, size)` of each tracked or untracked-but-not-ignored regular file. A name git
    lists that is gone from disk is simply absent (a deletion)."""
    text = _git(runner, repo, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
    names = [n for n in text.split("\0") if n and not ignored(n)]
    if len(names) > MAX_FILES:
        raise TooManyFiles(len(names))
    snap: Snapshot = {}
    for name in names:
        try:
            info = stat(repo / name)
        except OSError:
            continue
        if (info.st_mode & 0o170000) in (0o100000, 0o120000):  # file or symlink
            snap[name] = (info.st_mtime_ns, info.st_size)
    return snap


def diff(old: Snapshot, new: Snapshot) -> tuple[set[str], set[str]]:
    """`(changed, deleted)`: new, altered or re-touched files, and the ones that vanished."""
    changed = {p for p, sig in new.items() if old.get(p) != sig}
    return changed, set(old) - set(new)


@dataclass
class Batch:
    """The debounce of the plan's state machine. `add` is called at every poll."""

    changed: set[str] = field(default_factory=set)
    deleted: set[str] = field(default_factory=set)
    first: float | None = None
    last: float = 0.0

    def add(self, now: float, changed: set[str], deleted: set[str]) -> None:
        if not changed and not deleted:
            return
        if self.first is None:
            self.first = now
        self.last = now
        self.changed |= changed
        self.deleted |= deleted
        self.changed -= deleted
        self.deleted -= changed  # saved again after a delete: it exists

    @property
    def pending(self) -> bool:
        return self.first is not None

    def due(self, now: float, debounce: float) -> bool:
        if self.first is None:
            return False
        return now - self.last >= debounce or now - self.first >= MAX_WAIT

    def clear(self) -> None:
        self.changed, self.deleted, self.first, self.last = set(), set(), None, 0.0


@dataclass
class WatchOptions:
    repo: Path
    debounce: float = DEFAULT_DEBOUNCE
    interval: float = DEFAULT_INTERVAL
    max_runs: int | None = None
    as_json: bool = False


@dataclass
class WatchDeps:
    runner: Runner = run_binary
    prefix: list[str] = field(default_factory=default_prefix)
    spawn: Callable[..., SpawnResult] = run_scan_process
    load_global: Callable[[], object] = load_global
    clock: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = time.sleep
    now: Callable[[], datetime] = lambda: datetime.now(UTC)
    snapshot: Callable[[], Snapshot] | None = None  # tests script the polls
    timeout: float = SCAN_TIMEOUT


def _fixed(base_doc: dict[str, Any] | None, doc: dict[str, Any], files: set[str]) -> int:
    """Live findings of the base in the scanned files that the new run no longer has."""
    if base_doc is None:
        return 0
    now_ids = {f["id"] for f in live_findings(doc)}
    return sum(
        1
        for f in live_findings(base_doc)
        if (f.get("location") or {}).get("path") in files and f["id"] not in now_ids
    )


def run_watch(
    opts: WatchOptions,
    deps: WatchDeps | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    deps, stdout, stderr = deps or WatchDeps(), stdout or sys.stdout, stderr or sys.stderr

    def say(text: str) -> None:
        print(text, file=stderr, flush=True)

    def event(kind: str, **fields: Any) -> None:
        if opts.as_json:
            at = deps.now().astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            print(json.dumps({"event": kind, "at": at, **fields}), file=stdout, flush=True)

    def stamp() -> str:
        return deps.now().astimezone().strftime("%H:%M:%S")

    try:
        repo = locate(deps.runner, opts.repo.expanduser()).root
    except HookError as exc:
        say(f"assay: error: {exc}")
        return EXIT_USAGE
    try:
        cfg = deps.load_global()
    except UsageError as exc:
        say(f"assay: error: {exc}")
        return EXIT_USAGE

    def poll() -> Snapshot:
        return deps.snapshot() if deps.snapshot else take_snapshot(deps.runner, repo)

    try:
        snap = poll()
    except TooManyFiles as exc:
        say(f"assay: error: too many files to watch ({exc}); use a hook or a schedule")
        return EXIT_USAGE
    except GitError as exc:
        say(f"assay: error: git failed: {exc}")
        return EXIT_USAGE

    batch = Batch()
    failures = 0
    scans = 0

    def scan(files: list[str]) -> str:
        """One batch. Returns `busy` (keep the batch), `ok` or `failed`."""
        chosen = scope_paths(files)
        if chosen.skipped:
            say(f"assay: skipped {chosen.skipped} path(s) the scope cannot name")
        if not chosen.globs:
            return "ok"
        if chosen.collapsed:
            say(
                f"assay: {chosen.files} changed files; scanning {len(chosen.globs)} top-level paths"
            )
        try:
            with trigger_lock(repo):
                base = pick_baseline(repo)
                argv = scan_argv(
                    deps.prefix, repo, chosen.globs, base.id if base else None, "watch"
                )
                spawned = deps.spawn(argv, repo, deps.timeout, "watch")
                pruned = retention.auto_prune(repo, retention.SCOPED, cfg) if spawned.run_id else 0
        except Busy:
            return "busy"
        except OSError as exc:
            return fail(f"cannot run the scan: {exc.strerror or exc}")
        if pruned:
            say(f"assay: pruned {pruned} old run(s)")
        if spawned.timed_out:
            return fail(f"scan timed out after {deps.timeout:g} s")
        findings = resolve_run(repo, spawned.run_id) if spawned.run_id else None
        if findings is None:
            return fail(spawned.stderr_tail or f"the scan exited {spawned.rc} and wrote no run")
        try:
            doc = read_document(findings)
        except UsageError as exc:
            return fail(str(exc))
        summary = report.summarize(doc, base, spawned.run_id, chosen.files)
        if warning := report.baseline_warning(doc, base):
            say(f"{stamp()} {warning}")
        fixed = _fixed(base.document if base else None, doc, set(files))
        say(
            f"{stamp()} {chosen.files} file(s) -> {summary['new']} new, {fixed} fixed "
            f"({spawned.run_id})"
        )
        for top in summary["top"]:
            say(f"  {top['severity']}  {top['title']}  {report.location_text(top)}")
        if summary["suppressed"] or summary["expired"]:
            say(f"  suppressed {summary['suppressed']}, expired suppressions {summary['expired']}")
        incomplete = sorted(
            {c.get("tool") for c in doc.get("coverage", []) if c.get("status") == "failed"} - {None}
        )
        if incomplete:
            say(f"assay: coverage incomplete ({', '.join(map(str, incomplete))})")
        event("scan", fixed=fixed, **summary)
        return "ok"

    def fail(why: str) -> str:
        why = report.one_line(why)
        say(f"{stamp()} failed: {why}")
        event("failed", reason=why)
        return "failed"

    code = 0
    try:
        # inside the try: a signal sent the moment the line appears must still stop cleanly
        say(
            f"assay: watching {repo} ({len(snap)} files); "
            f"debounce {opts.debounce:g} s; Ctrl-C to stop"
        )
        event("watching", repo=str(repo), files=len(snap), debounce=opts.debounce)
        while True:
            deps.sleep(opts.interval)
            try:
                new = poll()
            except TooManyFiles as exc:
                say(f"assay: error: too many files to watch ({exc}); use a hook or a schedule")
                code = EXIT_USAGE
                break
            except GitError as exc:
                say(f"{stamp()} git failed: {report.one_line(str(exc))}; still watching")
                continue
            changed, deleted = diff(snap, new)
            snap = new
            now = deps.clock()
            batch.add(now, changed, deleted)
            if not batch.due(now, opts.debounce):
                continue
            files = sorted(p for p in batch.changed if p in snap)
            if not files:  # criterion 56: only deletions
                batch.clear()
                continue
            outcome = scan(files)
            if outcome == "busy":  # criterion 59: wait, keep the batch
                continue
            batch.clear()
            if outcome == "ok":
                failures = 0
            else:
                failures += 1
            scans += 1
            if failures >= MAX_FAILURES:
                say(f"assay: {MAX_FAILURES} scans failed in a row; stopping")
                code = EXIT_INCOMPLETE
                break
            if opts.max_runs is not None and scans >= opts.max_runs:
                break
    except KeyboardInterrupt:
        pass
    event("stopped", scans=scans, exit=code)
    say(f"assay: watch stopped after {scans} scan(s)")
    return code


@contextmanager
def stop_on_signals() -> Iterator[None]:
    """First SIGINT or SIGTERM becomes a `KeyboardInterrupt` (the scan child gets SIGINT and its
    unfinished run is dropped by `run_scan_process`); a second one leaves at once."""
    seen = [0]

    def handler(signum: int, frame: object) -> None:
        seen[0] += 1
        if seen[0] > 1:
            abort_active()  # the scan child and its unfinished run, then the lock
            release_held()
            os._exit(130)
        raise KeyboardInterrupt

    old = {s: signal.signal(s, handler) for s in (signal.SIGINT, signal.SIGTERM)}
    try:
        yield
    finally:
        for sig, previous in old.items():
            signal.signal(sig, previous)


__all__ = ["Batch", "WatchDeps", "WatchOptions", "diff", "run_watch", "take_snapshot"]
