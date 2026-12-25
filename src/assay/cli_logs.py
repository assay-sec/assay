"""`assay logs`: read the structured, masked log of a run (live-logs feature, AD-089). The web
dashboard reads the same files through the same `assay.runlog` functions."""

from __future__ import annotations

import heapq
import json
import re
import sys
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import typer

from assay import runlog
from assay.config import UsageError
from assay.gate import EXIT_USAGE
from assay.redact import mask_secrets
from assay.runs import resolve_run_folder, run_ids, runs_dir

SOURCE_HELP = "Only this source (repeatable): " + ", ".join(runlog.SOURCES) + "."
REPO_HELP = "The repository whose .assay/runs/ holds the runs (default: current directory)."
_SINCE = re.compile(r"^(\d+)([smh])$")
_UNSAFE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_UNIT = {"s": 1, "m": 60, "h": 3600}


def _fail(message: str) -> typer.Exit:
    print(f"assay: error: {message}", file=sys.stderr)
    return typer.Exit(EXIT_USAGE)


def parse_since(text: str, now: datetime | None = None) -> datetime:
    """`10m`, `90s`, `2h` before now, or an ISO timestamp (naive means UTC)."""
    match = _SINCE.fullmatch(text.strip())
    if match:
        return (now or datetime.now(UTC)) - timedelta(seconds=int(match[1]) * _UNIT[match[2]])
    try:
        moment = datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise UsageError(f"--since {text!r}: use 10m, 90s, 2h or an ISO timestamp") from exc
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def resolve_logs(arg: str | None, repo: Path) -> tuple[str, Path]:
    """`(run name, logs directory)` for a run id of `repo`, a run folder, a `findings.json`, or,
    without an argument, the newest run that has logs."""
    if arg is None:
        for run_id in sorted(
            (p.name for p in runs_dir(repo).iterdir()) if runs_dir(repo).is_dir() else [],
            reverse=True,
        ):
            folder = resolve_run_folder(repo, run_id)
            if folder is not None and runlog.logs_dir_of(folder).is_dir():
                return run_id, runlog.logs_dir_of(folder)
        known = run_ids(repo)
        if known:
            raise UsageError(f"run {known[0]} has no logs (it ran before live logs existed)")
        raise UsageError(f"no runs in {runs_dir(repo)}")
    folder = resolve_run_folder(repo, arg)
    if folder is None:
        path = Path(arg).expanduser()
        if path.is_file() and path.name == "findings.json":
            folder = path.parent
        elif path.is_dir():
            folder = path.parent if path.name.endswith(".run") else path
        else:
            raise UsageError(
                f"unknown run {arg!r}: not a run id of {repo}, a run folder or a findings.json"
            )
    logs = runlog.logs_dir_of(folder)
    if not logs.is_dir() or not any(logs.glob("*.jsonl")):
        raise UsageError(f"run {folder.name} has no logs (it ran before live logs existed)")
    return folder.name, logs


def _stamp(text: str) -> datetime | None:
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None


def make_keep(
    stream: str | None, level: str | None, since: datetime | None
) -> Callable[[dict[str, Any]], bool]:
    floor = runlog.LEVELS.index(level) if level else 0

    def keep(record: dict[str, Any]) -> bool:
        if stream and record.get("stream") != stream:
            return False
        if runlog.LEVELS.index(record.get("level", "info")) < floor:
            return False
        if since is not None:
            moment = _stamp(str(record.get("ts", "")))
            return moment is not None and moment >= since
        return True

    return keep


def select(
    logs: Path,
    sources: list[str],
    stream: str | None,
    level: str | None,
    since: datetime | None,
) -> Iterator[dict[str, Any]]:
    keep = make_keep(stream, level, since)

    def one(source: str) -> Iterator[dict[str, Any]]:
        for record in runlog.read_all(logs, source):
            if record.get("level") not in runlog.LEVELS:
                record["level"] = "info"
            if keep(record):
                yield record

    streams = [one(s) for s in sources]
    return heapq.merge(*streams, key=lambda r: (r.get("ts", ""), r["source"], r.get("seq", 0)))


def safe_text(text: str) -> str:
    """Terminal output never carries a control character from a log line (a planted `ESC [2J`
    must not clear the screen), and is masked again on the way out."""
    return mask_secrets(_UNSAFE.sub("�", text))


def format_record(record: dict[str, Any]) -> str:
    ts = str(record.get("ts", ""))
    clock = ts[11:23] if len(ts) >= 23 else ts
    if record.get("level") == "error":
        mark = " [ERROR]"
    elif record.get("level") == "warn":
        mark = " [WARN]"
    elif record.get("stream") == "stderr":
        mark = " [stderr]"
    else:
        mark = ""
    return safe_text(f"{clock} {record['source']}{mark} {record.get('line', '')}")


def format_list(rows: list[dict[str, Any]]) -> str:
    return "\n".join(
        f"{r['source']:<13}{r['status']:<9}{r['lines']:>9} lines {r['bytes']:>11} bytes"
        + (" (truncated)" if r["truncated"] else "")
        for r in rows
    )


POLL_S = 0.25
WAIT_S = 30.0
GRACE_S = 3.0  # how long a vanished file or marker may stay gone (the end-of-run swap)
EXIT_FAILED = 1
EXIT_INTERRUPTED = 130


def newest_in_progress(repo: Path) -> tuple[str, Path] | None:
    """`(run id, logs dir)` of the run in progress with the newest heartbeat, if any."""
    best: tuple[str, str, Path] | None = None
    base = runs_dir(repo)
    for entry in sorted(base.iterdir()) if base.is_dir() else []:
        folder = resolve_run_folder(repo, entry.name)
        if folder is None:
            continue
        logs = runlog.logs_dir_of(folder)
        live = runlog.in_progress_safe(logs)
        if live is not None and (best is None or (str(live["updated"]), folder.name) > best[:2]):
            best = (str(live["updated"]), folder.name, logs)
    return (best[1], best[2]) if best else None


def wait_for_run(repo: Path, wait: float = WAIT_S) -> tuple[str, Path]:
    """Wait up to `wait` seconds for a run in progress; UsageError when none appears."""
    deadline = time.monotonic() + wait
    while True:
        found = newest_in_progress(repo)
        if found is not None:
            return found
        if time.monotonic() >= deadline:
            raise UsageError("no run in progress")
        time.sleep(POLL_S)


def follow_logs(
    logs: Path,
    sources: list[str],
    keep: Callable[[dict[str, Any]], bool],
    as_json: bool,
    poll: float | None = None,
) -> int:
    """Print what the logs hold, then every new line until the run ends: 0 for `done`, 1 for
    `failed`, `interrupted`, or a `live.json` or file that stays gone for 3 s (the reason goes
    to stderr). A new line is complete (the reader never returns half a line)."""
    offsets: dict[str, int] = {}
    seen_file: set[str] = set()
    pause = POLL_S if poll is None else poll

    def emit(batch: list[dict[str, Any]]) -> None:
        batch.sort(key=lambda r: (r.get("ts", ""), r["source"], r.get("seq", 0)))
        for record in batch:
            if record.get("level") not in runlog.LEVELS:
                record["level"] = "info"
            if keep(record):
                typer.echo(
                    json.dumps(record, ensure_ascii=False) if as_json else format_record(record)
                )
        sys.stdout.flush()

    last_seq: dict[str, int] = {}
    seen_live = False
    gone_since: dict[str, float] = {}
    try:
        while True:
            live = runlog.live_state(logs)
            state = live["state"] if live else None
            batch: list[dict[str, Any]] = []
            for source in sources:
                path = runlog.source_path(logs, source)
                if not path.is_file():
                    if source in seen_file:
                        # the end-of-run swap can hide a file for a moment: wait before giving up
                        began = gone_since.setdefault(source, time.monotonic())
                        if time.monotonic() - began > GRACE_S:
                            print(f"assay: log of {source} disappeared", file=sys.stderr)
                            emit(batch)
                            return EXIT_FAILED
                    continue
                gone_since.pop(source, None)
                seen_file.add(source)
                offset = offsets.get(source, 0)
                try:
                    shrunk = path.stat().st_size < offset
                except OSError:
                    continue
                if shrunk:  # masked again at the end of the run: start over, skip what was printed
                    offset = 0
                while True:
                    try:
                        page = runlog.read_page(logs, source, offset, runlog.PAGE_MAX)
                    except FileNotFoundError:
                        break
                    except runlog.LogRangeError:  # the file was rewritten under the cursor
                        shrunk, offset = True, 0
                        continue
                    floor = last_seq.get(source, 0)
                    batch.extend(r for r in page["lines"] if not shrunk or r.get("seq", 0) > floor)
                    for record in page["lines"]:
                        last_seq[source] = max(last_seq.get(source, 0), record.get("seq", 0))
                    offset = page["next"]
                    if page["eof"] or not page["lines"]:
                        break
                offsets[source] = offset
            emit(batch)
            if state is None:
                if seen_live:
                    began = gone_since.setdefault("", time.monotonic())
                    if time.monotonic() - began <= GRACE_S:
                        time.sleep(pause)
                        continue
                print("assay: live.json is gone; the run is not being written", file=sys.stderr)
                return EXIT_FAILED
            seen_live = True
            gone_since.pop("", None)
            if state != "running" and not batch:
                return 0 if state == "done" else EXIT_FAILED
            if not batch:
                time.sleep(pause)
    except KeyboardInterrupt:
        return EXIT_INTERRUPTED


def logs_command(
    run: str | None = typer.Argument(
        None, help="A run id, a run folder or a findings.json. Default: the newest run with logs."
    ),
    repo: Path = typer.Option(Path("."), "--repo", help=REPO_HELP),
    source: list[str] | None = typer.Option(None, "--source", help=SOURCE_HELP),
    stream: str | None = typer.Option(None, "--stream", help="stdout, stderr or event."),
    level: str | None = typer.Option(
        None, "--level", help="From this level up: debug, info, warn or error."
    ),
    since: str | None = typer.Option(
        None, "--since", help="Only lines newer than 10m, 90s, 2h or an ISO timestamp."
    ),
    as_json: bool = typer.Option(
        False, "--json", help="One JSON record per line on stdout and nothing else."
    ),
    follow: bool = typer.Option(
        False,
        "--follow",
        help="Keep printing new lines until the run ends: exit 0 (done), 1 (failed or "
        "interrupted), 2 (usage) or 130 (Ctrl-C). Without a run, wait up to 30 s for one.",
    ),
    list_sources: bool = typer.Option(
        False, "--list", help="One line per source with its state, lines and bytes."
    ),
) -> None:
    """Print the masked log of a run, every source interleaved by time:
    `HH:MM:SS.mmm <source> [stderr|ERROR] <line>`. Exit 0, or 2 for an unknown run, a run without
    logs or a bad filter. With --follow: 0, 1, 2 or 130, see the option."""
    try:
        if follow and run is None:
            name, logs = wait_for_run(repo.resolve(), WAIT_S)
        else:
            name, logs = resolve_logs(run, repo.resolve())
        chosen = list(source or runlog.SOURCES)
        for item in chosen:
            if item not in runlog.SOURCES:
                raise UsageError(
                    f"unknown source {item!r}; valid sources: {', '.join(runlog.SOURCES)}"
                )
        if stream is not None and stream not in runlog.STREAMS:
            raise UsageError(f"--stream {stream!r}: use {', '.join(runlog.STREAMS)}")
        if level is not None and level not in runlog.LEVELS:
            raise UsageError(f"--level {level!r}: use {', '.join(runlog.LEVELS)}")
        floor = parse_since(since) if since is not None else None
    except UsageError as exc:
        raise _fail(str(exc)) from exc
    if list_sources:
        rows = runlog.list_sources(logs)
        if as_json:
            payload = {"run": name, "live": runlog.live_state(logs), "sources": rows}
            typer.echo(json.dumps(payload, indent=2))
        else:
            typer.echo(format_list(rows))
        return
    if follow:
        code = follow_logs(logs, chosen, make_keep(stream, level, floor), as_json)
        if code:
            raise typer.Exit(code)
        return
    have = [s for s in chosen if runlog.source_path(logs, s).is_file()]
    for record in select(logs, have, stream, level, floor):
        typer.echo(json.dumps(record, ensure_ascii=False) if as_json else format_record(record))
