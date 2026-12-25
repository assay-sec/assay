"""The structured, masked log of a run (live-logs feature).

Every source (a tool, the dynamic stage, the supply-chain stage, the triage, the fix-guide, the
hunter) appends one JSON record per line to `<run>.run/logs/<source>.jsonl`, and `logs/live.json`
says whether a process is still writing (door 2). Nothing here is ever written unmasked: each line
goes through the run's `Redactor` and `mask_secrets` before it reaches the disk (AD-095).

`RunLog` is the writer; `LoggingRunner` wraps the injected `Runner` and feeds it; `read_page`,
`list_sources` and `live_state` are the readers the CLI (`assay logs`) and the web dashboard
share. The byte offset of a source is its cursor (door 3): always the start of a line."""

from __future__ import annotations

import contextlib
import json
import os
import re
import socket
import stat
import sys
import tempfile
import threading
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO

from assay import docker_log
from assay.output import run_dir_for
from assay.redact import REPLACEMENT, Redactor, mask_output, mask_secrets
from assay.runner import DEFAULT_TIMEOUT_S, Outcome, Runner, run_binary

SOURCES = (
    "scan",
    "trivy",
    "trivy-image",
    "gitleaks",
    "trufflehog",
    "semgrep",
    "opengrep",
    "codeql",
    "zizmor",
    "checkov",
    "kube-linter",
    "licenses",
    "supply-chain",
    "osv",
    "agent-config",
    "controls",
    "docker",
    "zap",
    "nuclei",
    "sqlmap",
    "params",
    "dalfox",
    "canary",
    "triage",
    "fix-guide",
    "hunter",
)
STREAMS = ("stdout", "stderr", "event")
LEVELS = ("debug", "info", "warn", "error")
EVENTS = ("start", "end", "fail", "skip")
HUNTER_KINDS = ("box_cmd", "box_out", "tool_call", "candidate", "replay", "driver", "note")
LIVE_KINDS = ("scan", "hunt", "triage", "fix-guide")

LOGS_DIR = "logs"
LIVE_FILE = "live.json"
LINE_CAP = 8192
MASK_WINDOW = 65_536
FILE_CAP = 52_428_800
HEARTBEAT_S = 2.0
STALE_S = 10.0
PAGE_DEFAULT = 1000
PAGE_MAX = 5000
TRUNCATED = "log truncated at 50 MB"
# tools whose stdout carries the secret values their adapter registers only after reading it
WITHHELD = frozenset({"trufflehog", "gitleaks"})
# exit codes that mean "ran fine" for a source (gitleaks exits 2 on leaks, ZAP on warnings)
OK_RC = {"gitleaks": frozenset({0, 2}), "zap": frozenset({0, 2})}

_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_PEM_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_PEM_END = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY-----")
_ERROR = re.compile(r"\b(?:error|fatal|panic|exception|traceback)\b", re.IGNORECASE)
_KILLED = re.compile(r"\b(?:killed|out of memory|oomkilled)\b", re.IGNORECASE)
_WARN = re.compile(r"\bwarn(?:ing)?\b", re.IGNORECASE)


class LogRangeError(ValueError):
    """A `from`, `limit` or `tail` the reader refuses (the web routes answer 422)."""


def utc_stamp(now: datetime | None = None) -> str:
    now = (now or datetime.now(UTC)).astimezone(UTC)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


def clean_line(text: str) -> str:
    """ANSI sequences and control characters (except tab) out; a `\\r` progress bar keeps its
    last segment."""
    text = text.rstrip("\r\n")
    if "\r" in text:
        parts = [part for part in text.split("\r") if part]
        text = parts[-1] if parts else ""
    return _CONTROL.sub("", _ANSI.sub("", text))


def cap_line(text: str) -> str:
    if len(text) <= LINE_CAP:
        return text
    return f"{text[:LINE_CAP]} ... [+{len(text) - LINE_CAP} chars]"


def guess_level(line: str, source: str = "") -> str:
    """A build killed for memory is an error of the `docker` source only."""
    if _ERROR.search(line) or (source == "docker" and _KILLED.search(line)):
        return "error"
    if _WARN.search(line):
        return "warn"
    return "info"


# a folder that never exists: what a refused (symlinked or escaping) `logs/` resolves to, so every
# caller sees "no logs" instead of reading through a link planted in a scanned repository
NO_LOGS = Path("/nonexistent/assay-refused-logs")


def split_lines(text: str) -> list[str]:
    """The lines of `text` split on the newline character only. `str.splitlines()` also breaks on
    U+2028, U+2029, U+0085 and a few control characters, which JSON Lines allows inside a
    record."""
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return lines


def split_records(data: bytes) -> list[bytes]:
    """The physical lines of a `.jsonl` body, each with its newline (`bytes.splitlines` would also
    split on a carriage return)."""
    pieces = data.split(b"\n")
    out = [piece + b"\n" for piece in pieces[:-1]]
    if pieces[-1]:
        out.append(pieces[-1])
    return out


def logs_dir_of(path: Path) -> Path:
    """The `logs/` folder of a run: `path` is a `findings.json`, a run folder or its `.run`.
    A symlink anywhere on the way (`findings.run`, `logs`) or a real path that leaves the run
    folder gives `NO_LOGS`."""
    if path.is_file():
        run = run_dir_for(path)
    elif path.name.endswith(".run"):
        run = path
    else:
        findings = path / "findings.json"
        run = (
            run_dir_for(findings)
            if findings.is_file() or (path / "findings.run").is_dir()
            else path
        )
    logs = run / LOGS_DIR
    if not _confined(logs, run.parent if run.name.endswith(".run") else run):
        return NO_LOGS
    return logs


def _confined(logs: Path, root: Path) -> bool:
    """No symlink at `logs` or at its `.run` parent, and the real path stays under `root`."""
    run = logs.parent
    try:
        if run.is_symlink() or logs.is_symlink():
            return False
        if not logs.exists():
            return True
        return logs.resolve().is_relative_to(root.resolve())
    except OSError:
        return False


@dataclass
class _SourceState:
    seq: int = 0
    size: int = 0
    truncated: bool = False
    in_pem: bool = False


# the log currently being written by this process, if any (set by `session` or `RunLog.activate`)
_current: RunLog | None = None


def current() -> RunLog | None:
    return _current


def set_current(log: RunLog | None) -> None:
    global _current
    _current = log


@contextlib.contextmanager
def log_source(name: str) -> Iterator[None]:
    """Calls to the `Runner` inside this block belong to source `name` (the dynamic stage runs
    ZAP and Nuclei through `docker`)."""
    stack = docker_log.source_stack()
    stack.append(name)
    try:
        yield
    finally:
        stack.pop()


def emit(
    source: str,
    line: str,
    *,
    level: str = "info",
    stream: str = "event",
    event: str | None = None,
    rc: int | None = None,
    kind: str | None = None,
) -> None:
    """Append one record to the current log; nothing happens when no run is being logged."""
    log = _current
    if log is not None and source in SOURCES:
        log.append(source, stream, line, level, event=event, rc=rc, kind=kind)


class RunLog:
    def __init__(
        self,
        run_dir: Path,
        kind: str,
        redactor: Redactor | None = None,
        *,
        heartbeat: float | None = HEARTBEAT_S,
        live: bool = True,
        stderr: TextIO | None = None,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self.dir = run_dir / LOGS_DIR
        self.kind = kind
        self.redactor = redactor or Redactor()
        self.unavailable: str | None = None
        self.state = "running"
        self._heartbeat = heartbeat
        self._live = live
        self._stderr = stderr
        self._now = now
        self._started = utc_stamp(now())
        self._lock = threading.RLock()
        self._sources: dict[str, _SourceState] = {}
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # -- life cycle --------------------------------------------------------------------------

    def start(self) -> RunLog:
        try:
            _open_dir(self.dir)
            if self._live:
                self._write_live("running")
        except OSError as exc:
            self._fail(exc)
            return self
        if self._live and self._heartbeat:
            self._thread = threading.Thread(target=self._beat, name="assay-runlog", daemon=True)
            self._thread.start()
        return self

    def close(self, state: str | None = None) -> None:
        """Stop the heartbeat and write the final `live.json` (`done` or `failed`)."""
        state = state or self.state
        if state == "running":  # a block that ended without failing is done, never still running
            state = "done"
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None
        with self._lock:
            if self._live and self.unavailable is None:
                try:
                    self._write_live(state)
                except OSError as exc:
                    self._fail(exc)

    @contextlib.contextmanager
    def hold(self) -> Iterator[None]:
        """No write reaches the disk inside this block: `write_run_dir` swaps the folder."""
        with self._lock:
            yield

    def _beat(self) -> None:
        assert self._heartbeat is not None
        while not self._stop.wait(self._heartbeat):
            if self._stop.is_set():
                return
            # not under the writer lock: `hold()` (the end-of-run sweep) must not stall the marker
            with contextlib.suppress(OSError):
                self._write_live("running")

    def _write_live(self, state: str) -> None:
        body = {
            "v": 1,
            "pid": os.getpid(),
            "host": socket.gethostname(),
            "kind": self.kind,
            "started": self._started,
            "updated": utc_stamp(self._now()),
            "state": state,
        }
        _write_atomic(self.dir / LIVE_FILE, json.dumps(body))

    def _fail(self, exc: OSError) -> None:
        if self.unavailable is None:
            self.unavailable = exc.strerror or str(exc)
            print(
                f"assay: warning: live logs unavailable: {self.unavailable}",
                file=self._stderr or sys.stderr,
            )

    # -- writing -----------------------------------------------------------------------------

    def mask(self, text: str) -> str:
        return mask_output(self.redactor, text)

    def event(
        self,
        source: str,
        line: str,
        event: str | None = None,
        rc: int | None = None,
        level: str = "info",
        kind: str | None = None,
    ) -> None:
        self.append(source, "event", line, level, event=event, rc=rc, kind=kind)

    def append(
        self,
        source: str,
        stream: str,
        line: str,
        level: str = "info",
        *,
        event: str | None = None,
        rc: int | None = None,
        kind: str | None = None,
    ) -> None:
        if source not in SOURCES:
            raise ValueError(f"unknown log source {source!r}")
        if stream not in STREAMS or level not in LEVELS:
            raise ValueError(f"bad stream {stream!r} or level {level!r}")
        if event is not None and (stream != "event" or event not in EVENTS):
            raise ValueError(f"bad event {event!r}")
        if kind is not None and (source != "hunter" or kind not in HUNTER_KINDS):
            raise ValueError(f"bad kind {kind!r} for source {source!r}")
        if self.unavailable is not None:
            return
        with self._lock:
            text = self._prepare(source, stream, line)
            record: dict[str, Any] = {
                "ts": utc_stamp(self._now()),
                "seq": 0,
                "source": source,
                "stream": stream,
                "level": level,
                "line": text,
            }
            if event is not None:
                record["event"] = event
            if rc is not None:
                record["rc"] = rc
            if kind is not None:
                record["kind"] = kind
            try:
                self._write(source, record)
            except OSError as exc:
                self._fail(exc)

    def append_lines(
        self, source: str, stream: str, text: str, level: str | None = None, **extra: Any
    ) -> None:
        for raw in split_lines(text):
            self.append(source, stream, raw, level or guess_level(raw, source), **extra)

    def _prepare(self, source: str, stream: str, line: str) -> str:
        """Clean, mask, then cut: a secret cut in half by the cap would escape the masking."""
        text = clean_line(line)
        state = self._sources.setdefault(source, _SourceState())
        if state.in_pem:  # inside a private key block: nothing of it is written
            if _PEM_END.search(text):
                state.in_pem = False
            return REPLACEMENT
        if _PEM_BEGIN.search(text) and not _PEM_END.search(text):
            state.in_pem = True
        # only the head can be written, so only the head is masked (a minified bundle on one
        # line would make the masking patterns crawl); what follows it is dropped, never kept
        masked = self.mask(text[:MASK_WINDOW])
        if len(masked) <= LINE_CAP and len(text) <= MASK_WINDOW:
            return masked
        return f"{masked[:LINE_CAP]} ... [+{len(text) - LINE_CAP} chars]"

    def _load_state(self, source: str, state: _SourceState) -> None:
        path = self.dir / f"{source}.jsonl"
        try:
            state.size = path.stat().st_size
        except OSError:
            return
        last = _last_record(path, state.size)
        state.seq = int(last.get("seq", 0)) if last else _count_lines(path)
        state.truncated = bool(last and last.get("line") == TRUNCATED)

    def _write(self, source: str, record: dict[str, Any]) -> None:
        state = self._sources.setdefault(source, _SourceState())
        if state.seq == 0 and state.size == 0:
            self._load_state(source, state)
        if state.truncated:
            return
        record["seq"] = state.seq + 1
        data = (json.dumps(record, ensure_ascii=False) + "\n").encode("utf-8")
        if state.size + len(data) > FILE_CAP:
            record = {
                "ts": record["ts"],
                "seq": state.seq + 1,
                "source": source,
                "stream": "event",
                "level": "warn",
                "line": TRUNCATED,
            }
            data = (json.dumps(record) + "\n").encode("utf-8")
            state.truncated = True
        with (self.dir / f"{source}.jsonl").open("ab") as handle:
            handle.write(data)
            handle.flush()
        state.seq += 1
        state.size += len(data)


def _open_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)


def _write_atomic(path: Path, data: str | bytes) -> None:
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data.encode("utf-8") if isinstance(data, str) else data)
        os.chmod(tmp, 0o644 & ~_umask())
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


_PROCESS_UMASK: int | None = None


def _umask() -> int:
    """Process umask, read once to avoid mutating the process-global umask across threads."""
    global _PROCESS_UMASK
    if _PROCESS_UMASK is None:
        mask = os.umask(0o022)
        os.umask(mask)
        _PROCESS_UMASK = mask
    return _PROCESS_UMASK


def _count_lines(path: Path) -> int:
    with path.open("rb") as handle:
        return sum(chunk.count(b"\n") for chunk in iter(lambda: handle.read(1 << 20), b""))


def _last_record(path: Path, size: int) -> dict[str, Any] | None:
    with path.open("rb") as handle:
        handle.seek(max(0, size - 32768))
        data = handle.read()
    lines = [x for x in data.split(b"\n") if x.strip()]
    for raw in reversed(lines):
        try:
            record = json.loads(raw)
        except ValueError:
            continue
        if isinstance(record, dict):
            return record
    return None


@contextlib.contextmanager
def session(
    run_dir: Path, kind: str, redactor: Redactor | None = None, stderr: TextIO | None = None
) -> Iterator[RunLog]:
    """Log this block of work into `run_dir/logs`; `live.json` ends `done`, or `failed` when the
    block raises or sets `log.state = "failed"`."""
    previous = _current
    log = RunLog(run_dir, kind, redactor, stderr=stderr).start()
    set_current(log)
    try:
        yield log
    except BaseException:
        log.state = "failed"
        raise
    finally:
        log.close()
        set_current(previous)


# ---------------------------------------------------------------------------------------------
# the Runner wrapper


class LoggingRunner:
    """Any `Runner`, with every call written to the log of the run being logged. Lines of the
    binary reach the log while it runs when the inner runner is `run_binary`; any other runner
    (the fakes of the tests) is logged from its `Outcome` when the call returns. TruffleHog and
    Gitleaks print their findings on stdout, and their adapters register the secret values only
    after reading it: that stdout is never written, only a count."""

    def __init__(self, inner: Runner, log: RunLog | None = None) -> None:
        self.inner = inner
        self.log = log

    def __getattr__(self, name: str) -> Any:  # the fakes carry attributes (`calls`, ...)
        return getattr(self.inner, name)

    def __call__(
        self,
        argv: Sequence[str],
        *,
        cwd: Path | None = None,
        timeout: float = DEFAULT_TIMEOUT_S,
        extra_env: Mapping[str, str] | None = None,
    ) -> Outcome:
        log = self.log or _current
        if log is None:
            return self.inner(argv, cwd=cwd, timeout=timeout, extra_env=extra_env)
        source = docker_log.source_for(argv)
        quiet = docker_log.is_quiet(argv)  # only the allow-listed calls print
        withheld = source in WITHHELD or quiet
        counts = {"stdout": 0}
        log.event(source, docker_log.start_text(argv), event="start")

        def on_line(stream: str, line: str) -> None:
            if withheld and (stream == "stdout" or quiet):
                counts["stdout"] += 1
            else:
                # stdout is data (JSON, reports): only stderr is read for "error" and "warning"
                log.append(
                    source,
                    stream,
                    line,
                    guess_level(line, source) if stream == "stderr" else "info",
                )

        streaming = self.inner is run_binary
        if streaming:
            out = run_binary(argv, cwd=cwd, timeout=timeout, extra_env=extra_env, on_line=on_line)
        else:
            out = self.inner(argv, cwd=cwd, timeout=timeout, extra_env=extra_env)
            for line in split_lines(out.stdout):
                on_line("stdout", line)
            for line in split_lines(out.stderr):
                on_line("stderr", line)
        if counts["stdout"] and (docker_log.is_container_log(argv) or not quiet):
            where = "target/*.log" if docker_log.is_container_log(argv) else f"tools/{source}.out"
            log.event(source, f"stdout withheld: {counts['stdout']} lines (see {where})")
        if out.missing:
            log.event(source, f"{argv[0]}: not installed", event="fail", rc=out.rc, level="error")
        elif out.timed_out:
            log.event(source, f"timed out (rc {out.rc})", event="fail", rc=out.rc, level="error")
        else:
            ok = out.rc in OK_RC.get(source, frozenset({0}))
            log.event(
                source, f"exit {out.rc}", event="end", rc=out.rc, level="info" if ok else "warn"
            )
        return out


def driver_event_lines(event: Mapping[str, Any]) -> list[tuple[str, str]]:
    """`(level, line)` for the events of an LLM driver worth a log line: its stderr, its final
    result or error, and each tool call. The model's own text and the brief are never logged."""
    kind = event.get("type")
    if kind == "stderr":
        return [("warn", f"driver stderr: {event.get('text', '')}")]
    if kind in ("result", "error"):
        detail = event.get("subtype") or event.get("error") or ""
        cost = event.get("total_cost_usd")
        extra = f" cost={cost}" if cost is not None else ""
        return [("info", f"driver {kind}: {detail}{extra}")]
    calls: list[tuple[str, Any]] = [
        (str(c.get("name")), c.get("arguments")) for c in event.get("tool_calls") or [] if c
    ]
    message = event.get("message")
    if isinstance(message, Mapping):
        for block in message.get("content") or []:
            if isinstance(block, Mapping) and block.get("type") == "tool_use":
                calls.append((str(block.get("name")), block.get("input")))
    return [
        ("info", f"tool_call {name} {json.dumps(args, ensure_ascii=False)}") for name, args in calls
    ]


# ---------------------------------------------------------------------------------------------
# readers


def source_path(directory: Path, source: str) -> Path:
    """The file of `source`; a symlink in its place is refused (the path does not exist)."""
    if source not in SOURCES:
        raise LogRangeError(f"unknown source {source!r}")
    path = directory / f"{source}.jsonl"
    if path.is_symlink():
        return directory / f"{source}.refused"
    return path


def check_cursor(directory: Path, source: str, offset: int) -> None:
    """`LogRangeError` when `offset` is inside a line of `source` (a cursor is a line start). A
    file that is missing or shorter than `offset` passes: the stream treats that as a reset."""
    if offset <= 0:
        return
    try:
        with open_regular(source_path(directory, source)) as handle:
            if offset > os.fstat(handle.fileno()).st_size:
                return
            handle.seek(offset - 1)
            if handle.read(1) != b"\n":
                raise LogRangeError("from does not start a line")
    except OSError:
        return


def open_regular(path: Path) -> Any:
    """Open for reading without following a symlink; only a regular file."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def _parse(source: str, raw: bytes) -> dict[str, Any]:
    text = raw.decode("utf-8", errors="replace").rstrip("\n")
    try:
        record = json.loads(text)
        if isinstance(record, dict):
            record["line"] = mask_secrets(str(record.get("line", "")))
            return record
    except ValueError:
        pass
    return {
        "ts": "",
        "seq": 0,
        "source": source,
        "stream": "stdout",
        "level": "warn",
        "line": mask_secrets(text),
    }


def read_page(
    directory: Path,
    source: str,
    from_: int | None = None,
    limit: int | None = None,
    tail: int | None = None,
    max_chars: int | None = None,
) -> dict[str, Any]:
    """Complete lines of one source from byte `from_`, at most `limit` (default 1000, max 5000)
    and, with `max_chars`, at most that many characters of JSON (one longer line comes alone);
    or, with `tail`, the last N lines. `next` is the start of the following line, the cursor to
    resume from. Only whole lines are returned: a half-written last line waits for its newline."""
    path = source_path(directory, source)
    if tail is not None and (from_ is not None or limit is not None or max_chars is not None):
        raise LogRangeError("tail cannot be combined with from or limit")
    from_ = 0 if from_ is None else from_
    count = tail if tail is not None else (PAGE_DEFAULT if limit is None else limit)
    if not 1 <= count <= PAGE_MAX:
        raise LogRangeError(f"limit and tail must be between 1 and {PAGE_MAX}")
    if from_ < 0:
        raise LogRangeError("from must not be negative")
    try:
        handle = open_regular(path)
        size = os.fstat(handle.fileno()).st_size
    except OSError as exc:
        raise FileNotFoundError(str(path)) from exc
    with handle:
        if tail is not None:
            return _tail_page(handle, source, size, tail)
        if from_ > size:
            raise LogRangeError("from is beyond the end of the file")
        if from_ > 0:
            handle.seek(from_ - 1)
            if handle.read(1) != b"\n":
                raise LogRangeError("from does not start a line")
        handle.seek(from_)
        lines: list[dict[str, Any]] = []
        offset = from_
        used = 0
        for raw in handle:
            if not raw.endswith(b"\n"):
                break
            record = _parse(source, raw)
            if max_chars is not None:
                used += len(json.dumps(record, ensure_ascii=False)) + 2  # its comma or the brackets
                if lines and used > max_chars:
                    break
            offset += len(raw)
            lines.append(record)
            if len(lines) >= count:
                break
        return {
            "source": source,
            "from": from_,
            "next": offset,
            "size": size,
            "eof": _is_eof(handle, offset, size),
            "lines": lines,
        }


def _is_eof(handle: Any, offset: int, size: int) -> bool:
    """No complete line is left after `offset`."""
    if offset >= size:
        return True
    handle.seek(offset)
    return b"\n" not in handle.read(size - offset)


def _tail_page(handle: Any, source: str, size: int, tail: int) -> dict[str, Any]:
    chunk = 262144
    pos = size
    data = b""
    while pos > 0 and data.count(b"\n") <= tail + 1:
        step = min(chunk, pos)
        pos -= step
        handle.seek(pos)
        data = handle.read(step) + data
    end = data.rfind(b"\n") + 1  # drop a half-written last line
    body = data[:end]
    pieces = split_records(body)
    if pos > 0 and pieces:
        pieces = pieces[1:]  # the first piece may start mid-line
    pieces = pieces[-tail:]
    start = pos + end - sum(len(p) for p in pieces)
    return {
        "source": source,
        "from": start,
        "next": pos + end,
        "size": size,
        "eof": True,
        "lines": [_parse(source, p) for p in pieces],
    }


def read_all(directory: Path, source: str) -> Iterator[dict[str, Any]]:
    offset = 0
    while True:
        page = read_page(directory, source, offset, PAGE_MAX)
        yield from page["lines"]
        if page["eof"] or page["next"] == offset:
            return
        offset = page["next"]


def source_status(last_event: Mapping[str, Any] | None, source: str, live: bool) -> str:
    """The state of a source from its last `event` record (criterion 20)."""
    if last_event is None:
        return "running" if live else "done"
    event, rc = last_event.get("event"), last_event.get("rc")
    if event == "skip":
        return "skipped"
    if event == "fail" or (rc is not None and rc not in OK_RC.get(source, frozenset({0}))):
        return "failed"
    if event == "end":
        return "done"
    return "running" if live else "done"


_summary_cache: dict[tuple[str, int, int], dict[str, Any]] = {}


def summarize(directory: Path, source: str, live: bool) -> dict[str, Any] | None:
    path = source_path(directory, source)
    try:
        st = path.stat()
    except OSError:
        return None
    key = (str(path), st.st_size, st.st_mtime_ns)
    cached = _summary_cache.get(key)
    if cached is None:
        lines = 0
        first = last = None
        last_event: dict[str, Any] | None = None
        truncated = False
        for record in read_all(directory, source):
            lines += 1
            first = first or record
            last = record
            if record.get("stream") == "event":
                if record.get("line") == TRUNCATED:
                    truncated = True
                elif record.get("event"):
                    last_event = record
        cached = {
            "source": source,
            "lines": lines,
            "bytes": st.st_size,
            "started": first.get("ts") if first else None,
            "ended": last.get("ts") if last else None,
            "rc": last_event.get("rc") if last_event else None,
            "truncated": truncated,
            "_event": last_event,
        }
        if len(_summary_cache) > 64:
            _summary_cache.clear()
        _summary_cache[key] = cached
    row = {k: v for k, v in cached.items() if k != "_event"}
    row["status"] = source_status(cached["_event"], source, live)
    return row


def list_sources(directory: Path) -> list[dict[str, Any]]:
    """The sources that have a file, in the order of `SOURCES`."""
    live = live_state(directory)
    running = bool(live and live["state"] == "running")
    out = []
    for source in SOURCES:
        row = summarize(directory, source, running)
        if row is not None:
            out.append(row)
    return out


# door 2


PID_MAX = 2**22
FUTURE_SKEW_S = 60.0
LIVE_STATES = ("running", "done", "failed")


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except (OSError, OverflowError, ValueError):
        return False
    return True


def _parse_stamp(text: str) -> datetime | None:
    try:
        stamp = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None
    return stamp if stamp.tzinfo is not None else None


def _valid_live(data: Any, now: datetime) -> dict[str, Any] | None:
    """`live.json` is untrusted (a scanned repository can plant it): every field is checked, and
    anything off means "no marker"."""
    if not isinstance(data, dict) or data.get("v") != 1:
        return None
    pid = data.get("pid")
    if isinstance(pid, bool) or not isinstance(pid, int) or not 0 < pid < PID_MAX:
        return None
    if data.get("state") not in LIVE_STATES or data.get("kind") not in LIVE_KINDS:
        return None
    if not isinstance(data.get("host"), str):
        return None
    started, updated = data.get("started"), data.get("updated")
    if not isinstance(started, str) or not isinstance(updated, str):
        return None
    if _parse_stamp(started) is None:
        return None
    stamp = _parse_stamp(updated)
    if stamp is None or (stamp - now).total_seconds() > FUTURE_SKEW_S:
        return None
    return data


def live_state(
    directory: Path,
    now: datetime | None = None,
    host: str | None = None,
    pid_alive: Callable[[int], bool] = _pid_alive,
) -> dict[str, Any] | None:
    """`logs/live.json` with the stale rule applied: `running` whose `updated` is older than 10 s
    and whose pid does not exist on this host is `interrupted`. None without a readable, valid
    file."""
    now = now or datetime.now(UTC)
    path = directory / LIVE_FILE
    try:
        if path.is_symlink():
            return None
        data = _valid_live(json.loads(path.read_text(encoding="utf-8")), now)
    except (OSError, ValueError, RecursionError):
        return None
    if data is None:
        return None
    state = data["state"]
    if state == "running":
        updated = _parse_stamp(data["updated"])
        assert updated is not None
        stale = (now - updated).total_seconds() > STALE_S
        same_host = data["host"] == (host or socket.gethostname())
        if stale and same_host and not pid_alive(data["pid"]):
            state = "interrupted"
        data["fresh"] = not stale
    return {**data, "state": state}


def in_progress_safe(directory: Path) -> dict[str, Any] | None:
    """`in_progress`, but a folder that makes it raise counts as "not in progress": one hostile
    run folder must not take the dashboard or the CLI down."""
    try:
        return in_progress(directory)
    except Exception:
        return None


def in_progress(directory: Path, now: datetime | None = None) -> dict[str, Any] | None:
    """The live marker of a run that is being written right now (door 2), else None."""
    live = live_state(directory, now)
    if live and live["state"] == "running" and live.get("fresh"):
        return live
    return None


# ---------------------------------------------------------------------------------------------
# the end of a run


def rewrite_masked(directory: Path, redactor: Redactor) -> int:
    """Mask every `logs/*.jsonl` again with everything the run has learned since the lines were
    written; returns how many files changed. A line is a JSON record: only `line` is rewritten.
    Records are split on the newline only: a Unicode line separator inside a record is content.
    A symlink is never followed."""
    changed = 0
    for path in sorted(directory.glob("*.jsonl")):
        if path.is_symlink() or not path.is_file():
            continue
        out: list[bytes] = []
        dirty = False
        for piece in split_records(path.read_bytes()):
            raw = piece.decode("utf-8", errors="replace").rstrip("\n")
            try:
                record = json.loads(raw)
                text = record["line"]
            except (ValueError, KeyError, TypeError):
                out.append(piece)
                continue
            masked = mask_output(redactor, str(text))
            if masked != text:
                record["line"] = masked
                piece = (json.dumps(record, ensure_ascii=False) + "\n").encode("utf-8")
                dirty = True
            out.append(piece)
        if dirty:
            _write_atomic(path, b"".join(out))
            changed += 1
    return changed


def note_ledger(document: dict[str, Any], notes: Sequence[str]) -> None:
    """Attach `notes` to the first coverage entry that ran (the ledger of the whole run)."""
    if not notes or not document.get("coverage"):
        return
    entry = next((c for c in document["coverage"] if c["status"] == "ran"), document["coverage"][0])
    for note in notes:
        if note not in entry.setdefault("notes", []):
            entry["notes"].append(note)
