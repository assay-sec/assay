"""Running a tool binary on the host. The environment holds `PATH` and `HOME` only: no token, no
credential from the caller's shell reaches a scanner. The one registered exception (AD-100) is
`DOCKER_HOST`, passed to `docker` invocations only, when it is a plain socket or URL."""

from __future__ import annotations

import contextlib
import os
import subprocess
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from assay.tools.locate import resolve_argv

DEFAULT_TIMEOUT_S = 1800.0
# After the binary ends, what it wrote may still wait in the pipe, because each line is logged as it
# is read. The readers go on while lines keep coming. A pipe that stays open with nothing new for
# READER_IDLE_S belongs to a grandchild; DRAIN_MAX_S ends the wait for one that never stops writing
# (what is left of the binary itself is one pipe buffer).
READER_IDLE_S = 5.0
DRAIN_MAX_S = 300.0


@dataclass(frozen=True)
class Outcome:
    rc: int
    stdout: str = ""
    stderr: str = ""
    missing: bool = False
    timed_out: bool = False


class Runner(Protocol):
    def __call__(
        self,
        argv: Sequence[str],
        *,
        cwd: Path | None = None,
        timeout: float = DEFAULT_TIMEOUT_S,
        extra_env: Mapping[str, str] | None = None,
    ) -> Outcome: ...


def docker_host_problem(value: str) -> str | None:
    """Why a `DOCKER_HOST` value is not passed on, or None when it is acceptable: an absolute
    `unix://` path or a `tcp://` / `ssh://` URL with a host, and no control character."""
    if not value or any(ord(c) < 32 or ord(c) == 127 for c in value) or value != value.strip():
        return "it is empty or has whitespace or control characters"
    if value.startswith("unix://"):
        return None if value[len("unix://") :].startswith("/") else "unix:// needs an absolute path"
    for scheme in ("tcp://", "ssh://"):
        if value.startswith(scheme):
            return None if value[len(scheme) :].strip("/") else f"{scheme} needs a host"
    return "only unix://, tcp:// and ssh:// are accepted"


def docker_host_warning(environ: Mapping[str, str] | None = None) -> str | None:
    value = (os.environ if environ is None else environ).get("DOCKER_HOST")
    if value is None:
        return None
    problem = docker_host_problem(value)
    return None if problem is None else f"DOCKER_HOST is ignored: {problem}"


def _is_docker(argv0: str | None) -> bool:
    return argv0 is not None and Path(argv0).name == "docker"


GIT_NO_FSMONITOR = {
    "GIT_CONFIG_COUNT": "1",
    "GIT_CONFIG_KEY_0": "core.fsmonitor",
    "GIT_CONFIG_VALUE_0": "false",
}


def tool_env(extra: Mapping[str, str] | None = None, *, argv0: str | None = None) -> dict[str, str]:
    env = {k: os.environ[k] for k in ("PATH", "HOME") if k in os.environ}
    # a scanned repository's `.git/config` must not run a program (`core.fsmonitor`) through any
    # git a tool starts (triggers AD-099); the one clone that sends a token replaces these
    env.update(GIT_NO_FSMONITOR)
    host = os.environ.get("DOCKER_HOST")
    if _is_docker(argv0) and host is not None and docker_host_problem(host) is None:
        env["DOCKER_HOST"] = host
    if extra:
        env.update(extra)
    return env


def run_binary(
    argv: Sequence[str],
    *,
    cwd: Path | None = None,
    timeout: float = DEFAULT_TIMEOUT_S,
    extra_env: Mapping[str, str] | None = None,
    on_line: Callable[[str, str], None] | None = None,
) -> Outcome:
    """`on_line(stream, line)` is called with every line of stdout and stderr while the binary
    runs; the `Outcome` is the same either way."""
    if _STOPPING.is_set():
        return Outcome(130, "", f"{argv[0]}: not started, the run was interrupted")
    argv = resolve_argv(argv)  # criterion 26: ~/.assay/tools/bin/ first, then PATH
    if on_line is not None:
        return _run_streaming(argv, cwd, timeout, extra_env, on_line)
    return _run_captured(argv, cwd, timeout, extra_env)


_LIVE: set[subprocess.Popen[str]] = set()
_LIVE_LOCK = threading.Lock()


_STOPPING = threading.Event()
_STOP_HOOKS: list[Callable[[], None]] = []  # other processes a stage owns (scan-speed-3 S1)


def add_stop_hook(hook: Callable[[], None]) -> None:
    """`hook` runs when `terminate_children` does: a stage that owns worker processes of its own
    (not tool binaries) registers how to end them."""
    with _LIVE_LOCK:
        _STOP_HOOKS.append(hook)


def remove_stop_hook(hook: Callable[[], None]) -> None:
    with _LIVE_LOCK, contextlib.suppress(ValueError):
        _STOP_HOOKS.remove(hook)


def resume_children() -> None:
    """A new run may start tool processes again (clears the stop flag `terminate_children` set)."""
    _STOPPING.clear()


def terminate_children() -> None:
    """Kill every tool process still running (scan-speed S1): a stop signal during a concurrent
    scan must end all of them, not only the one the main thread waits on. It also sets the stop
    flag, so a worker thread that is still running starts no new child (`run_binary` returns an
    interrupted outcome at once) until `resume_children`."""
    _STOPPING.set()
    with _LIVE_LOCK:
        procs = list(_LIVE)
        hooks = list(_STOP_HOOKS)
    for proc in procs:
        with contextlib.suppress(OSError):
            proc.kill()
    for hook in hooks:
        with contextlib.suppress(Exception):
            hook()


def _run_captured(
    argv: Sequence[str],
    cwd: Path | None,
    timeout: float,
    extra_env: Mapping[str, str] | None,
) -> Outcome:
    """The no-callback path: a `Popen` in the same registry as the streaming one, so
    `terminate_children` reaches it too."""
    try:
        proc = subprocess.Popen(
            list(argv),
            env=tool_env(extra_env, argv0=argv[0]),
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            text=True,
            errors="replace",
        )
    except FileNotFoundError:
        return Outcome(127, "", f"{argv[0]}: not installed", missing=True)
    with _LIVE_LOCK:
        _LIVE.add(proc)
    if _STOPPING.is_set():
        with contextlib.suppress(OSError):
            proc.kill()
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate()
        return Outcome(
            124,
            out or "",
            (err or "") + f"\n{argv[0]}: timed out after {timeout:g} s",
            timed_out=True,
        )
    finally:
        with _LIVE_LOCK:
            _LIVE.discard(proc)
    return Outcome(proc.returncode, out or "", err or "")


def _run_streaming(
    argv: Sequence[str],
    cwd: Path | None,
    timeout: float,
    extra_env: Mapping[str, str] | None,
    on_line: Callable[[str, str], None],
) -> Outcome:
    try:
        proc = subprocess.Popen(
            list(argv),
            env=tool_env(extra_env, argv0=argv[0]),
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            text=True,
            errors="replace",
        )
    except FileNotFoundError:
        return Outcome(127, "", f"{argv[0]}: not installed", missing=True)
    with _LIVE_LOCK:
        _LIVE.add(proc)
    if _STOPPING.is_set():  # the signal landed between the check and the registration
        with contextlib.suppress(OSError):
            proc.kill()
    chunks: dict[str, list[str]] = {"stdout": [], "stderr": []}

    logging: set[str] = set()  # the streams whose reader is inside `on_line` now

    def pump(stream: str, pipe: object) -> None:
        for line in pipe:  # type: ignore[attr-defined]
            chunks[stream].append(line)
            logging.add(stream)
            with contextlib.suppress(Exception):  # a failing log never breaks the tool run
                on_line(stream, line.rstrip("\n"))
            logging.discard(stream)

    readers = [
        threading.Thread(target=pump, args=(name, pipe), daemon=True)
        for name, pipe in (("stdout", proc.stdout), ("stderr", proc.stderr))
    ]
    for reader in readers:
        reader.start()
    timed_out = False
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        proc.kill()
        proc.wait()
    finally:
        with _LIVE_LOCK:
            _LIVE.discard(proc)
    end = time.monotonic() + DRAIN_MAX_S
    for reader, stream in zip(readers, ("stdout", "stderr"), strict=True):
        while reader.is_alive() and time.monotonic() < end:
            seen = len(chunks[stream])
            reader.join(timeout=READER_IDLE_S)
            if len(chunks[stream]) == seen and stream not in logging:
                break  # nothing new: a grandchild holds the pipe open
    out, err = "".join(chunks["stdout"]), "".join(chunks["stderr"])
    if timed_out:
        return Outcome(
            124, out, err + f"\n{argv[0]}: timed out after {timeout:g} s", timed_out=True
        )
    return Outcome(proc.returncode, out, err)
