"""hunt-model-server (AD-428 to AD-433): make sure the model endpoint answers before the hunt builds
anything, starting the configured host command when it does not, and stop it afterwards.

The command comes from the global config only (`hunt.server`). Nothing here runs a shell."""

from __future__ import annotations

import contextlib
import json
import os
import signal
import subprocess
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from assay.config import HuntServerConfig
from assay.home import assay_home

PROBE_TIMEOUT_S = 5.0
WARM_MAX_S = 600.0  # the longest a warm-up waits when no server config says
POLL_S = 1.0
STOP_WAIT_S = 15.0
DEFAULT_LOG = "model-server.log"
PREFLIGHT_DRIVERS = (
    "openai",
)  # AD-431: anthropic would ping the paid API; the CLI drivers have no URL


class ModelUnavailable(Exception):
    """The endpoint does not answer and could not be started; the message is the reason."""


def probe(base_url: str, timeout: float = PROBE_TIMEOUT_S) -> str | None:
    """`GET {base_url}/models` (OpenAI-compatible; llama-server and Ollama serve it). None when it
    answers 200, else the reason in a few words. No credential is sent: a repository may choose a
    loopback `base_url`, and the key must never reach it (a 401, 403 or 404 is an answer too: the
    server is up, it only has no such route or wants a key; a 503 is llama.cpp still loading).
    Proxy settings of the environment are ignored: the server is on this machine."""
    url = base_url.rstrip("/") + "/models"
    if not url.startswith(("http://", "https://")):
        return "base_url is not http(s)"
    request = urllib.request.Request(url)  # noqa: S310 - http(s) only, checked above
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=timeout) as response:
            return None if response.status == 200 else f"HTTP {response.status}"
    except urllib.error.HTTPError as exc:
        return None if exc.code in (401, 403, 404) else f"HTTP {exc.code}"
    except urllib.error.URLError as exc:
        reason = exc.reason
        if isinstance(reason, ConnectionRefusedError):
            return "connection refused"
        if isinstance(reason, TimeoutError):
            return "timed out"
        return str(reason) or "unreachable"
    except TimeoutError:
        return "timed out"
    except (OSError, ValueError) as exc:
        return str(exc) or type(exc).__name__


def warm_request(base_url: str, model: str, timeout: float) -> str | None:
    """One tiny `POST {base_url}/chat/completions` (1 token), so the weights are loaded and the
    first task's step does not pay for it. None when the endpoint answered with anything below
    500 (even a 4xx: the model is up), else the reason. No credential is sent (as in `probe`)."""
    url = base_url.rstrip("/") + "/chat/completions"
    if not url.startswith(("http://", "https://")):
        return "base_url is not http(s)"
    body = json.dumps(
        {"model": model, "messages": [{"role": "user", "content": "ok"}], "max_tokens": 1}
    ).encode()
    request = urllib.request.Request(  # noqa: S310 - http(s) only, checked above
        url, data=body, headers={"Content-Type": "application/json"}, method="POST"
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=timeout):
            return None
    except urllib.error.HTTPError as exc:
        return None if exc.code < 500 else f"HTTP {exc.code}"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return str(getattr(exc, "reason", exc)) or type(exc).__name__


def not_reachable(base_url: str, why: str, configured: bool) -> str:
    hint = (
        "check the server" if configured else "start it or set hunt.server in ~/.assay/config.yaml"
    )
    return f"model not reachable at {base_url} ({why}); {hint}"


@dataclass
class ModelServer:
    """The state of one hunt's model endpoint: whether Assay started it, and the process."""

    base_url: str
    cfg: HuntServerConfig | None = None
    proc: Any = None  # subprocess.Popen when Assay started the server
    log_path: Path | None = None
    started_here: bool = False
    notes: list[str] = field(default_factory=list)
    probe_fn: Callable[..., str | None] = probe
    warm_fn: Callable[..., str | None] = warm_request
    sleep: Callable[[float], None] = time.sleep
    monotonic: Callable[[], float] = time.monotonic
    poll_s: float = POLL_S
    stop_wait_s: float = STOP_WAIT_S

    # -- start ------------------------------------------------------------------------------

    def ensure(self, emit: Callable[[str], None]) -> None:
        """Reachable: use it as it is. Else start `hunt.server` and wait for it. Raises
        `ModelUnavailable` with the reason; a process started here is stopped before raising."""
        why = self.probe_fn(self.base_url)
        if why is None:
            emit(f"model server: reachable at {self.base_url}")
            return
        if self.cfg is None:
            raise ModelUnavailable(not_reachable(self.base_url, why, configured=False))
        self._start(emit)
        try:
            self._wait_ready(emit, why)
        except BaseException:  # an interrupt while the model loads: never leave it behind
            self.stop()
            raise

    def _wait_ready(self, emit: Callable[[str], None], why: str) -> None:
        assert self.cfg is not None
        deadline = self.monotonic() + self.cfg.ready_timeout_s
        t0 = self.monotonic()
        last = why
        while True:
            code = self.proc.poll()
            if code is not None:
                self.proc = None
                raise ModelUnavailable(
                    f"model server exited during startup (code {code}); see {self.log_path}"
                )
            last = self.probe_fn(self.base_url)
            if last is None:
                emit(f"model server: ready after {self.monotonic() - t0:.0f} s")
                return
            if self.monotonic() >= deadline:
                self.stop()
                raise ModelUnavailable(
                    f"model server not ready after {self.cfg.ready_timeout_s:g} s "
                    f"({last}); see {self.log_path}"
                )
            self.sleep(self.poll_s)

    def _start(self, emit: Callable[[str], None]) -> None:
        assert self.cfg is not None
        argv = self.cfg.argv()
        self.log_path = (
            Path(self.cfg.log).expanduser() if self.cfg.log else assay_home() / DEFAULT_LOG
        )
        emit(f"model server: starting {argv[0]} (log: {self.log_path})")
        try:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("ab") as log:
                stamp = datetime.now(UTC).isoformat(timespec="seconds")
                log.write(f"=== assay hunt {stamp}: {' '.join(argv)}\n".encode())
                log.flush()
                self.proc = subprocess.Popen(
                    argv,
                    stdin=subprocess.DEVNULL,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,  # a terminal Ctrl-C or SIGHUP does not reach it
                )
        except OSError as exc:
            raise ModelUnavailable(f"could not start {argv[0]}: {exc.strerror or exc}") from exc
        self.started_here = True

    def warm(self, model: str, budget_s: float) -> tuple[str | None, float]:
        """Load the model before the first task's clock starts: one tiny request, waiting at most
        `budget_s` (what is left of the hunt's own ceiling) and `hunt.server.ready_timeout_s`.
        Returns `(failure or None, seconds spent)`; a failure is not fatal, the driver reports its
        own."""
        limit = min(budget_s, self.cfg.ready_timeout_s if self.cfg else WARM_MAX_S)
        t0 = self.monotonic()
        why = self.warm_fn(self.base_url, model, max(limit, 1.0))
        return why, self.monotonic() - t0

    # -- while the hunt runs ------------------------------------------------------------------

    def exit_code(self) -> int | None:
        """The exit code of the process Assay started, None while it runs or when it is not ours."""
        if not self.started_here or self.proc is None:
            return None
        return self.proc.poll()

    def diagnose(self) -> tuple[str | None, bool]:
        """After a failed task driver: `(detail, died)`. `died` is true when the server Assay
        started has exited; the detail names the code and the log. Else, when the endpoint no
        longer answers, `model not reachable at <url>`. None when the endpoint is fine."""
        code = self.exit_code()
        if code is not None:
            return f"model server exited (code {code}); see {self.log_path}", True
        why = self.probe_fn(self.base_url)
        if why is not None:
            return not_reachable(self.base_url, why, configured=self.cfg is not None), False
        return None, False

    # -- end ----------------------------------------------------------------------------------

    def stop(self) -> bool:
        """SIGTERM to the process group, up to `stop_wait_s`, then SIGKILL. False when nothing was
        started here."""
        proc = self.proc
        if not self.started_here or proc is None:
            return False
        self.proc = None
        _signal_group(proc.pid, signal.SIGTERM)
        try:
            proc.wait(timeout=self.stop_wait_s)
        except subprocess.TimeoutExpired:
            _signal_group(proc.pid, signal.SIGKILL)
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=5)
        return True

    def keep_note(self) -> str | None:
        """The summary line when a server started here is left running (`stop: false`)."""
        if not self.started_here or self.proc is None or self.cfg is None or self.cfg.stop:
            return None
        return (
            f"model server left running (hunt.server.stop is false): pid {self.proc.pid}, "
            f"log {self.log_path}"
        )

    def finish(self) -> None:
        """The end of the hunt, any way it ends: stop what Assay started when `stop` is true."""
        if self.cfg is not None and self.cfg.stop:
            self.stop()


def _signal_group(pid: int, sig: int) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(pid, sig)


def wants_preflight(driver: str) -> bool:
    return driver in PREFLIGHT_DRIVERS


def for_settings(settings: Any, env: Mapping[str, str] | None = None) -> ModelServer | None:
    """The preflight object of a hunt, or None for a driver with no HTTP endpoint to check."""
    if not wants_preflight(settings.driver) or not settings.base_url:
        return None
    return ModelServer(settings.base_url, settings.server)
