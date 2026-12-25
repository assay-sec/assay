"""The time and load limits of one run of the policy (AD-230): a total budget of wall-clock
seconds, and a circuit breaker per registry host. A request the guard refuses is never a
"clean" answer: the caller counts it and the ledger names how many packages were not checked.

Thread-safe: the stage's pool of 8 and the single-package check share one guard."""

from __future__ import annotations

import contextvars
import threading
import time
from collections import Counter
from collections.abc import Callable

REQUEST_S = 20.0  # wall-clock for one request: connect, headers and body together
MAX_RETRY_AFTER_S = 30.0  # a `Retry-After` longer than this stops the host instead of waiting
FAILURES_TO_STOP = 3  # consecutive failures or timeouts on one host


class Refused(Exception):
    """The guard did not let the request start; `kind` is `budget` or `host`."""

    def __init__(self, kind: str, message: str, host: str | None = None) -> None:
        super().__init__(message)
        self.kind = kind
        self.host = host


class Guard:
    def __init__(
        self,
        total_seconds: float,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.clock = clock
        self.sleep = sleep
        self.deadline = clock() + total_seconds
        self.lock = threading.Lock()
        self.failures: Counter[str] = Counter()
        self.stopped: dict[str, str] = {}  # host -> why
        self.paused_until: dict[str, float] = {}
        self.rate_limited_once: set[str] = set()

    def request_deadline(self) -> float:
        """The instant this request must be done by: 20 s from now, never past the budget."""
        return min(self.clock() + REQUEST_S, self.deadline)

    def before(self, host: str) -> None:
        """Raise `Refused` when the budget is spent or the host was stopped; wait out a short
        `Retry-After` pause."""
        wait = 0.0
        with self.lock:
            if self.clock() >= self.deadline:
                raise Refused("budget", "the time budget of this run is used up")
            if host in self.stopped:
                raise Refused("host", f"{host} stopped for this run: {self.stopped[host]}", host)
            until = self.paused_until.get(host)
            if until is not None:
                wait = max(0.0, until - self.clock())
        if wait > 0:
            self.sleep(min(wait, MAX_RETRY_AFTER_S))

    def ok(self, host: str) -> None:
        with self.lock:
            self.failures[host] = 0

    def failed(self, host: str) -> None:
        with self.lock:
            self.failures[host] += 1
            if self.failures[host] >= FAILURES_TO_STOP and host not in self.stopped:
                self.stopped[host] = f"{FAILURES_TO_STOP} failures in a row"

    def rate_limited(self, host: str, retry_after: float | None) -> None:
        """HTTP 429: a `Retry-After` up to the cap pauses the host once; a second 429, a longer
        or missing `Retry-After` stops it for the run."""
        with self.lock:
            short = retry_after is not None and retry_after <= MAX_RETRY_AFTER_S
            if short and host not in self.rate_limited_once:
                self.rate_limited_once.add(host)
                self.paused_until[host] = self.clock() + float(retry_after or 0)
                return
            if host not in self.stopped:
                after = f", Retry-After {int(retry_after)} s" if retry_after is not None else ""
                self.stopped[host] = f"rate limited (HTTP 429{after})"


GUARD: contextvars.ContextVar[Guard | None] = contextvars.ContextVar(
    "dependency_policy_guard", default=None
)
