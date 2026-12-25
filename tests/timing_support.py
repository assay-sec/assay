"""Helpers that keep timing-sensitive tests independent of machine load.

Wait on a condition instead of a delay, drive a follower by its own polls instead of a timer, and
judge scaling by a ratio between two input sizes instead of an absolute wall-clock limit.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from typing import Any

import pytest

WAIT_S = (
    60.0  # generous: a condition that holds returns at once, only a real failure waits this long
)


def wait_until(
    condition: Callable[[], Any], timeout: float = WAIT_S, what: str = "the condition"
) -> Any:
    """Poll until `condition()` is truthy and return its value; fail after `timeout` seconds."""
    deadline = time.monotonic() + timeout
    while True:
        value = condition()
        if value:
            return value
        assert time.monotonic() < deadline, f"{what} was not met within {timeout:g} s"
        time.sleep(0.02)


def on_each_poll(monkeypatch: pytest.MonkeyPatch, module: Any, *steps: Callable[[], None]) -> None:
    """Run one step per `time.sleep` the code under test makes in `module`, in order, then sleep.

    The follower itself drives the script, so each step happens after the previous poll finished,
    whatever the machine load. Steps that are not needed because the code ended are never run.
    `time.sleep` is replaced for the whole process, so only a sleep of the calling thread counts:
    a thread left by another test would run a step too early.
    """
    real_sleep = time.sleep
    pending = list(steps)
    follower = threading.get_ident()

    def sleep(seconds: float) -> None:
        if pending and threading.get_ident() == follower:
            pending.pop(0)()
        real_sleep(seconds)

    monkeypatch.setattr(module.time, "sleep", sleep)


def time_best_of(run: Callable[[], object], tries: int = 3) -> float:
    """The least CPU seconds of a few runs: the time a loaded machine makes it wait is left out."""
    best = float("inf")
    for _ in range(tries):
        began = time.process_time()
        run()
        best = min(best, time.process_time() - began)
    return best


def assert_scales_linearly(
    run: Callable[[int], object], small: int, factor: int = 8, allowed: float = 2.5
) -> None:
    """`run(n * factor)` may take at most `allowed` times as long as linear growth predicts.

    Compares the best CPU time of a few runs at two sizes, so the load does not decide. A linear
    function takes about `factor` times longer; a quadratic one `factor ** 2` (64 by default,
    against a limit of 20).
    """
    floor = 0.002  # below this the small run is noise, not a measurement
    t_small = max(time_best_of(lambda: run(small)), floor)
    t_large = time_best_of(lambda: run(small * factor))
    assert t_large <= t_small * factor * allowed, (
        f"{factor}x the input took {t_large / t_small:.1f}x as long (limit {factor * allowed:g}x)"
    )
