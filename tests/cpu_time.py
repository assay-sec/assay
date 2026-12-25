"""CPU time, not wall clock: a loaded machine must not fail a linear-time test."""

from __future__ import annotations

import time
from collections.abc import Callable


def cpu_best(work: Callable[[], object], runs: int = 2) -> float:
    """The least CPU seconds `work` took over `runs` runs (exceptions are the caller's to catch)."""
    best = float("inf")
    for _ in range(runs):
        start = time.process_time()
        work()
        best = min(best, time.process_time() - start)
    return best
