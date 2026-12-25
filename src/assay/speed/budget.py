"""The CPU budget of the static stage (scan-speed door 1). Pure.

`jobs` is the number of tools that may run at once and the number of cores the CPU-heavy tools
share between them. Semgrep and Opengrep take `--jobs N`, CodeQL takes `--threads=N` (checked in
each binary's `--help`); Checkov has no such flag and counts as one."""

from __future__ import annotations

import math
import os
from collections.abc import Sequence
from pathlib import Path

MAX_JOBS = 64
MAX_RULE_WORKERS = 4
# relative weight of each CPU-heavy tool when the cores are divided between them
# (supply-chain has no thread flag: its share sizes the worker processes of its file rules)
HEAVY_WEIGHT = {"codeql": 3, "semgrep": 2, "opengrep": 2, "checkov": 1, "supply-chain": 1}
# the heavy tools whose binary takes a thread count
THREAD_FLAG = frozenset({"codeql", "semgrep", "opengrep"})


def _cgroup_cores() -> int | None:
    """Effective CPU limit from cgroups v2 (`cpu.max`), or None when unconstrained/unavailable."""
    try:
        raw = Path("/sys/fs/cgroup/cpu.max").read_text(encoding="utf-8").strip().split()
    except OSError:
        return None
    if len(raw) != 2 or raw[0] == "max":
        return None
    try:
        quota, period = int(raw[0]), int(raw[1])
    except ValueError:
        return None
    if quota <= 0 or period <= 0:
        return None
    return max(1, math.ceil(quota / period))


def default_jobs(cores: int | None = None) -> int:
    """One core stays for the system and for Assay itself: `max(1, cores - 1)`,
    respecting Linux cgroup CPU quotas when running inside a container."""
    if cores is None:
        host = os.cpu_count() or 1
        cg = _cgroup_cores()
        found = min(host, cg) if cg is not None else host
    else:
        found = cores
    return max(1, found - 1)


def check_jobs(value: int) -> int:
    if not 1 <= value <= MAX_JOBS:
        raise ValueError(f"--jobs must be between 1 and {MAX_JOBS}")
    return value


def rule_workers(share: int | None, cores: int | None = None) -> int:
    """Worker processes for supply-chain's file rules: its share of the budget, or, when it runs
    alone (no share), half the cores. At most `MAX_RULE_WORKERS`: the rules are 48 CPU-s on this
    repository, and the stage's downloads and GuardDog need the rest."""
    if share is not None:
        return max(1, min(MAX_RULE_WORKERS, share))
    found = cores if cores is not None else (os.cpu_count() or 1)
    return max(1, min(MAX_RULE_WORKERS, found // 2))


def shares(jobs: int, running: Sequence[str]) -> dict[str, int]:
    """The thread share of each heavy tool in `running`, in proportion to `HEAVY_WEIGHT`.

    Each share is at least 1. When `jobs` covers every heavy tool the shares add up to `jobs`;
    when it does not, each gets 1 and the scheduler's `jobs` workers cap how many run at once, so
    the heavy tools that run together never use more than `jobs`."""
    heavy = [t for t in dict.fromkeys(running) if t in HEAVY_WEIGHT]
    if not heavy:
        return {}
    if jobs <= len(heavy):
        return dict.fromkeys(heavy, 1)
    spare = jobs - len(heavy)  # every tool has its 1; the rest is split by weight
    total = sum(HEAVY_WEIGHT[t] for t in heavy)
    out = {t: 1 + spare * HEAVY_WEIGHT[t] // total for t in heavy}
    left = jobs - sum(out.values())
    # the remainder goes to the largest fractional parts, ties to the heavier weight, then name
    order = sorted(heavy, key=lambda t: (-(spare * HEAVY_WEIGHT[t] % total), -HEAVY_WEIGHT[t], t))
    for tool in order[:left]:
        out[tool] += 1
    return out
