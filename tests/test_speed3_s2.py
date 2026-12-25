"""scan-speed-3 S2: the early tool counts inside the `--jobs` cap, and the nits of PR #162
(criteria 9 and 10; AD-544)."""

from __future__ import annotations

import threading
import time
from types import SimpleNamespace

from assay.speed.sched import run_phases
from assay.tools import supply_chain

NAMES = ["gitleaks", "trufflehog", "supply-chain", "codeql", "semgrep", "zizmor", "osv"]
WAIT = 10.0


def test_c9_at_most_jobs_tools_run_at_once_with_the_early_tool_counted():
    lock = threading.Lock()
    running: set[str] = set()
    peak = [0]
    order: list[str] = []
    started = threading.Event()  # supply-chain is running
    two_b = threading.Event()  # two B tools run beside it
    release = threading.Event()  # every B tool has ended
    b_tools = {"codeql", "semgrep", "zizmor"}
    b_done: list[str] = []
    hold = threading.Event()

    def watcher() -> None:  # a window, not a pause: it only gives a broken cap time to show
        if two_b.wait(WAIT):
            time.sleep(0.3)
        hold.set()

    threading.Thread(target=watcher, daemon=True).start()

    def work(i: int) -> str:
        name = NAMES[i]
        with lock:
            running.add(name)
            peak[0] = max(peak[0], len(running))
            order.append(f"start:{name}")
            if len(running & b_tools) >= 2:
                two_b.set()
        if name == "supply-chain":
            started.set()
            assert release.wait(WAIT)  # supply-chain outlives the B tools
        elif name == "gitleaks":
            assert started.wait(WAIT)  # it starts beside phase A
        elif name in b_tools:
            assert two_b.wait(WAIT)
            assert hold.wait(WAIT)  # long enough for a third B tool to start if the cap let it
        with lock:
            order.append(f"end:{name}")
            running.discard(name)
            if name in b_tools:
                b_done.append(name)
                if len(b_done) == 3:
                    release.set()
        return name

    out = run_phases(NAMES, 3, work)
    assert out == NAMES
    assert peak[0] == 3  # the overlap is kept (supply-chain and two B tools), never 4
    assert order.index("start:supply-chain") < order.index("end:gitleaks")
    assert order.index("start:osv") > order.index("end:supply-chain")


def test_c10_the_dependency_policy_is_total_even_when_the_clock_fails():
    def clock():
        raise RuntimeError("clock")

    ctx = SimpleNamespace(cache_dir=None, clock=clock, dependency_policy=object(), target=None)
    inv = SimpleNamespace(dependencies=[])
    found, notes = supply_chain._dependency_policy(ctx, inv, None, set())
    assert found == []
    assert notes == ["dependency policy not checked: internal error (RuntimeError)"]
