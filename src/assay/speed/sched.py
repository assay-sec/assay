"""Runs the static stage's tools phase by phase (scan-speed door 1).

The tools of a phase overlap on at most `jobs` worker threads; the next phase starts only when the
whole phase is done; the results come back by index, so the caller builds `runs` in the order it
gave whatever order the tools finished in. A worker never lets an exception escape: `work` is the
caller's job to make total (the scan turns an adapter error into a failed tool)."""

from __future__ import annotations

import threading
from collections.abc import Callable, Sequence
from concurrent.futures import Future, ThreadPoolExecutor, as_completed

from assay.runner import resume_children, terminate_children
from assay.speed.plan import EARLY, phase_of, phases


def run_phases[T](
    names: Sequence[str],
    jobs: int,
    work: Callable[[int], T],
    on_done: Callable[[int, T], None] | None = None,
    after_phase: Callable[[dict[int, T]], None] | None = None,
    on_error: Callable[[int, Exception], T] | None = None,
) -> list[T]:
    """`work(i)` for every index of `names`, phase by phase. `on_done(i, result)` runs on the
    calling thread as each one finishes; `after_phase(results so far)` runs between phases.
    `on_error(i, exc)` turns an exception of an early tool into its result (a failed tool), so it
    is reported like any other and cannot hang or stop the scan."""
    results: dict[int, T] = {}
    resume_children()
    # `jobs` slots for every tool, the early one included: it starts beside phase A, and a phase B
    # tool waits for a slot while it runs, so at most `jobs` tools run at once (AD-544)
    slots = threading.BoundedSemaphore(max(1, jobs))

    def slotted(i: int) -> T:
        with slots:
            return work(i)

    groups = phases(names)
    early: dict[Future[T], int] = {}
    early_pool: ThreadPoolExecutor | None = None
    if jobs > 1 and len(groups) > 1 and phase_of(names[groups[0][0]]) == 0:
        # scan-speed-2: a tool that reads no secret and writes nothing before the end starts
        # beside phase A, which is the critical path of a cold scan (AD-539)
        lead = [i for g in groups[1:2] for i in g if names[i] in EARLY]
        if lead:
            groups = [groups[0], *[[i for i in g if i not in lead] for g in groups[1:]]]
            groups = [g for g in groups if g]
            early_pool = ThreadPoolExecutor(max_workers=len(lead))

            def early_work(i: int) -> T:
                try:
                    return slotted(i)
                except Exception as exc:
                    if on_error is None:
                        raise
                    return on_error(i, exc)

            early = {early_pool.submit(early_work, i): i for i in lead}
    try:
        _run_groups(names, groups, jobs, slotted, on_done, after_phase, results, early)
    except BaseException:
        if early_pool is not None:
            early_pool.shutdown(wait=False, cancel_futures=True)
            terminate_children()
        raise
    if early_pool is not None:
        early_pool.shutdown(wait=True)
    return [results[i] for i in range(len(names))]


def _run_groups[T](names, groups, jobs, work, on_done, after_phase, results, early) -> None:
    def poll() -> None:  # an early tool that is already done is reported now, not at the end
        for future in [f for f in early if f.done()]:
            index = early.pop(future)
            results[index] = future.result()
            if on_done is not None:
                on_done(index, results[index])

    def drain() -> None:
        for future in as_completed(list(early)):
            index = early.pop(future)
            results[index] = future.result()
            if on_done is not None:
                on_done(index, results[index])

    for n, group in enumerate(groups):
        # phase A (the secret tools) never overlaps: one tool's stderr must not carry a value
        # the other has not yet registered with the `Redactor`
        if jobs <= 1 or len(group) == 1 or phase_of(names[group[0]]) == 0:
            for index in group:
                results[index] = work(index)
                if on_done is not None:
                    on_done(index, results[index])
                poll()
        else:
            pool = ThreadPoolExecutor(max_workers=min(jobs, len(group)))
            futures = {pool.submit(work, index): index for index in group}
            try:
                for future in as_completed(futures):
                    index = futures[future]
                    results[index] = future.result()
                    if on_done is not None:
                        on_done(index, results[index])
                    poll()
            except BaseException:  # a stop signal: cancel the queue and end every tool process
                pool.shutdown(wait=False, cancel_futures=True)
                terminate_children()
                raise
            pool.shutdown(wait=True)
        last = n == len(groups) - 1
        if early and (last or phase_of(names[groups[n + 1][0]]) == 2):
            drain()  # the readers of earlier runs (osv) and the final `runs` need them
        if after_phase is not None:
            after_phase(results)
