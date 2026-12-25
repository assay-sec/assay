"""A process pool for the pure-Python file rules (scan-speed-3 S1, AD-543).

The Assay file rules (`rules.scan_files`) are 48 CPU-s of the 95 that the supply-chain stage's
Python spends on this repository, and they hold the interpreter lock while the stage's 8 download
threads wait for it. A worker process has its own lock. The worker receives paths and a few plain
values, reads the files itself and returns plain tuples: it holds no `Redactor`, writes nothing
and its first statement reduces its own environment to `PATH` and `HOME`. It never starts a
subprocess (a guard raises if code tries). The parent's environment is never touched.

The pool starts on the first package that needs it (a warm scan, with every package cached,
spawns nothing). If it cannot start, breaks, or its workers carry a different rule set, the
caller's own thread runs the same function and the ledger says so once. Results do not depend on
which path ran: they are the same function over the same files."""

from __future__ import annotations

import contextlib
import multiprocessing
import os
import threading
from collections.abc import Sequence
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from concurrent.futures.process import BrokenProcessPool

from assay import runlog
from assay.runner import add_stop_hook, remove_stop_hook
from assay.supply_chain.code import rules
from assay.supply_chain.code.guarddog import SCAN_TIMEOUT_S

NAME = "supply-chain"
KEEP_ENV = ("PATH", "HOME")
# One package's rules get as long as the longest other per-package analyzer (guarddog): a file
# that blows a regex up must not hang the stage.
RULE_TIMEOUT_S = float(SCAN_TIMEOUT_S)


class RuleSetMismatch(RuntimeError):
    """The worker's rule registry differs from the parent's (raised in the worker)."""


class RuleTimeout(RuntimeError):
    """The file rules of one package did not finish in time; the stage records it as failed."""


def terminate_workers(executor: ProcessPoolExecutor) -> None:
    """End every worker process of `executor` now. CPython 3.12 has no public call for it
    (3.14 adds `terminate_workers`), so this reads the private `_processes` map; a test pins it,
    and a missing map is a no-op that `shutdown` then reports as a hang, never as success."""
    public = getattr(executor, "terminate_workers", None)
    if public is not None:
        public()
        return
    for proc in list((getattr(executor, "_processes", None) or {}).values()):
        with contextlib.suppress(OSError, AttributeError):
            proc.terminate()


def _no_subprocess(*_a: object, **_k: object) -> None:
    raise RuntimeError("a rule worker must not start a subprocess")


def _init_worker() -> None:
    """Runs once in each worker, before any task: the environment is cut to `PATH` and `HOME`
    (first statement), the worker cannot start a subprocess, and the rule registry is the same as
    the parent's (every module of the stage registers its rules when imported)."""
    kept = {k: os.environ[k] for k in KEEP_ENV if k in os.environ}
    os.environ.clear()
    os.environ.update(kept)
    import subprocess

    subprocess.Popen = _no_subprocess  # type: ignore[misc,assignment]
    import assay.supply_chain.code.stage  # noqa: F401


def _scan(
    version: str, root: str, files: Sequence[str], ecosystem: str, wheel: bool
) -> list[rules.SignalTuple]:
    if rules.rules_version() != version:  # a rule the parent registered after the worker started
        raise RuleSetMismatch(f"worker rule set differs from the parent's ({version})")
    return rules.scan_files(root, files, ecosystem, wheel)


def _env_keys() -> list[str]:  # what the worker sees (a test reads it through the pool)
    return sorted(os.environ)


class RulePool:
    """`scan` is `rules.scan_files` in a worker process, or in the calling thread as a fallback."""

    def __init__(self, workers: int) -> None:
        self.workers = max(1, workers)
        self.fallback: str | None = None  # why the pool is not in use, once it is not
        self._executor: ProcessPoolExecutor | None = None
        self._lock = threading.Lock()
        self._closed = False
        self._stopped = False  # a stop signal, not an orderly close
        self.timeout_s = RULE_TIMEOUT_S
        self._hooked = False
        self._task = _scan  # a test swaps in a worker function that blocks
        self._slots = threading.BoundedSemaphore(self.workers)  # the wait for a free worker is not
        # counted in the time limit of a package

    def _start(self) -> ProcessPoolExecutor | None:
        with self._lock:
            if self._closed or self.fallback is not None:
                return None
            if self._executor is None:
                try:
                    executor = ProcessPoolExecutor(
                        max_workers=self.workers,
                        mp_context=multiprocessing.get_context("spawn"),
                        initializer=_init_worker,
                    )
                    executor.submit(_env_keys)  # start a worker now, so a spawn failure shows here
                    self._executor = executor
                except (OSError, ValueError, ImportError) as exc:
                    self._give_up(f"the process pool could not start ({type(exc).__name__})")
                    return None
                if not self._hooked:
                    self._hooked = True
                    add_stop_hook(self.terminate)
            return self._executor

    def _give_up(self, why: str) -> None:
        if self.fallback is None:
            self.fallback = why
            runlog.emit(NAME, f"code rules run in threads: {why}")

    def scan(
        self, root: str, files: Sequence[str], ecosystem: str, wheel: bool
    ) -> list[rules.SignalTuple]:
        if self._stopped:
            raise InterruptedError("the run was stopped")
        for attempt in (1, 2):
            executor = self._start()
            if executor is None:
                break
            self._slots.acquire()
            try:
                return executor.submit(
                    self._task, rules.rules_version(), root, tuple(files), ecosystem, wheel
                ).result(timeout=self.timeout_s)
            except RuleSetMismatch as exc:  # this package only: the pool stays
                runlog.emit(NAME, f"code rules for {root} run in the thread: {exc}")
                break
            except FutureTimeout as exc:
                self._replace(executor)
                raise RuleTimeout(f"the file rules ran past {self.timeout_s:g} s") from exc
            except Exception as exc:  # broken pool, spawn failure, a pickling problem
                if self._stopped:  # a stop signal ended the workers: the stage is ending too
                    raise InterruptedError("the run was stopped") from exc
                with self._lock:
                    replaced = isinstance(exc, BrokenProcessPool) and self._executor is not executor
                    if not replaced:
                        self._give_up(f"the process pool failed ({type(exc).__name__})")
                if replaced:
                    # a stuck worker's replacement ended this pool: run again on the new one,
                    # with the same limit; never in this thread without one
                    if attempt == 1:
                        runlog.emit(NAME, f"code rules for {root} run again: worker replaced")
                        continue
                    raise RuleTimeout(
                        "the file rules were ended twice by a worker replacement"
                    ) from exc
                break
            finally:
                self._slots.release()
        return rules.scan_files(root, files, ecosystem, wheel)

    def _replace(self, stuck: ProcessPoolExecutor) -> None:
        """End the workers of `stuck` (one is blocked); the next package starts fresh ones."""
        with self._lock:
            if self._executor is stuck:
                self._executor = None
        runlog.emit(NAME, "a rule worker timed out and was ended; the next package starts new ones")
        terminate_workers(stuck)
        stuck.shutdown(wait=False, cancel_futures=True)

    def terminate(self) -> None:
        """The stop path: end the worker processes now (`runner.terminate_children` calls this)."""
        with self._lock:
            self._closed = self._stopped = True
            executor = self._executor
        if executor is None:
            return
        terminate_workers(executor)
        executor.shutdown(wait=False, cancel_futures=True)

    def close(self) -> None:
        with self._lock:
            self._closed = True
            executor, self._executor = self._executor, None
        remove_stop_hook(self.terminate)
        if executor is not None:
            executor.shutdown(wait=True, cancel_futures=True)

    def __enter__(self) -> RulePool:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
