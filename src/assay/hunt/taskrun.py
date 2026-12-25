"""hunt-tasks (AD-397, AD-398, AD-401): the budget of a queue of tasks, the verdict of a task and
`hunt/tasks.json`. Pure apart from the file writer: the clock and the cost are injected."""

from __future__ import annotations

import json
import math
import os
import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from assay.hunt.tasks import (
    CAP_FACTOR,
    CLEAN_MIN_EXCHANGES,
    FREE_SHARE,
    MIN_TASK_MINUTES,
    MIN_TASK_STEPS,
    MIN_TASK_USD,
    UUID,
    Task,
)
from assay.redact import Redactor

SCHEMA = 1
TASKS_FILE = "tasks.json"
EVIDENCE_MAX = 5


@dataclass(frozen=True)
class Slice:
    """What one task may spend. `usd` is None when the hunt has no money ceiling (criterion 35)."""

    usd: float | None
    minutes: float
    steps: int


def below_minimum(cap: Slice) -> str | None:
    """The `not_tested` reason of a cap too small to run a task, in the order of criterion 26."""
    if cap.minutes < MIN_TASK_MINUTES:
        return "time_spent"
    if cap.steps < MIN_TASK_STEPS:
        return "steps_too_few"
    if cap.usd is not None and cap.usd < MIN_TASK_USD:
        return "budget_spent"
    return None


class Budget:
    """The ceilings of the whole hunt, divided among the queued tasks (criteria 27-35). The seconds
    are the elapsed time of the whole hunt, so setup time counts (criterion 33)."""

    def __init__(
        self,
        max_usd: float | None,
        max_minutes: float,
        max_steps: int,
        started: float,
        clock: Callable[[], float],
        with_free: bool,
    ) -> None:
        keep = 1 - (FREE_SHARE if with_free else 0)
        self.max_usd, self.max_s, self.max_steps = max_usd, max_minutes * 60, max_steps
        self.pool_usd = None if max_usd is None else max_usd * keep
        self.pool_s = self.max_s * keep
        self.pool_steps = math.floor(max_steps * keep)
        self.started, self.clock = started, clock
        self.spent_usd = 0.0
        self.spent_steps = 0
        self.n_run = 0

    def elapsed(self) -> float:
        return self.clock() - self.started

    def affordable(self, n: int) -> tuple[int, str | None]:
        """How many of `n` queued tasks the pool can run at the minimums, and the binding reason
        for the rest (criterion 26: time, steps, then money)."""
        counts = [
            ("time_spent", math.floor((self.pool_s - self.elapsed()) / (MIN_TASK_MINUTES * 60))),
            ("steps_too_few", (self.pool_steps - self.spent_steps) // MIN_TASK_STEPS),
        ]
        if self.pool_usd is not None:
            counts.append(
                ("budget_spent", math.floor((self.pool_usd - self.spent_usd) / MIN_TASK_USD))
            )
        run, reason = n, None
        for name, count in counts:
            if max(count, 0) < run:
                run, reason = max(count, 0), name
        self.n_run = run
        return run, reason

    def slice(self, tasks_left: int) -> Slice:
        """Criterion 28: `min(remaining_pool / tasks_left, CAP_FACTOR x queue_pool / n_queued)`."""
        n = max(self.n_run, 1)
        left = max(tasks_left, 1)
        s_rem = max(self.pool_s - self.elapsed(), 0)
        usd = None
        if self.pool_usd is not None:
            rem = max(self.pool_usd - self.spent_usd, 0)
            usd = min(rem / left, CAP_FACTOR * self.pool_usd / n)
        steps = min((self.pool_steps - self.spent_steps) / left, CAP_FACTOR * self.pool_steps / n)
        secs = min(s_rem / left, CAP_FACTOR * self.pool_s / n)
        return Slice(usd, secs / 60, max(math.floor(steps), 0))

    def cap(self, wanted: Slice) -> Slice:
        """Criterion 30: `min(slice, what is left of the whole hunt's ceiling)`."""
        usd = wanted.usd
        if usd is not None and self.max_usd is not None:
            usd = min(usd, max(self.max_usd - self.spent_usd, 0))
        minutes = min(wanted.minutes, max(self.max_s - self.elapsed(), 0) / 60)
        steps = min(wanted.steps, max(self.max_steps - self.spent_steps, 0))
        return Slice(usd, minutes, steps)

    def rest(self) -> Slice:
        """The free task: the whole of what is left (its 25% and what the queue left)."""
        return self.cap(Slice(self.max_usd, self.max_s / 60, self.max_steps))

    def charge(self, cost: float | None, steps: int, granted: Slice) -> None:
        """Criterion 32: an unknown cost charges the whole money slice."""
        if self.max_usd is not None:
            self.spent_usd += granted.usd or 0.0 if cost is None else cost
        self.spent_steps += steps

    def end_reason(self) -> str | None:
        """Criterion 40: the ledger reason of the first whole-hunt ceiling reached."""
        from assay.hunt.caps import BUDGET, STEPS, TIME

        if self.max_usd is not None and self.spent_usd >= self.max_usd:
            return BUDGET
        if self.elapsed() >= self.max_s:
            return TIME
        if self.spent_steps >= self.max_steps:
            return STEPS
        return None


# -- the state of a task ------------------------------------------------------------------------


@dataclass
class Record:
    """What happened to one task, from facts the code saw."""

    task: Task
    state: str = "not_tested"
    reason: str | None = None
    ended: str = "planned"  # planned | finished | ceiling | error | interrupted | skipped
    granted: Slice | None = None
    cost: float | None = None
    seconds: float = 0.0
    steps: int = 0
    requests: int = 0
    candidates: list[str] = field(default_factory=list)
    reproduced: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    provisional: bool = True
    wrapup: dict[str, Any] | None = None  # the wrap-up phase of an API driver's task (AD-406)
    detail: str | None = None  # why the driver failed, masked and capped (AD-424)
    repeated: bool = False  # the 5th refused repeat ended the task (AD-435)
    context: dict[str, Any] | None = None  # hunt-context: the numbers of the task (AD-442)

    def skip(self, reason: str) -> None:
        self.state, self.reason, self.ended = "not_tested", reason, "skipped"


# -- criteria 43-52: `clean` only from what the recorder saw ---------------------------------------

HEX_TOKEN = re.compile(r"[0-9a-fA-F]{16,}")
MODE_NOTE = (
    "  note: tasks mode ran (the default); --open or hunt.mode: open runs the single open hunt"
)
NO_PROOF = "no flaw seen in {n} recorded requests; not a proof of absence"


def template(path: str) -> str:
    """Criterion 45 (a): the path without query, every segment of only digits, a UUID or a hex token
    of 16 or more characters replaced by `{id}`."""
    segments = []
    for seg in urlsplit(path).path.split("/"):
        if seg.isdigit() or UUID.fullmatch(seg) or HEX_TOKEN.fullmatch(seg):
            seg = "{id}"
        segments.append(seg)
    return "/".join(segments) or "/"


def _has_param(exchange: dict[str, Any], name: str) -> bool:
    body = str(exchange.get("req_body_head") or "")
    names = {k for k, _ in parse_qsl(str(exchange.get("query") or ""), keep_blank_values=True)}
    names |= {k for k, _ in parse_qsl(body, keep_blank_values=True)}
    return name in names or re.search(r'"' + re.escape(name) + r'"\s*:', body) is not None


def _status_counts(exchange: dict[str, Any], cls: str | None) -> bool:
    status = exchange.get("status")
    if not isinstance(status, int) or isinstance(status, bool) or not 200 <= status <= 499:
        return False
    return status != 407 if cls == "access_control" else status not in (401, 407)


def at_path(task: Task, exchanges: Sequence[dict[str, Any]]) -> list[tuple[int, dict[str, Any]]]:
    """Criterion 45 (a): the exchanges (with their 1-based position, door 3) at the task's path."""
    want = template(task.path)
    return [
        (n, e)
        for n, e in enumerate(exchanges, 1)
        if isinstance(e.get("path"), str) and template(e["path"]) == want
    ]


def counting(task: Task, exchanges: Sequence[dict[str, Any]]) -> list[tuple[int, dict[str, Any]]]:
    """Criterion 45: the exchanges that count for an endpoint task, in recorder order."""
    out = []
    for n, e in at_path(task, exchanges):
        if task.method and str(e.get("method", "")).upper() != task.method.upper():
            continue
        if task.param and not _has_param(e, task.param):
            continue
        if _status_counts(e, task.cls):
            out.append((n, e))
    return out


def evidence_ids(task: Task, exchanges: Sequence[dict[str, Any]]) -> list[str]:
    """Criteria 44 and 51: `task:<id>#<n>` of the first five counting exchanges."""
    return [f"task:{task.id}#{n}" for n, _ in counting(task, exchanges)[:EVIDENCE_MAX]]


def hit_key(path: str, cls: str | None) -> tuple[str, str | None]:
    return template(path), cls


def verdict(
    record: Record,
    recorded: bool,
    exchanges: Sequence[dict[str, Any]] = (),
    hits: Iterable[tuple[str, str | None]] = (),
) -> tuple[str, str | None]:
    """Criteria 43-52: the state of a task that ran, from how its driver ended, the recorder
    exchanges labelled `task:<id>` (in order) and the candidates. It reads no model text, no oracle
    and no commands log. `hits` are the (path, class) of every candidate of the hunt."""
    task = record.task
    mine = {hit_key(p, c) for p, c in hits}
    if record.candidates or (task.path and (template(task.path), task.cls) in mine):
        return "tested", "finding"
    if record.repeated:
        return "tested", "repeated_actions"
    if not recorded:
        return "tested", "not_recorded"
    if record.ended == "interrupted":
        return "tested", "interrupted"
    if record.ended == "ceiling":
        return "tested", "cut_short"
    if (
        task.kind != "endpoint"
    ):  # criterion 49: a finding task is never clean; the free task neither
        if exchanges:
            return "tested", "no_candidate"
        return "not_tested", "no_requests"
    if not at_path(task, exchanges):
        return "not_tested", "no_requests"
    if len(counting(task, exchanges)) >= CLEAN_MIN_EXCHANGES:
        return "clean", None
    return "tested", "too_few_requests"


def provisional_view(state: str, reason: str | None) -> tuple[str, str | None]:
    """Criterion 20: before the final replay a would-be `clean` is written as `tested`."""
    return ("tested", "interrupted") if state == "clean" else (state, reason)


def _num(value: float | None) -> float | None:
    return None if value is None else round(value, 4)


def row(record: Record) -> dict[str, Any]:
    t = record.task
    state, reason = record.state, record.reason
    if record.provisional:
        state, reason = provisional_view(state, reason)
    granted = record.granted
    return {
        "id": t.id,
        "kind": t.kind,
        "class": t.cls,
        "target": {
            "method": t.method or None,
            "path": t.path or None,
            "param": t.param or None,
            "finding": t.finding or None,
        },
        "hypothesis": t.hypothesis,
        "proof": {"check": t.check, "text": t.proof},
        "budget": {
            "usd": _num(granted.usd) if granted else None,
            "minutes": _num(granted.minutes) if granted else None,
            "steps": granted.steps if granted else None,
        },
        "state": state,
        "provisional": record.provisional,
        "reason": reason,
        "spent": {
            "usd": _num(record.cost),
            "seconds": round(record.seconds, 1),
            "steps": record.steps,
            "requests": record.requests,
        },
        "candidates": list(record.candidates),
        "reproduced": list(record.reproduced),
        "evidence": record.evidence[:EVIDENCE_MAX],
        **({"note": NO_PROOF.format(n=record.requests)} if state == "clean" else {}),
        **({"wrapup": record.wrapup} if record.wrapup is not None else {}),
        **({"detail": record.detail} if record.detail else {}),
        **({"context": record.context} if record.context else {}),
    }


def document(mode: str, digest: str, records: list[Record]) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "mode": mode,
        "plan_digest": digest,
        "tasks": [row(r) for r in records],
    }


def write(hunt_dir: Path, doc: dict[str, Any], redactor: Redactor) -> None:
    """Atomic: a crash leaves the last complete file (criterion 20)."""
    hunt_dir.mkdir(parents=True, exist_ok=True)
    target = hunt_dir / TASKS_FILE
    tmp = hunt_dir / (TASKS_FILE + ".tmp")
    tmp.write_text(
        json.dumps(redactor.walk(doc), indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    os.replace(tmp, target)


def summary_line(records: list[Record], free_only: bool = False) -> str:
    """Criterion 22 and 38, then the hunt-context line (criterion 35) when it has numbers."""
    text = _task_summary(records, free_only)
    line = context_line(context_sums({"context": r.context} for r in records))
    return text + (f"\n{line}" if line else "")


def _task_summary(records: list[Record], free_only: bool = False) -> str:
    queued = [r for r in records if r.task.kind != "free"]
    if free_only and not queued:
        return "  tasks: 0 planned, free task only"
    counts = {"tested": 0, "clean": 0, "not_tested": 0}
    reasons: dict[str, int] = {}
    for r in queued:
        counts[r.state] += 1
        if r.state == "not_tested" and r.reason:
            reasons[r.reason] = reasons.get(r.reason, 0) + 1
    text = (
        f"  tasks: {len(queued)} planned, {counts['tested']} tested, {counts['clean']} clean, "
        f"{counts['not_tested']} not tested"
    )
    if reasons:
        text += " (" + ", ".join(f"{k} {reasons[k]}" for k in sorted(reasons)) + ")"
    for r in queued:
        if r.state == "clean":
            where = f"{r.task.cls} {r.task.method} {r.task.path}".strip()
            text += f"\n    clean {r.task.id} {where}: " + NO_PROOF.format(n=r.requests)
    return text


SUM_KEYS = ("pruned", "chars_freed", "ledger", "repeats", "refused")


def context_sums(rows: Iterable[dict[str, Any]]) -> dict[str, int] | None:
    """hunt-context criterion 35: the `context` numbers of every task, summed; None when no task
    has any (the key is then left out)."""
    parts = [r["context"] for r in rows if isinstance(r.get("context"), dict)]
    sums = {k: sum(int(p.get(k) or 0) for p in parts) for k in SUM_KEYS}
    return sums if any(sums.values()) else None


def context_line(sums: dict[str, int] | None) -> str | None:
    if not sums:
        return None
    return (
        f"  context: pruned {sums['pruned']} outputs (~{sums['chars_freed'] // 4} tokens), "
        f"ledger {sums['ledger']} times, repeats {sums['repeats'] + sums['refused']}"
    )
