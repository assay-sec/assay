"""hunt-tasks (AD-397): run a queue of focused tasks inside one `HuntSession`. Each task gets a
box reset (and a target restart when it changed state), its own `HuntTools`, `Caps`, driver and
endpoint, and a recorder label. Candidates are merged into one list; the replay happens once, in
`run._run_session`, after this returns."""

from __future__ import annotations

import dataclasses
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from assay import runlog
from assay.hunt import reasons, taskrun, taskview
from assay.hunt.brief import build_brief
from assay.hunt.candidate import MAX_CANDIDATES, Candidate
from assay.hunt.caps import Caps
from assay.hunt.driver import DriverFailed
from assay.hunt.session import HuntSession, SessionError
from assay.hunt.settings import HuntSettings
from assay.hunt.taskbrief import build_task_brief
from assay.hunt.taskrun import Budget, Record, Slice, below_minimum
from assay.hunt.tasks import CLASS_OF_CWE, Plan, cwe_of_class, free_task
from assay.hunt.tools import HuntLog, HuntTools
from assay.memory.service import task_block
from assay.redact import Redactor, mask_secrets

SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
RESTART_TRIES = 2
DRIVER_FAILS_IN_A_ROW = 3  # AD-425: this many failed drivers in a row end the queue
DETAIL_MAX = 500


@dataclass
class Totals:
    """What `run._run_session` reads from `HuntTools` after a legacy hunt, summed over the tasks."""

    candidates: list[Candidate] = field(default_factory=list)
    rejections: list[reasons.Reason] = field(default_factory=list)
    commands: int = 0
    steps: int = 0
    wrapup_started: bool = False
    wrapup_base: int = 0
    wrapup_spent: float | None = None
    wrapup_tasks: int = 0  # tasks that entered wrap-up (AD-406)
    wrapup_reported: int = 0  # candidates reported after wrap-up began, over those tasks
    reserve_tasks: int = 0  # tasks run with the wrap-up reserve on


@dataclass
class Hooks:
    """The pieces of `run` the queue needs (injected: `run` imports this module)."""

    drive: Callable[..., Any]
    merge: Callable[..., Any]
    make_driver: Callable[..., Any]
    outcome: Callable[..., Any]


@dataclass
class Queue:
    plan: Plan
    document: dict[str, Any]
    session: HuntSession
    log: HuntLog
    settings: HuntSettings
    hooks: Hooks
    deps: Any
    hunt_dir: Path
    redactor: Redactor
    started: float
    recipe: Any
    repo: Path
    extra: str | None = None  # the free task's memory block and library text
    memory: Any = None  # the hunt's `MemoryUse`: a task brief takes the memories of its CWE
    budget: Budget | None = None
    model: Any = None  # hunt-model-server: the `ModelServer` of the hunt, when it has one
    died: bool = False  # the model server Assay started exited (AD-433)
    records: list[Record] = field(default_factory=list)
    totals: Totals = field(default_factory=Totals)

    def save(self) -> None:
        taskrun.write(
            self.hunt_dir,
            taskrun.document(self.plan.mode, self.plan.digest, self.records),
            self.redactor,
        )


def _exchanges(session: HuntSession, label: str) -> list[dict[str, Any]] | None:
    try:
        every = session.collect_recording()
    except Exception:
        return None
    if every is None:
        return None
    return [e for e in every if e.get("label") == label]


def _setup(q: Queue, restart: bool) -> tuple[str, str] | None:
    """Restart the target when asked, then reset the box. Labelled `setup` (criterion 13). The
    (reason, detail) a task cannot start, or None. The target comes first: the box reset ends with
    the egress self-test, whose control probe needs an answer from the target, so a target left
    wedged by the previous task (a ceiling, an error) must be back before the box is judged."""
    q.session.mark("setup")
    if restart:
        for _ in range(RESTART_TRIES):
            if q.session.restart() == "ready":
                break
        else:
            return "target_not_ready", "the target was not ready after the restart"
    try:
        q.session.reset_box()
    except SessionError as exc:
        detail = " ".join(mask_secrets(q.redactor.text(str(exc))).split())[:DETAIL_MAX]
        runlog.emit("hunter", f"box reset failed: {detail}", level="warn", kind="driver")
        return "box_reset_failed", detail
    return None


def _warm(q: Queue, budget: Budget) -> None:
    """The model loads before any task's slice is computed: the first step of the first task must
    not pay for it. The wait is part of the hunt's own clock (`budget` counts from `q.started`),
    so `--max-minutes` still bounds it."""
    warm_model(q.model, q.settings.model, budget.max_s - budget.elapsed())


def warm_open(model: Any, name: str, caps: Caps) -> None:
    """The open hunt (AD-460): warm before the agent loop; the wait is charged to `caps`' clock."""
    if getattr(model, "cfg", None) is None:
        return  # not Assay-managed (no `hunt.server`): nothing of ours to load (AD-460)
    warm_model(model, name, caps.max_minutes * 60 - (caps.clock() - caps.started))


def warm_model(model: Any, name: str, left_s: float) -> None:
    """The one warm-up (AD-458, AD-460), for the queue and for the open hunt: at most `left_s` of
    the hunt's clock (and `ready_timeout_s`); a failure is a note, never a failed hunt."""
    if model is None or not name:
        return
    runlog.emit("hunter", "warming the model before the first task", kind="note")
    why, spent = model.warm(name, max(left_s, 0.0))
    detail = f"model warm-up took {spent:.0f} s" + (f" and failed: {why}" if why else "")
    runlog.emit("hunter", detail, level="warn" if why else "info", kind="note")


def _hits(candidates: Iterable[Candidate]) -> list[tuple[str, str | None]]:
    """Criterion 46: the (path, class) every candidate of the hunt names."""
    return [
        (urlsplit(str(c.location["url"])).path or "/", CLASS_OF_CWE.get(c.cwe))
        for c in candidates
        if "url" in c.location
    ]


def _merge_candidates(q: Queue, rec: Record, tools: HuntTools) -> None:
    """Criterion 18: in task order, the first id wins, 20 for the whole hunt."""
    q.totals.rejections.extend(tools.rejections)
    seen = {c.id for c in q.totals.candidates}
    for c in tools.candidates:
        if c.id in seen:
            q.totals.rejections.append(reasons.Reason(reasons.DUPLICATE, "across tasks"))
        elif len(q.totals.candidates) >= MAX_CANDIDATES:
            q.totals.rejections.append(reasons.Reason(reasons.CANDIDATE_LIMIT, "hunt"))
        else:
            q.totals.candidates.append(c)
            rec.candidates.append(c.id)
            seen.add(c.id)
    q.totals.commands += tools.commands
    q.totals.steps += tools.steps
    if tools.caps is not None and tools.caps.reserve:
        after = len(tools.candidates) - tools.wrapup_base if tools.wrapup_started else 0
        rec.wrapup = {"entered": tools.wrapup_started, "reported_after": after}
        q.totals.reserve_tasks += 1
        q.totals.wrapup_started |= tools.wrapup_started
        q.totals.wrapup_tasks += tools.wrapup_started
        q.totals.wrapup_reported += after


def _brief(q: Queue, rec: Record) -> str | None:
    session, auth = q.session, getattr(q.recipe, "auth", None)
    method = getattr(auth, "method", None)
    if rec.task.kind == "free":
        return build_brief(
            q.document,
            q.extra,
            session.identities,
            method,
            canary=session.canary_on,
            tail=False,  # every driver has a system prompt that ends with PROMPT_TAIL
            box_tools=session.box_tools,
        )
    block = task_block(q.memory, q.document, cwe_of_class(rec.task.cls))
    return build_task_brief(
        q.document,
        rec.task,
        session.identities,
        method,
        canary=session.canary_on,
        extra=block or None,
        tail=False,
        box_tools=session.box_tools,
    )


def _run_task(q: Queue, rec: Record, granted: Slice, brief: str) -> bool:
    """Run one task; True when the target must be restarted before the next one."""
    session, hooks = q.session, q.hooks
    clock = q.deps.monotonic
    session.mark(f"task:{rec.task.id}")
    q.log.header(taskview.header(rec.task))
    tools = HuntTools(q.session, q.log, granted.steps, base_url=q.recipe.base_url, repo=q.repo)
    tools.recorder_url = session.recorder.url if session.recorder else None
    tools.recording_label = f"task:{rec.task.id}"
    caps = Caps(granted.usd, granted.minutes, granted.steps, clock(), clock=clock)
    tools.caps, tools.dryrun = caps, q.settings.poc_dryrun
    if granted.usd is not None and q.settings.driver in ("anthropic", "openai"):
        caps.reserve = True
    settings = dataclasses.replace(
        q.settings, max_usd=granted.usd, max_minutes=granted.minutes, max_steps=granted.steps
    )
    endpoint = q.deps.endpoint_factory(tools)
    endpoint.start()
    driver = None
    outcome = hooks.outcome("ran")
    detail = ""
    rec.granted, rec.ended = granted, "interrupted"
    t0 = clock()
    runlog.emit("hunter", f"task {rec.task.id} started", kind="driver")
    try:
        try:
            driver = hooks.make_driver(settings, q.log.event, q.deps)
            caps.cost = lambda d=driver: d.progress().cost_usd
            outcome = hooks.drive(driver, endpoint, tools, caps, brief)
        except DriverFailed as exc:
            outcome = hooks.outcome("failed", str(exc))
            text = str(exc)
            if q.model is not None:  # AD-433: say why the model went away
                why, q.died = q.model.diagnose()
                text = f"{why}; driver: {text}" if why else text
            detail = " ".join(mask_secrets(q.redactor.text(text)).split())[:DETAIL_MAX]
        finally:
            if driver is not None:
                outcome = hooks.merge(outcome, driver.stop(), caps, tools)
            endpoint.stop()
        rec.ended = "error" if outcome.status == "failed" else (
            "ceiling" if outcome.reason else "finished"
        )  # fmt: skip
        if rec.ended == "error":
            rec.reason = "driver_failed"
            rec.detail = detail or None
            runlog.emit(
                "hunter",
                f"task {rec.task.id} driver failed: {detail or 'no reason given'}",
                level="warn",
                kind="driver",
            )
    finally:
        rec.seconds, rec.steps, rec.cost = clock() - t0, tools.steps, outcome.cost_usd
        rec.repeated = tools.repeat_stopped
        rec.context = tools.stats.as_dict() if tools.stats.active() else None
        assert q.budget is not None
        q.budget.charge(outcome.cost_usd, tools.steps, granted)
        _merge_candidates(q, rec, tools)
    seen = _exchanges(session, f"task:{rec.task.id}")
    rec.requests = len(seen or [])
    if rec.ended == "error":
        rec.state = "not_tested"
    else:
        rec.state, rec.reason = taskrun.verdict(
            rec, session.recorder is not None, seen or (), _hits(q.totals.candidates)
        )
    risky = seen is None or any(str(e.get("method", "")).upper() not in SAFE_METHODS for e in seen)
    return risky or rec.ended in ("ceiling", "error")


def run_queue(q: Queue) -> Any:
    """Run every task of the plan in order, then the free task (queue mode). Returns the hunt's
    `Outcome`."""
    plan = q.plan
    q.records = [Record(t) for t in plan.tasks]
    for r in q.records:
        if r.task.reason:
            r.skip(r.task.reason)
    if plan.mode == "queue":
        q.records.append(Record(free_task()))
    budget = q.budget = Budget(
        q.settings.max_usd,
        q.settings.max_minutes,
        q.settings.max_steps,
        q.started,
        q.deps.monotonic,
        plan.mode == "queue",
    )
    _warm(q, budget)
    queued = [r for r in q.records if r.ended == "planned" and r.task.kind != "free"]
    n_run, why = budget.affordable(len(queued))
    for r in queued[n_run:]:
        r.skip(why or "budget_spent")
    live = [r for r in q.records if r.ended == "planned"]
    q.save()
    ran = failed = streak = 0
    dead: str | None = None
    dead_detail: str | None = None
    restart = False
    interrupted = False
    try:
        for rec in live:
            free = rec.task.kind == "free"
            left = len([r for r in live if r.ended == "planned" and r.task.kind != "free"])
            wanted = budget.rest() if free else budget.cap(budget.slice(left))
            if dead or (why := below_minimum(wanted)):
                rec.skip(dead or why)
                rec.detail = dead_detail if dead else None
                q.save()
                continue
            # criterion 14 and 15: a task that cannot start costs no box reset and no restart
            if rec.task.cls == "access_control" and len(q.session.identities) < 2:
                rec.skip("login_failed")
                q.save()
                continue
            brief = _brief(q, rec)
            if brief is None:
                rec.skip("unsafe_target_text")
                q.save()
                continue
            if ran:
                dead, dead_detail = _setup(q, restart) or (None, None)
                wanted = budget.rest() if free else budget.cap(budget.slice(left))
                if dead or (why := below_minimum(wanted)):
                    rec.skip(dead or why)
                    rec.detail = dead_detail if dead else None
                    q.save()
                    continue
            ran += 1
            restart = _run_task(q, rec, wanted, brief)
            failed += rec.ended == "error"
            streak = streak + 1 if rec.ended == "error" else 0
            if streak >= DRIVER_FAILS_IN_A_ROW:
                dead = "driver_failed"  # AD-425: the rest is skipped, not burnt through
                runlog.emit(
                    "hunter",
                    f"{streak} drivers failed in a row: the queue stops",
                    level="warn",
                    kind="driver",
                )
            if q.died:
                dead = "driver_failed"  # AD-433: the model is gone; no point in trying the rest
                runlog.emit(
                    "hunter", "model server died: the queue stops", level="warn", kind="driver"
                )
            q.save()
    except BaseException:
        interrupted = True
        raise
    finally:
        if interrupted:
            for r in q.records:
                if r.ended == "interrupted":
                    r.state, r.reason = "tested", "interrupted"
                elif r.ended == "planned":
                    r.state, r.reason, r.ended = "not_tested", "interrupted", "skipped"
            q.save()
    costs = [r.cost for r in q.records if r.cost is not None]
    outcome = q.hooks.outcome("ran")
    outcome.cost_usd = sum(costs) if costs else None
    outcome.charged_usd = budget.spent_usd if budget.max_usd is not None else None
    if ran and failed == ran:
        outcome.status, outcome.reason = "failed", "every task driver failed"
        if q.died:
            outcome.reason = "model_server_died"
    elif q.died:
        outcome.reason = "model_server_died"
    elif streak >= DRIVER_FAILS_IN_A_ROW:
        outcome.reason = "driver_failed"
    else:
        outcome.reason = budget.end_reason()
    return outcome


def finalize(q: Queue, reproduced_ids: set[str], recording: list[dict[str, Any]] | None) -> None:
    """Criterion 21 and 43-52: once the replay settled the candidates, every state by
    `taskrun.verdict` over the recorder's exchanges of its label, with the evidence ids, and
    `provisional: false`."""
    hits = _hits(q.totals.candidates)
    for r in q.records:
        r.reproduced = [c for c in r.candidates if c in reproduced_ids]
        if r.ended in ("finished", "ceiling"):
            label = f"task:{r.task.id}"
            seen = [e for e in recording or [] if e.get("label") == label]
            r.state, r.reason = taskrun.verdict(r, recording is not None, seen, hits)
            r.evidence = taskrun.evidence_ids(r.task, seen) if r.state == "clean" else []
            if r.task.kind == "endpoint" and recording is not None:
                r.requests = len(taskrun.counting(r.task, seen))
        r.provisional = False
    q.save()


def fail_all(plan: Plan, hunt_dir: Path, redactor: Redactor) -> list[Record]:
    """The session did not open: write `tasks.json` with every planned task `not_tested` (reason
    `session_failed`, or the reason the planner already gave), so the run says what it did not
    test."""
    records = [Record(t) for t in plan.tasks]
    if plan.mode == "queue":
        records.append(Record(free_task()))
    for r in records:
        r.skip(r.task.reason or "session_failed")
        r.provisional = False
    taskrun.write(hunt_dir, taskrun.document(plan.mode, plan.digest, records), redactor)
    return records
