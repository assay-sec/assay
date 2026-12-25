"""Door 7 (S5): a hunt session opened over MCP for an agent the integrator drives (criteria 37-43).

The session, the tools, the replay and the merge are the ones `assay hunt` uses; this module only
holds the session between the `hunt_start` and `hunt_finish` calls, and ends it on its own when the
agent goes quiet, runs past `hunt.max_minutes`, or the server exits. One session at a time."""

from __future__ import annotations

import contextlib
import sys
import tempfile
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from assay import runlog
from assay.config import FileConfig, UsageError, load_config
from assay.dynamic.login import identities as login_identities
from assay.dynamic.recipe import load_compose, validate_auth, validate_base_url, validate_compose
from assay.hunt import coverage, taskflow, taskrun, tasks
from assay.hunt.brief import build_brief
from assay.hunt.caps import TIME
from assay.hunt.replay import replay_all
from assay.hunt.run import (
    SECRET_ENV,
    HuntDeps,
    HuntFlags,
    Outcome,
    Prepared,
    _config_in_repo,
    _config_path,
    _save_target_logs,
    _target_path,
    ledger_entry,
    load_document,
    record_outcomes,
    write_result,
)
from assay.hunt.secrets import seed as seed_secrets
from assay.hunt.secrets import sweep as sweep_secrets
from assay.hunt.session import HuntSession, SessionError
from assay.hunt.settings import HuntSettings
from assay.hunt.taskbrief import build_task_brief
from assay.hunt.tools import HuntLog, HuntTools
from assay.mcp_roots import check_source, default_roots, run_findings
from assay.memory.service import memory_use, record_technique, task_block
from assay.output import refuse_linked_output, run_dir_for
from assay.redact import Redactor
from assay.scan import detect_environment

IDLE_S = 600.0  # criterion 41: ten minutes without any call
WATCH_S = 5.0
IDLE = "idle timeout"
EXTERNAL = "external"


class HuntError(Exception):
    """`<code>: <message>`, turned into a tool error by the MCP layer."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


@dataclass
class Live:
    session_id: str
    stack: contextlib.ExitStack
    started: float
    last_call: float
    prepared: Prepared | None = None
    session: HuntSession | None = None
    tools: HuntTools | None = None
    redactor: Redactor = field(default_factory=Redactor)
    out_run_dir: Path = Path()
    log_ref: str = ""
    work: tempfile.TemporaryDirectory[str] | None = None
    max_minutes: float | None = None
    inflight: int = 0
    ready: bool = False
    closing: bool = False
    notes: list[str] = field(default_factory=list)
    task: tasks.Task | None = None  # the one task of a `focus` session (criteria 62-63)
    memory: Any = None


@dataclass
class HuntManager:
    deps: HuntDeps = field(default_factory=HuntDeps)
    roots: list[Path] = field(default_factory=default_roots)  # AD-276: where a hunt may read
    clock: Callable[[], float] = time.monotonic  # injected in tests (idle and time limit)
    trust_repo_recipe: bool = False  # `assay mcp --trust-repo-recipe`, the operator's yes
    idle_s: float = IDLE_S
    watch_s: float | None = WATCH_S  # None: no watchdog thread (tests call `tick`)
    live: Live | None = None
    closed: dict[str, str] = field(default_factory=dict)  # session_id -> how it ended
    _lock: threading.RLock = field(default_factory=threading.RLock)
    _watcher: threading.Thread | None = None
    _stop: threading.Event = field(default_factory=threading.Event)

    # -- hunt_start ------------------------------------------------------------------------

    def start(self, findings_path: str, focus: str | None = None) -> dict[str, Any]:
        if not self.trust_repo_recipe:  # the caller is a model: it cannot say yes for the operator
            raise HuntError(
                "invalid",
                "a hunt builds and starts the code of the repository through its run recipe: the "
                "operator must start the server with `assay mcp --trust-repo-recipe`",
            )
        with self._lock:
            if self.live is not None:
                raise HuntError("busy", f"hunt session {self.live.session_id} is open")
            now = self.clock()
            live = Live(uuid.uuid4().hex[:10], contextlib.ExitStack(), now, now)
            self.live = live  # reserve the slot: a second hunt_start now answers `busy`
        try:
            brief = self._open(live, findings_path, focus)
        except BaseException:
            self._teardown(live)
            with self._lock:
                self.live = None
            raise
        self._ensure_watcher()
        return {"session_id": live.session_id, "brief": brief}

    def _open(self, live: Live, findings_path: str, focus: str | None = None) -> str:
        deps = self.deps
        try:
            findings = run_findings(findings_path, self.roots)
            document = load_document(findings)
            target = document["target"]
            check_source(target["source"], self.roots)
            repo = live.stack.enter_context(
                _target_path(target["source"], target.get("commit"), deps)
            )
            prepared = prepare_external(findings, repo)
            if focus is not None:
                live.task = self._focus_task(prepared, focus)
                live.memory = memory_use(
                    target["source"],
                    _config_path(HuntFlags(), target["source"]) or _config_in_repo(repo),
                    False,
                    deps.runner,
                    deps.env,
                    repo,
                )
        except UsageError as exc:
            raise HuntError("invalid", f"assay: error: {exc}") from exc
        live.prepared = prepared
        live.max_minutes = prepared.settings.max_minutes or None
        live.redactor = Redactor(deps.env.get(k) for k in SECRET_ENV)
        logged = runlog.LoggingRunner(deps.runner)
        ops = deps.docker(logged)
        live.out_run_dir = run_dir_for(prepared.out)
        live.log_ref = f"{live.out_run_dir.name}/hunt/commands.log"
        log = HuntLog(live.out_run_dir / "hunt", live.redactor)
        logged.log = log._log  # the docker calls reach docker.jsonl, as in chat
        if not ops.daemon_ok():
            self._write_failed(live, "docker daemon not reachable")
            raise HuntError("failed", "docker daemon not reachable")
        live.notes = seed_secrets(deps.runner, prepared.repo, live.redactor)
        live.work = tempfile.TemporaryDirectory(prefix="assay-hunt-")
        live.session = HuntSession(
            ops,
            prepared.compose,
            prepared.recipe,
            prepared.repo,
            prepared.source_run_dir,
            Path(live.work.name),
            deps.clock,
            run_id=live.session_id,
            auth=prepared.recipe.auth,
            redactor=live.redactor,
            login_fn=deps.login,
            scope=prepared.scope,
        )
        live.tools = HuntTools(live.session, log, sys.maxsize, base_url=prepared.recipe.base_url)
        try:
            live.session.open()
        except SessionError as exc:
            self._write_failed(live, str(exc))
            raise HuntError("failed", str(exc)) from exc
        live.tools.recorder_url = live.session.recorder.url if live.session.recorder else None
        with self._lock:
            live.started = live.last_call = self.clock()
            live.ready = True
        if live.task is not None:
            live.session.mark(f"task:{live.task.id}")
            auth = prepared.recipe.auth
            block = task_block(live.memory, prepared.document, tasks.cwe_of_class(live.task.cls))
            task_brief = build_task_brief(
                prepared.document,
                live.task,
                live.session.identities,
                getattr(auth, "method", None),
                extra=block or None,
                box_tools=live.session.box_tools,
            )
            if task_brief is None:
                raise HuntError("invalid", "the task text is not safe to send: unsafe_target_text")
            return task_brief
        return build_brief(
            prepared.document,
            None,
            live.session.identities,
            getattr(prepared.recipe.auth, "method", None),
            snippet=False,  # this session's report_finding takes no snippet (review P2)
            box_tools=live.session.box_tools,
        )

    def _focus_task(self, prepared: Prepared, focus: str) -> tasks.Task:
        """Criterion 62: the same grammar as `assay hunt --focus`; exactly one task."""
        auth = prepared.recipe.auth
        names = login_identities(auth) if auth is not None else []
        plan = tasks.build_plan(
            prepared.document,
            coverage.read_urls(prepared.source_run_dir),
            names,
            [focus],
            tasks.MAX_TASKS_LIMIT,
        )
        if len(plan.tasks) != 1:
            raise UsageError(
                f"focus {focus!r} matches {len(plan.tasks)} tasks; give a narrower value "
                "(a finding id, or METHOD /path for one endpoint)"
            )
        if plan.tasks[0].reason is not None:
            raise UsageError(f"focus {focus!r} cannot be tested: {plan.tasks[0].reason}")
        return plan.tasks[0]

    def _write_failed(self, live: Live, reason: str) -> None:
        assert live.prepared is not None
        entry = ledger_entry(
            live.prepared.settings, Outcome("failed", reason), None, live.prepared.recipe.auth
        )
        entry["model"] = None
        write_result(live.prepared, entry, None, live.redactor, self.deps.now())

    # -- the three session tools -----------------------------------------------------------

    def call(self, session_id: str, fn: Callable[[HuntTools], dict[str, Any]]) -> dict[str, Any]:
        with self._lock:
            live = self._get(session_id)
            live.inflight += 1
            live.last_call = self.clock()
        try:
            assert live.tools is not None
            return fn(live.tools)
        finally:
            with self._lock:
                live.inflight -= 1
                live.last_call = self.clock()

    def _get(self, session_id: str) -> Live:
        live = self.live
        if live is None or live.session_id != session_id or not live.ready or live.closing:
            why = self.closed.get(session_id)
            raise HuntError(
                "unknown_session",
                f"no open hunt session {session_id!r}" + (f" ({why})" if why else ""),
            )
        return live

    # -- hunt_finish and the automatic ends ------------------------------------------------

    def finish(self, session_id: str, reason: str | None = None) -> dict[str, Any]:
        with self._lock:
            live = self._get(session_id)
            live.closing = True
        return self._end(live, reason)

    def _end(self, live: Live, reason: str | None) -> dict[str, Any]:
        try:
            return self._finish(live, reason)
        finally:
            with self._lock:
                self.live = None

    def _finish(self, live: Live, reason: str | None) -> dict[str, Any]:
        assert live.prepared is not None and live.tools is not None and live.session is not None
        prepared, tools, session = live.prepared, live.tools, live.session
        outcome = Outcome("ran", reason)
        try:
            if tools.candidates:
                outcome.replay = replay_all(
                    session,
                    tools.candidates,
                    live.out_run_dir / "hunt",
                    live.out_run_dir.name,
                    live.redactor,
                    runs=prepared.settings.replay_runs,
                    twin=True,
                )
            with contextlib.suppress(Exception):
                outcome.recording = session.collect_recording()
            with contextlib.suppress(Exception):
                _save_target_logs(session, live.out_run_dir / "hunt", live.redactor)
        finally:
            self._teardown(live)
        outcome.commands = tools.commands
        outcome.candidates = len(tools.candidates)
        outcome.notes = (
            live.notes
            + session.box_notes
            + sweep_secrets(self.deps.runner, live.out_run_dir / "hunt", live.redactor)
        )
        reproduced = outcome.replay.reproduced if outcome.replay else []
        discarded = outcome.replay.discarded if outcome.replay else []
        outcome.reproduced, outcome.discarded = len(reproduced), len(discarded)
        if live.task is not None:
            outcome.task_doc = self._task_doc(live, tools, outcome, reason, reproduced)
        record_outcomes(outcome, tools, live.out_run_dir / "hunt", live.redactor)
        entry = ledger_entry(prepared.settings, outcome, live.log_ref, prepared.recipe.auth)
        entry["model"] = None  # criterion 40: the agent is the integrator's, not ours
        code, why = write_result(
            prepared,
            entry,
            None,
            live.redactor,
            self.deps.now(),
            reproduced,
            reliability=outcome.replay.stats if outcome.replay else None,
            oracle_results=outcome.oracles,
            quote_results=outcome.quotes,
        )
        with self._lock:
            self.closed[live.session_id] = reason or "finished"
        mask = live.redactor.text
        return {
            "reproduced": [
                {"id": c.id, "title": mask(c.title), "severity": c.severity, "poc": path}
                for c, path in reproduced
            ],
            "discarded": [
                {
                    "id": c.id,
                    "title": mask(c.title),
                    "reason": code,
                    "detail": mask(outcome.replay.details.get(c.id, "")) if outcome.replay else "",
                }
                for c, code in discarded
            ],
            "findings_path": str(prepared.out),
            "exit_code": code,
            "exit_reason": why,
            **({"reason": reason} if reason else {}),
        }

    def _task_doc(
        self, live: Live, tools: HuntTools, outcome: Outcome, reason: str | None, reproduced: Any
    ) -> dict[str, Any]:
        """Criterion 63: `hunt/tasks.json` with the one task, its state by criterion 43 over the
        exchanges labelled `task:<id>`, final (the replay is over)."""
        assert live.task is not None and live.prepared is not None
        rec = taskrun.Record(live.task)
        rec.ended = "ceiling" if reason == TIME else "interrupted" if reason == IDLE else "finished"
        rec.candidates = [c.id for c in tools.candidates]
        rec.reproduced = [c.id for c, _p in reproduced]
        rec.steps = tools.commands
        seen = [e for e in outcome.recording or [] if e.get("label") == f"task:{live.task.id}"]
        rec.state, rec.reason = taskrun.verdict(
            rec, outcome.recording is not None, seen, taskflow._hits(tools.candidates)
        )
        if rec.state == "clean":
            rec.evidence = taskrun.evidence_ids(live.task, seen)
        if live.task.kind == "endpoint" and outcome.recording is not None:
            rec.requests = len(taskrun.counting(live.task, seen))
        rec.provisional = False
        doc = taskrun.document("focus", tasks.Plan("focus", (live.task,)).digest, [rec])
        taskrun.write(live.out_run_dir / "hunt", doc, live.redactor)
        if live.memory is not None:
            for c, _path in reproduced:  # criterion 65: reproduced only, never clean or tested
                record_technique(
                    live.memory,
                    cwe=c.cwe,
                    rule=None,
                    finding_id=c.id,
                    run=live.out_run_dir.name,
                )
        return doc

    def _teardown(self, live: Live) -> None:
        """Containers, network, volumes, the work directory and any clone. Idempotent."""
        if live.session is not None:
            with contextlib.suppress(Exception):
                live.session.close()
        if live.work is not None:
            with contextlib.suppress(Exception):
                live.work.cleanup()
        with contextlib.suppress(Exception):
            live.stack.close()

    # -- idle, time limit, exit ------------------------------------------------------------

    def tick(self) -> str | None:
        """End the session as `hunt_finish` would when it is idle or over time; returns the
        reason, or None. The watchdog thread calls it; tests call it with a fake clock."""
        with self._lock:
            live = self.live
            if live is None or not live.ready or live.closing:
                return None
            now = self.clock()
            reason = None
            if live.max_minutes is not None and now >= live.started + live.max_minutes * 60:
                reason = TIME
            elif live.inflight == 0 and now - live.last_call >= self.idle_s:
                reason = IDLE
            if reason is None:
                return None
            live.closing = True
        self._end(live, reason)
        return reason

    def _ensure_watcher(self) -> None:
        if self.watch_s is None or (self._watcher is not None and self._watcher.is_alive()):
            return
        self._stop.clear()
        self._watcher = threading.Thread(target=self._watch, name="assay-hunt-watch", daemon=True)
        self._watcher.start()

    def _watch(self) -> None:
        while not self._stop.wait(self.watch_s or WATCH_S):
            with contextlib.suppress(Exception):
                self.tick()

    def shutdown(self) -> None:
        """Criterion 43: the server is exiting. Remove everything first; findings.json is left as
        it was (no replay: the process may be seconds from being killed). Safe to call twice."""
        self._stop.set()
        with self._lock:
            live, self.live = self.live, None
            if live is not None:
                live.closing = True
        if live is not None:
            self._teardown(live)


def prepare_external(findings: Path, repo: Path) -> Prepared:
    """The exit-2 checks of `assay hunt` that do not concern a provider: no `hunt` block needed."""
    refuse_linked_output(findings)
    document = load_document(findings)
    source_run_dir = run_dir_for(findings)
    if not source_run_dir.is_dir():
        raise UsageError(f"run directory not found: {source_run_dir}")
    config_path = _config_path(HuntFlags(), document["target"]["source"]) or _config_in_repo(repo)
    file_cfg: FileConfig = load_config(config_path) if config_path else FileConfig()
    if file_cfg.run is None:
        raise UsageError("the run recipe is missing: add a `run` block to assay.yaml")
    compose = load_compose(file_cfg.run, config_path.parent.resolve() if config_path else repo)
    validate_compose(compose, repo, sibling_mode=detect_environment().in_container)
    validate_base_url(file_cfg.run, compose)
    validate_auth(file_cfg.run, compose)
    minutes = file_cfg.hunt.max_minutes if file_cfg.hunt else None
    settings = HuntSettings(EXTERNAL, "", minutes or 0, 0, None)
    return Prepared(document, source_run_dir, file_cfg.run, compose, repo, settings, findings)
