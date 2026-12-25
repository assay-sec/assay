"""The test session of the chat (web-mode S4): the target of the recipe and the attack box on an
internal network, opened only after the user confirms, one at a time, closed on request, after ten
idle minutes, at a ceiling or when the server stops. It is the hunter's own session
(`assay.hunt.session.HuntSession`), tools (`HuntTools`), replay (`replay_all`) and merge
(`write_result`): the agent gets `box_exec`, `report_finding` and `target_restart` and nothing else,
no tool takes a host command or a destination, and only a PoC that reproduces without any model
enters the run's `findings.json`."""

from __future__ import annotations

import contextlib
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from assay import runlog
from assay.chat import tempdirs
from assay.config import CONFIG_NAME, RunRecipe, UsageError, load_config
from assay.dynamic.recipe import (
    Compose,
    load_compose,
    validate_auth,
    validate_base_url,
    validate_compose,
)
from assay.hunt.replay import replay_all
from assay.hunt.run import (
    Outcome,
    Prepared,
    _replay_clock,
    _save_target_logs,
    ledger_entry,
    load_document,
    write_result,
)
from assay.hunt.secrets import sweep as sweep_secrets
from assay.hunt.session import HuntSession, SessionError
from assay.hunt.tools import HuntLog, HuntTools
from assay.output import run_dir_for
from assay.redact import Redactor
from assay.scan import detect_environment

if TYPE_CHECKING:
    from assay.chat.engine import Chat, ChatDeps

NO_RECIPE = (
    "the run recipe is missing: add a `run` block to assay.yaml so the target can be started"
)
UNLIMITED_STEPS = 10**9  # the chat's own ceilings (Window) count every tool call


@dataclass
class LiveSession:
    """What a chat holds while its test session is open; `tools` is what the agent reaches."""

    session: HuntSession
    tools: HuntTools
    work: tempfile.TemporaryDirectory[str]
    recipe: RunRecipe
    compose: Compose
    redactor: Redactor
    closing: bool = False
    log: runlog.RunLog | None = None  # logs/live.json `kind: hunt` while the session is open


@dataclass
class SessionManager:
    repo: Path
    deps: ChatDeps
    _holder: str | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _live: dict[str, tuple[Chat, LiveSession]] = field(default_factory=dict)
    _stop: threading.Event = field(default_factory=threading.Event)
    _watcher: threading.Thread | None = None

    # -- who holds it ----------------------------------------------------------------------

    def holder(self) -> str | None:
        """The id of the conversation that holds (or is opening) the one session, or None."""
        with self._lock:
            return self._holder

    def active(self, chat: Chat) -> dict[str, Any] | None:
        live: LiveSession | None = chat.session
        if live is None:
            return None
        return {"commands": live.tools.commands, "candidates": len(live.tools.candidates)}

    # -- the request (the agent's tool; nothing starts here) -------------------------------

    def prepare(self) -> tuple[RunRecipe, Compose] | str:
        """The recipe and its compose file, or the reason the target cannot be started."""
        path = self.repo / CONFIG_NAME
        try:
            cfg = load_config(path) if path.is_file() else None
            if cfg is None or cfg.run is None:
                return NO_RECIPE
            compose = load_compose(cfg.run, path.parent.resolve())
            validate_compose(compose, self.repo, sibling_mode=detect_environment().in_container)
            validate_base_url(cfg.run, compose)
            validate_auth(cfg.run, compose)
            return cfg.run, compose
        except UsageError as exc:
            return str(exc)

    def request(self, chat: Chat) -> dict[str, Any]:
        """Criteria 21, 24, 27: register the request, or tell the agent why it cannot be made."""
        refused: dict[str, Any] | None = None
        with self._lock:
            if chat.session is not None or chat.pending_session is not None:
                refused = {
                    "error": "a test session is already open or waiting in this conversation"
                }
            elif self._holder is not None:
                refused = {
                    "error": f"another conversation ({self._holder}) holds the test session; "
                    "only one at a time",
                    "conversation_id": self._holder,
                }
        if refused is None:
            prepared = self.prepare()
            if isinstance(prepared, str):
                refused = {"error": prepared}
        if refused is not None:
            chat.emit("session_unavailable", reason=refused["error"])
            return refused
        chat.pending_session = chat.caps_view()
        chat.emit("session_request", **chat.caps_view())
        return {
            "status": "requested",
            "note": "waiting for the user to confirm on the page or in the terminal; nothing "
            "has started. End your turn.",
        }

    # -- opening (after the user's confirmation) -------------------------------------------

    def open(self, chat: Chat) -> str | None:
        """Bring the target and the attack box up as `assay hunt` does. None when open, else the
        reason."""
        with self._lock:
            if self._holder not in (None, chat.id):
                return f"a test session is already open in conversation {self._holder}"
            self._holder = chat.id
        work: tempfile.TemporaryDirectory[str] | None = None
        session: HuntSession | None = None
        run_log: runlog.RunLog | None = None
        try:
            prepared = self.prepare()
            if isinstance(prepared, str):
                return prepared
            recipe, compose = prepared
            logged = runlog.LoggingRunner(self.deps.runner)  # its log is set below
            ops = self.deps.docker(logged)
            if not ops.daemon_ok():
                return "docker daemon not reachable"
            work = tempdirs.new_dir("assay-chat-")
            session = HuntSession(
                ops,
                compose,
                recipe,
                self.repo,
                chat.run_dir,
                Path(work.name),
                self.deps.clock,
                auth=recipe.auth,
                redactor=chat.redactor,
                login_fn=self.deps.login,
            )
            # the session shows in the Live tab while it is open (live.json, kind hunt)
            run_log = runlog.RunLog(
                run_dir_for(chat.run_dir / "findings.json"), "hunt", chat.redactor
            ).start()
            logged.log = run_log
            tools = HuntTools(
                session,
                HuntLog(chat.run_dir / "hunt", chat.redactor, run_log),
                UNLIMITED_STEPS,
                base_url=recipe.base_url,
            )
            session.open()
            live = LiveSession(session, tools, work, recipe, compose, chat.redactor, log=run_log)
            with self._lock:
                self._live[chat.id] = (chat, live)
            chat.session = live
            chat.emit("session_opened", identities=list(session.identities))
            return None
        except SessionError as exc:
            return str(exc)
        except Exception as exc:
            return f"{type(exc).__name__}: {exc}"
        finally:
            if chat.session is None:  # it did not open: remove whatever came up
                if run_log is not None:
                    run_log.close("failed")
                if session is not None:
                    with contextlib.suppress(Exception):
                        session.close()
                if work is not None:
                    work.cleanup()
                with self._lock:
                    self._holder = None

    # -- closing ---------------------------------------------------------------------------

    def close(self, chat: Chat, reason: str) -> None:
        """Replay what was reported, merge it into the run's findings.json, show reproduced and
        discarded, then remove the box, the target and the network (criterion 23)."""
        live: LiveSession | None = chat.session
        if live is None:
            return
        with self._lock:
            if live.closing:
                return
            live.closing = True
        chat.emit("session_closing", reason=reason)
        reproduced: list[Any] = []
        discarded: list[Any] = []
        stats: dict[str, Any] = {}
        previous_log = runlog.current()
        runlog.set_current(live.log)  # the replays are logged to the hunter source
        try:
            candidates = list(live.tools.candidates)
            started = time.monotonic()
            hunt_dir = chat.run_dir / "hunt"
            if candidates:
                replay = replay_all(
                    live.session,
                    candidates,
                    hunt_dir,
                    chat.run_dir.name,
                    chat.redactor,
                    remaining_s=_replay_clock(started, chat.settings.max_minutes),
                    runs=chat.settings.replay_runs,
                    twin=True,
                )
                reproduced, discarded = replay.reproduced, replay.discarded
                stats = replay.stats
            with contextlib.suppress(Exception):
                _save_target_logs(live.session, hunt_dir, chat.redactor)
        except Exception as exc:  # the teardown below must still run
            chat.emit("error", message=f"replay failed: {type(exc).__name__}: {exc}")
        finally:
            runlog.set_current(previous_log)
            self._teardown(chat, live)
        notes = sweep_secrets(self.deps.runner, chat.run_dir / "hunt", chat.redactor)
        try:
            self._merge(chat, live, reproduced, discarded, notes, stats)
        except Exception as exc:
            chat.emit("error", message=f"merge failed: {type(exc).__name__}: {exc}")
        chat.emit(
            "session_closed",
            reason=reason,
            commands=live.tools.commands,
            candidates=len(live.tools.candidates),
            reproduced=[
                {"id": c.id, "title": c.title, "severity": c.severity, "poc": path}
                for c, path in reproduced
            ],
            discarded=[{"id": c.id, "title": c.title, "reason": why} for c, why in discarded],
        )

    def _merge(
        self,
        chat: Chat,
        live: LiveSession,
        reproduced: list[Any],
        discarded: list[Any],
        notes: list[str],
        stats: dict[str, Any] | None = None,
    ) -> None:
        findings = chat.run_dir / "findings.json"
        prepared = Prepared(
            load_document(findings),
            chat.run_dir,
            live.recipe,
            live.compose,
            self.repo,
            chat.settings,
            findings,
        )
        outcome = Outcome(
            "ran",
            None,
            chat.cost_done if chat.cost_known else None,
            live.tools.commands,
            len(live.tools.candidates),
            len(reproduced),
            len(discarded),
            notes=[*live.session.box_notes, *notes],
        )
        entry = ledger_entry(
            chat.settings, outcome, f"{chat.run_dir.name}/hunt/commands.log", live.recipe.auth
        )
        write_result(
            prepared, entry, None, chat.redactor, self.deps.now(), reproduced, reliability=stats
        )

    def _teardown(self, chat: Chat, live: LiveSession) -> None:
        if live.log is not None:
            with contextlib.suppress(Exception):
                live.log.close("done")
                runlog.rewrite_masked(live.log.dir, chat.redactor)
        with contextlib.suppress(Exception):
            live.session.close()
        with contextlib.suppress(Exception):
            live.work.cleanup()
        chat.session = None
        with self._lock:
            self._live.pop(chat.id, None)
            if self._holder == chat.id:
                self._holder = None

    # -- idle and shutdown -----------------------------------------------------------------

    def check_idle(self) -> None:
        """Close every session whose conversation has been idle for `idle_seconds`."""
        now = self.deps.monotonic()
        for chat, _live in list(self._live.values()):
            if now - chat.last_activity >= self.deps.idle_seconds:
                self.close(chat, f"idle for {self.deps.idle_seconds / 60:g} minutes")

    def start_watcher(self) -> None:
        if self._watcher is not None:
            return

        def loop() -> None:
            while not self._stop.wait(1.0):
                with contextlib.suppress(Exception):
                    self.check_idle()

        self._watcher = threading.Thread(target=loop, name="assay-chat-idle", daemon=True)
        self._watcher.start()

    def shutdown(self) -> None:
        """Ctrl-C (criterion 8): remove the containers, network and volumes of an open session.
        There is no replay on this path: stopping must be quick, and the candidates are lost."""
        self._stop.set()
        for chat, live in list(self._live.values()):
            self._teardown(chat, live)
