"""The chat engine (web-mode S3). One `Chat` is a conversation about one run: each user message
starts one reply (a driver of the `hunt` block, the hunter's drivers and ceilings, with the chat
tools of `assay.chat.tools`); everything that happens is an event in an append-only log that the
dashboard streams (SSE) and the terminal prints, and that is written masked to
`.assay/chats/<id>.jsonl`. `ChatHub` owns the conversations of a repository and the one test
session (`assay.chat.sessions`). Nothing here knows HTTP."""

from __future__ import annotations

import contextlib
import os
import shutil
import threading
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from assay.chat.actions import check_action, check_patch, find_finding, mask_text
from assay.chat.context import context_brief, resolve_context
from assay.chat.replay import replay_event
from assay.chat.store import CHAT_ID_RE, ChatStore, title_of
from assay.chat.stream import DeltaMasker, partial_text
from assay.chat.tools import (
    READ_TOOLSET,
    TEST_TOOLSET,
    ChatTools,
    Window,
    event_text,
    where_of,
)
from assay.config import CONFIG_NAME, FileConfig, UsageError, load_config
from assay.dynamic.docker import DockerOps
from assay.dynamic.login import log_in
from assay.dynamic.stage import Clock
from assay.globalconfig import hunt_for, load_global
from assay.hunt.anthropic_driver import make_anthropic_driver
from assay.hunt.caps import Caps
from assay.hunt.driver import (
    ClaudeCodeDriver,
    Driver,
    DriverFailed,
    DriverRefused,
    Toolset,
)
from assay.hunt.endpoint import LoopbackEndpoint
from assay.hunt.openai_driver import make_openai_driver
from assay.hunt.run import SECRET_ENV
from assay.hunt.secrets import seed as seed_secrets
from assay.hunt.secrets import sweep as sweep_secrets
from assay.hunt.settings import (
    DEFAULT_MAX_MINUTES,
    DEFAULT_MAX_STEPS,
    DEFAULT_MAX_USD,
    DEFAULT_MODEL,
    HuntSettings,
    resolve_hunt,
)
from assay.redact import Redactor, mask_secrets_walk
from assay.runner import Runner, run_binary
from assay.runs import read_document, resolve_run
from assay.web.i18n import chat_text

HOW_TO_CONFIGURE = (
    "add a `hunt` block (driver, model, max_minutes, max_steps, max_usd) to {repo}/assay.yaml or "
    "to ~/.assay/config.yaml; the chat needs a driver whose tools assay controls: claude-code, "
    "openai or anthropic (see docs/getting-started.md, `hunt`)"
)
SUMMARY_FINDINGS = 40
HISTORY_CHARS = 12_000
RESULT_CHARS = 300


class Busy(Exception):
    """A reply (or a session opening) is in flight."""


class Blocked(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class NotPending(Exception):
    """There is no such request or proposal waiting for the user."""


class UnknownAction(Exception):
    """There is no suggested action with that number in this conversation."""


class ActionUsed(NotPending):
    """The action was already used, dismissed or has expired."""


class ActionBusy(Exception):
    """A scan or a task is running; `task_id` names it."""

    def __init__(self, task_id: str) -> None:
        super().__init__(task_id)
        self.task_id = task_id


class SessionBusy(Exception):
    def __init__(self, chat_id: str) -> None:
        super().__init__(chat_id)
        self.chat_id = chat_id


@dataclass
class ChatDeps:
    """What a conversation needs that tests replace: no real model, Docker or tool in a test."""

    runner: Runner = run_binary
    docker: Callable[[Runner], DockerOps] = DockerOps
    clock: Clock = field(default_factory=Clock)
    env: Mapping[str, str] = field(default_factory=lambda: dict(os.environ))
    which: Callable[[str], str | None] = shutil.which
    driver_factory: (
        Callable[[HuntSettings, Callable[[dict[str, Any]], None], Toolset], Driver] | None
    ) = None
    endpoint_factory: Callable[[Any, Toolset], Any] | None = None
    login: Callable[..., Any] = log_in
    now: Callable[[], datetime] = field(default=lambda: datetime.now(UTC))
    monotonic: Callable[[], float] = time.monotonic
    idle_seconds: float = 600.0  # criterion 23: ten minutes without activity close the session
    poll_s: float = 0.1
    memory: Any = None  # a ready `MemoryUse`; None: built from the configs

    def make_driver(
        self, settings: HuntSettings, sink: Callable[[dict[str, Any]], None], toolset: Toolset
    ) -> Driver:
        if self.driver_factory is not None:
            return self.driver_factory(settings, sink, toolset)
        if settings.driver == "claude-code":
            return ClaudeCodeDriver(
                settings, sink, env=self.env, toolset=toolset, partial_messages=True
            )
        if settings.driver == "openai":
            return make_openai_driver(settings, sink, self.env, toolset)
        return make_anthropic_driver(settings, sink, self.env, toolset)

    def make_endpoint(self, tools: Any, toolset: Toolset) -> Any:
        if self.endpoint_factory is not None:
            return self.endpoint_factory(tools, toolset)
        return LoopbackEndpoint(tools, toolset.build_server)


NO_CLAUDE = (
    "install Claude Code and log in, or add a hunt block (~/.assay/config.yaml, or "
    "{repo}/assay.yaml for lower ceilings); the chat needs a driver whose tools assay controls"
)


def resolve_chat_settings(repo: Path, deps: ChatDeps) -> HuntSettings:
    """The `hunt` settings of the chat task. With a driver in the merged `hunt` block (repo file,
    global file) it is that driver. With none, `claude-code` with the default ceilings for the whole
    conversation (AD-094); the repository file can only lower them and never choose a driver.
    UsageError (HTTP 422) when nothing usable resolves, with how to fix it (criteria 10 to 12)."""
    path = repo / CONFIG_NAME
    cfg: FileConfig = load_config(path) if path.is_file() else FileConfig()
    merged = hunt_for(cfg, path if path.is_file() else None, None)
    if merged is None or merged.driver is None:
        return _default_chat_settings(repo, cfg, deps)
    try:
        return resolve_hunt(merged, env=deps.env, which=deps.which, task="chat")
    except UsageError as exc:
        raise UsageError(f"{exc}; {HOW_TO_CONFIGURE.format(repo=repo)}") from exc


def _default_chat_settings(repo: Path, cfg: FileConfig, deps: ChatDeps) -> HuntSettings:
    if deps.which("claude") is None:
        raise UsageError(NO_CLAUDE.format(repo=repo))
    glob = load_global().hunt
    repo_hunt = cfg.hunt

    def cap(name: str, default: float) -> float:
        base = getattr(glob, name, None) if glob else None
        base = default if base is None else base
        mine = getattr(repo_hunt, name, None) if repo_hunt else None
        return min(base, mine) if mine is not None else base

    model = (glob.model if glob else None) or (repo_hunt.model if repo_hunt else None)
    return HuntSettings(
        "claude-code",
        model or DEFAULT_MODEL,
        cap("max_minutes", DEFAULT_MAX_MINUTES),
        int(cap("max_steps", DEFAULT_MAX_STEPS)),
        cap("max_usd", DEFAULT_MAX_USD),
        is_default=True,
    )


# one line of the brief: the assistant answers in the language of the dashboard (web-redesign)
REPLY_LANGUAGE = {
    "en": "Reply in English.",
    "pt-BR": "Reply in Brazilian Portuguese (pt-BR).",
}


def run_summary(document: dict[str, Any]) -> str:
    findings = document["findings"]
    lines = [f"Run summary: {len(findings)} findings."]
    for f in findings[:SUMMARY_FINDINGS]:
        lines.append(f"  - {f['id']} {f['severity']} {f['kind']} {f['title']} @ {where_of(f)}")
    if len(findings) > SUMMARY_FINDINGS:
        lines.append(f"  ... and {len(findings) - SUMMARY_FINDINGS} more (list_findings)")
    gaps = [c for c in document["coverage"] if c["tool"] != "hunter" and c["status"] != "ran"]
    lines += [f"  coverage gap: {c['tool']} {c['status']}: {c.get('reason')}" for c in gaps]
    return "\n".join(lines)


def transcript(events: list[dict[str, Any]], limit: int = HISTORY_CHARS) -> str:
    """The conversation so far as text, newest kept when it is cut."""
    lines: list[str] = []
    for e in events:
        data = e.get("data") or {}
        kind = e["event"]
        if kind == "user":
            lines.append(f"User: {data.get('text', '')}")
        elif kind == "text":
            lines.append(f"Assistant: {data.get('text', '')}")
        elif kind == "tool_call":
            lines.append(f"[assistant called {data.get('name')} {data.get('arguments')}]")
        elif kind == "tool_result":
            lines.append(f"[result: {str(data.get('result'))[:RESULT_CHARS]}]")
        elif kind == "system":
            lines.append(f"[assay] {data.get('text', '')}")
    text = "\n".join(lines)
    return text if len(text) <= limit else "[earlier messages cut]\n" + text[-limit:]


class Chat:
    def __init__(
        self,
        hub: ChatHub,
        chat_id: str,
        run_id: str,
        settings: HuntSettings,
        events: list[dict[str, Any]] | None = None,
        trusted: bool = True,
    ) -> None:
        self.hub, self.id, self.run_id, self.settings = hub, chat_id, run_id, settings
        self.trusted = trusted  # False: the file has no valid MAC (AD-095); shown read-only
        self.deps = hub.deps
        self.run_dir = hub.repo / ".assay" / "runs" / run_id
        self.redactor = Redactor(self.deps.env.get(k) for k in SECRET_ENV)
        if settings.api_key_env:
            self.redactor.add(self.deps.env.get(settings.api_key_env))
        self.events: list[dict[str, Any]] = []
        self.done = False  # an SSE stream of a chat ends only when the server stops
        self.state = "idle"  # idle | busy | opening | blocked
        self.blocked_reason: str | None = None
        self.cost_done = 0.0
        self.cost_known = False
        self.pending_session: dict[str, Any] | None = None
        self.preferences: list[dict[str, Any]] = []
        self.actions: list[dict[str, Any]] = []  # suggested actions: n, kind, finding_id, state...
        self.patches = 0  # proposed patches so far (at most 5 per conversation)
        self.session: Any = None  # set by `assay.chat.sessions` while a test session is open
        self.last_activity = self.deps.monotonic()
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._driver: Driver | None = None
        self._active = 0.0
        self._reply_started: float | None = None
        self._cost_baseline = 0.0
        self._seeded = False
        self._stream: DeltaMasker | None = None  # the text of the block being streamed
        self._stream_id = ""
        self._streamed: list[tuple[str, str]] = []  # (message_id, masked text) awaiting `text`
        self._message_seq = 0
        self.window = self._new_window()
        for e in events or []:
            self._replay(e)

    # -- events ----------------------------------------------------------------------------

    def _scrub(self, value: Any) -> Any:
        """Registered values and credential patterns masked in every string, whatever the channel
        (delta, text, tool arguments and results, labels, diffs, titles, notes)."""
        return mask_secrets_walk(self.redactor.walk(value))

    def emit(self, event: str, **data: Any) -> None:
        item = self._scrub({"event": event, "data": data})
        with self._lock:
            self.events.append(item)
        self.last_activity = self.deps.monotonic()
        if self.trusted:
            with contextlib.suppress(OSError):
                self.hub.store.append(self.id, item, self.redactor)

    def emit_transient(self, event: str, **data: Any) -> None:
        """An event that is shown but never stored (`text_delta`, door 4): the final `text`
        replaces it, and a reopened conversation has only the final text."""
        item = self._scrub({"event": event, "data": data})
        with self._lock:
            self.events.append(item)
        self.last_activity = self.deps.monotonic()

    def snapshot(self, start: int) -> list[dict[str, Any]]:
        with self._lock:
            return self.events[start:]

    def _replay(self, e: dict[str, Any]) -> None:
        replay_event(self, e)

    def meta(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "run": self.run_id,
            "state": self.state,
            "blocked": self.blocked_reason,
            "cost_usd": self.cost_done if self.cost_known else None,
            "title": self.title(),
            "usage": self.usage(),
            "driver": self.settings.driver,
            "model": self.settings.model,
            "pending_session": self.pending_session,
            "session": self.hub.sessions.active(self),
            "preferences": [dict(p) for p in self.preferences],
            "actions": self._actions_view(),
            "trusted": self.trusted,
        }

    def _actions_view(self) -> list[dict[str, Any]]:
        """The buttons as the page draws them: the title is the run's own, found by the finding id
        now, never the stored one; an action whose finding is not in the run is `invalid`."""
        try:
            document = self._document()
        except (OSError, ValueError, KeyError):
            document = {"findings": []}
        view = []
        for a in self.actions:
            item = dict(a)
            if a["state"] in ("pending", "running"):
                finding = find_finding(document, a["finding_id"])
                if finding is None:
                    item["state"] = "invalid"
                else:
                    item["title"] = mask_text(str(finding.get("title", "")), self.redactor)
            view.append(item)
        return view

    def title(self) -> str:
        """The first message of the conversation, one line, at most 60 characters (masked)."""
        return mask_text(title_of(self.events), self.redactor)

    def usage(self) -> dict[str, Any]:
        """What the header shows live: cost, steps and minutes against the ceilings."""
        s = self.settings
        return {
            "cost_usd": self.cost_done if self.cost_known else None,
            "max_usd": s.max_usd,
            "steps": self.window.steps,
            "max_steps": s.max_steps,
            "minutes": round(self._active_seconds() / 60, 1),
            "max_minutes": s.max_minutes,
        }

    def note_for_agent(self, text: str) -> None:
        """Something the agent must know on its next turn (shown on the page too)."""
        self.emit("system", text=text)

    # -- ceilings --------------------------------------------------------------------------

    def _active_seconds(self) -> float:
        running = 0.0
        if self._reply_started is not None:
            running = self.deps.monotonic() - self._reply_started
        return self._active + running

    def _window_cost(self) -> float | None:
        if not self.cost_known and not self._driver_cost_known():
            return None
        return self._spent() - self._cost_baseline

    def _driver_cost_known(self) -> bool:
        return self._driver is not None and self._driver.progress().cost_usd is not None

    def _spent(self) -> float:
        current = self._driver.progress().cost_usd if self._driver is not None else None
        return self.cost_done + (current or 0.0)

    def _new_window(self) -> Window:
        s = self.settings
        caps = Caps(
            s.max_usd,
            s.max_minutes,
            s.max_steps,
            started=self._active_seconds(),
            cost=self._window_cost,
            clock=self._active_seconds,
        )
        return Window(caps)

    def caps_view(self) -> dict[str, Any]:
        s = self.settings
        return {
            "max_usd": s.max_usd,
            "max_minutes": s.max_minutes,
            "max_steps": s.max_steps,
            "driver": s.driver,
            "model": s.model,
        }

    # -- messages --------------------------------------------------------------------------

    def send(self, text: str, context: object = None) -> None:
        """Start a reply. `context` is the list of chips `{kind, id}` (criteria 7 and 8): they are
        validated against the run before anything changes and only their ids are logged."""
        if not self.trusted:
            raise UsageError(
                "this conversation was not created by this Assay (untrusted, read-only); "
                "start a new one"
            )
        text = text.strip()
        if not text:
            raise UsageError("the message is empty")
        chips = [chip for chip, _members in resolve_context(self._document(), context)]
        with self._lock:
            if self.state in ("busy", "opening"):
                raise Busy
            if self.state == "blocked":
                raise Blocked(self.blocked_reason or "a ceiling was reached")
            self.state = "busy"
        self.expire_actions()  # criterion 30: a new message makes the old buttons stale
        if chips:
            self.emit("user", text=text, context=chips)
        else:
            self.emit("user", text=text)
        self._start(lambda: self._reply())

    def continue_(self) -> None:
        """Criterion 18: the user confirms continuing; a new ceiling window starts."""
        with self._lock:
            if self.state != "blocked":
                raise NotPending
            self.state = "idle"
            self.blocked_reason = None
            self._cost_baseline = self._spent()
            self.window = self._new_window()
        self.emit("continued", **self.caps_view())

    def _start(self, fn: Callable[[], None]) -> None:
        self._thread = threading.Thread(target=fn, name=f"assay-chat-{self.id}", daemon=True)
        self._thread.start()

    def wait(self, timeout: float = 30.0) -> bool:
        """Block until no reply is running (the terminal chat and the tests use it)."""
        thread = self._thread
        if thread is not None:
            thread.join(timeout)
        return self.state != "busy" and self.state != "opening"

    def _document(self) -> dict[str, Any]:
        return read_document(self.run_dir / "findings.json")

    def _brief(self) -> str:
        document = self._document()
        parts = [
            REPLY_LANGUAGE.get(self.hub.lang, REPLY_LANGUAGE["en"]),
            run_summary(document),
            "Conversation so far (the last entry is the one to answer):\n"
            + transcript(self.events),
        ]
        last = next((e for e in reversed(self.events) if e["event"] == "user"), None)
        chips = ((last or {}).get("data") or {}).get("context")
        if chips:
            with contextlib.suppress(UsageError):  # the run changed under the chips
                parts.append(context_brief(resolve_context(document, chips)))
        return "\n\n".join(parts)

    def _reply(self) -> None:
        """One reply: a driver over the chat tools until it stops, a ceiling is hit or it fails."""
        self.emit("status", state="busy")
        self._reply_started = self.deps.monotonic()
        blocked: str | None = None
        driver: Driver | None = None
        endpoint: Any = None
        stopped = False
        try:
            if not self._seeded:
                self._seeded = True
                for note in seed_secrets(self.deps.runner, self.hub.repo, self.redactor):
                    self.emit("note", text=note)
            toolset = TEST_TOOLSET if self.hub.sessions.active(self) else READ_TOOLSET
            tools = ChatTools(
                self.hub.repo,
                self.run_dir,
                self.redactor,
                self.deps.runner,
                self.emit,
                self.window,
                lambda: self.hub.sessions.request(self),
                self._propose_preference,
                lambda: getattr(self.session, "tools", None),
                suggest=self._suggest_action,
                patch=self._propose_patch,
            )
            brief = self._brief()
            endpoint = self.deps.make_endpoint(tools, toolset)
            driver = self.deps.make_driver(self.settings, self._sink, toolset)
            self._driver = driver
            endpoint.start()
            driver.start(brief, endpoint)
            blocked = self._wait_for(driver)
            result = driver.stop()
            stopped = True
            if result.cost_usd is not None:
                self.cost_done += result.cost_usd
                self.cost_known = True
            self._driver = None
            self.emit(
                "cost", usd=self.cost_done if self.cost_known else None, steps=self.window.steps
            )
            if result.status == "error":
                blocked = result.reason or "driver error"
                if blocked.startswith("model output unusable"):
                    self.emit("system", text=blocked)  # grounding criterion 13
                self.emit("error", message=blocked)
            elif blocked is None:
                blocked = self.window.limit_hit or self.window.caps.reached()
        except (DriverFailed, DriverRefused) as exc:
            blocked = str(exc)
            self.emit("error", message=blocked)
        except Exception as exc:  # whatever the driver raised ends this reply, not the server
            blocked = f"{type(exc).__name__}: {exc}"
            self.emit("error", message=blocked)
        finally:
            self._driver = None
            if driver is not None and not stopped:
                with contextlib.suppress(Exception):
                    driver.stop()
            if endpoint is not None:
                with contextlib.suppress(Exception):
                    endpoint.stop()
            self._active = self._active_seconds()
            self._reply_started = None
            self._flush_streams()
            self._finish_reply(blocked)

    def _finish_reply(self, blocked: str | None) -> None:
        if blocked is not None and self.hub.sessions.active(self):
            # criterion 23: a ceiling closes the session, with replay and merge
            self.hub.sessions.close(self, f"ceiling: {blocked}")
        with contextlib.suppress(Exception):
            sweep_secrets(self.deps.runner, self.hub.store.dir, self.redactor)
        with self._lock:
            self.state = "blocked" if blocked is not None else "idle"
            self.blocked_reason = blocked
        if blocked is not None:
            self.emit("blocked", reason=blocked)
        self.emit("status", state=self.state)

    def _wait_for(self, driver: Driver) -> str | None:
        """Wait for the driver; the ledger reason of a ceiling that stopped it, else None."""
        last: float | None = None
        while not self._stop.is_set():
            progress = driver.progress()
            if progress.cost_usd != last:
                last = progress.cost_usd
                self.emit(
                    "cost",
                    usd=self._spent() if last is not None else None,
                    steps=self.window.steps,
                )
            if progress.finished:
                return None
            if self.window.limit_hit:
                return self.window.limit_hit
            reason = self.window.caps.reached()
            if reason is not None:
                return reason
            self._stop.wait(self.deps.poll_s)
        return "stopped"

    def _new_message_id(self) -> str:
        self._message_seq += 1
        return f"m{self._message_seq}-{uuid.uuid4().hex[:6]}"  # unique across reopenings

    def _close_stream(self) -> None:
        """The block being streamed ended: release what was held back and remember its id."""
        if self._stream is None:
            return
        tail = self._stream.finish()
        if tail:
            self.emit_transient("text_delta", message_id=self._stream_id, delta=tail)
        self._streamed.append((self._stream_id, self._stream.sent))
        self._stream = None

    def _flush_streams(self) -> None:
        """A turn ended: any streamed text whose final `text` never came is closed with what was
        shown, so the log keeps it."""
        self._close_stream()
        for message_id, text in self._streamed:
            if text.strip():
                self.emit("text", message_id=message_id, text=text)
        self._streamed = []

    def _sink(self, event: dict[str, Any]) -> None:
        part = partial_text(event)
        if part is not None:
            kind, value = part
            if kind == "delta" and value:
                if self._stream is None:
                    self._stream = DeltaMasker(self.redactor)
                    self._stream_id = self._new_message_id()
                out = self._stream.feed(value)
                if out:
                    self.emit_transient("text_delta", message_id=self._stream_id, delta=out)
            elif kind == "stop":
                self._close_stream()
            return
        text = event_text(event)
        if not text.strip():
            return
        self._close_stream()
        message_id = self._streamed.pop(0)[0] if self._streamed else self._new_message_id()
        self.emit("text", message_id=message_id, text=text)

    # -- suggested actions and patches (S3, S4): records until the user clicks --------------

    def _suggest_action(
        self, kind: str, finding_id: str, label: str, status: str = ""
    ) -> dict[str, Any]:
        """The agent's `suggest_action`: validated, recorded, never run."""
        with self._lock:
            pending = sum(1 for a in self.actions if a["state"] in ("pending", "running"))
            clean, why = check_action(
                self._document(), pending, kind, finding_id, label, status, self.redactor
            )
            if clean is None:
                return {"error": why}
            n = len(self.actions) + 1
            self.actions.append({"n": n, **clean, "state": "pending"})
        self.emit("action_suggested", n=n, **clean)
        return {"n": n, "state": "pending"}

    def _propose_patch(self, finding_id: str, path: str, unified_diff: str) -> dict[str, Any]:
        """The agent's `propose_patch`: validated and masked, shown and logged, never applied."""
        with self._lock:
            clean, why = check_patch(
                self._document(),
                self.hub.repo,
                self.patches,
                finding_id,
                path,
                unified_diff,
                self.redactor,
            )
            if clean is None:
                return {"error": why}
            self.patches += 1
            n = self.patches
        self.emit("patch_proposed", n=n, **clean)
        return {"n": n, "state": "shown to the user; Assay does not apply patches"}

    def _action(self, n: int) -> dict[str, Any]:
        for a in self.actions:
            if a["n"] == n:
                return a
        raise UnknownAction

    def expire_actions(self) -> None:
        """Criterion 30: every pending button becomes `expired` (a new message, another run)."""
        with self._lock:
            stale = [a for a in self.actions if a["state"] == "pending"]
            for a in stale:
                a["state"] = "expired"
        for a in stale:
            self.emit("action_expired", n=a["n"])

    def dismiss_action(self, n: int) -> dict[str, Any]:
        with self._lock:
            action = self._action(n)
            if action["state"] != "pending":
                raise ActionUsed
            action["state"] = "dismissed"
        self.emit("action_dismissed", n=n)
        return {"n": n, "state": "dismissed"}

    def run_action(self, n: int) -> dict[str, Any]:
        """The user's click on a button (criteria 25 to 28): the one place a suggestion runs. The
        same function serves the page and `/do n` of `assay chat`."""
        with self._lock:
            action = self._action(n)
            if action["state"] != "pending" or not self.trusted:
                raise ActionUsed
            action["state"] = "running"  # a second click meanwhile finds it used
        try:
            result = self._execute(action)
        except BaseException:
            with self._lock:
                action["state"] = "pending"
            raise
        with self._lock:
            action["state"] = "done"
            if result.get("task_id"):
                action["task_id"] = result["task_id"]
        self.emit("action_run", n=n, **result)
        return {"n": n, **result}

    def _execute(self, action: dict[str, Any]) -> dict[str, Any]:
        kind, finding_id = action["kind"], action["finding_id"]
        finding = find_finding(self._document(), finding_id)
        if finding is None:
            raise UsageError("the finding is no longer in this run")
        base = {"kind": kind, "finding_id": finding_id}
        if kind == "test_finding":
            if self.session is not None or self.pending_session is not None:
                raise SessionBusy(self.id)
            asked = self.hub.sessions.request(self)  # only asks: `confirm_session` brings it up
            if "error" in asked:
                if asked.get("conversation_id"):
                    raise SessionBusy(asked["conversation_id"])
                raise UsageError(asked["error"])
            return {**base, "state": "session_requested"}
        if kind == "mark_note":
            from assay.notes import set_note

            text = mask_text(
                chat_text(self.hub.lang, "note_by_assistant", label=action["label"]),
                self.redactor,
            )
            set_note(self.hub.repo, finding_id, action["status"], text)
            return {**base, "state": "done"}
        backend = self.hub.backend
        if backend is None:
            raise UsageError(f"this front end cannot run {kind}")
        task_id = backend.fix_guide(self) if kind == "fix_guide" else backend.rescan(self)
        return {**base, "state": "done", **({"task_id": task_id} if task_id else {})}

    # -- proposals the user confirms -------------------------------------------------------

    def _propose_preference(self, text: str) -> dict[str, Any]:
        with self._lock:
            n = len(self.preferences) + 1
            self.preferences.append({"n": n, "text": text, "status": "pending"})
        self.emit("preference_proposed", n=n, text=text)
        return {
            "proposed": n,
            "status": "waiting for the user's confirmation; nothing is saved yet",
        }

    def _preference(self, n: int) -> dict[str, Any]:
        with self._lock:
            for p in self.preferences:
                if p["n"] == n and p["status"] == "pending":
                    return p
        raise NotPending

    def confirm_preference(self, n: int) -> bool:
        """Criterion 33: the memory is written only here. False when memory is turned off."""
        from assay.memory.rules import MemoryError_
        from assay.memory.service import memory_use, record_preference

        entry = self._preference(n)
        use = self.deps.memory or memory_use(
            str(self.hub.repo), None, False, self.deps.runner, self.deps.env, self.hub.repo
        )
        reason = "memory is turned off"
        try:
            saved = record_preference(use, entry["text"], True)
        except MemoryError_ as exc:
            saved, reason = None, str(exc)  # e.g. the Gitleaks pass could not run
        entry["status"] = "saved" if saved is not None else "not_saved"
        if saved is None:
            self.emit("preference_not_saved", n=n, reason=reason)
        else:
            self.emit("preference_saved", n=n)
        return saved is not None

    def deny_preference(self, n: int) -> None:
        entry = self._preference(n)
        entry["status"] = "denied"
        self.emit("preference_denied", n=n)

    def confirm_session(self) -> None:
        """Criterion 27: the session comes up only here, after the user's click or answer."""
        with self._lock:
            if self.pending_session is None:
                raise NotPending
            if self.state != "idle":
                raise Busy
            holder = self.hub.sessions.holder()
            if holder is not None:
                raise SessionBusy(holder)
            self.pending_session = None
            self.state = "opening"
        self.emit("session_confirmed")
        self._start(self._open_session)

    def _open_session(self) -> None:
        self.emit("status", state="opening")
        why = None
        try:
            why = self.hub.sessions.open(self)
        except Exception as exc:
            why = f"{type(exc).__name__}: {exc}"
        if why is not None:
            self.emit("session_failed", reason=why)
            self.note_for_agent(f"The test session could not open: {why}")
            with self._lock:
                self.state = "idle"
            self.emit("status", state="idle")
            return
        self.note_for_agent(
            "The user confirmed and the test session is open: box_exec, report_finding and "
            "target_restart are now available. Test what the user asked."
        )
        with self._lock:
            self.state = "busy"
        self._reply()

    def deny_session(self) -> None:
        with self._lock:
            if self.pending_session is None:
                raise NotPending
            self.pending_session = None
        self.emit("session_denied")
        self.note_for_agent("The test session request was denied by the user.")

    def close_session(self) -> None:
        """The user closes the session: replay and merge (criterion 23)."""
        if not self.hub.sessions.active(self):
            raise NotPending
        self.hub.sessions.close(self, "closed by the user")

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(10)


class ChatHub:
    """The conversations of one repository and the one test session they share."""

    def __init__(self, repo: Path, deps: ChatDeps | None = None, sessions: Any = None) -> None:
        self.repo = repo.resolve()
        self.deps = deps or ChatDeps()
        self.store = ChatStore(self.repo)
        if sessions is None:
            from assay.chat.sessions import SessionManager

            sessions = SessionManager(self.repo, self.deps)
        self.sessions = sessions
        self.chats: dict[str, Chat] = {}
        self.lang = "en"  # the language of what the server writes into a note
        self.backend: Any = None  # runs `fix_guide` and `rescan`: the web's tasks, or the CLI's
        self.closing = False
        self._lock = threading.Lock()

    def create(self, run_id: str) -> Chat:
        """UsageError (HTTP 422) for an unknown run or a merged config with no usable driver."""
        if resolve_run(self.repo, run_id) is None:
            raise UsageError(f"unknown run {run_id!r}")
        settings = resolve_chat_settings(self.repo, self.deps)
        chat = Chat(self, uuid.uuid4().hex[:12], run_id, settings)
        with self._lock:
            self.chats[chat.id] = chat
        chat.emit("opened", run=run_id, **chat.caps_view())
        return chat

    def get(self, chat_id: str) -> Chat | None:
        """A live conversation, or one reopened from `.assay/chats/`; None when there is none."""
        with self._lock:
            chat = self.chats.get(chat_id)
        if chat is not None or not CHAT_ID_RE.fullmatch(chat_id):
            return chat
        found = self.store.load_checked(chat_id)
        if found is None or found[0][0]["event"] != "opened":
            return None
        events, trusted = found
        run_id = (events[0].get("data") or {}).get("run", "")
        if resolve_run(self.repo, run_id) is None:
            return None
        try:
            settings = resolve_chat_settings(self.repo, self.deps)
        except UsageError:
            return None
        chat = Chat(self, chat_id, run_id, settings, events, trusted)
        with self._lock:
            return self.chats.setdefault(chat_id, chat)

    def list_for_run(self, run_id: str) -> list[dict[str, Any]]:
        return self.store.list_for_run(run_id)

    def shutdown(self) -> None:
        """Ctrl-C (criterion 8): stop the replies, then tear the test session down."""
        self.closing = True
        for chat in list(self.chats.values()):
            chat.stop()
        self.sessions.shutdown()
