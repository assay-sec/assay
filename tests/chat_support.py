"""Helpers for the chat tests: a driver that plays a script against the chat tools in place of a
model, a fake endpoint, and the deps that wire them. No model, Docker or network."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from assay.chat.engine import Chat, ChatDeps
from assay.hunt.driver import DriverResult, Progress, Toolset
from assay.hunt.settings import HuntSettings
from tests.conftest import FakeRunner, gitleaks_handler

Script = Callable[[Any, Callable[[dict[str, Any]], None]], None]


class FakeEndpoint:
    def __init__(self, tools: Any) -> None:
        self.tools = tools
        self.url = "http://127.0.0.1:1/mcp"
        self.token = "tok"
        self.stopped = False

    def start(self) -> None:
        pass

    def stop(self) -> None:
        self.stopped = True


@dataclass
class ScriptedDriver:
    """Plays `script(tools, sink)` during `start`, then reports finished with `cost`."""

    script: Script
    sink: Callable[[dict[str, Any]], None]
    toolset: Toolset
    cost: float | None = 0.01
    status: str = "completed"
    reason: str | None = None
    brief: str = ""
    stopped: int = 0

    def start(self, brief: str, endpoint: Any) -> None:
        self.brief = brief
        self.script(endpoint.tools, self.sink)

    def progress(self) -> Progress:
        return Progress(True, self.cost)

    def stop(self) -> DriverResult:
        self.stopped += 1
        return DriverResult(self.status, self.reason, self.cost, list(self.toolset.names))


def say(text: str) -> Script:
    return lambda tools, sink: sink({"type": "assistant", "text": text})


@dataclass
class Scripts:
    """One script per reply, in order; the last one repeats. `made` records every driver."""

    scripts: list[Script] = field(default_factory=list)
    made: list[ScriptedDriver] = field(default_factory=list)
    cost: float | None = 0.01
    status: str = "completed"
    reason: str | None = None

    def __call__(
        self, settings: HuntSettings, sink: Callable[[dict[str, Any]], None], toolset: Toolset
    ) -> ScriptedDriver:
        index = min(len(self.made), len(self.scripts) - 1) if self.scripts else -1
        script = self.scripts[index] if index >= 0 else say("ok")
        driver = ScriptedDriver(script, sink, toolset, self.cost, self.status, self.reason)
        driver.settings = settings  # type: ignore[attr-defined]
        self.made.append(driver)
        return driver


def chat_deps(scripts: Scripts, env: dict[str, str] | None = None, **kw: Any) -> ChatDeps:
    kw.setdefault("runner", FakeRunner(handlers={"gitleaks": gitleaks_handler("[]", rc=0)}))
    return ChatDeps(
        env=env or {},
        which=lambda b: f"/usr/local/bin/{b}",
        driver_factory=scripts,
        endpoint_factory=lambda tools, toolset: FakeEndpoint(tools),
        poll_s=0.01,
        **kw,
    )


def wait_for(predicate: Callable[[], bool], timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.01)
    raise AssertionError("timed out waiting for the condition")


def wait_idle(chat: Chat, state: str = "idle") -> None:
    wait_for(lambda: chat.state == state)


def kinds(chat: Chat) -> list[str]:
    return [e["event"] for e in chat.snapshot(0)]


def events_of(chat: Chat, kind: str) -> list[dict[str, Any]]:
    return [e["data"] for e in chat.snapshot(0) if e["event"] == kind]


def tree(path: Path) -> str:
    return "\n".join(sorted(str(p.relative_to(path)) for p in path.rglob("*")))
