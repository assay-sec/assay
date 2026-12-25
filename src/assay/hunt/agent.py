"""Door 6: the `assay` agent loop shared by the `openai` and `anthropic` drivers (criteria 51, 52,
55). A worker thread alternates model turns and tool calls until the model stops asking for tools,
the driver is stopped or the step ceiling is hit. The tools are the very `HuntTools` object the
session holds (reached through `endpoint.tools`), and their definitions come from the MCP server
of `assay.hunt.endpoint`, so every driver sends the same names, descriptions and schemas."""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from assay.config import Price
from assay.hunt import compactor, structured
from assay.hunt.driver import (
    HUNT_TOOLSET,
    DriverFailed,
    DriverResult,
    Endpoint,
    Progress,
    Toolset,
)
from assay.hunt.settings import HuntSettings
from assay.hunt.tools import TOOL_NAMES

REQUEST_TIMEOUT_S = 120.0
RETRIES = 2  # three attempts in all (criterion 29)
COST_UNKNOWN = "cost unknown: set hunt.price"


def tool_specs(toolset: Toolset = HUNT_TOOLSET) -> list[dict[str, Any]]:
    """name, description and JSON schema of the three tools, from the MCP definitions."""
    listed = asyncio.run(toolset.build_server(None).list_tools())
    specs = {
        t.name: {"name": t.name, "description": t.description, "schema": dict(t.input_schema)}
        for t in listed
    }
    return [specs[name] for name in toolset.names]


def call_tool(
    tools: Any, name: str, arguments: Any, names: tuple[str, ...] = TOOL_NAMES
) -> tuple[dict[str, Any], bool]:
    """Run one model tool call. Returns the result and whether it is an error. A tool that is not
    one of the three has no effect (criterion 5)."""
    if name not in names:
        return {"error": f"unknown tool {name!r}; the only tools are {', '.join(names)}"}, True
    if not isinstance(arguments, dict):
        return {"error": "tool arguments must be a JSON object"}, True
    try:
        result = getattr(tools, name)(**arguments)
    except TypeError as exc:
        return {"error": f"bad arguments for {name}: {exc}"}, True
    return result, "error" in result


def cost_of(price: Price | None, input_tokens: int, output_tokens: int) -> float | None:
    if price is None:
        return None
    return (input_tokens * price.input_per_mtok + output_tokens * price.output_per_mtok) / 1e6


@dataclass
class ToolUse:
    id: str
    name: str
    arguments: Any
    failure: str | None = None  # invalid | truncated | not_object: the tool must not run
    stages: list[int] = field(default_factory=list)  # repair stages that made it an object


@dataclass
class Turn:
    text: str
    tool_uses: list[ToolUse]
    input_tokens: int = 0
    output_tokens: int = 0
    reported_cost: float | None = None
    degenerate: bool = False  # the reply looped: it was discarded and no tool may run
    excerpt: str = ""  # at most 200 characters of a degenerate reply, for the transcript


class Backend:
    """What differs between providers: take one turn, record the tool results, name failures."""

    def turn(self) -> Turn:
        raise NotImplementedError

    def add_results(self, uses: list[ToolUse], results: list[tuple[dict[str, Any], bool]]) -> None:
        raise NotImplementedError

    def classify(self, exc: Exception) -> str:
        raise NotImplementedError

    owns_history = False  # Assay holds `messages` and may prune them (claude-code does not)
    history: Any = None  # the adapter of `messages` (assay.hunt.histories)
    reports_structured = False  # the `openai` backend classifies replies (grounding S1)

    def nudge(self, failure_class: str) -> None:
        """Tell the model its last reply was discarded (criterion 7)."""

    def close(self) -> None:
        pass


@dataclass
class AgentLoopDriver:
    settings: HuntSettings
    sink: Callable[[dict[str, Any]], None]
    env: Mapping[str, str]
    backend_factory: Callable[[str], Backend]
    toolset: Toolset = HUNT_TOOLSET
    result: DriverResult | None = None
    input_tokens: int = 0
    output_tokens: int = 0
    reported_cost: float | None = None
    turns: int = 0
    tool_calls: int = 0
    refused: bool = False
    _stop: threading.Event = field(default_factory=threading.Event)
    _thread: threading.Thread | None = None
    _done: threading.Event = field(default_factory=threading.Event)
    _backend: Backend | None = None
    clock: Callable[[], float] = time.monotonic
    repaired: int = 0
    failed: int = 0
    degenerate: int = 0
    _streak: int = 0
    _classes: list[str] = field(default_factory=list)
    _started: float = 0.0
    _wrap_turns: int = 0
    _compactor: compactor.Compactor | None = None

    def api_key(self) -> str:
        name = self.settings.api_key_env
        return self.env.get(name, "") if name else ""

    def start(self, brief: str, endpoint: Endpoint) -> None:
        tools: Any = endpoint.tools
        self._started = self.clock()
        try:
            self._backend = self.backend_factory(brief)
        except Exception as exc:
            raise DriverFailed(self._mask(f"cannot start the API client: {exc}")) from exc
        self._thread = threading.Thread(
            target=self._run, args=(tools, brief), name="assay-hunt-agent", daemon=True
        )
        self._thread.start()

    def _mask(self, text: str) -> str:
        key = self.api_key()
        return text.replace(key, "[REDACTED]") if key else text

    def _run(self, tools: Any, brief: str) -> None:
        backend = self._backend
        assert backend is not None
        self.sink({"type": "user", "text": brief})
        try:
            try:
                self._compactor = compactor.make(tools, backend, self.settings)
            except Exception:
                self._compactor = None  # AD-443: no hook, no change
            # A model that ignores the step-limit error is cut off a few turns later.
            while not self._stop.is_set() and self.turns < self.settings.max_steps + 5:
                if self._compactor is not None:
                    self._compactor.before_turn()
                turn = backend.turn()
                self.turns += 1
                self.input_tokens += turn.input_tokens
                self.output_tokens += turn.output_tokens
                if turn.reported_cost is not None:
                    self.reported_cost = (self.reported_cost or 0.0) + turn.reported_cost
                self.sink(
                    {
                        "type": "assistant",
                        "text": turn.text,
                        "tool_calls": [
                            {"id": u.id, "name": u.name, "arguments": u.arguments}
                            for u in turn.tool_uses
                        ],
                    }
                )
                if self.settings.max_usd is not None and self.cost() is None:
                    # AD-070: a cap that cannot be measured must not look like one that holds
                    raise DriverFailed(COST_UNKNOWN)
                if turn.degenerate:
                    self._note(backend, turn, "degenerate", [], turn.excerpt)
                    if self._ceiling() is not None:
                        break
                    continue
                if not turn.tool_uses:
                    # criterion 29: the model ended before it ever asked for a tool
                    self.refused = self.tool_calls == 0
                    break
                self.tool_calls += len(turn.tool_uses)
                results = []
                for use in turn.tool_uses:
                    if self._stop.is_set():
                        results.append(({"error": "hunt stopped"}, True))
                        continue
                    if use.failure is not None:
                        outcome = ({"error": structured.error_text(use.failure)}, True)
                    else:
                        outcome = call_tool(tools, use.name, use.arguments, self.toolset.names)
                    self.sink({"type": "tool_result", "name": use.name, "result": outcome[0]})
                    results.append(outcome)
                backend.add_results(turn.tool_uses, results)
                if (
                    getattr(tools, "wrapup_refused", False)
                    or getattr(tools, "repeat_stopped", False) is True
                ):
                    # AD-380, AD-435: the turn that met the first refusal and one more are answered
                    if self._wrap_turns >= 1:
                        break
                    self._wrap_turns += 1
                failures = [u.failure for u in turn.tool_uses if u.failure]
                for use in turn.tool_uses:
                    if use.failure is None and use.stages:
                        self.repaired += 1
                        self._record("repaired", use.stages, "ran")
                if failures:
                    if self._note(backend, turn, failures[0], failures[1:]) and self._ceiling():
                        break
                else:
                    self._streak = 0
            self.result = DriverResult(
                "completed", None, None, list(self.toolset.names), refused=self.refused
            )
        except DriverFailed as exc:
            self.result = DriverResult(
                "error", self._mask(str(exc)), None, list(self.toolset.names)
            )
        except Exception as exc:
            if self._stop.is_set():
                # `stop()` closed the client under an in-flight call (a ceiling): not an error
                self.result = DriverResult("stopped", None, None, list(self.toolset.names))
            else:
                reason = self._mask(backend.classify(exc))
                self.result = DriverResult("error", reason, None, list(self.toolset.names))
        finally:
            self._done.set()

    def _record(
        self, failure_class: str, stages: list[int], action: str, excerpt: str = ""
    ) -> None:
        event: dict[str, Any] = {
            "type": "structured",
            "turn": self.turns,
            "class": failure_class,
            "stages": stages,
            "action": action,
        }
        if excerpt:
            event["excerpt"] = structured.excerpt(excerpt)
        self.sink(event)

    def _note(
        self,
        backend: Backend,
        turn: Turn,
        first: str,
        more: list[str],
        excerpt: str = "",
    ) -> bool:
        """Count a failed or degenerate turn (criteria 7, 8, 10). Raises `DriverFailed` at a bound,
        else nudges the model and returns True. Every class of the turn is recorded."""
        if first == "degenerate":
            self.degenerate += 1
        else:
            self.failed += 1
        self._streak += 1
        for cls in (first, *more):
            if cls not in self._classes:
                self._classes.append(cls)
        total = self.failed + self.degenerate
        bound = self._streak >= structured.MAX_CONSECUTIVE or total >= structured.MAX_PER_RUN
        stopping = bound or self._ceiling() is not None
        action = "stopped" if stopping else "nudged"
        for cls in (first, *more):
            self._record(cls, [], action, excerpt if cls == "degenerate" else "")
        if bound:
            raise DriverFailed(structured.unusable_reason(total, self._classes))
        if not stopping:
            backend.nudge(first)
        return True

    def _ceiling(self) -> str | None:
        """Criterion 11: a nudge is a turn like any other, so the budget and the time are checked
        before it is sent."""
        spent = self.cost()
        if (
            self.settings.max_usd is not None
            and spent is not None
            and spent >= self.settings.max_usd
        ):
            return "budget reached"
        if self.clock() >= self._started + self.settings.max_minutes * 60:
            return "time limit reached"
        return None

    def structured_counts(self) -> dict[str, int] | None:
        if self._backend is None or not self._backend.reports_structured:
            return None
        return {"repaired": self.repaired, "failed": self.failed, "degenerate": self.degenerate}

    def cost(self) -> float | None:
        if self.reported_cost is not None:
            return self.reported_cost
        return cost_of(self.settings.price, self.input_tokens, self.output_tokens)

    def progress(self) -> Progress:
        return Progress(self._done.is_set(), self.cost())

    def stop(self) -> DriverResult:
        self._stop.set()
        if self._backend is not None:
            self._backend.close()
        if self._thread is not None:
            self._thread.join(timeout=10)
        base = self.result or DriverResult("stopped")
        return DriverResult(
            base.status,
            base.reason,
            self.cost(),
            list(self.toolset.names),
            refused=base.refused,
            structured=self.structured_counts(),
        )
