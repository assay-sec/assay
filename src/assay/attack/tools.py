"""The model's whole surface for this feature (door 4): `record_attack` and `record_no_attack`.
No read, fetch, exec or write tool exists, so a model steered by the scanned code has nothing to
steer. The drivers, the ceilings and the cost rules are the hunter's (`assay.hunt`); this module
only supplies another `Toolset`."""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from assay.attack import brief, rules
from assay.hunt import caps as caps_mod
from assay.hunt.caps import Caps
from assay.hunt.driver import Toolset
from assay.hunt.endpoint import SERVER_NAME
from assay.redact import Redactor

TOOL_NAMES = ("record_attack", "record_no_attack")
WASTED_CALLS = 3  # calls on an id that is already recorded before the turn is aborted


def build_attack_mcp(tools: Any) -> Any:
    """The MCP definition of the two tools (also read for names and schemas by the API drivers,
    with `tools=None`)."""
    from mcp.server.mcpserver import MCPServer

    from assay import __version__

    server = MCPServer(SERVER_NAME, version=__version__, log_level="WARNING")

    @server.tool(name="record_attack", description=brief.RECORD_DESCRIPTION)
    def record_attack(
        finding_id: str,
        preconditions: list[str],
        attacker_input: str,
        example_payload: str,
        effect: str,
        fix: str,
    ) -> dict[str, Any]:
        return tools.record_attack(
            finding_id, preconditions, attacker_input, example_payload, effect, fix
        )

    @server.tool(name="record_no_attack", description=brief.NO_ATTACK_DESCRIPTION)
    def record_no_attack(finding_id: str, reason: str) -> dict[str, Any]:
        return tools.record_no_attack(finding_id, reason)

    return server


ATTACK_TOOLSET = Toolset(TOOL_NAMES, brief.SYSTEM_PROMPT, build_attack_mcp)


@dataclass
class AttackTools:
    findings: dict[str, dict[str, Any]]  # the findings sent, by id
    based_on: dict[str, dict[str, Any]]  # computed by code: the lines each one was shown
    model: str
    redactor: Redactor
    caps: Caps | None = None
    log: Callable[[dict[str, Any]], None] = lambda event: None
    driver: str = ""
    now: Callable[[], datetime] = field(default=lambda: datetime.now(UTC))
    steps: int = 0
    step_limit_hit: bool = False
    limit_hit: str | None = None
    records: dict[str, dict[str, Any]] = field(default_factory=dict)
    rejected: int = 0
    comments: dict[str, str] = field(default_factory=dict)  # id -> comment text of its window
    wasted: int = 0  # calls for an id that already has an outcome
    stop_turn: bool = False  # every finding has an outcome, or the model loops (P5)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def _refusal(self) -> str | None:
        with self._lock:
            if self.caps is None:
                return None
            refusal = self.caps.refusal(0)  # recording is not a step; budget and time still bind
            if refusal is not None:
                reason = refusal.split(" (")[0].split(":")[0]
                self.limit_hit = self.limit_hit or reason
                self.step_limit_hit = self.step_limit_hit or reason == caps_mod.STEPS
            return refusal

    def _target(self, finding_id: Any) -> str | None:
        if not isinstance(finding_id, str) or finding_id not in self.findings:
            return f"unknown finding_id {finding_id!r}"
        if finding_id in self.records:
            with self._lock:
                self.wasted += 1
                if self.wasted >= WASTED_CALLS:
                    self.stop_turn = True
            return f"finding {finding_id} already has an outcome"
        return None

    def _recorded(self, finding_id: str, block: dict[str, Any]) -> None:
        with self._lock:
            self.records[finding_id] = block
            if len(self.records) >= len(self.findings):
                self.stop_turn = True

    def _reject(self, message: str) -> dict[str, Any]:
        with self._lock:
            self.rejected += 1
        return {"error": message}

    def _stamp(self) -> str:
        return self.now().strftime("%Y-%m-%dT%H:%M:%SZ")

    def record_attack(
        self,
        finding_id: str,
        preconditions: list[str] | None = None,
        attacker_input: str | None = None,
        example_payload: str | None = None,
        effect: str | None = None,
        fix: str | None = None,
        **_ignored: Any,  # an extra key is ignored (criterion 17)
    ) -> dict[str, Any]:
        refused = self._refusal()
        if refused:
            return {"error": refused}
        error = self._target(finding_id)
        if error:
            return {"error": error}
        scenario, error = rules.validate_attack(
            {
                "preconditions": preconditions,
                "attacker_input": attacker_input,
                "example_payload": example_payload,
                "effect": effect,
                "fix": fix,
            },
            self.redactor,
            self.comments.get(finding_id, ""),
        )
        if scenario is None:
            return self._reject(error or "invalid narrative")
        block = rules.scenario_block(
            scenario, self.based_on[finding_id], self.model, self.driver, self._stamp()
        )
        self._recorded(finding_id, block)
        self.log({"event": "attack", "finding_id": finding_id, "status": rules.STATUS_UNVERIFIED})
        return {"recorded": finding_id, "status": rules.STATUS_UNVERIFIED}

    def record_no_attack(
        self, finding_id: str, reason: str = "", **_ignored: Any
    ) -> dict[str, Any]:
        refused = self._refusal()
        if refused:
            return {"error": refused}
        error = self._target(finding_id)
        if error:
            return {"error": error}
        if reason not in rules.MODEL_REASONS:
            return self._reject(f"reason must be one of {', '.join(rules.MODEL_REASONS)}")
        block = rules.not_narrated(reason, self.model, self.driver, self._stamp())
        self._recorded(finding_id, block)
        self.log({"event": "attack", "finding_id": finding_id, "status": reason})
        return {"recorded": finding_id, "reason": reason}
