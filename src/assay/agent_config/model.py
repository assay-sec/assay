"""The shapes the readers and rules share (door 5 of the plan)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from assay.model import Finding

# component types of the inventory
MCP_SERVER = "mcp-server"
SKILL = "skill"
AGENT = "agent"
COMMAND = "command"
HOOK = "hook"
SETTINGS = "settings"
INSTRUCTIONS = "instructions"
RULES = "rules"
COMPONENT_TYPES = (MCP_SERVER, SKILL, AGENT, COMMAND, HOOK, SETTINGS, INSTRUCTIONS, RULES)


@dataclass
class AgentFile:
    """One candidate file and what became of it: `read` or `unreadable`."""

    path: str
    kind: str  # mcp-json | mcp-cursor | mcp-vscode | mcp-codex | mcp-gemini | settings | skill ...
    status: str = "read"  # read | linked (a link to an agent file read as itself) | unreadable
    count: int = 0
    unit: str = "lines"  # what `count` counts: servers, lines, hooks...
    reason: str | None = None
    sha256: str | None = None
    notes: list[str] = field(default_factory=list)

    def note(self) -> str:
        if self.status == "read":
            extra = f"; {'; '.join(self.notes)}" if self.notes else ""
            return f"agent file read: {self.path} ({self.count} {self.unit}){extra}"
        if self.status == "linked":
            return f"agent file linked: {self.path} ({self.reason}, read there)"
        return f"agent file not readable: {self.path} ({self.reason})"

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "path": self.path,
            "kind": self.kind,
            "status": self.status,
            "count": self.count,
            "unit": self.unit,
        }
        if self.reason:
            out["reason"] = self.reason
        if self.sha256:
            out["sha256"] = self.sha256
        if self.notes:
            out["notes"] = list(self.notes)
        return out


@dataclass
class Component:
    """One thing the repository declares (a server, a skill, a hook); never a secret value."""

    type: str
    name: str
    file: str
    line: int | None
    details: dict[str, Any] = field(default_factory=dict)

    def to_json(self) -> dict[str, Any]:
        return {
            "type": self.type,
            "name": self.name,
            "file": self.file,
            "line": self.line,
            **self.details,
        }


@dataclass
class Analysis:
    files: list[AgentFile] = field(default_factory=list)
    components: list[Component] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def empty(self) -> bool:
        return not self.files

    def to_json(self) -> dict[str, Any]:
        return {
            "schema": 1,
            "files": [f.to_json() for f in self.files],
            "components": [c.to_json() for c in self.components],
            "notes": list(self.notes),
        }
