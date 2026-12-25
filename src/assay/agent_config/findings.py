"""The one place an agent-config `Finding` is built (doors 1, 2 and 3 of the plan)."""

from __future__ import annotations

import unicodedata

from assay.agent_config import NAME
from assay.model import Finding, Source, finding_id
from assay.redact import mask_secrets

DOCS = {
    "mcp-json": "https://code.claude.com/docs/en/mcp",
    "mcp-cursor": "https://cursor.com/docs/context/mcp",
    "mcp-vscode": "https://code.visualstudio.com/docs/agents/reference/mcp-configuration",
    "mcp-codex": "https://learn.chatgpt.com/docs/extend/mcp",
    "mcp-gemini": "https://geminicli.com/docs/tools/mcp-server/",
    "settings": "https://code.claude.com/docs/en/settings",
    "hooks": "https://code.claude.com/docs/en/hooks",
    "skill": "https://agentskills.io/specification",
    "skill-script": "https://agentskills.io/specification",
    "agent": "https://code.claude.com/docs/en/sub-agents",
    "command": "https://code.claude.com/docs/en/skills",
    "rules": "https://cursor.com/docs/context/rules",
    "instructions": "https://agents.md",
    "policy": "https://code.claude.com/docs/en/mcp",
}
EVIDENCE_CAP = 300


def clean(text: object, limit: int = 80) -> str:
    """Untrusted text for a title or a name: control, format (bidi, zero-width) and line characters
    become spaces, whitespace collapses, cut to `limit`."""
    out = "".join(
        " " if unicodedata.category(c) in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp") else c
        for c in str(text)[: limit * 4]
    )
    return " ".join(out.split())[:limit]


def make(
    rule: str,
    severity: str,
    title: str,
    *,
    path: str,
    line: int | None,
    component: str,
    name: str,
    subject: str | None = None,
    evidence: str | None = None,
    doc: str = "mcp-json",
    extra: dict[str, object] | None = None,
) -> Finding:
    """`subject` is the third part of the id (door 2); never a secret value."""
    location: dict[str, object] = {
        "path": path,
        "line": line,
        "component": component,
        "name": name,
    }
    if extra:
        location.update(extra)
    shown = mask_secrets(evidence)[:EVIDENCE_CAP] if evidence else None
    return Finding(
        id=finding_id("agent-config", [rule, path, subject if subject is not None else name]),
        kind="agent-config",
        severity=severity,
        state="needs_validation",
        title=title,
        rule_id=rule,
        sources=[Source(NAME, rule)],
        location=location,
        evidence=shown,
        references={"doc": DOCS.get(doc, DOCS["mcp-json"])},
    )
