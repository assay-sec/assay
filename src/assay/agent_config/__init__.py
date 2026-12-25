"""Agent-config: a static read of the AI-agent files of a repository (MCP server configs, skills,
agent definitions, instruction files, agent permission and hook settings).

Nothing here executes, fetches, resolves or follows anything (AD-200). The files are untrusted
data: every reader is bounded (AD-205) and no secret value is ever kept (AD-203)."""

from __future__ import annotations

NAME = "agent-config"
KIND = "agent-config"
SKIP_REASON = "no agent files"
INVENTORY_PATH = "agent-config/inventory.json"
