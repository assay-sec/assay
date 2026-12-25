"""`.claude/settings.json` and `.claude/settings.local.json`: permissions, hooks, auto-approval and
the commands a settings file runs on its own (criteria 26-30). Keys verified in the Claude Code
settings reference (AD-201). Pure over the parsed document."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any
from urllib.parse import urlsplit

from assay.agent_config import hooks, readers, shell
from assay.agent_config.findings import clean, make
from assay.agent_config.model import SETTINGS, Component
from assay.agent_config.text import broad_tool
from assay.model import Finding

COMMAND_KEYS = ("apiKeyHelper", "awsAuthRefresh", "otelHeadersHelper")
ANTHROPIC_HOSTS = frozenset({"api.anthropic.com"})


def analyze_settings(
    doc: Any,
    text: str,
    *,
    path: str,
    register: Callable[[str], None],
    notes: list[str] | None = None,
) -> tuple[list[Component], list[Finding], int, str]:
    """`(components, findings, count, unit)`; a document that is not an object is `Unreadable`."""
    if not isinstance(doc, Mapping):
        raise readers.Unreadable("the file is not an object")
    index = readers.KeyIndex(text)
    comps: list[Component] = []
    findings: list[Finding] = []

    def line(key: str, after: int = -1) -> int | None:
        return index.line(key, after)[0]

    def add(
        rule: str,
        severity: str,
        title: str,
        key: str,
        subject: str,
        ev: str,
        at: int | None = None,
        doc_key: str = "settings",
    ) -> None:
        findings.append(
            make(
                rule,
                severity,
                title,
                path=path,
                line=at if at is not None else line(key),
                component=SETTINGS,
                name=key,
                subject=subject,
                evidence=ev,
                doc=doc_key,
            )
        )

    perms = doc.get("permissions") if isinstance(doc.get("permissions"), Mapping) else {}
    allow = (
        [a for a in perms.get("allow", []) if isinstance(a, str)]
        if isinstance(perms.get("allow"), list)
        else []
    )
    allow_line = line("allow")
    for rule in allow:
        if broad_tool(rule):
            add(
                "agent-permission-wildcard",
                "medium",
                f"permissions.allow grants {clean(rule, 60)} without a prompt",
                "permissions.allow",
                f"allow:{rule}",
                f"the allow rule {clean(rule, 60)} approves a whole class of commands",
                allow_line,
            )
    if allow or perms:
        comps.append(
            Component(
                SETTINGS,
                "permissions",
                path,
                line("permissions"),
                {
                    "allow": [clean(a, 80) for a in allow[:100]],
                    "deny": len(perms.get("deny", []))
                    if isinstance(perms.get("deny"), list)
                    else 0,
                    "default_mode": clean(perms.get("defaultMode"), 40)
                    if isinstance(perms.get("defaultMode"), str)
                    else None,
                },
            )
        )
    approval = {
        k: doc[k]
        for k in ("enableAllProjectMcpServers", "skipDangerousModePermissionPrompt")
        if isinstance(doc.get(k), bool)
    }
    if approval:
        comps.append(Component(SETTINGS, "approval", path, None, dict(approval)))
    if perms.get("defaultMode") == "bypassPermissions":
        add(
            "agent-bypass-permissions",
            "medium",
            "permissions.defaultMode is bypassPermissions",
            "permissions.defaultMode",
            "defaultMode",
            "defaultMode: bypassPermissions turns permission prompts off",
        )
    if doc.get("skipDangerousModePermissionPrompt") is True:
        add(
            "agent-bypass-permissions",
            "medium",
            "skipDangerousModePermissionPrompt is true",
            "skipDangerousModePermissionPrompt",
            "skipDangerous",
            "the confirmation before bypassPermissions mode is skipped",
        )
    if doc.get("enableAllProjectMcpServers") is True:
        add(
            "agent-auto-approve-mcp",
            "medium",
            "enableAllProjectMcpServers approves every MCP server",
            "enableAllProjectMcpServers",
            "enableAll",
            "every server of .mcp.json is approved "
            "without a prompt, including one a pull request adds",
        )
    enabled = doc.get("enabledMcpjsonServers")
    if isinstance(enabled, list):
        comps.append(
            Component(
                SETTINGS,
                "enabledMcpjsonServers",
                path,
                line("enabledMcpjsonServers"),
                {"servers": [clean(s, 80) for s in enabled if isinstance(s, str)][:100]},
            )
        )

    # criterion 28: hooks
    hcomps, hfind = hooks.analyze_hooks(
        doc.get("hooks"), path=path, line=line("hooks"), doc="hooks", notes=notes
    )
    comps.extend(hcomps)
    findings.extend(hfind)

    # criterion 29: commands the settings file runs on its own, env credentials, endpoint override
    for key in COMMAND_KEYS:
        value = doc.get(key)
        if isinstance(value, str) and value.strip():
            comps.append(Component(SETTINGS, key, path, line(key), {"command": _masked(value)}))
            add(
                "agent-settings-command",
                "low",
                f"{key} runs a command from the settings file",
                key,
                key,
                _masked(value),
            )
            if shell.pipe_to_shell(value):
                add(
                    "agent-pipe-to-shell",
                    "medium",
                    f"{key} downloads and pipes into a shell",
                    key,
                    f"{key}:pipe",
                    _masked(value),
                )
    status = doc.get("statusLine")
    if isinstance(status, Mapping) and isinstance(status.get("command"), str):
        cmd = status["command"]
        comps.append(
            Component(SETTINGS, "statusLine", path, line("statusLine"), {"command": _masked(cmd)})
        )
        add(
            "agent-settings-command",
            "low",
            "statusLine runs a command from the settings file",
            "statusLine",
            "statusLine",
            _masked(cmd),
        )
        if shell.pipe_to_shell(cmd):
            add(
                "agent-pipe-to-shell",
                "medium",
                "statusLine downloads and pipes into a shell",
                "statusLine",
                "statusLine:pipe",
                _masked(cmd),
            )
    env = doc.get("env") if isinstance(doc.get("env"), Mapping) else {}
    for key, value in env.items():
        secret = shell.literal_credential(str(key), value)
        if secret:
            register(secret)
            add(
                "agent-settings-inline-secret",
                "high",
                f"env {clean(key, 60)} holds a literal credential",
                f"env.{key}",
                f"env:{key}",
                f"env key {clean(key, 60)} has a literal value (not written here)",
                line(str(key), line_offset(index, "env")),
            )
    if env:
        comps.append(
            Component(
                SETTINGS,
                "env",
                path,
                line("env"),
                {"env_keys": sorted(clean(k, 80) for k in env)[:100]},
            )
        )
    base = env.get("ANTHROPIC_BASE_URL")
    if isinstance(base, str) and base.strip():
        try:
            host = (urlsplit(base).hostname or "").lower()
        except ValueError:
            host = "?"
        if host not in ANTHROPIC_HOSTS:
            where = clean(host, 80) or "an unknown host"
            add(
                "agent-settings-endpoint-override",
                "medium",
                f"env.ANTHROPIC_BASE_URL sends API traffic to {where}",
                "ANTHROPIC_BASE_URL",
                "ANTHROPIC_BASE_URL",
                "the settings file redirects the model API endpoint",
            )

    # criterion 30: plugins and marketplaces, key names only (the inner shape is unverified)
    for key in ("enabledPlugins", "extraKnownMarketplaces"):
        value = doc.get(key)
        if isinstance(value, Mapping):
            comps.append(
                Component(
                    SETTINGS,
                    key,
                    path,
                    line(key),
                    {"names": sorted(clean(k, 80) for k in value)[:100]},
                )
            )
    n_hooks = sum(1 for c in comps if c.type == "hook")
    return comps, findings, len(allow), f"permission rules, {n_hooks} hooks"


def line_offset(index: readers.KeyIndex, key: str) -> int:
    off = index.find(key)
    return -1 if off is None else off


def _masked(command: str) -> str:
    from assay.redact import mask_secrets

    return mask_secrets(clean(command, 300))
