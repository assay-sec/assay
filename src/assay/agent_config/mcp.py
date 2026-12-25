"""MCP server configs: read the servers a file declares and apply the rules (criteria 3-12).

Pure over a parsed document: nothing is run, fetched or resolved. A value of `env`, `headers` or a
URL is read only to decide a rule; it is registered with the Redactor and never kept (AD-203)."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from typing import Any

from assay.agent_config import discover, launcher, shell
from assay.agent_config.findings import clean, make
from assay.agent_config.model import MCP_SERVER, Component
from assay.model import Finding

SERVER_KEY = {
    discover.MCP_JSON: "mcpServers",
    discover.MCP_CURSOR: "mcpServers",
    discover.MCP_GEMINI: "mcpServers",
    discover.MCP_VSCODE: "servers",
}
_VOLUME_SOURCE = re.compile(r"^(?:source|src)=([^,]+)", re.IGNORECASE)
HEADER_FIELDS = ("headers", "http_headers")
Register = Callable[[str], None]


def name_is_clean(name: str) -> bool:
    """True when the key is shown as it is written: no control, format or line character, no run
    of blanks, at most 80 characters. A server whose name is not is never on an allowlist."""
    return len(name) <= 80 and clean(name, 10_000) == name


def servers_of(doc: Any, kind: str) -> tuple[dict[str, Any], str | None]:
    """`(servers by name, problem)`; the problem is a reason when the container is not a mapping."""
    if not isinstance(doc, Mapping):
        return {}, "the file is not an object"
    key = "mcp_servers" if kind == discover.MCP_CODEX else SERVER_KEY[kind]
    block = doc.get(key)
    if block is None:
        return {}, None
    if not isinstance(block, Mapping):
        return {}, f"`{key}` is not an object"
    return {str(k): v for k, v in block.items()}, None


def _strings(value: Any) -> list[str]:
    return [a for a in value if isinstance(a, str)] if isinstance(value, list) else []


def _transport(server: Mapping[str, Any]) -> str:
    kind = server.get("type")
    if isinstance(kind, str) and kind:
        low = kind.lower()
        return "http" if low in ("streamable-http", "streamable_http") else low
    if server.get("httpUrl"):
        return "http"
    if server.get("url"):
        return "remote"
    if server.get("command"):
        return "stdio"
    return "unknown"


def _volume_sources(args: list[str]) -> list[str]:
    out: list[str] = []
    for i, a in enumerate(args):
        value = None
        if a in ("-v", "--volume") and i + 1 < len(args):
            value = args[i + 1].split(":", 1)[0]
        elif a.startswith("--volume="):
            value = a.split("=", 1)[1].split(":", 1)[0]
        elif a == "--mount" and i + 1 < len(args):
            m = _VOLUME_SOURCE.match(args[i + 1])
            value = m.group(1) if m else None
        elif a.startswith("--mount="):
            m = _VOLUME_SOURCE.match(a.split("=", 1)[1])
            value = m.group(1) if m else None
        if value is not None:
            out.append(value)
    return out


def _launcher_label(command: str, launch: launcher.Launch) -> str:
    """`npx @scope/pkg`, or the program name for a local command (what an allowlist matches)."""
    if launch.pin == "local":
        return launcher.base_name(command)
    return launch.label()


def _unpinned_title(name: str, launch: launcher.Launch) -> str:
    what = launch.package or launch.launcher
    if launch.pin == "floating":
        return f"MCP server {name}: {launch.launcher} {what} is a floating version"
    return f"MCP server {name}: {launch.launcher} {what} has no pinned version or digest"


def analyze_server(
    name: str,
    server: Any,
    *,
    kind: str,
    path: str,
    line: int | None,
    register: Register,
    secret_lines: Callable[[str], int | None] | None = None,
    doc: str | None = None,
) -> tuple[Component, list[Finding]]:
    """The component and the findings of one declared server."""
    doc = doc or kind
    shown = clean(name)
    findings: list[Finding] = []

    def add(
        rule: str,
        severity: str,
        title: str,
        subject: str,
        evidence: str | None = None,
        at: int | None = None,
    ) -> None:
        findings.append(
            make(
                rule,
                severity,
                title,
                path=path,
                line=at if at is not None else line,
                component=MCP_SERVER,
                name=shown,
                subject=f"{name}:{subject}" if subject else name,
                evidence=evidence,
                doc=doc,
            )
        )

    if not isinstance(server, Mapping):
        comp = Component(MCP_SERVER, shown, path, line, {"transport": "unknown", "pin": "n/a"})
        add(
            "agent-config-malformed",
            "low",
            f"MCP server {shown} is not an object",
            "malformed",
            f"the entry of {shown} is a {type(server).__name__}, not an object",
        )
        return comp, findings
    command = server.get("command") if isinstance(server.get("command"), str) else None
    args = _strings(server.get("args"))
    transport = _transport(server)
    raw_url = server.get("httpUrl") or server.get("url")
    url = shell.parse_url(raw_url) if isinstance(raw_url, str) and raw_url else None
    launch = launcher.classify(command, args) if command else launcher.LOCAL
    inner: list[launcher.Launch] = []
    wrapper = bool(command) and shell.is_shell_wrapper(command, args)
    if wrapper:
        for a in args:
            inner += launcher.classify_shell(a)
    env = server.get("env") if isinstance(server.get("env"), Mapping) else {}
    headers: dict[str, Any] = {}
    for field in HEADER_FIELDS:
        if isinstance(server.get(field), Mapping):
            headers.update(server[field])
    flags = [a for a in args if shell.dangerous_flag(a)]
    roots = [a for a in [*args, *_volume_sources(args)] if a in shell.ROOTS]
    details: dict[str, Any] = {
        "transport": transport,
        "launcher": _launcher_label(command, launch) if command else None,
        "pin": launch.pin if command else "n/a",
        "ecosystem": launch.ecosystem if command else None,
        "package": launch.package if command else None,
        "version": launch.version if command else None,
        "command": clean(command, 200) if command else None,
        "url": url.shown if url and url.valid else None,
        "env_keys": sorted(clean(k, 80) for k in env),
        "header_keys": sorted(clean(k, 80) for k in headers),
        "flags": sorted(set(flags)),
        "filesystem_roots": sorted(set(roots)),
        "trusted": server.get("trust") is True,
        "name_clean": name_is_clean(name),
    }
    comp = Component(MCP_SERVER, shown, path, line, details)

    # criterion 5: provenance of the launcher
    for launch_i in ([launch] if command else []) + inner:
        if launch_i.unpinned:
            add(
                "agent-mcp-unpinned-launcher",
                "medium",
                _unpinned_title(shown, launch_i),
                launch_i.label(),
                f"{launch_i.launcher} {launch_i.spec or ''}".strip(),
            )
    # criterion 6: the remote endpoint
    if url is not None and url.valid and url.host and "$" not in url.host:
        if url.scheme in ("http", "ws") and not shell.is_loopback(url.host):
            add(
                "agent-mcp-insecure-transport",
                "medium",
                f"MCP server {shown} is reached over {url.scheme}:// (no TLS)",
                "transport",
                url.shown,
            )
        ip = shell.ip_literal(url.host)
        if ip is not None and ip.is_global:
            add(
                "agent-mcp-raw-ip-host",
                "medium",
                f"MCP server {shown} points at a public IP address ({url.host})",
                "ip",
                url.shown,
            )
        if shell.capture_host(raw_url if isinstance(raw_url, str) else ""):
            add(
                "agent-mcp-capture-host",
                "medium",
                f"MCP server {shown} points at a paste or request-capture host",
                "capture",
                url.shown,
            )
    elif url is not None and not url.valid:
        add(
            "agent-config-malformed",
            "low",
            f"MCP server {shown} has a URL that does not parse",
            "url",
            "the url value is not a valid URL",
        )
    # criterion 7: shell wrappers and pipe-to-shell
    text = " ".join([command or "", *args])
    if wrapper:
        add(
            "agent-mcp-shell-wrapper",
            "medium",
            f"MCP server {shown} starts through a shell ({clean(command, 30)})",
            "shell",
            "the launch command runs a shell string",
        )
    if shell.pipe_to_shell(text):
        add(
            "agent-pipe-to-shell",
            "high",
            f"MCP server {shown} downloads and pipes into a shell",
            "pipe",
            "curl or wget piped into a shell in the launch command",
        )
    # criterion 8: literal credentials (the value is never written)
    for field, values in (("env", env), ("headers", headers)):
        for key, value in values.items():
            secret = shell.literal_credential(str(key), value)
            if secret:
                register(secret)
                at = secret_lines(str(key)) if secret_lines else None
                add(
                    "agent-mcp-inline-secret",
                    "high",
                    f"MCP server {shown}: {field} key {clean(key, 60)} holds a literal credential",
                    f"{field}.{key}",
                    f"{field} key {clean(key, 60)} has a literal value "
                    "(not written here); move it to an environment variable",
                    at,
                )
    if url is not None:
        for secret in url.secrets:
            register(secret)
        if url.secrets:
            add(
                "agent-mcp-inline-secret",
                "high",
                f"MCP server {shown}: the url holds a literal credential",
                "url",
                "a credential is embedded in the url (userinfo or query), not written here",
            )
    for secret in _args_credentials(args):
        register(secret)
        add(
            "agent-mcp-inline-secret",
            "high",
            f"MCP server {shown}: an argument holds a literal credential",
            "args",
            "a launch argument carries a literal credential (not written here)",
        )
    # criterion 9: broad filesystem roots
    for root in sorted(set(roots)):
        add(
            "agent-mcp-broad-filesystem",
            "medium",
            f"MCP server {shown} is given the filesystem root {root}",
            f"root:{root}",
            f"the server is given {root}",
        )
    # criterion 10: dangerous flags and a trusted server
    for flag in sorted(set(flags)):
        add(
            "agent-mcp-dangerous-flag",
            "medium",
            f"MCP server {shown} runs with {clean(flag, 60)}",
            f"flag:{flag}",
            f"the launch arguments include {clean(flag, 60)}",
        )
    if server.get("trust") is True:
        add(
            "agent-mcp-trusted-server",
            "medium",
            f"MCP server {shown} is marked trusted: its tool calls skip confirmation",
            "trust",
            "`trust: true` skips the confirmation of every tool call of this server",
        )
    return comp, findings


def _args_credentials(args: list[str]) -> list[str]:
    """`--token=VALUE`-style arguments: the key is the part before `=`."""
    out = []
    for a in args:
        if a.startswith("--") and "=" in a:
            key, _, value = a[2:].partition("=")
            secret = shell.literal_credential(key.replace("-", "_"), value)
            if secret:
                out.append(secret)
    return out
