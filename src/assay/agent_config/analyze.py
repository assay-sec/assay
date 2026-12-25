"""`analyze`: discover, read and apply every rule. The one function the scan stage and
`assay inventory` share (no duplicated readers). Writes nothing and runs nothing."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from assay.agent_config import claude_settings, discover, mcp, readers, text
from assay.agent_config.findings import DOCS, make
from assay.agent_config.model import AgentFile, Analysis
from assay.agent_config.readers import KeyIndex, Raw, Unreadable
from assay.scope import Scope

ANALYZED_KINDS = frozenset(
    [*discover.MCP_KINDS, *discover.TEXT_KINDS, discover.SKILL_SCRIPT, discover.SETTINGS]
)


def analyze(
    root: Path,
    scope: Scope | None = None,
    *,
    register: Callable[[str], None] | None = None,
) -> Analysis:
    """Every agent file under `root` that the scope reads. `register` receives each literal
    credential a rule had to read (the scan passes `Redactor.add`); it is never stored."""
    register = register or (lambda _value: None)
    out = Analysis()
    found = discover.walk(root, scope)
    for rel, reason in found.refused:
        out.files.append(AgentFile(rel, "unknown", "unreadable", reason=reason))
        # a refused agent directory is `low`; a refused file or an unreadable known config is what
        # an attacker can force to hide a server, so it is `medium` (AD-209)
        out.findings.append(
            _malformed(rel, "unknown", reason, "low" if rel.endswith("/") else "medium")
        )
    for rel, kind, target in found.linked:
        out.files.append(AgentFile(rel, kind, "linked", reason=f"symbolic link to {target}"))
    for cand in found.candidates:
        if cand.kind not in ANALYZED_KINDS:
            continue
        entry = AgentFile(cand.path, cand.kind)
        if cand.local:
            entry.notes.append("local file read (git-ignored)")
        out.files.append(entry)
        first = len(out.findings)
        try:
            raw = readers.read_file(root, cand.path)
            entry.sha256 = raw.sha256
            if cand.kind in discover.MCP_KINDS:
                _mcp(out, entry, raw, register)
            elif cand.kind == discover.SETTINGS:
                _settings(out, entry, raw, register)
            else:
                _text(out, entry, raw, register)
        except Unreadable as exc:
            entry.status, entry.reason = "unreadable", str(exc)
            out.findings.append(_malformed(cand.path, cand.kind, str(exc)))
        if cand.local:  # the scope filter keeps these: the file is the local agent's config
            for finding in out.findings[first:]:
                finding.location["local"] = True
    out.files.sort(key=lambda f: f.path)
    return out


def _malformed(path: str, kind: str, reason: str, severity: str = "medium"):
    return make(
        "agent-config-malformed",
        severity,
        f"agent file {path} could not be read",
        path=path,
        line=None,
        component=_component(kind),
        name=path,
        subject="unreadable",
        evidence=reason,
        doc=kind if kind in DOCS else "mcp-json",
    )


def _component(kind: str) -> str:
    if kind in discover.MCP_KINDS:
        return "mcp-server"
    return {"skill": "skill", "agent": "agent", "command": "command", "settings": "settings"}.get(
        kind, "instructions"
    )


def _mcp(out: Analysis, entry: AgentFile, raw: Raw, register: Callable[[str], None]) -> None:
    if entry.kind == discover.MCP_CODEX:
        doc = readers.parse_toml(raw.text)
        toml_lines = readers.toml_server_lines(raw.text)
        index = None
    else:
        doc = readers.parse_json(raw.text)
        index = KeyIndex(raw.text)
        toml_lines = {}
    servers, problem = mcp.servers_of(doc, entry.kind)
    if problem:
        raise Unreadable(problem)
    entry.unit, entry.count = "servers", len(servers)
    container = "mcp_servers" if entry.kind == discover.MCP_CODEX else mcp.SERVER_KEY[entry.kind]
    base = -1
    if index is not None:
        found_at = index.find(container)
        base = -1 if found_at is None else found_at
    for name, server in servers.items():
        line: int | None
        at = base
        if index is not None:
            line, at = index.line(name, base)
            secret_lines = _secret_lines(index, at)
        else:
            line, secret_lines = toml_lines.get(name), None
        comp, findings = mcp.analyze_server(
            name,
            server,
            kind=entry.kind,
            path=entry.path,
            line=line,
            register=register,
            secret_lines=secret_lines,
        )
        out.components.append(comp)
        out.findings.extend(findings)


def _secret_lines(index: KeyIndex, after: int) -> Callable[[str], int | None]:
    def lookup(key: str) -> int | None:
        return index.line(key, after)[0]

    return lookup


def _text(out: Analysis, entry: AgentFile, raw: Raw, register: Callable[[str], None]) -> None:
    parent = entry.path.rsplit("/", 2)
    dir_name = parent[-2] if entry.kind == discover.SKILL and len(parent) > 1 else ""
    comps, findings, notes, lines = text.analyze_text(
        entry.path, entry.kind, raw.text, register=register, dir_name=dir_name
    )
    entry.count, entry.unit = lines, "lines"
    entry.notes.extend(notes)
    out.components.extend(comps)
    out.findings.extend(findings)


def _settings(out: Analysis, entry: AgentFile, raw: Raw, register: Callable[[str], None]) -> None:
    doc = readers.parse_json(raw.text)
    comps, findings, count, unit = claude_settings.analyze_settings(
        doc, raw.text, path=entry.path, register=register, notes=entry.notes
    )
    entry.count, entry.unit = count, unit
    out.components.extend(comps)
    out.findings.extend(findings)
