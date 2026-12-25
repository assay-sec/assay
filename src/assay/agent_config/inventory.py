"""The inventory views: a text table and a CycloneDX 1.6 BOM (door 5, AD-207). Both are built from
the one `Analysis`; neither holds a secret value (env and header VALUES are never in a component).

CycloneDX 1.6 has no agent or MCP component type (checked against `bom-1.6.schema.json`), so an
MCP server is a `services[]` entry, an agent file a `components[]` entry of type `file` with a
SHA-256 hash, a launcher package a `library`/`container`, and every other fact a `properties`
pair named `assay:*`. Only fields of the 1.6 schema are emitted."""

from __future__ import annotations

import json
import re
import uuid
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

from assay.agent_config.model import COMPONENT_TYPES, MCP_SERVER, Analysis, Component

BOM_FORMAT = "CycloneDX"
SPEC_VERSION = "1.6"


def render_text(analysis: Analysis) -> str:
    if analysis.empty:
        return "no agent files\n"
    out: list[str] = []
    for ctype in COMPONENT_TYPES:
        items = [c for c in analysis.components if c.type == ctype]
        if not items:
            continue
        out.append(f"{ctype} ({len(items)})")
        for c in items:
            where = f"{c.file}:{c.line}" if c.line else c.file
            out.append(f"  {c.name}  {where}")
            for line in _facts(c):
                out.append(f"      {line}")
        out.append("")
    unread = [f for f in analysis.files if f.status != "read"]
    if unread:
        out.append(f"not readable ({len(unread)})")
        out.extend(f"  {f.path}: {f.reason}" for f in unread)
        out.append("")
    out.append(f"{len(analysis.files)} agent files, {len(analysis.components)} components")
    return "\n".join(out) + "\n"


def _facts(c: Component) -> list[str]:
    d = c.details
    if c.type == MCP_SERVER:
        rows = [f"transport {d.get('transport')}"]
        if d.get("launcher"):
            rows.append(f"launcher {d['launcher']}  pin {d.get('pin')}")
        if d.get("url"):
            rows.append(f"url {d['url']}")
        for label, key in (
            ("env keys", "env_keys"),
            ("header keys", "header_keys"),
            ("flags", "flags"),
            ("filesystem roots", "filesystem_roots"),
        ):
            if d.get(key):
                rows.append(f"{label}: {', '.join(d[key])}")
        if d.get("trusted"):
            rows.append("trusted: tool calls skip confirmation")
        return rows
    if c.type == "hook":
        return [
            f"{d.get('event')} [{d.get('matcher') or '*'}] {d.get('command') or d.get('handler')}"
        ]
    rows = []
    for key, value in d.items():
        if value in (None, "", [], {}, 0):
            continue
        text = ", ".join(map(str, value)) if isinstance(value, list) else str(value)
        rows.append(f"{key.replace('_', ' ')}: {text}")
    return rows


def _purl(ecosystem: str | None, package: str | None, version: str | None) -> str | None:
    if not package or not ecosystem:
        return None
    ver = f"@{quote(version, safe='')}" if version else ""
    if ecosystem == "npm":
        name = package.replace("@", "%40", 1) if package.startswith("@") else package
        return f"pkg:npm/{name}{ver}"
    if ecosystem == "pypi":
        return f"pkg:pypi/{re.sub(r'[-_.]+', '-', package).lower()}{ver}"
    return None


def _props(pairs: list[tuple[str, Any]]) -> list[dict[str, str]]:
    out = []
    for name, value in pairs:
        if value in (None, "", [], False):
            continue
        text = ",".join(map(str, value)) if isinstance(value, list) else str(value)
        out.append({"name": f"assay:{name}", "value": text})
    return out


def cyclonedx(
    analysis: Analysis, project: str = "repository", now: datetime | None = None
) -> dict[str, Any]:
    from assay import __version__

    components: list[dict[str, Any]] = []
    services: list[dict[str, Any]] = []
    seen: set[str] = set()
    by_file: dict[str, list[Component]] = {}
    for c in analysis.components:
        by_file.setdefault(c.file, []).append(c)
    for f in analysis.files:
        if f.status != "read":
            continue
        comp: dict[str, Any] = {
            "type": "file",
            "bom-ref": f"file:{f.path}",
            "name": f.path,
            "properties": _props([("kind", f.kind), ("count", f"{f.count} {f.unit}")]),
        }
        if f.sha256:
            comp["hashes"] = [{"alg": "SHA-256", "content": f.sha256}]
        for c in by_file.get(f.path, []):
            if c.type != MCP_SERVER:
                comp["properties"] += _props(
                    [(c.type, c.name)] + [(f"{c.type}.{k}", v) for k, v in _scalars(c)]
                )
        components.append(comp)
    for c in analysis.components:
        if c.type != MCP_SERVER:
            continue
        d = c.details
        ref = f"mcp:{c.file}:{c.name}"
        svc: dict[str, Any] = {
            "bom-ref": ref,
            "name": c.name,
            "authenticated": bool(d.get("header_keys")),
            "properties": _props(
                [
                    ("kind", "mcp-server"),
                    ("file", c.file),
                    ("line", c.line),
                    ("transport", d.get("transport")),
                    ("launcher", d.get("launcher")),
                    ("pin", d.get("pin")),
                    ("env-keys", d.get("env_keys")),
                    ("header-keys", d.get("header_keys")),
                    ("flags", d.get("flags")),
                    ("filesystem-roots", d.get("filesystem_roots")),
                    ("trusted", "true" if d.get("trusted") else None),
                ]
            ),
        }
        if d.get("url"):
            svc["endpoints"] = [d["url"]]
        services.append(svc)
        pkg = d.get("package")
        if pkg and d.get("ecosystem") in ("npm", "pypi", "docker"):
            version = d.get("version")
            pref = f"pkg:{d['ecosystem']}:{pkg}" + (f"@{version}" if version else "")
            if pref not in seen:
                seen.add(pref)
                entry: dict[str, Any] = {
                    "type": "container" if d["ecosystem"] == "docker" else "library",
                    "bom-ref": pref,
                    "name": pkg,
                    "properties": _props([("kind", "mcp-launcher"), ("pin", d.get("pin"))]),
                }
                if version:
                    entry["version"] = version
                purl = _purl(d["ecosystem"], pkg, version)
                if purl:
                    entry["purl"] = purl
                components.append(entry)
    body = {"components": components, "services": services}
    digest = uuid.uuid5(uuid.NAMESPACE_URL, json.dumps(body, sort_keys=True))
    stamp = (now or datetime.now(UTC)).astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "bomFormat": BOM_FORMAT,
        "specVersion": SPEC_VERSION,
        "serialNumber": f"urn:uuid:{digest}",
        "version": 1,
        "metadata": {
            "timestamp": stamp,
            "tools": {
                "components": [{"type": "application", "name": "assay", "version": __version__}]
            },
            "component": {"type": "application", "name": project, "bom-ref": "repository"},
        },
        **body,
    }


def _scalars(c: Component) -> list[tuple[str, Any]]:
    return [
        (k, v)
        for k, v in c.details.items()
        if isinstance(v, str | int | list) and not isinstance(v, bool)
    ]
