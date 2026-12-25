"""Context chips (web-ux S1): the findings or groups the user attaches to a message. Pure apart
from reading the run document. `resolve_context` validates the ids against the run and
`context_brief` turns them into the lines the agent reads."""

from __future__ import annotations

from typing import Any

from assay.chat.tools import where_of
from assay.config import UsageError
from assay.grounding.compute import evidence_line
from assay.grounding.prompt import brief_path
from assay.report.groups import group_key

MAX_CHIPS = 5
GROUP_MEMBERS = 20
KINDS = ("finding", "group")
TOO_MANY = "no máximo 5 itens de contexto"

Resolved = list[tuple[dict[str, str], list[dict[str, Any]]]]


def resolve_context(document: dict[str, Any], items: object) -> Resolved:
    """Each chip as `({"kind", "id"}, findings)`. UsageError (HTTP 422) for more than 5 items, a
    malformed item, or an id that is not a finding (or group key) of the run."""
    if items is None:
        return []
    if not isinstance(items, list):
        raise UsageError("context must be a list of {kind, id} items")
    if len(items) > MAX_CHIPS:
        raise UsageError(TOO_MANY)
    findings = document.get("findings") or []
    resolved: Resolved = []
    for item in items:
        if (
            not isinstance(item, dict)
            or item.get("kind") not in KINDS
            or not isinstance(item.get("id"), str)
        ):
            raise UsageError('each context item must be {"kind": "finding" | "group", "id": str}')
        kind, ident = item["kind"], item["id"]
        if kind == "finding":
            members = [f for f in findings if f["id"] == ident]
        else:
            members = [f for f in findings if group_key(f) == ident]
        if not members:
            raise UsageError(f"{kind} {ident!r} is not in this run")
        resolved.append(({"kind": kind, "id": ident}, members))
    return resolved


def context_brief(resolved: Resolved) -> str:
    """The title, severity, tool and location of each attached finding (a group: up to 20)."""
    if not resolved:
        return ""
    lines = ["The user attached this context to the last message:"]
    for chip, members in resolved:
        if chip["kind"] == "group":
            lines.append(f"  group {chip['id']} ({len(members)} findings)")
        for f in members[:GROUP_MEMBERS]:
            tools = "/".join(sorted({s["tool"] for s in f.get("sources", [])})) or "-"
            lines.append(
                f"  - {f['id']} {f['severity']} {f['title']} [{tools}] @ {brief_path(where_of(f))}"
            )
            lines.append(f"    {evidence_line(f)}")
    return "\n".join(lines)
