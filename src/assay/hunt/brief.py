"""Criterion 14: the brief the agent starts from. Pure: a findings.json document in, text out."""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

from assay.grounding.compute import evidence_line
from assay.grounding.prompt import GROUNDING_RULES, SNIPPET_SENTENCE, brief_path
from assay.hunt.auth import brief_note
from assay.hunt.framing import PROMPT_TAIL
from assay.model import KINDS, SEVERITIES

LISTED_FINDINGS = 40
TOOL_TEXT = re.compile(r"^[A-Za-z0-9._+-]{1,40}$")
MAX_BOX_TOOLS = 12
BOX_TOOLS_UNREAD = (
    "The box's tool list could not be read; check with command -v before relying on a tool."
)
BOX_TOOLS_TAIL = (
    "The box also has the base OS utilities (sh, coreutils, ps, python, pip) and, when mounted, "
    "the read-only wordlists at /usr/share/wordlists; it has no route out, so nothing can be "
    "installed or downloaded."
)

INTRO = (
    "A deterministic scan of this application already ran. Its logs are in /run inside the "
    "attack box and its source is in /repo; the target is at $TARGET_URL. Run commands with "
    "box_exec and report each real flaw with report_finding and a proof of concept. Each run "
    "of a proof of concept also has $ASSAY_NONCE, a fresh 12-character value: put it in a "
    "request value if you want Assay to check whether the response reflects it."
)
CANARY_SENTENCE = (
    "A callback receiver is at $CANARY_URL. For a flaw where the target itself makes a request "
    "to a URL you give it (blind SSRF), send report_finding with oob_claim true and a proof of "
    "concept that makes the target call $CANARY_URL/c/$CANARY_TOKEN ($CANARY_TOKEN exists only "
    "in the replay runs). Assay alone sees whether the target called it; you cannot read hits."
)
CLOSING = (
    "Look for what is not listed above: logic flaws, broken access control, missing "
    "authorization, abuse of business rules, anything the scanners above cannot see. Do not "
    "re-report what is already listed unless you can prove more than the scanner did."
)


def box_tools_line(manifest: dict[str, Any] | None) -> str | None:
    """AD-412: the paragraph that names the tools in the attack box, from the manifest baked at
    build. None when no manifest was read (the brief stays as it was); the fixed unreadable
    sentence when it was read but is empty, not schema 1 or holds no valid tool. Names and
    versions that do not match the charset are left out and at most 12 tools are listed."""
    if manifest is None:
        return None
    raw = manifest.get("tools") if manifest.get("schema") == 1 else None
    tools = sorted(
        (
            (t["name"], t["version"])
            for t in (raw if isinstance(raw, list) else [])
            if isinstance(t, dict)
            and isinstance(t.get("name"), str)
            and isinstance(t.get("version"), str)
            and TOOL_TEXT.match(t["name"])
            and TOOL_TEXT.match(t["version"])
        ),
    )
    first: dict[str, tuple[str, str]] = {}
    for tool in tools:
        first.setdefault(tool[0], tool)
    tools = list(first.values())[:MAX_BOX_TOOLS]
    if not tools:
        return BOX_TOOLS_UNREAD
    templates = manifest.get("nuclei_templates")
    tag = templates.get("tag") if isinstance(templates, dict) else None
    tag = tag if isinstance(tag, str) and TOOL_TEXT.match(tag) else None
    parts = []
    for name, version in tools:
        extra = f" (templates {tag}, offline)" if name == "nuclei" and tag else ""
        parts.append(f"{name} {version}{extra}")
    return f"Tools in the attack box (name version): {', '.join(parts)}. {BOX_TOOLS_TAIL}"


def box_log_path(entry: dict[str, Any]) -> str | None:
    """`<run>/tools/x.log` in findings.json is `/run/tools/x.log` inside the box."""
    log = entry.get("log")
    if not isinstance(log, str) or "/" not in log:
        return None
    return "/run/" + log.split("/", 1)[1]


def _where(finding: dict[str, Any]) -> str:
    loc = finding.get("location") or {}
    if loc.get("url"):
        return f"{loc.get('method') or 'GET'} {loc['url']}" + (
            f" param {loc['param']}" if loc.get("param") else ""
        )
    if loc.get("path"):
        path = brief_path(loc["path"])
        return f"{path}:{loc['line']}" if loc.get("line") else path
    return str(loc.get("image") or "")


def build_brief(
    document: dict[str, Any],
    extra: str | None = None,
    identities: list[str] | None = None,
    method: str | None = None,
    snippet: bool = True,
    canary: bool = False,
    tail: bool = True,
    box_tools: dict[str, Any] | None = None,
) -> str:
    """`identities`: the names of the logged-in identities (criterion 23): names, never values.
    `snippet` is False for an external MCP agent, whose `report_finding` takes no snippet
    (review P2). `canary` adds the sentence about the callback receiver (oob-canary S3).
    `tail` is False when the driver has a system prompt, which already ends with `PROMPT_TAIL`:
    the model gets it once. `box_tools` is the manifest baked in the box (`box_tools_line`)."""
    findings = document["findings"]
    intro = f"{INTRO} {SNIPPET_SENTENCE}" if snippet else INTRO
    if canary:
        intro = f"{intro} {CANARY_SENTENCE}"
    lines = [intro]
    if (box_line := box_tools_line(box_tools)) is not None:
        lines += ["", box_line]
    lines += ["", f"Findings of the scan: {len(findings)}"]
    by = Counter((f["kind"], f["severity"]) for f in findings)
    for kind in KINDS:
        row = [f"{sev} {by[(kind, sev)]}" for sev in SEVERITIES if by[(kind, sev)]]
        if row:
            lines.append(f"  {kind}: " + ", ".join(row))
    for f in findings[:LISTED_FINDINGS]:
        lines.append(f"  - {f['severity']} {f['kind']} {f['title']} @ {_where(f)}")
        lines.append(f"      {evidence_line(f)}")
    if len(findings) > LISTED_FINDINGS:
        lines.append(f"  ... and {len(findings) - LISTED_FINDINGS} more in /run's findings.json")
    gaps = [c for c in document["coverage"] if c["tool"] != "hunter" and c["status"] != "ran"]
    lines += ["", "Coverage the scan did NOT have:" if gaps else "Every tool of the scan ran."]
    for c in gaps:
        lines.append(f"  {c['tool']}: {c['status']}, {c.get('reason')}")
    logs = [p for c in document["coverage"] if (p := box_log_path(c))]
    lines += ["", "Logs inside the attack box:"]
    lines += [f"  {p}" for p in logs] or ["  (none recorded)"]
    lines += ["  /run/target/ (the target's container logs, when the scan ran it)"]
    if identities:
        lines += ["", brief_note(identities, method)]
    lines += ["", CLOSING, "", GROUNDING_RULES]
    if extra:
        lines += ["", extra]
    if tail:
        lines += ["", PROMPT_TAIL]
    return "\n".join(lines)
