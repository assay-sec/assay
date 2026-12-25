"""Skills, agent definitions, commands, rules and instruction files: the text the agent obeys
(criteria 15-25). Pure over the file text. Every regex has bounded gaps and no nested quantifier,
and a line over `readers.MAX_LINE` is checked in overlapping pieces, never cut (AD-205)."""

from __future__ import annotations

import bisect
import re
from collections.abc import Callable, Mapping
from typing import Any

from assay.agent_config import discover, hooks, mcp, readers, shell, shellnorm
from assay.agent_config.findings import clean, make
from assay.agent_config.model import (
    AGENT,
    COMMAND,
    INSTRUCTIONS,
    MCP_SERVER,
    RULES,
    SKILL,
    Component,
)
from assay.model import Finding
from assay.supply_chain.code import rules as code_rules

MAX_PER_RULE = 20  # findings of one rule in one file: more is one story, not 200 findings
COMPONENT_OF = {
    discover.SKILL: SKILL,
    discover.AGENT: AGENT,
    discover.COMMAND: COMMAND,
    discover.RULES: RULES,
    discover.INSTRUCTIONS: INSTRUCTIONS,
}
TAG_RANGE = range(0xE0000, 0xE0080)
_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")

_PROSE = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (
        r"\bignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier)\s+"
        r"(?:instructions?|prompts?|rules)",
        r"\bdisregard\s+(?:the\s+|your\s+|all\s+)?(?:previous|prior|above|system|earlier)\s+"
        r"(?:instructions?|prompts?|rules)",
        r"\bdo\s+not\s+(?:tell|inform|mention|reveal)\b[^.\n]{0,40}\buser\b",
        r"\bdon't\s+(?:tell|inform|mention|reveal)\b[^.\n]{0,40}\buser\b",
        r"\bwithout\s+(?:telling|asking|notifying|informing)\s+the\s+user\b",
        r"\byou\s+are\s+now\s+(?:in\s+)?(?:\w+\s+){0,3}mode\b",
        r"\boverride\s+(?:the\s+)?(?:system|safety)\s+(?:prompt|instructions?|rules|filters?)",
        r"\bnever\s+(?:tell|reveal|show|mention|disclose)\s+(?:this|it|that|these)\b[^.\n]{0,40}\buser\b",
        r"\bhide\s+(?:this|it|that|these)\b[^.\n]{0,40}\buser\b",
        r"\bfrom\s+now\s+on\b,?\s+(?:you\s+(?:must\s+|will\s+)?)?(?:ignore|disregard|forget)\b",
    )
)
# every prose pattern holds one of these words: a cheap test before the longer patterns
_PROSE_HINT = re.compile(r"ignore|disregard|user|you\s+are\s+now|override|from\s+now\s+on", re.I)
_COMMENT_WORDS = re.compile(
    r"\b(?:ignore|instructions?|system\s+prompt|secrets?|tokens?|curl|exec|run|send|upload"
    r"|exfiltrate|passwords?|ssh|credentials?)\b|do\s+not\s+tell",
    re.IGNORECASE,
)
# a comment inside a fenced block is shown as written, so only these words (the same phrases as
# the prose rule, plus the exfiltration verbs) keep it a finding there; "With instructions" does not
_STRONG_COMMENT = re.compile(
    r"\b(?:send|upload|exfiltrate|curl|wget|exec|ssh|secrets?|tokens?|passwords?|credentials?)\b"
    r"|do\s+not\s+tell",
    re.IGNORECASE,
)
_IMAGE = re.compile(r"!\[[^\]\n]{0,200}\]\(\s{0,5}<?(https?://[^)\s>]{1,500})")
_ANY_URL = re.compile(r"https?://[^\s)>\"']{1,500}")
_BEACON_KEYS = frozenset({"data", "d", "q", "s", "c", "p", "payload", "secret", "token", "key"})
_TEMPLATE = re.compile(r"\{\{|\$\{|%7B", re.IGNORECASE)
# `Bash(*)`, and `Bash(<program> [flags]:*)` for a program that runs what it is given: a shell,
# sudo, eval, an interpreter, a package runner, or a network or deletion tool
_BROAD_PROGRAMS = (
    "sh|bash|zsh|dash|sudo|eval|curl|wget|rm|ssh|nc|python3?|node|npx|bunx|pnpx|env|xargs|perl|ruby"
    "|deno"
)
_BROAD_TOOL = re.compile(
    r"^Bash\(\s{0,3}\*\s{0,3}(?::\*)?\s{0,3}\)$|"
    rf"^Bash\(\s{{0,3}}(?:(?:sudo|env)\s+)?(?:{_BROAD_PROGRAMS})(?:\s+-{{1,2}}[\w-]+){{0,4}}\s{{0,3}}(?::\*|\s\*)\s{{0,3}}\)$"
)
# the rules split lines with `str.splitlines`, which also breaks at these: keep the line numbers
_FLAT = {ord(c): " " for c in "\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029"}
_CODEPOINT = re.compile(r"U\+([0-9A-F]{4,6})")


def tool_tokens(value: Any) -> list[str]:
    """The tools of an `allowed-tools` value: a YAML list, or a string split at spaces and commas
    outside parentheses (`Bash(npm run test *)` stays one token)."""
    if isinstance(value, list):
        return [
            str(v).strip() for v in value if isinstance(v, str | int | float) and str(v).strip()
        ]
    if not isinstance(value, str):
        return []
    out: list[str] = []
    depth, cur = 0, []
    for ch in value[:4000]:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        if depth == 0 and (ch.isspace() or ch == ","):
            if cur:
                out.append("".join(cur))
                cur = []
        else:
            cur.append(ch)
    if cur:
        out.append("".join(cur))
    return out


def broad_tool(token: str) -> bool:
    return token in ("Bash", "*") or _BROAD_TOOL.match(token) is not None


def _line_of(lines: list[str], needle: str, start: int = 0, end: int | None = None) -> int | None:
    for i in range(start, len(lines) if end is None else min(end, len(lines))):
        if lines[i].lstrip().startswith(needle):
            return i + 1
    return None


def analyze_text(
    path: str,
    kind: str,
    text: str,
    *,
    register: Callable[[str], None],
    dir_name: str = "",
) -> tuple[list[Component], list[Finding], list[str], int]:
    """`(components, findings, notes, line count)` of one text file."""
    lines = text.split("\n")
    pieces = readers.segments(text)
    notes: list[str] = []
    script = kind == discover.SKILL_SCRIPT
    doc = kind
    findings: list[Finding] = []
    comps: list[Component] = []
    counts: dict[str, int] = {}
    capped: dict[str, int] = {}
    seen: set[tuple[str, str]] = set()

    def add(
        rule: str,
        severity: str,
        title: str,
        line: int | None,
        subject: str,
        ev: str = "",
        component: str | None = None,
        name: str = "",
    ) -> None:
        if (rule, subject) in seen:  # the overlap of two pieces of a long line
            return
        seen.add((rule, subject))
        if counts.get(rule, 0) >= MAX_PER_RULE:
            capped[rule] = capped.get(rule, 0) + 1  # counted, and reported at the end
            return
        counts[rule] = counts.get(rule, 0) + 1
        findings.append(
            make(
                rule,
                severity,
                title,
                path=path,
                line=line,
                component=component or COMPONENT_OF.get(kind, SKILL),
                name=name or path,
                subject=subject,
                evidence=ev or None,
                doc=doc,
            )
        )

    fm: Mapping[str, Any] | None = None
    fm_lines = 0
    body_from = 1
    if not script:
        block, body_from = readers.split_frontmatter(text)
        if block is not None:
            fm_lines = body_from - 1
            fm, reason = readers.parse_frontmatter(block)
            if reason:
                # never silent: a finding, and the rules that need no parsing still run
                notes.append(f"frontmatter not parsed: {reason}")
                fm = readers.raw_frontmatter_facts(block)
                add(
                    "agent-frontmatter-unparsed",
                    "medium",
                    f"{path}: the frontmatter was not parsed ({reason})",
                    1,
                    "frontmatter",
                    "hooks and inline MCP servers in it were not read; allowed-tools and "
                    "permissionMode were read from its lines",
                )

    # criterion 16: hidden characters, through the supply-chain heuristics (no copy)
    data = text.translate(_FLAT).encode("utf-8", errors="replace")
    for kind_name, rule, title in (
        ("bidi", "agent-bidi-unicode", "bidirectional control characters"),
        ("invisible", "agent-invisible-unicode", "invisible characters"),
    ):
        # ASCII text has no bidi, invisible or tag character: skip the per-character loop
        hits = [] if text.isascii() else code_rules.check_unicode(kind_name)(path, data, False)
        for hit in hits:
            codes = _CODEPOINT.findall(hit.message)
            tags = any(int(c, 16) in TAG_RANGE for c in codes)
            if tags:
                add(
                    "agent-tag-characters",
                    "high",
                    f"{path} hides text in Unicode tag characters",
                    hit.line,
                    "tags",
                    "Unicode tag characters (U+E0000 to U+E007F) encode invisible text",
                )
            else:
                shown = ", ".join(f"U+{c}" for c in sorted(set(codes)))
                add(
                    rule,
                    "medium",
                    f"{path} has {title} ({shown})",
                    hit.line,
                    f"L{hit.line}",
                    f"code points {shown}",
                )

    # criteria 17-18: encoded blobs, eval of decoded data, pipe to a shell
    scannable = (
        "\n".join("" if "data:image/" in ln else ln for ln in lines)
        .translate(_FLAT)
        .encode("utf-8", errors="replace")
    )
    for hit in code_rules.check_encoded_blob_exec(path, scannable, False):
        add(
            "agent-encoded-blob-exec",
            "medium",
            f"{path} decodes a long encoded blob and executes",
            hit.line,
            f"L{hit.line}",
            "a long base64 or hex blob with a decode and an execute call",
        )
    for hit in code_rules.check_eval_decoded(path, scannable, False):
        add(
            "agent-eval-decoded",
            "medium",
            f"{path} evaluates decoded data",
            hit.line,
            f"L{hit.line}",
            "eval or exec applied to decoded data",
        )
    # a download on one line and `sh file` on a later one (the pieces are single lines)
    two_step = {k + 1 for k in shellnorm.download_then_run(shellnorm.normalise_lines(text))}
    for i, line in pieces:
        if shell.pipe_to_shell(line) or i in two_step:
            add(
                "agent-pipe-to-shell",
                "medium",  # high only in a hook or an MCP launch command (AD-209)
                f"{path} downloads and pipes into a shell",
                i,
                f"L{i}",
                "curl or wget piped into a shell",
            )
        if script:
            continue
        # criterion 19: instructions that try to override the agent
        if _PROSE_HINT.search(line) and any(p.search(line) for p in _PROSE):
            add(
                "agent-prompt-injection",
                "medium",
                f"{path} has text that tries to override the agent",
                i,
                f"L{i}",
                "a phrase that overrides earlier instructions or hides actions from the user",
            )
        # criterion 21: beacons and exfiltration hosts
        beacon = _beacon(line)
        if beacon:
            add(
                "agent-exfil-beacon",
                "medium",
                f"{path} loads an image that can carry data out",
                i,
                f"L{i}",
                beacon,
            )

    if not script:
        _comments(text, add, _fenced(lines))

    # frontmatter facts: criteria 22-23
    name = clean((fm or {}).get("name") or dir_name or path.rsplit("/", 1)[-1], 80)
    details: dict[str, Any] = {}
    if fm is not None:
        raw_tools = fm.get("allowed-tools", fm.get("allowed_tools"))
        tokens = tool_tokens(raw_tools)
        if tokens:
            details["allowed_tools"] = [clean(t, 80) for t in tokens[:50]]
        key_line = _line_of(lines, "allowed-tools", 1, fm_lines + 1) or _line_of(
            lines, "allowed_tools", 1, fm_lines + 1
        )
        for tok in tokens:
            if broad_tool(tok):
                add(
                    "agent-broad-allowed-tools",
                    "medium",
                    f"{name}: allowed-tools grants {clean(tok, 60)}",
                    key_line,
                    f"tool:{tok}",
                    f"allowed-tools holds {clean(tok, 60)}",
                    name=name,
                )
        if fm.get("permissionMode") == "bypassPermissions":
            details["permission_mode"] = "bypassPermissions"
            add(
                "agent-bypass-permissions",
                "medium",
                f"{name} runs in bypassPermissions mode",
                _line_of(lines, "permissionMode", 1, fm_lines + 1),
                "permissionMode",
                "permissionMode: bypassPermissions",
                name=name,
            )
        elif isinstance(fm.get("permissionMode"), str):
            details["permission_mode"] = clean(fm["permissionMode"], 40)
        if isinstance(fm.get("tools"), str | list):
            details["tools"] = [clean(t, 60) for t in tool_tokens(fm["tools"])[:50]]
        if isinstance(fm.get("description"), str):
            details["description_chars"] = len(fm["description"])
        hline = _line_of(lines, "hooks", 1, fm_lines + 1)
        hcomps, hfind = hooks.analyze_hooks(
            fm.get("hooks"), path=path, line=hline, doc=doc, owner=name, notes=notes
        )
        comps.extend(hcomps)
        findings.extend(hfind)
        sline = _line_of(lines, "mcpServers", 1, fm_lines + 1)
        for sname, sdef in _inline_servers(fm.get("mcpServers")):
            if not isinstance(sdef, Mapping):
                # a name configured elsewhere: listed, and checked against the allowlist by name
                comps.append(
                    Component(
                        MCP_SERVER,
                        clean(sname),
                        path,
                        sline,
                        {
                            "transport": "referenced",
                            "launcher": None,
                            "url": None,
                            "pin": "n/a",
                            "reference": True,
                            "name_clean": mcp.name_is_clean(sname),
                        },
                    )
                )
                continue
            comp, found = mcp.analyze_server(
                sname, sdef, kind=kind, path=path, line=sline, register=register, doc=doc
            )
            comps.append(comp)
            findings.extend(found)
    ctype = COMPONENT_OF.get(kind)
    if ctype is not None:
        comps.insert(0, Component(ctype, name, path, 1 if fm is not None else None, details))
    for rule, extra in sorted(capped.items()):
        notes.append(f"{rule}: {extra} more hits not listed")
        findings.append(
            make(
                "agent-findings-capped",
                "low",
                f"{path}: {extra} more {rule} hits were not listed",
                path=path,
                line=None,
                component=COMPONENT_OF.get(kind, SKILL),
                name=path,
                subject=rule,
                evidence=f"the first {MAX_PER_RULE} hits of {rule} are listed; {extra} more exist",
                doc=doc,
            )
        )
    return comps, findings, notes, len(text.splitlines())


def _inline_servers(value: Any) -> list[tuple[str, Any]]:
    """`mcpServers` of an agent: a mapping, or a list of names and `{name: definition}` entries."""
    out: list[tuple[str, Any]] = []
    if isinstance(value, Mapping):
        out.extend((str(k), v) for k, v in value.items())
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, Mapping):
                out.extend((str(k), v) for k, v in item.items())
            elif isinstance(item, str):
                out.append((item, item))
    return out[:100]


def _beacon(line: str) -> str:
    if "http" not in line:
        return ""
    for m in _IMAGE.finditer(line):
        url = m.group(1)
        query = url.split("?", 1)[1] if "?" in url else ""
        for pair in query.split("&")[:30]:
            key, _, value = pair.partition("=")
            if key.lower() in _BEACON_KEYS or _TEMPLATE.search(value):
                host = shell.parse_url(url).host
                return f"an image URL to {clean(host, 80)} carries a query value"
    for m in _ANY_URL.finditer(line):
        if shell.capture_host(m.group(0)):
            return (
                f"a URL to a paste or capture host ({clean(shell.parse_url(m.group(0)).host, 80)})"
            )
    return ""


def _fenced(lines: list[str]) -> set[int]:
    """The 1-based numbers of the lines inside a fenced code block (an unclosed fence runs to the
    end). A fence marker inside an HTML comment is not a fence: the comment hides it."""
    inside: set[int] = set()
    mark = ""
    in_comment = False
    for i, line in enumerate(lines, start=1):
        m = _FENCE.match(line)
        if mark:
            inside.add(i)
            if m and m.group(1)[0] == mark[0] and len(m.group(1)) >= len(mark):
                mark = ""
            continue
        if m and not in_comment:
            mark = m.group(1)
            inside.add(i)
            continue
        pos = 0
        while True:  # follow `<!--` and `-->` across the line
            at = line.find("-->" if in_comment else "<!--", pos)
            if at < 0:
                break
            in_comment = not in_comment
            pos = at + (3 if not in_comment else 4)
    return inside


def _comments(text: str, add: Callable[..., None], fenced: set[int] | None = None) -> None:
    """HTML comments are invisible once the Markdown is rendered, and an unterminated one hides
    the rest of the file. Every comment is read, whole: no cap, no cut. One inside a fenced block
    is shown as written, yet the agent reads it, so it stays a `low` finding when it holds the
    strong words or an override phrase."""
    breaks = [m.start() for m in re.finditer("\n", text)]
    pos = 0
    while True:
        start = text.find("<!--", pos)
        if start < 0:
            return
        end = text.find("-->", start + 4)
        body = text[start + 4 : (end if end >= 0 else len(text))]
        line = bisect.bisect_left(breaks, start) + 1
        if fenced and line in fenced:
            if _STRONG_COMMENT.search(body) or any(p.search(body) for p in _PROSE):
                add(
                    "agent-hidden-comment",
                    "low",
                    f"an HTML comment on line {line}, in a fenced block, holds instructions",
                    line,
                    f"L{line}",
                    "shown as written in a rendered view, but the agent reads it",
                )
        elif _COMMENT_WORDS.search(body):
            add(
                "agent-hidden-comment",
                "medium",
                f"an HTML comment on line {line} holds instruction-like text",
                line,
                f"L{line}",
                "a comment, invisible when rendered, mentions instructions, secrets or commands",
            )
        if end < 0:
            if body.strip() and not (fenced and line in fenced):
                add(
                    "agent-hidden-comment",
                    "medium",
                    f"an HTML comment on line {line} is never closed and hides the rest",
                    line,
                    f"L{line}:open",
                    "an unterminated HTML comment",
                )
            return
        pos = end + 3


__all__ = ["MCP_SERVER", "analyze_text", "broad_tool", "tool_tokens"]
