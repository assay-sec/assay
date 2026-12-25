"""Grounding S1 (door 2): what the `openai` driver does with a reply it cannot trust. Pure
functions, no model, no network: staged repair of a tool call's argument text, the failure
classes, and the degeneracy test for text that loops.

Repair is cosmetic only. It never closes an open delimiter, adds a key or a value, or builds an
object when every stage fails (criterion 2): a reply cut at the token limit is a failure, not
something to guess at."""

from __future__ import annotations

import json
import re
import zlib
from dataclasses import dataclass, field
from typing import Any

CLASSES = ("invalid", "truncated", "not_object", "degenerate", "repaired")
MARKER = "[reply discarded: degenerate output]"
MAX_CONSECUTIVE = 3
MAX_PER_RUN = 10
MIN_BYTES = 400  # the ratio test needs this much text
RATIO = 12  # compressed size at most one twelfth of the size
TAIL = 1000  # the repeat test reads the last 1000 characters
UNIT = 64
REPEATS_TEXT = 10
REPEATS_ARGUMENTS = 40
EXCERPT = 200
# a value in one of these fields, at any depth (string, list or object), is a PoC, a payload, a
# shell command or a quoted snippet: long runs in it are legitimate (review P4)
PAYLOAD_KEYS = frozenset({"poc", "payload", "body", "data", "cmd", "command", "script", "snippet"})
# a run of one of these characters is a Markdown rule or a banner, not a loop
DECORATION = frozenset("-=*#_.~+|")
DECORATION_RUN = 1000  # a run up to this long is a rule, not a loop; a longer one still counts
_RULE = re.compile(r"([-=*#_.~+|])\1{3,}")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_FENCE_OPEN = re.compile(r"^```[A-Za-z0-9_-]*")


@dataclass
class Parsed:
    """The outcome of reading one tool call's argument text."""

    arguments: dict[str, Any] | None
    stages: list[int] = field(default_factory=list)
    failure: str | None = None  # invalid | truncated | not_object


def unusable_reason(count: int, classes: list[str]) -> str:
    return f"model output unusable: {count} structured failures ({', '.join(classes)})"


def nudge_text(failure_class: str) -> str:
    return f"Your last reply was discarded ({failure_class}). Reply with one valid tool call."


def error_text(failure_class: str) -> str:
    return f"tool arguments were not valid JSON ({failure_class})"


def _load(text: str) -> Any:
    return json.loads(text, strict=False)


def _scan(text: str, start: int = 0) -> tuple[bool, list[str], int | None]:
    """Walk `text` from `start` with string and escape awareness. Returns whether it ends inside
    a string, the stack of open delimiters and the index where the first delimiter closed."""
    stack: list[str] = []
    in_string = escaped = False
    closed: int | None = None
    for i in range(start, len(text)):
        ch = text[i]
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            stack.append(ch)
        elif ch in "}]" and stack:
            stack.pop()
            if not stack and closed is None:
                closed = i
    return in_string, stack, closed


def strip_cosmetics(text: str) -> str:
    """Stage 1: a Markdown code fence, a BOM and control characters (tab and newlines stay)."""
    out = text.replace("﻿", "").strip()
    out = _FENCE_OPEN.sub("", out, count=1) if out.startswith("```") else out
    if out.rstrip().endswith("```"):
        out = out.rstrip()[:-3]
    return _CONTROL.sub("", out).strip()


def extract_object(text: str) -> str:
    """Stage 2: from the first `{` to its matching `}`; the text unchanged when there is none."""
    start = text.find("{")
    if start < 0:
        return text
    _, _, closed = _scan(text, start)
    return text if closed is None else text[start : closed + 1]


def drop_trailing_commas(text: str) -> str:
    """Stage 3: a comma before `}` or `]` (outside strings)."""
    out: list[str] = []
    in_string = escaped = False
    for i, ch in enumerate(text):
        if in_string:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == ",":
            rest = text[i + 1 :].lstrip()
            if rest[:1] in ("}", "]"):
                continue
        out.append(ch)
    return "".join(out)


def _opened_and_cut(text: str) -> bool:
    """The text ends inside an open string or delimiter (counted from its first brace)."""
    starts = [i for i in (text.find("{"), text.find("[")) if i >= 0]
    if not starts:
        return False
    in_string, stack, _ = _scan(text, min(starts))
    return in_string or bool(stack)


def read_arguments(raw: str | None, finish_reason: str | None = None) -> Parsed:
    """Criteria 1 to 4: the object of a tool call's `arguments`, repaired when that is safe."""
    text = raw if raw and raw.strip() else "{}"
    try:
        value = _load(text)
    except json.JSONDecodeError:
        pass
    else:
        if isinstance(value, dict):
            return Parsed(value)
        return Parsed(None, failure="not_object")
    if finish_reason == "length":
        return Parsed(None, failure="truncated")  # criterion 4: no repair of a cut reply
    stages: list[int] = []
    current = text
    for number, stage in ((1, strip_cosmetics), (2, extract_object), (3, drop_trailing_commas)):
        changed = stage(current)
        if changed != current:
            stages.append(number)
            current = changed
        try:
            value = _load(current)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            return Parsed(value, stages)
        return Parsed(None, failure="not_object")
    return Parsed(None, failure="truncated" if _opened_and_cut(current) else "invalid")


def _repeats(text: str, times: int) -> bool:
    tail = text[-TAIL:]
    for match in re.finditer(rf"(.{{1,{UNIT}}}?)\1{{{times - 1},}}", tail, re.DOTALL):
        unit = match.group(1)
        if not unit.strip():
            continue
        if len(set(unit)) == 1 and unit[0] in DECORATION:
            continue
        return True
    return False


def _short_rules(text: str) -> str:
    """The text with each run of one decoration character up to `DECORATION_RUN` long cut to
    three characters, so a 450-dash Markdown rule does not look like a loop."""
    return _RULE.sub(
        lambda m: m.group(1) * 3 if len(m.group()) <= DECORATION_RUN else m.group(), text
    )


def _compressed(text: str) -> bool:
    text = _short_rules(text)
    data = text.encode("utf-8", errors="replace")
    return len(data) >= MIN_BYTES and len(zlib.compress(data)) * RATIO <= len(data)


def degenerate_text(text: str) -> bool:
    """Criterion 5 for a reply's text: highly compressible, or a short unit repeated 10 times."""
    return _compressed(text) or _repeats(text, REPEATS_TEXT)


def _without_payload(value: Any) -> Any:
    """`value` with whatever sits under a `PAYLOAD_KEYS` key, at any depth, emptied."""
    if isinstance(value, dict):
        return {k: "" if k in PAYLOAD_KEYS else _without_payload(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_without_payload(v) for v in value]
    return value


def degenerate_arguments(raw: str | None, parsed: Parsed | None = None) -> bool:
    """Criterion 5 for a tool call's argument text. Whatever sits under a PoC, payload, command
    or snippet field, at any depth, is left out of both tests (a legitimate `../` x 10, `A` x 600
    or a `curl -d AAAA...` command), and the repeat test needs 40 repeats. Text that is no object
    is tested as a whole."""
    text = raw or ""
    parsed = parsed or read_arguments(text)
    if parsed.arguments is not None:
        text = json.dumps(_without_payload(parsed.arguments), ensure_ascii=False)
    return _compressed(text) or _repeats(text, REPEATS_ARGUMENTS)


def excerpt(text: str) -> str:
    return text[:EXCERPT]
