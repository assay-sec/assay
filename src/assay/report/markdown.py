"""The restricted Markdown of a fix guide (door 1, criteria 18 and 22). Pure.

`truncate_guide` enforces the caps (5 steps, 250 words, one code block). `parse_guide` turns the
text into blocks the page builds with `textContent`: paragraph, list, code block, and inline
`strong`, `em` and `code`. There is no link, image or HTML node: everything else, a `<script>`
tag and a `[x](javascript:...)` link included, stays literal text."""

from __future__ import annotations

import re
from typing import Any

MAX_STEPS = 5
MAX_WORDS = 250
MAX_CODE_BLOCKS = 1
MAX_CODE_LINES = 20  # 'short': the same cap as an excerpt sent to the model
TRUNCATED = "(truncated)"

_FENCE = re.compile(r"^\s*```")
_ITEM = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s+(.*)$")
_ORDERED = re.compile(r"^\s*\d+[.)]\s+")
_INLINE = re.compile(r"(\*\*.+?\*\*|`[^`]+`|\*[^*\s][^*]*?\*|(?<!\w)_[^_\s][^_]*?_(?!\w))")


def truncate_guide(text: str) -> str:
    """Cut `text` to at most MAX_STEPS list items, MAX_WORDS words outside the code block and
    MAX_CODE_BLOCKS code block, closing an open fence and ending with `(truncated)` when anything
    was cut."""
    out: list[str] = []
    in_code, blocks, steps, words, cut = False, 0, 0, 0, False
    code_lines = 0
    for line in text.strip().splitlines():
        if _FENCE.match(line):
            if not in_code and blocks >= MAX_CODE_BLOCKS:
                cut = True
                break
            if not in_code:
                blocks += 1
                code_lines = 0
            in_code = not in_code
            out.append(line)
            continue
        if in_code:
            code_lines += 1
            if code_lines > MAX_CODE_LINES:
                cut = True
            else:
                out.append(line)
            continue
        if _ITEM.match(line):
            steps += 1
            if steps > MAX_STEPS:
                cut = True
                break
        tokens = line.split()
        if words + len(tokens) > MAX_WORDS:
            keep = tokens[: max(MAX_WORDS - words, 0)]
            if keep:
                out.append(" ".join(keep))
            cut = True
            break
        words += len(tokens)
        out.append(line)
    if in_code:
        out.append("```")
    body = "\n".join(out).rstrip()
    return f"{body}\n\n{TRUNCATED}" if cut else body


def guide_violation(text: str) -> str | None:
    """Why `text` breaks the door-1 caps (more than MAX_STEPS list items, a code block of more than
    MAX_CODE_LINES lines), or None. `truncate_guide` cuts; the text drivers reject instead."""
    in_code, steps, lines = False, 0, 0
    for line in text.strip().splitlines():
        if _FENCE.match(line):
            in_code, lines = not in_code, 0
        elif in_code:
            lines += 1
            if lines > MAX_CODE_LINES:
                return f"code block longer than {MAX_CODE_LINES} lines"
        elif _ITEM.match(line):
            steps += 1
    if steps > MAX_STEPS:
        return f"more than {MAX_STEPS} steps"
    return None


def _inline(text: str) -> list[dict[str, str]]:
    spans: list[dict[str, str]] = []
    pos = 0
    for m in _INLINE.finditer(text):
        if m.start() > pos:
            spans.append({"t": "text", "v": text[pos : m.start()]})
        token = m.group(0)
        if token.startswith("**"):
            spans.append({"t": "strong", "v": token[2:-2]})
        elif token.startswith("`"):
            spans.append({"t": "code", "v": token[1:-1]})
        else:
            spans.append({"t": "em", "v": token[1:-1]})
        pos = m.end()
    if pos < len(text):
        spans.append({"t": "text", "v": text[pos:]})
    return spans


def parse_guide(text: str) -> list[dict[str, Any]]:
    """Blocks: `{"t": "p", "i": spans}`, `{"t": "ul"|"ol", "items": [spans, ...]}`,
    `{"t": "code", "v": text}`."""
    blocks: list[dict[str, Any]] = []
    para: list[str] = []
    code: list[str] | None = None

    def flush() -> None:
        if para:
            blocks.append({"t": "p", "i": _inline(" ".join(para))})
            para.clear()

    for line in text.splitlines():
        if _FENCE.match(line):
            if code is None:
                flush()
                code = []
            else:
                blocks.append({"t": "code", "v": "\n".join(code)})
                code = None
            continue
        if code is not None:
            code.append(line)
            continue
        item = _ITEM.match(line)
        if item:
            flush()
            kind = "ol" if _ORDERED.match(line) else "ul"
            if blocks and blocks[-1]["t"] == kind:
                blocks[-1]["items"].append(_inline(item.group(1)))
            else:
                blocks.append({"t": kind, "items": [_inline(item.group(1))]})
        elif line.strip():
            para.append(line.strip())
        else:
            flush()
    if code is not None:
        blocks.append({"t": "code", "v": "\n".join(code)})
    flush()
    return blocks
