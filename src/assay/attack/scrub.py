"""A stronger scrubber for the code window and the transcript (AD-184). Best effort: it masks what
looks like a credential, it cannot know what is one. Whatever the model reads and whatever the
transcript keeps goes through `text` first, and the lines of any `secret` finding of the same file
are blanked whole, so a remote provider receives masked code, never the scan's own secrets.

Pure functions. It only ever removes information."""

from __future__ import annotations

import math
import re
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from assay.redact import REPLACEMENT, Redactor, mask_secrets

WITHHELD = "[line withheld: a secret was found here]"
_NAMES = r"key|token|secret|passw(?:or)?d|passwd|auth|credential|bearer|api[-_]?key"
# NAME = value, NAME: value, "NAME": "value", header NAME: value, NAME("value"), NAME=("value")
_ASSIGN = re.compile(
    rf"(?i)(?P<head>[\w.\-]{{0,40}}(?:{_NAMES})[\w.\-]{{0,40}}[\"']?\s*(?:[:=]|=>)\s*[\"'(\[]?\s*)"
    r"(?P<value>[^\s\"'`,;)\]}]+)"
)
_CALL = re.compile(
    rf"(?i)(?P<head>\b[\w.]{{0,40}}(?:{_NAMES})[\w.]{{0,40}}\(\s*[\"']?)(?P<value>[^\s\"'`,;)]+)"
)
# a quoted literal of letters and digits only, with both present: ids, keys, base64 blobs
_QUOTED_MIXED = re.compile(r"([\"'])(?P<value>[A-Za-z0-9+_=\-]{12,})\1")
_QUOTED_B64 = re.compile(r"([\"'])[A-Za-z0-9+/]{10,}={1,2}\1")
_TOKEN = re.compile(r"(?<![\w+/=\-])[A-Za-z0-9+_=\-]{20,}(?![\w+/=\-])")


def _entropy(value: str) -> float:
    counts = {c: value.count(c) for c in set(value)}
    return -sum(n / len(value) * math.log2(n / len(value)) for n in counts.values())


def _mixed(value: str) -> bool:
    return any(c.isdigit() for c in value) and any(c.isalpha() for c in value)


def _looks_secret(value: str) -> bool:
    if value == REPLACEMENT.strip("[]") or value.startswith("[REDACTED"):
        return False
    return (_mixed(value) and _entropy(value) >= 3.0) or _entropy(value) >= 4.0


def text(value: str, redactor: Redactor | None = None) -> str:
    """`value` with the Redactor's secrets, the Redactor-independent patterns of `mask_secrets`,
    keyword assignments and call arguments, mixed alphanumeric quoted literals and long
    high-entropy tokens replaced by `[REDACTED]`."""
    out = redactor.text(value) if redactor is not None else value
    out = mask_secrets(out)
    out = _ASSIGN.sub(lambda m: m.group("head") + _mask_if(m.group("head"), m.group("value")), out)
    out = _CALL.sub(lambda m: m.group("head") + _mask_if(m.group("head"), m.group("value")), out)
    out = _QUOTED_MIXED.sub(
        lambda m: (
            f"{m.group(1)}{REPLACEMENT}{m.group(1)}"
            if _mixed(m.group("value")) and _entropy(m.group("value")) >= 2.8
            else m.group(0)
        ),
        out,
    )
    out = _QUOTED_B64.sub(lambda m: f"{m.group(1)}{REPLACEMENT}{m.group(1)}", out)
    return _TOKEN.sub(lambda m: REPLACEMENT if _looks_secret(m.group(0)) else m.group(0), out)


def _mask_if(head: str, value: str) -> str:
    """A value after a credential-looking name: masked when it is a quoted literal or looks like
    a secret; kept when it is an unquoted variable, attribute path or call (code, not data)."""
    if "[REDACTED" in value:
        return value
    quoted = head.rstrip().endswith(('"', "'"))
    if not quoted and re.fullmatch(r"[A-Za-z_][\w.]*[\[(]?", value) and not _looks_secret(value):
        return value
    return REPLACEMENT


def mask_fn(redactor: Redactor | None) -> Callable[[str], str]:
    return lambda value: text(value, redactor)


def secret_lines(findings: Sequence[Mapping[str, Any]], path: str) -> set[int]:
    """Every line the scan's `secret`-kind findings name in `path` (any finding, live or not)."""
    lines: set[int] = set()
    for finding in findings:
        loc = finding.get("location")
        if finding.get("kind") != "secret" or not isinstance(loc, Mapping):
            continue
        if loc.get("path") != path:
            continue
        first = loc.get("line")
        last = loc.get("end_line", first)
        if isinstance(first, int) and not isinstance(first, bool) and first >= 1:
            end = last if isinstance(last, int) and not isinstance(last, bool) else first
            lines.update(range(first, max(first, min(end, first + 200)) + 1))
    return lines


def window(rows: Sequence[tuple[int, str]], withheld: set[int]) -> list[tuple[int, str]]:
    """The code rows with every row whose line a secret finding names blanked whole."""
    return [(n, WITHHELD if n in withheld else line) for n, line in rows]


def walk(value: Any, redactor: Redactor | None = None) -> Any:
    """`text` over every string inside nested mappings and lists (values only), for the
    transcript."""
    if isinstance(value, str):
        return text(value, redactor)
    if isinstance(value, Mapping):
        return {k: walk(v, redactor) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [walk(v, redactor) for v in value]
    return value
