"""Strict checks and one sanitizer for what the registry takes from a run (AD-261, door 1).

`findings.json` and `inventory.json` sit in the scanned repository's run folder, so their author
can plant them: every field the snapshot uses is checked here, and a document that fails is
refused whole (`Refused`, one line) before anything is written. Pure: no I/O."""

from __future__ import annotations

import re
import unicodedata

MAX_DEPENDENCIES = 20_000
MAX_SNAPSHOT_BYTES = 2 * 1024 * 1024
MAX_INVENTORY_BYTES = 64 * 1024 * 1024
MAX_NAME = 300
MAX_VERSION = 128
MAX_LABEL = 120
MAX_PATH = 1024
MAX_DATE = 40
MAX_ASSAY_VERSION = 40
MAX_ID = 64

_COMMIT = re.compile(r"[0-9a-fA-F]{7,64}")
_ISO = re.compile(
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:Z|[+-]\d{2}:?\d{2})?"
)
# control (Cc), format (Cf: bidi marks, zero width), line and paragraph separators
_BAD_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})


class Refused(ValueError):
    """The document cannot be turned into a snapshot; the message is one line."""


def clean(value: str) -> str:
    """The text without control, format (bidi, zero width), line-separator or unassigned
    characters."""
    return "".join(c for c in value if unicodedata.category(c) not in _BAD_CATEGORIES)


def printable(value: str) -> bool:
    return clean(value) == value and value == value.strip()


def clean_text(value: object, limit: int) -> str:
    """A label or a path for the snapshot: sanitized, bounded, never an error."""
    text = clean(value) if isinstance(value, str) else ""
    return text[:limit]


def bounded(value: object, what: str, limit: int) -> str:
    """A required string that is printable and at most `limit` characters, else `Refused`."""
    if not isinstance(value, str) or not value or len(value) > limit or not printable(value):
        raise Refused(f"{what} is not a printable string of at most {limit} characters")
    return value


def optional(value: object, what: str, limit: int, pattern: re.Pattern[str] | None) -> str | None:
    if value is None:
        return None
    text = bounded(value, what, limit)
    if pattern is not None and not pattern.fullmatch(text):
        raise Refused(f"{what} has an unexpected form")
    return text


def finished_at(value: object) -> str | None:
    return optional(value, "run.finished_at", MAX_DATE, _ISO)


def commit(value: object) -> str | None:
    return optional(value, "target.commit", 64, _COMMIT)


def assay_version(value: object) -> str | None:
    return optional(value, "run.assay_version", MAX_ASSAY_VERSION, None)
