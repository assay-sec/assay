"""Fetched text is untrusted data (criterion 16): neutralise, mask, cap. Pure."""

from __future__ import annotations

import unicodedata
from typing import Any

SUMMARY_CAP = 280
CWE_NAME_CAP = 120
_DROP = {"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"}  # controls, bidi and format marks, specials


def clean(value: Any, cap: int) -> str | None:
    """A string with every control, format (zero-width, bidi override) and line character
    removed, whitespace collapsed, credentials masked, then cut at `cap`; None for a non-string."""
    if not isinstance(value, str):
        return None
    from assay.notes import mask_text  # lazy: notes imports the report, which imports sarif

    spaced = "".join(" " if ch in "\t\n\r\x0b\x0c" else ch for ch in value[: cap * 20])
    kept = "".join(ch for ch in spaced if unicodedata.category(ch) not in _DROP)
    return mask_text(" ".join(kept.split()))[:cap]
