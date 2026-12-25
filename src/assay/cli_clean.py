"""Terminal-safe text: control and bidirectional characters made inert. Split out of `cli_chat`
(scan-speed S5) so commands that only need `clean` do not import the chat engine and the model
SDKs behind it."""

from __future__ import annotations

import unicodedata

REPLACEMENT = "\N{REPLACEMENT CHARACTER}"

# bidirectional and format controls that reorder or hide text in a terminal
BIDI = frozenset(
    {0x061C, 0x200E, 0x200F, 0xFEFF} | set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
)


def clean(text: object) -> str:
    """The text with every control character (C0, DEL and C1) except newline and tab, and every
    bidirectional or format control (U+061C, U+200E, U+200F, U+202A-U+202E, U+2066-U+2069,
    U+FEFF), replaced by U+FFFD, so an escape sequence or a right-to-left override in model or
    target text prints as inert characters (F3, review P8)."""
    return "".join(
        REPLACEMENT
        if ord(ch) in BIDI or (ch not in "\n\t" and unicodedata.category(ch) == "Cc")
        else ch
        for ch in str(text)
    )
