"""Read the text out of a framed tool-result field (the frame is hunt-hardening door 1)."""

from __future__ import annotations

import re

_FRAME = re.compile(
    r"\A\[\[ASSAY-DATA nonce=([0-9a-f]{32}) field=\w+\]\]\n(.*)\n\[\[END-ASSAY-DATA nonce=\1\]\]\Z",
    re.S,
)


def unframe(text: str) -> str:
    m = _FRAME.match(text)
    assert m, text
    return m.group(2)
