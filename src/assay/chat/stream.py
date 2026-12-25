"""Streaming text of a chat turn (web-ux door 4, criterion 13). The driver sends partial text; this
module decides what may be shown. The masking runs over the text accumulated so far, never over
one delta alone, and the tail that could still turn into a registered value (or into a credential
the pattern pass recognises) is held back until more text arrives or the turn ends. Pure."""

from __future__ import annotations

import bisect
import re
from typing import Any

from assay.redact import Redactor, mask_secrets

# a word still being typed is held back whole, up to this many characters, so the pattern pass
# (AWS ids, bearer tokens, key=value) sees a complete token before it is shown
HOLD_WORD_CHARS = 200


class DeltaMasker:
    """`feed(delta)` returns the newly safe, masked text; `finish()` the rest."""

    def __init__(self, redactor: Redactor) -> None:
        self.redactor = redactor
        self.raw = ""
        self.sent = ""  # the masked text already given out
        self._cache_for = -1
        self._cache: tuple[frozenset[str], re.Pattern[str] | None, int] = (frozenset(), None, 0)
        self._sorted: list[str] = []

    def _mask(self, text: str) -> str:
        return mask_secrets(self.redactor.text(text))

    def _prefixes(self) -> tuple[frozenset[str], re.Pattern[str] | None, int]:
        """(proper prefixes shorter than 8 characters, a pattern for the 8-character starts, the
        longest form) of the registered forms; rebuilt only when the forms change."""
        generation = self.redactor.generation
        if self._cache_for != generation:
            forms = self.redactor.all_forms
            short = {f[:k] for f in forms for k in range(1, min(8, len(f)))}
            self._cache = (
                frozenset(short),
                self.redactor.prefix_regex(),
                max((len(f) for f in forms), default=0),
            )
            self._cache_for = generation
            self._sorted = sorted(forms)
        return self._cache

    def _is_prefix(self, tail: str) -> bool:
        """Whether `tail` is a proper prefix of a registered form (bisect over the sorted forms)."""
        i = bisect.bisect_left(self._sorted, tail)
        while i < len(self._sorted) and self._sorted[i].startswith(tail):
            if len(self._sorted[i]) > len(tail):
                return True
            i += 1
        return False

    def _safe_end(self) -> int:
        raw = self.raw
        end = len(raw)
        # the trailing run without whitespace is an unfinished word
        stripped = raw.rstrip()
        if len(stripped) == len(raw):
            start = len(raw)
            while start > 0 and not raw[start - 1].isspace() and len(raw) - start < HOLD_WORD_CHARS:
                start -= 1
            end = start
        # the longest tail that is a proper prefix of a registered value
        short, eights, longest = self._prefixes()
        tail = 0
        window = raw[max(0, len(raw) - longest + 1) :] if longest else ""
        for size in range(min(7, len(window)), 0, -1):
            if window[-size:] in short:
                tail = size
                break
        if eights is not None:
            for m in eights.finditer(window):  # a longer tail starts with one of them
                if len(window) - m.start() <= tail:
                    break
                if self._is_prefix(window[m.start() :]):
                    tail = len(window) - m.start()
                    break
        end = min(end, len(raw) - tail)
        # the cut must not fall inside a registered value already complete in the text (a value
        # with spaces whose last word is still being typed): cut before it, so the masking sees it
        spans = self.redactor.spans(raw)
        moved = True
        while moved:
            moved = False
            for start, stop in spans:
                if start < end < stop:
                    end, moved = start, True
        return end

    def _emit_upto(self, end: int) -> str:
        masked = self._mask(self.raw[:end])
        if not masked.startswith(self.sent):
            return ""  # an earlier masking changed: wait, the final text replaces the deltas
        out = masked[len(self.sent) :]
        self.sent = masked
        return out

    def feed(self, delta: str) -> str:
        self.raw += delta
        return self._emit_upto(self._safe_end())

    def finish(self) -> str:
        return self._emit_upto(len(self.raw))


def partial_text(event: dict[str, Any]) -> tuple[str, str | None] | None:
    """`(kind, value)` for a Claude Code partial-message event, or None when it is another event.
    kind: `start` (a new message, value = its id), `delta` (value = the text), `stop`. The shape is
    `{"type": "stream_event", "event": {"type": "content_block_delta", "delta":
    {"type": "text_delta", "text": ...}}}`; any other shape is ignored (the turn's full text
    still arrives in the `assistant` event)."""
    if event.get("type") != "stream_event":
        return None
    inner = event.get("event")
    if not isinstance(inner, dict):
        return None
    kind = inner.get("type")
    if kind == "message_start":
        message = inner.get("message")
        return "start", str(message.get("id")) if isinstance(message, dict) else None
    if kind == "content_block_delta":
        delta = inner.get("delta")
        if isinstance(delta, dict) and delta.get("type") == "text_delta":
            text = delta.get("text")
            return ("delta", text) if isinstance(text, str) else None
        return None
    if kind in ("content_block_stop", "message_stop"):
        return "stop", None
    return None
