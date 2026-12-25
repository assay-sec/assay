"""Line resolution for a hunter candidate (grounding S3, criteria 28-32): find the quoted
snippet in the source file and say which line the candidate belongs to. Pure: the caller reads
the file. The snippet is untrusted data; it is compared as text and never executed or stored."""

from __future__ import annotations

from dataclasses import dataclass, field

SNIPPET_MAX_CHARS = 2000
SNIPPET_MAX_LINES = 30
PARTIAL_MIN_CHARS = 12  # non-space characters a single line needs to anchor a partial match


@dataclass
class Resolution:
    line: int  # what `location.line` becomes
    id_line: int  # what feeds the finding id (door 5): only an exact match moves it
    resolution: str  # exact, approximate or reported
    reported_line: int | None
    gaps: list[str] = field(default_factory=list)


def snippet_state(snippet: object) -> str:
    """`absent` (None, or only whitespace), `ok`, or `bad` (not a string, over 2000 characters or
    over 30 lines)."""
    if snippet is None:
        return "absent"
    if not isinstance(snippet, str):
        return "bad"
    if len(snippet) > SNIPPET_MAX_CHARS or len(snippet.splitlines()) > SNIPPET_MAX_LINES:
        return "bad"
    return "ok" if snippet.strip() else "absent"


def _normal(lines: list[str]) -> list[tuple[int, str]]:
    """The non-blank lines as `(line number, stripped text)`; indentation, trailing whitespace
    and CRLF do not matter."""
    return [(n, text.strip()) for n, text in enumerate(lines, 1) if text.strip()]


def locate(lines: list[str], snippet: str, reported_line: int) -> Resolution:
    wanted = [text for _, text in _normal(snippet.splitlines())]
    have = _normal(lines)
    texts = [text for _, text in have]
    size = len(wanted)
    matches = [
        have[i][0] for i in range(len(have) - size + 1) if wanted and texts[i : i + size] == wanted
    ]
    if len(matches) == 1:
        return Resolution(matches[0], matches[0], "exact", reported_line)
    if matches:
        if reported_line in matches:
            return Resolution(reported_line, reported_line, "exact", reported_line)
        return Resolution(
            reported_line, reported_line, "approximate", reported_line, ["snippet_ambiguous"]
        )
    counts: dict[str, int] = {}
    for text in texts:
        counts[text] = counts.get(text, 0) + 1
    best: str | None = None
    for text in wanted:
        if len("".join(text.split())) < PARTIAL_MIN_CHARS or counts.get(text) != 1:
            continue
        if best is None or len(text) > len(best):
            best = text
    if best is not None:
        found = have[texts.index(best)][0]
        return Resolution(found, reported_line, "approximate", reported_line, ["snippet_partial"])
    return Resolution(
        reported_line, reported_line, "approximate", reported_line, ["snippet_unmatched"]
    )
