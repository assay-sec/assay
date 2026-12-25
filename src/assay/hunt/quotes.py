"""hunt-hardening S5 (AD-381, AD-383): a candidate's evidence quotes are looked up in what the
recorder saw. The check labels a finding and never drops it; a body Assay cannot read is
`not_assessed`, never `not_found`. The quote text is never stored. Pure: the masking function and
the exchanges are handed in."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any
from urllib.parse import urlsplit

FOUND, NOT_FOUND, NOT_ASSESSED, NONE_GIVEN = "found", "not_found", "not_assessed", "none_given"

MAX_ITEMS = 5
QUOTE_MIN, QUOTE_MAX, PATH_MAX = 8, 500, 500
METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
RULE = "evidence is at most 5 items of {method, path, quote}; quote is 8 to 500 characters"
HEAD_MAX = 65536

# recorder body state -> the not-assessed detail
_DETAIL = {
    "binary": "body_binary",
    "encoding_stacked": "encoding_stacked",
    "encoding_unsupported": "encoding_unsupported",
    "unreadable": "body_unreadable",
}
PROVES = "a found quote shows the recorded response holds the text, not that the exploit works"


def normalise(text: str) -> str:
    """Every run of Unicode whitespace becomes one space, the ends are trimmed, case is kept."""
    return " ".join(text.split())


def validate_evidence(value: Any) -> list[dict[str, str]] | None:
    """The cleaned list (empty when omitted), or None when malformed (criterion 44)."""
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > MAX_ITEMS:
        return None
    out: list[dict[str, str]] = []
    for item in value:
        if not isinstance(item, dict):
            return None
        method, path, quote = item.get("method"), item.get("path"), item.get("quote")
        if not isinstance(method, str) or method not in METHODS:
            return None
        if not isinstance(path, str) or not path.startswith("/") or len(path) > PATH_MAX:
            return None
        if not isinstance(quote, str) or not QUOTE_MIN <= len(normalise(quote)) <= QUOTE_MAX:
            return None
        out.append({"method": method, "path": path, "quote": quote})
    return out


def _body_text(exchange: Mapping[str, Any]) -> str:
    decoded = exchange.get("resp_body_decoded")
    return decoded if isinstance(decoded, str) else str(exchange.get("resp_body_head") or "")


def check_run(
    quote: str, method: str, path: str, exchanges: Sequence[Mapping[str, Any]] | None,
    mask: Callable[[str], str],
) -> tuple[str, str | None]:  # fmt: skip
    """The state of one quote in one run: `exchanges` are those of the run's label, or None when
    the run's traffic was not recorded (criteria 49, 50, 54)."""
    if exchanges is None:
        return NOT_ASSESSED, "not_recorded"
    want = path.split("?", 1)[0]
    here = [
        e
        for e in exchanges
        if str(e.get("method") or "").upper() == method
        and urlsplit(str(e.get("path"))).path == want
    ]
    if not here:
        return NOT_ASSESSED, "no_exchange_at_location"
    needle = normalise(mask(quote))
    detail: str | None = None
    for e in here:
        state = e.get("resp_body_state", "readable")
        if state == "readable":
            if needle in normalise(mask(_body_text(e))):
                return FOUND, None
            cut = e.get("resp_body_truncated")
            if cut is None:
                cut = len(str(e.get("resp_body_head") or "")) >= HEAD_MAX
            if cut:
                detail = detail or "body_truncated"
        else:
            detail = detail or _DETAIL.get(str(state), "body_unreadable")
    return (NOT_ASSESSED, detail) if detail else (NOT_FOUND, None)


def combine(states: Sequence[tuple[str, str | None]]) -> tuple[str, str | None]:
    """Fail closed (criterion 51): `found` needs every state found; else `not_found` when any is;
    else `not_assessed` with the first detail."""
    if states and all(s == FOUND for s, _ in states):
        return FOUND, None
    if any(s == NOT_FOUND for s, _ in states):
        return NOT_FOUND, None
    return NOT_ASSESSED, next((d for s, d in states if s == NOT_ASSESSED and d), "not_recorded")


def check_candidate(
    evidence: Sequence[Mapping[str, str]],
    runs: Sequence[Sequence[Mapping[str, Any]] | None],
    mask: Callable[[str], str],
) -> dict[str, Any]:
    """`poc.quotes` of one candidate: one entry of `runs` per passing run (its exchanges, or None
    when not recorded). The quote text is never in the result."""
    if not evidence:
        return {
            "result": NONE_GIVEN, "checked": 0, "found": 0, "not_found": 0, "not_assessed": 0,
            "items": [],
        }  # fmt: skip
    items: list[dict[str, Any]] = []
    for q in evidence:
        per_run = [check_run(q["quote"], q["method"], q["path"], r, mask) for r in runs]
        state, detail = combine(per_run) if per_run else (NOT_ASSESSED, "not_recorded")
        items.append(
            {"method": q["method"], "path": q["path"].split("?", 1)[0], "state": state,
             "detail": detail}
        )  # fmt: skip
    result, _ = combine([(i["state"], i["detail"]) for i in items])
    counts = {k: sum(1 for i in items if i["state"] == k) for k in (FOUND, NOT_FOUND, NOT_ASSESSED)}
    return {"result": result, "checked": len(items), **counts, "items": items}


def label(quotes: Mapping[str, Any] | None) -> str:
    """The words shown beside a finding (criterion 52); empty for `none_given` or an older one."""
    if not isinstance(quotes, Mapping):
        return ""
    result = quotes.get("result")
    if result == FOUND:
        return f"quotes: {quotes.get('found')}/{quotes.get('checked')} found"
    if result == NOT_FOUND:
        return f"quotes: {quotes.get('not_found')} not found in the recording"
    if result == NOT_ASSESSED:
        details = [i.get("detail") for i in quotes.get("items") or [] if i.get("detail")]
        return f"quotes: not assessed ({details[0] if details else 'not_recorded'})"
    return ""
