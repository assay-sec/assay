"""Pure rules of the access probes, standard library only (access-probes, AD-329).

The probe program (`agent.py`) imports this file, so it is copied into the probe container next to
the program; nothing here reads the network or a file. The same functions are what the tests and
the replay use, so the verdict a probe reaches and the verdict its replay checks are one rule.

Records are the plain dicts the probe program returns: `status`, `length`, `norm_len`,
`similarity`, `location` (a path), `acao` and `acac` (CORS header values). No body is in one."""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Mapping, Sequence
from typing import Any

SIMILARITY_MIN = 0.90
MIN_BODY = 20  # a baseline body shorter than this (normalised) says nothing
BODY_READ = 65536

RULE_BOLA = "controls-bola"
RULE_JWT_NONE = "controls-jwt-none-accepted"
RULE_JWT_SIGNATURE = "controls-jwt-signature-unchecked"
RULE_CORS_REFLECTED = "controls-cors-reflected-credentials"
RULE_CORS_NULL = "controls-cors-null-credentials"

ACCESS_RULES = (
    RULE_BOLA,
    RULE_JWT_NONE,
    RULE_JWT_SIGNATURE,
    RULE_CORS_REFLECTED,
    RULE_CORS_NULL,
)
GATED_RULES = (RULE_BOLA, RULE_JWT_NONE, RULE_JWT_SIGNATURE)  # CORS never gates by default

CORS_ORIGIN = "https://assay-probe.invalid"
NONE_LABELS = ("none", "None", "NONE")  # the `alg` spellings the JWT probe sends
SIGNATURE_LABEL = "signature"

_ISO = re.compile(
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?",
)
_EPOCH = re.compile(r"(?<!\d)(?:\d{13}|\d{10})(?!\d)")
# hex or base64 runs of 24 characters or more, with or without a digit (criterion 13)
_RUN = re.compile(r"[A-Za-z0-9+/_-]{24,}={0,2}")
_WORD = re.compile(r"\w+")


def normalise(text: str) -> str:
    """The body without what changes on every request: timestamps, epoch numbers and long
    token-like runs (criterion 13)."""
    for pattern in (_ISO, _EPOCH, _RUN):
        text = pattern.sub(" ", text)
    return " ".join(text.split())


def similarity(a: str, b: str) -> float:
    """Dice coefficient over the sets of lower-cased word tokens of the normalised bodies."""
    left = set(_WORD.findall(normalise(a).lower()))
    right = set(_WORD.findall(normalise(b).lower()))
    if not left and not right:
        return 1.0
    if not left or not right:
        return 0.0
    return 2 * len(left & right) / (len(left) + len(right))


def ok(status: Any) -> bool:
    return isinstance(status, int) and 200 <= status < 300


def same(rec: Mapping[str, Any] | None) -> bool:
    """A 2xx answer whose body is at least 0.90 similar to the baseline."""
    sim = (rec or {}).get("similarity")
    return rec is not None and ok(rec.get("status")) and sim is not None and sim >= SIMILARITY_MIN


def anonymous_state(anon: Mapping[str, Any] | None, login_words: Sequence[str]) -> str:
    """`refused`, `public` (the same data without credentials) or `undecided` (404, 5xx, no
    answer, a redirect that is not to a login page): criterion 15."""
    status = (anon or {}).get("status")
    if anon is None or not isinstance(status, int):
        return "undecided"
    if status in (401, 403):
        return "refused"
    if 300 <= status < 400:
        where = str(anon.get("location") or "").lower()
        return "refused" if any(w in where for w in login_words) else "undecided"
    if ok(status):
        return "public" if same(anon) else "refused"
    return "undecided"


def bola_state(
    user: Mapping[str, Any] | None,
    other: Mapping[str, Any] | None,
    anon: Mapping[str, Any] | None,
    login_words: Sequence[str],
) -> str:
    """`finding`, `none`, `public` or `undecided` for one object URL (criteria 14 and 15). The
    baseline of `user` (2xx and a body of at least 20 characters) is the caller's gate."""
    if not same(other):
        return "none"
    state = anonymous_state(anon, login_words)
    return {"refused": "finding", "public": "public"}.get(state, "undecided")


def baseline_ok(user: Mapping[str, Any] | None) -> bool:
    return (
        user is not None and ok(user.get("status")) and int(user.get("norm_len") or 0) >= MIN_BODY
    )


# -- JWT -----------------------------------------------------------------------------------------

_JWT = re.compile(r"[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")


def _b64d(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _header_of(token: str) -> dict[str, Any] | None:
    try:
        head = json.loads(_b64d(token.split(".")[0]))
    except (ValueError, UnicodeDecodeError):
        return None
    return head if isinstance(head, dict) and "alg" in head else None


def find_jwt(text: str) -> str | None:
    """The first JWT in a header line: three dot-separated base64url parts and a JSON header that
    has an `alg` (criterion 19)."""
    for match in _JWT.finditer(text):
        if _header_of(match.group(0)) is not None:
            return match.group(0)
    return None


def tamper_variants(header_line: str) -> list[tuple[str, str, str]]:
    """`(label, header line, tampered token)`: `alg` set to none, None and NONE with an empty
    signature and the payload unchanged, then the first signature byte changed (criterion 21).
    No key, wordlist or claim edit exists here. A session with no JWT gives an empty list."""
    token = find_jwt(header_line)
    if token is None:
        return []
    head_part, payload, signature = token.split(".")
    head = _header_of(token) or {}
    out: list[tuple[str, str, str]] = []
    for label in NONE_LABELS:
        forged = json.dumps({**head, "alg": label}, separators=(",", ":")).encode()
        tampered = f"{_b64e(forged)}.{payload}."
        out.append((label, header_line.replace(token, tampered), tampered))
    try:
        sig = _b64d(signature)
    except ValueError:
        sig = b""
    if sig:
        tampered = f"{head_part}.{payload}.{_b64e(bytes([sig[0] ^ 0x01]) + sig[1:])}"
        out.append((SIGNATURE_LABEL, header_line.replace(token, tampered), tampered))
    return out


def jwt_rules(records: Sequence[Mapping[str, Any]]) -> list[str]:
    """The rules of the tampered requests that were accepted: a 2xx answer at 0.90 or more
    similarity to the untampered answer (criterion 22)."""
    rules: list[str] = []
    for rec in records:
        label = rec.get("label")
        if not same(rec):
            continue
        if label in NONE_LABELS and RULE_JWT_NONE not in rules:
            rules.append(RULE_JWT_NONE)
        elif label == SIGNATURE_LABEL and RULE_JWT_SIGNATURE not in rules:
            rules.append(RULE_JWT_SIGNATURE)
    return rules


# -- CORS ----------------------------------------------------------------------------------------


def cors_rule(label: str, sent: str, rec: Mapping[str, Any]) -> str | None:
    """The rule when the answer reflects the sent origin with credentials (criterion 26): the
    ACAO value equals the origin sent and ACAC is `true` (case-insensitive)."""
    if not ok(rec.get("status")):
        return None
    acao = str(rec.get("acao") or "").strip()
    credentials = str(rec.get("acac") or "").strip().lower() == "true"
    if acao != sent or not credentials:
        return None
    return RULE_CORS_NULL if label == "null" else RULE_CORS_REFLECTED


def cors_wildcard(rec: Mapping[str, Any]) -> bool:
    """`*` with credentials: browsers refuse it, so it is counted and not a finding."""
    return (
        str(rec.get("acao") or "").strip() == "*"
        and str(rec.get("acac") or "").strip().lower() == "true"
    )


# -- the replay's own check ----------------------------------------------------------------------


def replay_holds(spec: Mapping[str, Any], records: Sequence[Mapping[str, Any]]) -> bool:
    """Does the verdict named by `spec["rule"]` hold again on these records (criteria 17, 22)?"""
    rule = spec.get("rule")
    if rule == RULE_BOLA:
        by = {r.get("label"): r for r in records}
        if not baseline_ok(by.get("user")):
            return False
        return (
            bola_state(
                by.get("user"), by.get("other"), by.get("anon"), spec.get("login_words") or ()
            )
            == "finding"
        )
    if rule in (RULE_JWT_NONE, RULE_JWT_SIGNATURE):
        return rule in jwt_rules(records)
    if rule in (RULE_CORS_REFLECTED, RULE_CORS_NULL):
        sent = "null" if rule == RULE_CORS_NULL else CORS_ORIGIN
        return any(
            cors_rule(str(r.get("label")), sent, r) == rule
            for r in records
            if r.get("label") in ("foreign", "null")
        )
    return False
