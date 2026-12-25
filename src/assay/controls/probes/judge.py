"""What the probes' ledger records mean (pure functions: criteria 31 to 36, 38).

Every function takes the records the probe program returned (plain dicts) and returns a
`ProbeResult`. The rule is conservative on both sides: a limiter or a validation message is read
from a closed list, and an answer that cannot be read is `unknown` with the reason, never `passed`
and never `failed`."""

from __future__ import annotations

import json
import re
import statistics
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from assay.controls.probes import shapes as S

RATE = "CTRL-V6.3.1-1"
PASSWORD = "CTRL-V6.2.1-1"  # noqa: S105 (a control id)
HSTS = "CTRL-V3.4.1-1"
LOGOUT = "CTRL-V7.4.1-1"
GIT = "CTRL-V13.4.1-1"
BOLA = "CTRL-V8.2.2-1"  # ASVS 5.0.0 V8.2.2, level 1 (checked against the v5.0.0 release text)

# catalogue entries of kind `probe` that a probe in this module decides (criterion 46 counts them)
PROBE_IMPLEMENTED = frozenset({HSTS, LOGOUT, GIT, BOLA})

RULE_RATE = "controls-no-rate-limit"
RULE_WEAK = "controls-weak-password-accepted"
RULE_ENUM = "controls-user-enumeration"
RULE_HSTS = "controls-hsts-missing"
RULE_LOGOUT = "controls-logout-session-valid"
RULE_GIT = "controls-git-folder-exposed"

REASON_NO_LOGIN = "no login endpoint detected"
REASON_UNREACHABLE = "target not reachable"
REASON_TIMEOUT = "probe timed out"
REASON_AMBIGUOUS = "ambiguous response"

# ZAP alert ids -> the control the observation is evidence for (criterion 36)
ZAP_CONTROL = {
    "10011": "CTRL-V3.3.1-1",  # cookie without the Secure flag
    "10054": "CTRL-V3.3.2-1",  # cookie without SameSite
    "10010": "CTRL-V3.3.4-1",  # cookie without HttpOnly
    "10035": HSTS,  # Strict-Transport-Security header
}


@dataclass
class ProbeResult:
    control: str
    status: str  # passed, failed or unknown
    reason: str
    rule: str | None = None
    severity: str | None = None
    detail: str | None = None  # finding text; no target value in it
    endpoint: str | None = None  # url path
    records: list[dict[str, Any]] = field(default_factory=list)  # the proof (ledger records)
    expected: list[int | None] = field(default_factory=list)  # status sequence a replay must match
    needs_replay: bool = False  # a finding that is `confirmed` only after the replay
    extra: dict[str, Any] = field(default_factory=dict)


def statuses(records: Sequence[Mapping[str, Any]]) -> list[int | None]:
    return [r.get("status") for r in records]


def _unreachable(records: Sequence[Mapping[str, Any]]) -> bool:
    return not records or all(r.get("status") is None for r in records)


def limiter_at(records: Sequence[Mapping[str, Any]]) -> tuple[int, str] | None:
    """`(response number, what it was)` of the first response that limits, or None.

    A lockout TEXT counts when the status is not 2xx, or when it appears after a first response
    that did not have it. A 2xx page that says it from the first answer is help text on the
    form (\"you may be locked out after 5 tries\"), not a limiter."""
    base = bool(records and records[0].get("lockout"))
    for n, r in enumerate(records, start=1):
        status = r.get("status")
        if status in S.LIMIT_STATUSES:
            return n, f"status {status}"
        if r.get("retry_after"):
            return n, "Retry-After header"
        if r.get("lockout") and lockout_counts(status, n == 1, base):
            return n, "lockout text"
    return None


def lockout_counts(status: Any, first: bool, base_has_text: bool) -> bool:
    if isinstance(status, int) and not 200 <= status < 300:
        return True
    return not first and not base_has_text


def rate_limit(path: str, shape: str | None, records: Sequence[Mapping[str, Any]]) -> ProbeResult:
    """Criteria 31 and 32: a limiter within the first 30 attempts passes; none in 30 fails."""
    if _unreachable(records):
        return ProbeResult(RATE, "unknown", REASON_UNREACHABLE, endpoint=path)
    if shape is None:
        return ProbeResult(
            RATE, "unknown", "no request shape reached the login endpoint", endpoint=path
        )
    hit = limiter_at(records)
    if hit is not None:
        n, what = hit
        return ProbeResult(
            RATE,
            "passed",
            f"login attempt {n} was limited ({what})",
            endpoint=path,
            records=list(records),
            extra={"response_number": n},
        )
    sent = len(records)
    if sent < S.MAX_LOGIN_ATTEMPTS:
        return ProbeResult(
            RATE,
            "unknown",
            f"only {sent} of {S.MAX_LOGIN_ATTEMPTS} login attempts fit in "
            f"{int(S.LOGIN_WINDOW_S)} s "
            "and none was limited",
            endpoint=path,
        )
    seen = sorted({str(s) for s in statuses(records) if s is not None})
    return ProbeResult(
        RATE,
        "failed",
        f"{sent} login attempts in the window, none limited (statuses {', '.join(seen)})",
        rule=RULE_RATE,
        severity="medium",
        detail=(
            f"POST {path} accepted {sent} login attempts within {int(S.LOGIN_WINDOW_S)} s with "
            "no 429, 423, Retry-After header or lockout text; a limiter above this window is "
            "not seen by this probe"
        ),
        endpoint=path,
        records=list(records),
        expected=statuses(records),
        needs_replay=True,
    )


def _text(rec: Mapping[str, Any]) -> str:
    return str(rec.get("snippet") or "").lower()


def _json_error(snippet: str) -> bool:
    try:
        data = json.loads(snippet)
    except ValueError:
        return False
    if not isinstance(data, dict):
        return False
    if any(data.get(k) for k in S.JSON_FAILURE_KEYS):
        return True
    return any(data.get(k) is False for k in ("success", "ok"))


def _json_dict(snippet: str) -> dict[str, Any] | None:
    try:
        data = json.loads(snippet)
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def password_outcome(rec: Mapping[str, Any]) -> str:
    """`accepted`, `rejected` or `ambiguous` for one answer to a register or reset request.

    `rejected` only for a validation answer (400, 422, or a 2xx that says so). `accepted` needs a
    strong signal: a 201, a JSON body with a creation shape, a session cookie, or a plain-text or
    empty 2xx with no failure word. A 2xx HTML page is never accepted from a welcome word alone
    (a re-rendered form says "Welcome" and "failed" together). 401, 403, 409, 429, 5xx, a redirect
    without a session and a timeout are `ambiguous`."""
    status = rec.get("status")
    if status is None:
        return "ambiguous"
    snippet = str(rec.get("snippet") or "")
    text = snippet.lower()
    cookies = bool(rec.get("cookies"))
    if status >= 300:
        if status in S.REJECT_STATUSES:
            return "rejected"
        if status < 400 and cookies:
            return "accepted"  # a redirect that starts a session after register
        return "ambiguous"
    data = _json_dict(snippet)
    if any(m in text for m in S.VALIDATION_MARKERS) or _json_error(snippet):
        return "rejected"
    failed = any(m in text for m in S.FAILURE_MARKERS)
    if data is not None:
        if failed:
            return "ambiguous"
        created = data.get("success") is True or any(
            data.get(k) for k in ("id", "token", "user", "userId", "created")
        )
        return "accepted" if created or status == 201 else "ambiguous"
    if failed:
        return "ambiguous"
    html = text.lstrip().startswith("<")
    if status == 201 or (cookies and not html):
        return "accepted"  # an HTML page with a cookie is not enough: every page sets one
    if not text.strip():
        return "accepted"
    if not html and any(m in text for m in S.SUCCESS_MARKERS):
        return "accepted"  # a plain-text reply that says the account was created
    return "ambiguous"


def weak_password(
    path: str,
    strong: Mapping[str, Any] | None,
    weak: Sequence[Mapping[str, Any]],
) -> ProbeResult:
    """Criterion 33. The throwaway strong password must be accepted first, else the endpoint was
    not reached the way a user does and nothing is said about the weak ones."""
    if strong is None or strong.get("status") is None:
        return ProbeResult(PASSWORD, "unknown", REASON_UNREACHABLE, endpoint=path)
    if password_outcome(strong) != "accepted":
        return ProbeResult(
            PASSWORD,
            "unknown",
            f"{REASON_AMBIGUOUS}: a strong password was not clearly accepted",
            endpoint=path,
        )
    outcomes = [password_outcome(r) for r in weak]
    accepted = [r["label"] for r, o in zip(weak, outcomes, strict=False) if o == "accepted"]
    if accepted:
        return ProbeResult(
            PASSWORD,
            "failed",
            f"weak password accepted: {', '.join(accepted)}",
            rule=RULE_WEAK,
            severity="medium",
            detail=f"POST {path} accepted the password(s) {', '.join(accepted)} from the "
            "closed weak list (2xx with no validation message)",
            endpoint=path,
            records=[dict(strong), *[dict(r) for r in weak]],
            expected=[strong.get("status"), *statuses(weak)],
            needs_replay=True,
            extra={
                "accepted": accepted,
                "outcomes": [password_outcome(strong), *outcomes],  # a replay must judge alike
            },
        )
    if len(weak) == len(S.WEAK_PASSWORDS) and all(o == "rejected" for o in outcomes):
        return ProbeResult(
            PASSWORD,
            "passed",
            f"all {len(weak)} weak passwords rejected (statuses "
            f"{', '.join(str(s) for s in sorted(set(statuses(weak))))})",
            endpoint=path,
        )
    return ProbeResult(PASSWORD, "unknown", REASON_AMBIGUOUS, endpoint=path)


def enumeration(
    path: str, existing: Sequence[Mapping[str, Any]], ghost: Sequence[Mapping[str, Any]]
) -> ProbeResult | None:
    """Criterion 35: None when the two groups answer alike (nothing to report). Status or body
    hash differing counts only when each group is stable within itself; the timing difference is
    the difference of the medians, above 200 ms."""
    if _unreachable(existing) or _unreachable(ghost):
        return None
    if limiter_at(existing) or limiter_at(ghost):
        return None  # a limiter answered: the two groups differ because of it, not the user
    if len(existing) < S.TIMING_SAMPLES or len(ghost) < S.TIMING_SAMPLES:
        return None
    why: list[str] = []
    tags: list[str] = []
    es, gs = set(statuses(existing)), set(statuses(ghost))
    if len(es) == 1 and len(gs) == 1 and es != gs:
        why.append(f"status {next(iter(es))} against {next(iter(gs))}")
        tags.append("status")
    eh, gh = {r.get("hash") for r in existing}, {r.get("hash") for r in ghost}
    if not why and len(eh) == 1 and len(gh) == 1 and eh != gh:
        why.append("different response body")
        tags.append("body")
    med_e = statistics.median(int(r.get("ms") or 0) for r in existing)
    med_g = statistics.median(int(r.get("ms") or 0) for r in ghost)
    if abs(med_e - med_g) > S.TIMING_DIFF_MS:
        why.append(f"median time {int(med_e)} ms against {int(med_g)} ms")
        tags.append("timing")
    if not why:
        return None
    return ProbeResult(
        RATE,
        "failed",
        "; ".join(why),
        rule=RULE_ENUM,
        severity="medium",
        detail=f"POST {path} answers an existing and a non-existing user differently: "
        + "; ".join(why),
        endpoint=path,
        records=[*map(dict, existing), *map(dict, ghost)],
        expected=[*statuses(existing), *statuses(ghost)],
        needs_replay=True,
        # no catalogue control of its own: V6.3.1 stays as it is. `discriminators` is what a
        # replay must measure again; a status sequence that repeats proves nothing for a timing
        # or body difference
        extra={"finding_only": True, "discriminators": tags},
    )


def hsts_ok(value: str | None) -> bool:
    if not value:
        return False
    m = re.search(r"max-age\s*=\s*\"?(\d+)", value, re.IGNORECASE)
    return m is not None and int(m.group(1)) >= S.HSTS_MIN_AGE


REASON_HSTS_HTTP = (
    "target is plain http (HSTS only applies over https); check the production TLS endpoint"
)


def hsts(records: Iterable[Mapping[str, Any]], https: bool = False) -> ProbeResult:
    """V3.4.1: the header with `max-age` of at least 31536000 on every observed response.

    Browsers ignore the header over http, so a plain-http target never fails this control: the
    header present everywhere still passes, a missing one is `unknown` with the reason. `https`
    is true only when the recipe's base URL says so."""
    seen = [r for r in records if r.get("status") is not None]
    if not seen:
        return ProbeResult(HSTS, "unknown", REASON_UNREACHABLE)
    missing = [r for r in seen if not hsts_ok(r.get("hsts"))]
    if not missing:
        return ProbeResult(HSTS, "passed", f"header on all {len(seen)} observed responses")
    if not https:
        return ProbeResult(HSTS, "unknown", REASON_HSTS_HTTP)
    first = missing[0]
    return ProbeResult(
        HSTS,
        "failed",
        f"{len(missing)} of {len(seen)} responses without Strict-Transport-Security "
        f"max-age >= {S.HSTS_MIN_AGE}",
        rule=RULE_HSTS,
        severity="low",
        detail=f"{first.get('method')} {first.get('path')} answered {first.get('status')} "
        "without a Strict-Transport-Security header of at least one year",
        endpoint=str(first.get("path")),
    )


_GIT_HEAD = re.compile(r"^(ref:\s*refs/\S+|[0-9a-f]{40})\s*$")


def git_folder(rec: Mapping[str, Any] | None) -> ProbeResult:
    """V13.4.1: `.git/HEAD` answered with git content (a 200 page that is not git passes)."""
    if rec is None or rec.get("status") is None:
        return ProbeResult(GIT, "unknown", REASON_UNREACHABLE)
    status = rec["status"]
    snippet = str(rec.get("snippet") or "").strip()
    if status == 200 and _GIT_HEAD.match(snippet):
        return ProbeResult(
            GIT,
            "failed",
            f"{S.GIT_PATH} returns git content",
            rule=RULE_GIT,
            severity="high",
            detail=f"GET {S.GIT_PATH} answered 200 with a git HEAD reference",
            endpoint=S.GIT_PATH,
            records=[dict(rec)],
            expected=[200],
            needs_replay=True,
        )
    if status >= 500:
        return ProbeResult(GIT, "unknown", f"server error {status} on {S.GIT_PATH}")
    return ProbeResult(GIT, "passed", f"{S.GIT_PATH} answered {status}, not git content")


def logout(
    logout_path: str | None,
    cookies: Sequence[str],
    whoami_path: str | None,
    before: Mapping[str, Any] | None,
    anonymous: Mapping[str, Any] | None,
    after: Mapping[str, Any] | None,
) -> ProbeResult:
    """V7.4.1: only with a logout endpoint, a session cookie and a path that answers differently
    with and without the session. Anything else is `unknown` with the reason."""
    if logout_path is None:
        return ProbeResult(LOGOUT, "unknown", "no logout endpoint detected")
    if not cookies:
        return ProbeResult(LOGOUT, "unknown", "no session cookie observed")
    if whoami_path is None or before is None or anonymous is None or after is None:
        return ProbeResult(LOGOUT, "unknown", "no path that tells a session from none")
    b, a, n = before.get("status"), after.get("status"), anonymous.get("status")
    if b is None or a is None or n is None:
        return ProbeResult(LOGOUT, "unknown", REASON_UNREACHABLE)
    if not (200 <= b < 300) or (200 <= n < 300) or n == b:
        return ProbeResult(LOGOUT, "unknown", "no path that tells a session from none")
    if 200 <= a < 300:
        return ProbeResult(
            LOGOUT,
            "failed",
            f"GET {whoami_path} still answered {a} with the old session after logout",
            rule=RULE_LOGOUT,
            severity="medium",
            detail=f"the session cookie still opened {whoami_path} (status {a}) after "
            f"{logout_path}",
            endpoint=logout_path,
        )
    return ProbeResult(LOGOUT, "passed", f"GET {whoami_path} answered {a} after logout")
