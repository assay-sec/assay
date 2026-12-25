"""Fact oracles for four classes (AD-323, AD-324): whether the class's own fact was seen in the
responses the recorder wrote for a passing replay run. Evidence comes only from the recorder,
never from the PoC's stdout or exit code (criterion 48), and no model is called (criterion 49).
The result labels a finding, it never drops one (criterion 46). Pure.

Closed lists (door 3, permanent once released): check ids and the `no_oracle` / `not_corroborated`
details."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlsplit

CORROBORATED, NOT_CORROBORATED, NO_ORACLE = "corroborated", "not_corroborated", "no_oracle"

SQL_ERROR_SIGNATURE = "sql_error_signature"
REDIRECT_LOCATION_HOST = "redirect_location_host"
REFLECTED_NONCE_UNENCODED = "reflected_nonce_unencoded"
FILE_CONTENT_SIGNATURE = "file_content_signature"
CHECKS = (
    SQL_ERROR_SIGNATURE,
    REDIRECT_LOCATION_HOST,
    REFLECTED_NONCE_UNENCODED,
    FILE_CONTENT_SIGNATURE,
)

CLASS_WITHOUT_ORACLE = "class_without_oracle"
NOT_RECORDED = "not_recorded"
NO_EXCHANGE_AT_LOCATION = "no_exchange_at_location"
SIGNATURE_ABSENT = "signature_absent"
DETAILS = (CLASS_WITHOUT_ORACLE, NOT_RECORDED, NO_EXCHANGE_AT_LOCATION, SIGNATURE_ABSENT)

# oob-canary S3 (AD-360): the out-of-band oracle of a candidate that declared `oob_claim`. Kept
# apart from CHECKS and DETAILS (hunt-proof's pinned closed lists); the schema accepts both.
CANARY_CALLBACK = "canary_callback"
NO_CALLBACK = "no_callback"  # no attributed hit with a replay's own token
CANARY_UNAVAILABLE = "canary_unavailable"  # no receiver to ask

# oracle-precision (AD-445, door 1): the benign twin's two details, kept apart from DETAILS and
# CHECKS like the canary ones; the schema accepts both.
TWIN_SIGNATURE = "signature_in_twin"  # result not_corroborated: the page prints it for any value
TWIN_UNAVAILABLE = "twin_unavailable"  # result no_oracle: no control could be built or run
TWIN_CHECKS = frozenset({SQL_ERROR_SIGNATURE, FILE_CONTENT_SIGNATURE})  # door 3

# Criterion 39: the closed table from CWE to the check that applies.
CHECK_OF_CWE = {
    "CWE-89": SQL_ERROR_SIGNATURE,
    "CWE-601": REDIRECT_LOCATION_HOST,
    "CWE-79": REFLECTED_NONCE_UNENCODED,
    "CWE-22": FILE_CONTENT_SIGNATURE,
    "CWE-23": FILE_CONTENT_SIGNATURE,
    "CWE-36": FILE_CONTENT_SIGNATURE,
}
REDIRECT_STATUSES = (301, 302, 303, 307, 308)

# What a database prints when a quote broke its query (published error texts of each engine).
SQL_SIGNATURES = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (
        r"You have an error in your SQL syntax",
        r"SQLITE_ERROR",
        r"SQLite3::SQLException",
        r"SQLSTATE\[",
        r"unterminated quoted string at or near",
        r"syntax error at or near",
        r"org\.postgresql\.util\.PSQLException",
        r"java\.sql\.SQLException",
        r"\bORA-\d{5}\b",
        r"Unclosed quotation mark after the character string",
        r"Warning: mysqli?_",
        r"pg_query\(\)",
    )
)
PASSWD_LINE = re.compile(r"^root:[^:]*:0:0:", re.MULTILINE)
WIN_INI = re.compile(r"^\[fonts\]\s*$", re.MULTILINE | re.IGNORECASE)

# What a person reads next to the finding, per check (criterion 42's label included).
LABELS = {
    SQL_ERROR_SIGNATURE: "database error seen in the response",
    REDIRECT_LOCATION_HOST: "redirect to the requested host seen",
    REFLECTED_NONCE_UNENCODED: "reflected, execution not proven",
    FILE_CONTENT_SIGNATURE: "file content seen in the response",
    CANARY_CALLBACK: "callback from the target seen",
}
NO_CHECK_LABEL = "no automatic check for this class"


@dataclass(frozen=True)
class OracleRun:
    """The recorder's view of one passing PoC run: its exchanges (None: not recorded) and its
    `ASSAY_NONCE`."""

    exchanges: list[Mapping[str, Any]] | None
    nonce: str


@dataclass(frozen=True)
class OracleResult:
    result: str
    check: str | None
    detail: str | None = None

    def json(self) -> dict[str, Any]:
        return {"result": self.result, "check": self.check, "detail": self.detail}


def check_for(cwe: str) -> str | None:
    return CHECK_OF_CWE.get(cwe)


def _at_location(
    exchanges: list[Mapping[str, Any]], method: str, path: str
) -> list[Mapping[str, Any]]:
    return [
        e
        for e in exchanges
        if str(e.get("method", "")).upper() == method.upper() and e.get("path") == path
    ]


def _param_values(exchange: Mapping[str, Any], param: str | None) -> list[str]:
    """The decoded values the request sent for `param`, from the query and a form body; with no
    parameter named, every value."""
    pairs = parse_qsl(str(exchange.get("query") or ""), keep_blank_values=True)
    pairs += parse_qsl(str(exchange.get("req_body_head") or ""), keep_blank_values=True)
    return [v for k, v in pairs if not param or k == param]


def _content_type(exchange: Mapping[str, Any]) -> str:
    return str((exchange.get("resp_headers") or {}).get("content-type", "")).lower()


def _body(exchange: Mapping[str, Any]) -> str:
    return str(exchange.get("resp_body_head") or "")


def _redirect_host(location: str) -> str:
    return (urlsplit(location.strip()).hostname or "").lower()


def _check_sql(hits: list[Mapping[str, Any]]) -> bool:
    return any(sig.search(_body(e)) for e in hits for sig in SQL_SIGNATURES)


def _check_redirect(hits: list[Mapping[str, Any]], param: str | None, own_host: str) -> bool:
    for e in hits:
        if e.get("status") not in REDIRECT_STATUSES:
            continue
        target = _redirect_host(str((e.get("resp_headers") or {}).get("location", "")))
        if not target or target == own_host:
            continue
        if any(_redirect_host(v) == target for v in _param_values(e, param)):
            return True
    return False


def _check_reflected(hits: list[Mapping[str, Any]], param: str | None, nonce: str) -> bool:
    for e in hits:
        if "text/html" not in _content_type(e):
            continue
        for value in _param_values(e, param):
            if nonce in value and ("<" in value or '"' in value) and value in _body(e):
                return True
    return False


def _check_file(hits: list[Mapping[str, Any]]) -> bool:
    return any(PASSWD_LINE.search(_body(e)) or WIN_INI.search(_body(e)) for e in hits)


def evaluate_run(
    check: str, exchanges: list[Mapping[str, Any]], location: Mapping[str, Any], nonce: str
) -> tuple[bool, str | None]:
    """`(corroborated, detail)` for one run. Only exchanges at the reported method and path are
    read (criterion 40's third value)."""
    url = urlsplit(str(location.get("url") or ""))
    hits = _at_location(exchanges, str(location.get("method") or "GET"), url.path or "/")
    if not hits:
        return False, NO_EXCHANGE_AT_LOCATION
    param = location.get("param") or None
    own = (url.hostname or "").lower()
    if check == SQL_ERROR_SIGNATURE:
        found = _check_sql(hits)
    elif check == REDIRECT_LOCATION_HOST:
        found = _check_redirect(hits, param, own)
    elif check == REFLECTED_NONCE_UNENCODED:
        found = _check_reflected(hits, param, nonce)
    else:
        found = _check_file(hits)
    return (True, None) if found else (False, SIGNATURE_ABSENT)


def _twin_verdict(check: str, location: Mapping[str, Any], twin: OracleRun | None) -> OracleResult:
    """AD-445: every passing run corroborated; the harmless-value run decides the label."""
    if twin is None or twin.exchanges is None:
        return OracleResult(NO_ORACLE, check, TWIN_UNAVAILABLE)
    seen, detail = evaluate_run(check, twin.exchanges, location, twin.nonce)
    if seen:
        return OracleResult(NOT_CORROBORATED, check, TWIN_SIGNATURE)
    if detail == NO_EXCHANGE_AT_LOCATION:
        return OracleResult(NO_ORACLE, check, TWIN_UNAVAILABLE)
    return OracleResult(CORROBORATED, check, None)


def evaluate(cwe: str, location: Mapping[str, Any], runs: list[OracleRun]) -> OracleResult:
    """Criteria 39-45 for one candidate, over its passing runs (`runs`). A class without a check
    is `no_oracle`; a passing run whose exchanges were not recorded makes it `no_oracle` too,
    never `not_corroborated`; `corroborated` needs every passing run to corroborate."""
    check = check_for(cwe)
    if check is None or "url" not in location:
        return OracleResult(NO_ORACLE, None, CLASS_WITHOUT_ORACLE)
    if not runs or any(r.exchanges is None for r in runs):
        return OracleResult(NO_ORACLE, check, NOT_RECORDED)
    results = [evaluate_run(check, r.exchanges or [], location, r.nonce) for r in runs]
    if all(ok for ok, _ in results):
        return OracleResult(CORROBORATED, check, None)
    failed = {detail for ok, detail in results if not ok}
    detail = NO_EXCHANGE_AT_LOCATION if failed == {NO_EXCHANGE_AT_LOCATION} else SIGNATURE_ABSENT
    return OracleResult(NOT_CORROBORATED, check, detail)


def evaluate_with_twin(
    cwe: str, location: Mapping[str, Any], runs: list[OracleRun], twin: OracleRun | None
) -> OracleResult:
    """AD-445: `evaluate`, and for a SQL or file finding that every passing run corroborates, the
    benign twin (the same request with a harmless value; None: it could not run) decides the
    label. `evaluate` itself keeps its signature: it is the no-twin rule (retest, old callers)."""
    got = evaluate(cwe, location, runs)
    if got.result != CORROBORATED or got.check not in TWIN_CHECKS:
        return got
    return _twin_verdict(got.check, location, twin)


def evaluate_oob(results: list[str | None]) -> OracleResult:
    """oob-canary S3, criteria 30-32: the oracle of a candidate that declared `oob_claim`, over
    the out-of-band answer (`hit`, `no_hit`, `unavailable`) of each of its passing runs. `None`
    is a run that was never asked, which counts as unavailable. `corroborated` needs every
    passing run to have a hit; an unavailable receiver is `no_oracle` and never a pass; a
    `no_hit` is `not_corroborated`. The finding is labelled, never dropped (criterion 46)."""
    if not results or any(r not in ("hit", "no_hit") for r in results):
        return OracleResult(NO_ORACLE, CANARY_CALLBACK, CANARY_UNAVAILABLE)
    if all(r == "hit" for r in results):
        return OracleResult(CORROBORATED, CANARY_CALLBACK, None)
    return OracleResult(NOT_CORROBORATED, CANARY_CALLBACK, NO_CALLBACK)


def note(oracle: Mapping[str, Any] | None) -> str:
    """The words shown next to a finding (criteria 46 and 47); empty for an older finding."""
    if not isinstance(oracle, Mapping):
        return ""
    if oracle.get("result") == CORROBORATED:
        return f"corroborated: {LABELS.get(str(oracle.get('check')), 'fact seen')}"
    if oracle.get("result") == NOT_CORROBORATED:
        if oracle.get("detail") == TWIN_SIGNATURE:
            return "not corroborated: the page shows the signature with a harmless value too"
        return "not corroborated"
    if oracle.get("result") == NO_ORACLE:
        if oracle.get("detail") == CLASS_WITHOUT_ORACLE:
            return NO_CHECK_LABEL
        if oracle.get("detail") == TWIN_UNAVAILABLE:
            return "no check possible: the control request could not be built or run"
        if oracle.get("detail") == CANARY_UNAVAILABLE:
            return "no check possible: the callback receiver was not available"
        return "no check possible: the traffic was not recorded"
    return ""
