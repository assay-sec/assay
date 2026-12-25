"""oracle-precision (AD-444, AD-447): the benign twin of a SQL or file finding. The PoC runs once
more with the value of the reported parameter replaced by a harmless one, so the fact oracle can
tell a page that always prints the signature from one that prints it for the payload. The twin is
the PoC's own text with one pattern rewritten (`<param>=<payload>` or `"<param>": "<payload>"`),
never a request Assay invents, so auth, headers and the box stay exactly as the PoC had them. No
model is called. Pure rules here; `replay.replay_all` does the I/O."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, quote, quote_plus, urlsplit

from assay.hunt import oracles

TWIN_ROUNDS = 1  # runs of the twin per candidate (Question 3 A)
TWIN_MAX = 20  # the hunt's candidate cap bounds the twins too

# why no twin was planned or run; all of them are `twin_unavailable` for the oracle
NO_PARAM, NO_REQUEST, EMPTY_PAYLOAD = "no_param", "no_request", "empty_payload"
NOT_FOUND, NESTED_KEY = "payload_not_in_poc", "not_a_top_level_string"
TIME_SPENT, NOT_READY = "time_limit", "target_not_ready"


def twin_label(candidate_id: str) -> str:
    """The recorder label of one twin run (door 2); its file is `twin_<id>.jsonl`."""
    return f"twin:{candidate_id}"


@dataclass(frozen=True)
class TwinPlan:
    benign: str
    script: str
    rewrites: int


@dataclass(frozen=True)
class TwinRecord:
    """What happened to one candidate's twin: `skip` (a reason) when it did not run."""

    candidate_id: str
    benign: str = ""
    rewrites: int = 0
    rc: int | None = None
    timed_out: bool = False
    marked: bool = False
    skip: str | None = None


def benign_value(payload: str, nonce: str) -> str:
    """The leading digits of a payload that starts with a digit (the parameter keeps its type),
    else `b` plus the round's nonce, alphanumeric only (no quote, no slash)."""
    digits = re.match(r"\d+", payload)
    if digits:
        return digits.group(0)
    return "b" + re.sub(r"[^a-z0-9]", "", nonce.lower())


def payload_of(exchange: Mapping[str, Any], param: str) -> str | bool | None:
    """The decoded value the recorded request sent for `param`: a query or form value, or a
    top-level string key of a JSON body. None: no such value; False: the key is in the body but
    not a top-level string (criterion 11)."""
    body = str(exchange.get("req_body_head") or "")
    if body.lstrip().startswith(("{", "[")):
        try:
            doc = json.loads(body)
        except ValueError:
            return None
        if isinstance(doc, dict) and isinstance(doc.get(param), str):
            return doc[param]
        return False if param in body else None
    pairs = parse_qsl(str(exchange.get("query") or ""), keep_blank_values=True)
    pairs += parse_qsl(body, keep_blank_values=True)
    return next((v for k, v in pairs if k == param), None)


def rewrite(poc: str, param: str, payload: str, benign: str) -> tuple[str, int]:
    """Only `<param>=<payload>` (raw, percent- and plus-encoded) and `"<param>": "<payload>"`
    (JSON-escaped) change; the bare payload never does, so a `'` payload cannot damage the shell
    around it. Returns the script and the number of rewrites."""
    forms = {payload, quote(payload, safe=""), quote_plus(payload)}
    key = (
        "(?:"
        + "|".join(re.escape(k) for k in sorted({param, quote(param, safe="")}, key=len))
        + ")"
    )
    value = "|".join(re.escape(v) for v in sorted(forms, key=len, reverse=True))
    text, n1 = re.subn(
        rf"(?P<k>(?<![A-Za-z0-9_]){key}=)(?:{value})",
        lambda m: m.group("k") + benign,
        poc,
    )
    escaped = {json.dumps(payload)[1:-1], json.dumps(payload, ensure_ascii=False)[1:-1]}
    jvalue = "|".join(re.escape(v) for v in sorted(escaped, key=len, reverse=True))
    text, n2 = re.subn(
        rf'(?P<k>"{key}"\s*:\s*")(?:{jvalue})(?=")',
        lambda m: m.group("k") + benign,
        text,
    )
    return text, n1 + n2


def plan(
    poc: str, exchange: Mapping[str, Any] | None, param: str | None, nonce: str
) -> TwinPlan | str:
    """The twin script and benign value, or the reason there is none (`NO_PARAM`, ...)."""
    if not param:
        return NO_PARAM
    if exchange is None:
        return NO_REQUEST
    payload = payload_of(exchange, param)
    if payload is False:
        return NESTED_KEY
    if payload is None or not isinstance(payload, str):
        return NO_REQUEST
    if not payload:
        return EMPTY_PAYLOAD
    benign = benign_value(payload, nonce)
    script, n = rewrite(poc, param, payload, benign)
    return TwinPlan(benign, script, n) if n else NOT_FOUND


def signature_exchange(
    check: str, exchanges: Sequence[Mapping[str, Any]], location: Mapping[str, Any]
) -> Mapping[str, Any] | None:
    """The first recorded exchange at the reported method and path whose response shows the
    class's signature (None: there is none, the oracle will say `signature_absent`)."""
    path = urlsplit(str(location.get("url") or "")).path or "/"
    method = str(location.get("method") or "GET")
    for e in oracles._at_location(list(exchanges), method, path):
        if oracles.evaluate_run(check, [e], location, "")[0]:
            return e
    return None


def eligible(cwe: str, oob_claim: bool, location: Mapping[str, Any]) -> str | None:
    """The check a candidate's twin would control, or None (door 3, criterion 13)."""
    check = oracles.check_for(cwe)
    if oob_claim or check not in oracles.TWIN_CHECKS or "url" not in location:
        return None
    return check


def oracle_run(
    record: TwinRecord | None,
    recording: Sequence[Mapping[str, Any]] | None,
    nonce: str = "",
) -> oracles.OracleRun | None:
    """The twin as the oracle reads it: its labelled exchanges, or None when it was not planned,
    not run, timed out, not marked or the traffic was not recorded."""
    if record is None or record.skip or record.timed_out or not record.marked or recording is None:
        return None
    label = twin_label(record.candidate_id)
    return oracles.OracleRun([e for e in recording if e.get("label") == label], nonce)


def judge(
    replay: Any, candidate: Any, runs: list[oracles.OracleRun], recording: Sequence[Any] | None
) -> dict[str, Any]:
    """`oracles.evaluate` for one reproduced candidate, with its twin when the replay ran them."""
    if not replay.twin_asked:
        return oracles.evaluate(candidate.cwe, candidate.location, runs).json()
    twin = oracle_run(replay.twins.get(candidate.id), recording)
    return oracles.evaluate_with_twin(candidate.cwe, candidate.location, runs, twin).json()


def log_section(record: TwinRecord) -> str:
    """The `== benign twin ==` section of a replay log (masked by the caller)."""
    if record.skip:
        return f"== benign twin: not run ({record.skip}) ==\n"
    status = "timeout" if record.timed_out else f"exit {record.rc}"
    head = f"== benign twin ==\nbenign value: {record.benign}\nrewrites: {record.rewrites}\n"
    return head + f"twin {status}\n"
