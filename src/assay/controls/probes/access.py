"""The access probes (access-probes): BOLA/IDOR across two accounts, JWT tampering and CORS with
credentials. Each step builds one closed plan for the probe program (`agent.py`, GET only), reads
the facts it returns (status, length, similarity, header values; never a body) and judges them with
the pure rules of `accesslib`. A finding is `needs_validation` until the replay on the clean target
repeats the verdict (AD-333). No model is involved and no key is ever guessed."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from assay.controls.probes import accesslib, discover
from assay.controls.probes import shapes as S
from assay.controls.probes.judge import ProbeResult
from assay.controls.probes.runner import Execute

BOLA_CONTROL = "CTRL-V8.2.2-1"
NONE_CONTROL = "CTRL-V9.1.2-1"
SIGNATURE_CONTROL = "CTRL-V9.1.1-1"
CORS_CONTROL = "CTRL-V3.4.2-1"

BOLA_BUDGET_S = 90
STEP_TIMEOUT_S = 60
JWT_PATHS_MAX = 12
CORS_MAX_URLS = 10
PREFIX = "access-probes"

LEDGER_KEYS = ("i", "op", "label", "method", "path", "status", "length", "similarity")
SHARED_BY_DESIGN = "the data may be shared by design between logged-in users"
PLACEHOLDERS = "<identity-user>", "<identity-other>"

_RULE_CONTROL = {
    accesslib.RULE_BOLA: BOLA_CONTROL,
    accesslib.RULE_JWT_NONE: NONE_CONTROL,
    accesslib.RULE_JWT_SIGNATURE: SIGNATURE_CONTROL,
    accesslib.RULE_CORS_REFLECTED: CORS_CONTROL,
    accesslib.RULE_CORS_NULL: CORS_CONTROL,
}


@dataclass
class AccessOutcome:
    results: list[ProbeResult] = field(default_factory=list)
    ledger: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def skip_notes(
    *,
    access_on: bool,
    has_user: bool,
    declares_other: bool,
    other_failure: str | None,
    same_session: bool,
) -> tuple[bool, bool, list[str]]:
    """`(run bola, run jwt and cors, notes)` for criteria 5 and 6 (pure). A failed `other` login
    or two identical sessions skip all three probes; one identity skips only BOLA."""
    if not access_on:
        return False, False, [f"{PREFIX}: skipped: controls.access false"]
    if declares_other and other_failure:
        return False, False, [f"{PREFIX}: skipped: {other_failure}"]
    if declares_other and same_session:
        return False, False, [f"{PREFIX}: skipped: both identities got the same session"]
    notes = []
    bola = declares_other and has_user
    if not declares_other:
        notes.append(f"{PREFIX}: skipped: one identity only")
    if not has_user:
        notes += [f"{PREFIX}: jwt skipped: no JWT session"]
        notes += [f"{PREFIX}: cors skipped: no authenticated endpoint"]
    return bola, has_user, notes


def _ledger(records: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    return [{k: r.get(k) for k in LEDGER_KEYS} for r in records]


def bola_line(
    tested: int,
    total: int,
    findings: int,
    public: int,
    undecided: int,
    not_tested: Mapping[str, int],
) -> str:
    """The run note of criterion 16: `tested T of N URLs, ...` where T plus every `not tested`
    count is N."""
    parts = [f"{k} {v}" for k, v in not_tested.items() if v]
    return (
        f"{PREFIX}: bola tested {tested} of {total} URLs, findings {findings}, public {public}, "
        f"not decided {undecided}, not tested: {', '.join(parts) or 'none'}"
    )


def judge_bola(
    paths: Sequence[str], records: Sequence[Mapping[str, Any]], truncated: bool
) -> tuple[list[ProbeResult], dict[str, int], dict[str, int]]:
    """`(findings, counts, not_tested)` from the access op's records. A path with no record at all
    was never reached: the time cap."""
    by_path: dict[str, dict[str, Mapping[str, Any]]] = {}
    for rec in records:
        by_path.setdefault(str(rec.get("path")), {})[str(rec.get("label"))] = rec
    counts = {"tested": 0, "findings": 0, "public": 0, "undecided": 0}
    not_tested: dict[str, int] = {}
    results: list[ProbeResult] = []
    for path in paths:
        got = by_path.get(path)
        if got is None or "user" not in got:
            not_tested["time cap"] = not_tested.get("time cap", 0) + 1
            continue
        user = got["user"]
        if not accesslib.baseline_ok(user):
            status = user.get("status")
            why = (
                "empty" if accesslib.ok(status) else (status if status is not None else "no answer")
            )
            key = f"baseline {why}"
            not_tested[key] = not_tested.get(key, 0) + 1
            continue
        if "other" not in got or "anon" not in got:  # the cap hit between the three requests
            not_tested["time cap"] = not_tested.get("time cap", 0) + 1
            continue
        counts["tested"] += 1
        state = accesslib.bola_state(user, got.get("other"), got.get("anon"), S.ROLE_WORDS["login"])
        if state == "finding":
            counts["findings"] += 1
            results.append(bola_result(path, got))
        elif state == "public":
            counts["public"] += 1
        elif state == "undecided":
            counts["undecided"] += 1
    return results, counts, not_tested


def bola_result(path: str, got: Mapping[str, Mapping[str, Any]]) -> ProbeResult:
    anon = got.get("anon") or {}
    detail = (
        f"{PLACEHOLDERS[1]} got the same data as {PLACEHOLDERS[0]} from GET {path} "
        f"(similarity {got['other'].get('similarity')}) and the request with no credentials was "
        f"refused (status {anon.get('status')}); {SHARED_BY_DESIGN}"
    )
    return ProbeResult(
        BOLA_CONTROL,
        "failed",
        "a second account read the first account's object",
        rule=accesslib.RULE_BOLA,
        severity="high",
        detail=detail,
        endpoint=path,
        records=[got["user"], got["other"], anon],
        needs_replay=True,
        extra={
            "title": "Broken object level authorization",
            "access_replay": {"rule": accesslib.RULE_BOLA, "paths": [path]},
        },
    )


class AccessProber:
    def __init__(
        self,
        execute: Execute,
        base_url: str,
        sessions: Mapping[str, str],
        zap_urls: str | None,
        register: Callable[..., None] = lambda *values: None,
    ) -> None:
        self.execute = execute
        self.base_url = base_url
        self.sessions = dict(sessions)
        self.zap_urls = zap_urls
        self.register = register
        self.out = AccessOutcome()

    def call(self, op: dict[str, Any], timeout: int = STEP_TIMEOUT_S) -> dict[str, Any] | str:
        plan = {
            "base_url": self.base_url,
            "request_timeout": S.REQUEST_TIMEOUT_S,
            "login_words": list(S.ROLE_WORDS["login"]),
            "sessions": self.sessions,
            "ops": [op],
        }
        doc = self.execute(plan, timeout)
        if doc.get("error"):
            return str(doc["error"])
        results = doc.get("results") or []
        if not results or results[0].get("error"):
            return f"probe step failed: {(results or [{}])[0].get('error', 'no result')}"
        self.out.ledger.extend(_ledger(results[0].get("records") or []))
        return results[0]

    def run(self, *, bola: bool, jwt_cors: bool) -> AccessOutcome:
        steps = []
        if bola:
            steps.append(("bola", self.bola))
        if jwt_cors:
            steps += [("jwt", self.jwt), ("cors", self.cors)]
        for name, step in steps:
            try:
                step()
            except Exception as exc:  # one step never hides another
                self.out.notes.append(f"{PREFIX}: {name} crashed: {type(exc).__name__}")
        return self.out

    # -- BOLA --------------------------------------------------------------------------------
    def bola(self) -> None:
        picked = discover.object_urls(self.zap_urls, self.base_url)
        if not picked.candidates:
            self.out.notes.append(f"{PREFIX}: bola skipped: no object URL in the crawl")
            return
        res = self.call(
            {"op": "access", "id": "bola", "paths": picked.selected, "budget_s": BOLA_BUDGET_S},
            BOLA_BUDGET_S + 30,
        )
        if isinstance(res, str):
            self.out.notes.append(f"{PREFIX}: bola skipped: {res}")
            return
        found, counts, not_tested = judge_bola(
            picked.selected, res.get("records") or [], bool(res.get("truncated"))
        )
        for key, value in picked.not_tested.items():
            if value:
                label = key if key != "cap" else "cap"
                not_tested[label] = not_tested.get(label, 0) + value
        self.out.results.extend(found)
        total = picked.candidates
        self.out.notes.append(
            bola_line(
                counts["tested"], total, counts["findings"], counts["public"], counts["undecided"],
                not_tested,
            )
        )  # fmt: skip
        if not found:
            self.out.results.append(
                ProbeResult(
                    BOLA_CONTROL,
                    "unknown",
                    f"no object-level access gap found in {counts['tested']} of {total} URLs "
                    "(a probe that finds nothing is not a proof)",
                )
            )

    # -- JWT ---------------------------------------------------------------------------------
    def jwt(self) -> None:
        user = self.sessions["user"]
        variants = accesslib.tamper_variants(user)
        if not variants:
            self.out.notes.append(f"{PREFIX}: jwt skipped: no JWT session")
            return
        for _label, header, token in variants:  # registered before any request
            self.register(header, token)
        who = [p for p in S.WHOAMI_PATHS]
        paths = list(dict.fromkeys([*who, *discover.plain_urls(self.zap_urls, self.base_url)]))
        res = self.call({"op": "jwt", "id": "jwt", "paths": paths[:JWT_PATHS_MAX]})
        if isinstance(res, str):
            self.out.notes.append(f"{PREFIX}: jwt skipped: {res}")
            return
        endpoint = res.get("endpoint")
        if endpoint is None:
            self.out.notes.append(f"{PREFIX}: jwt skipped: no endpoint refused anonymous")
            return
        records = res.get("records") or []
        rules = accesslib.jwt_rules(records)
        tampered = [r for r in records if r.get("label") in (*accesslib.NONE_LABELS, "signature")]
        for rule in rules:
            self.out.results.append(self.jwt_result(rule, endpoint, tampered))
        # criterion 24: a control passes when every tampered token aimed at it was refused in the
        # sense of criterion 15 (401, 403, a login redirect, 2xx with a different body); a 500,
        # a 404 or a timeout is no answer to the question and records nothing (AD-355)
        words = S.ROLE_WORDS["login"]
        for label_set, control in (
            (accesslib.NONE_LABELS, NONE_CONTROL),
            ((accesslib.SIGNATURE_LABEL,), SIGNATURE_CONTROL),
        ):
            sent = [r for r in tampered if r.get("label") in label_set]
            if sent and all(accesslib.anonymous_state(r, words) == "refused" for r in sent):
                self.out.results.append(
                    ProbeResult(
                        control, "passed", "the tampered token was refused", endpoint=endpoint
                    )
                )
        self.out.notes.append(
            f"{PREFIX}: jwt tested {endpoint} with {len(tampered)} tampered token(s), "
            f"findings {len(rules)}"
        )

    @staticmethod
    def jwt_result(rule: str, endpoint: str, tampered: Sequence[Mapping[str, Any]]) -> ProbeResult:
        what = (
            "a token with alg none"
            if rule == accesslib.RULE_JWT_NONE
            else "a token with a changed signature"
        )
        return ProbeResult(
            _RULE_CONTROL[rule],
            "failed",
            f"{what} was accepted",
            rule=rule,
            severity="high",
            detail=f"GET {endpoint} answered 2xx with the same data for {what} (payload unchanged)",
            endpoint=endpoint,
            records=list(tampered),
            needs_replay=True,
            extra={"title": what.capitalize() + " was accepted",
                   "access_replay": {"rule": rule, "paths": [endpoint]}},
        )  # fmt: skip

    # -- CORS --------------------------------------------------------------------------------
    def cors(self) -> None:
        paths = discover.plain_urls(self.zap_urls, self.base_url, 30)
        if not paths:
            self.out.notes.append(f"{PREFIX}: cors skipped: no authenticated endpoint")
            return
        res = self.call({"op": "cors", "id": "cors", "paths": paths, "max": CORS_MAX_URLS})
        if isinstance(res, str):
            self.out.notes.append(f"{PREFIX}: cors skipped: {res}")
            return
        records = res.get("records") or []
        tested = int(res.get("tested") or 0)
        if tested == 0:
            self.out.notes.append(f"{PREFIX}: cors skipped: no authenticated endpoint")
            return
        findings = wildcard = 0
        for rec in records:
            label = str(rec.get("label"))
            if label not in ("foreign", "null"):
                continue
            sent = "null" if label == "null" else accesslib.CORS_ORIGIN
            rule = accesslib.cors_rule(label, sent, rec)
            if rule is None:
                wildcard += accesslib.cors_wildcard(rec)
                continue
            findings += 1
            self.out.results.append(self.cors_result(rule, str(rec.get("path")), rec))
        self.out.notes.append(
            f"{PREFIX}: cors tested {tested} URLs, findings {findings}, wildcard with "
            f"credentials (not a finding) {wildcard}"
        )

    @staticmethod
    def cors_result(rule: str, path: str, rec: Mapping[str, Any]) -> ProbeResult:
        null = rule == accesslib.RULE_CORS_NULL
        origin = "Origin: null" if null else f"Origin {accesslib.CORS_ORIGIN}"
        return ProbeResult(
            CORS_CONTROL,
            "failed",
            "an authenticated endpoint reflects a foreign origin with credentials",
            rule=rule,
            severity="medium",
            detail=f"GET {path} with {origin} answered Access-Control-Allow-Origin equal to the "
            "origin sent and Access-Control-Allow-Credentials true",
            endpoint=path,
            records=[rec],
            needs_replay=True,
            extra={"title": "Authenticated endpoint reflects a foreign origin with credentials",
                   "access_replay": {"rule": rule, "paths": [path]}},
        )  # fmt: skip
