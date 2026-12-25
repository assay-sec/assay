"""The pure rules of S2: what `report_finding` accepts (criterion 15), the identity of a hunter
finding (door 5), the replay verdict (criterion 17) and how a reproduced candidate joins a
findings.json document (criteria 18, 20, 21, 24). No I/O here."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from assay.hunt import quotes as quotes_mod
from assay.hunt import reasons
from assay.model import KINDS, SEVERITIES, SEVERITY_RANK, finding_id, flat_title

POC_MAX = 20_000
MAX_CANDIDATES = 20
REPLAY_TIMEOUT_S = 120
HUNTER = "hunter"
METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
CWE_RE = re.compile(r"^CWE-[0-9]+$")
TIMEOUT_CODES = (124, 137)  # `timeout` after TERM, and after the -k KILL


@dataclass
class Candidate:
    id: str
    title: str
    kind: str
    severity: str
    cwe: str
    location: dict[str, Any]
    description: str
    poc: str
    resolution: str | None = None  # grounding S3: how the line was found (None: not a code one)
    reported_line: int | None = None  # the line the model gave, when a snippet was checked
    gaps: list[str] = field(default_factory=list)  # snippet gap codes for `grounding`
    oob_claim: bool = False  # oob-canary S3: the flaw is a callback the target makes (AD-340)
    evidence: list[dict[str, str]] = field(default_factory=list)  # S5: quotes, never stored


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def inside_base_url(url: str, base_url: str) -> bool:
    """Same scheme and host as `run.base_url`, and a path under its path."""
    a, b = urlsplit(url), urlsplit(base_url)
    if (a.scheme, a.netloc) != (b.scheme, b.netloc):
        return False
    prefix = b.path.rstrip("/")
    path = a.path or "/"
    return not prefix or path == prefix or path.startswith(prefix + "/")


def canonical_url(url: str, base_url: str | None, recorder_url: str | None) -> str:
    """Criterion 28: a URL on the recorder's host is the same URL on `run.base_url`'s host, so
    the finding id and the stored location do not depend on the hop."""
    if not recorder_url or not base_url:
        return url
    a, r, b = urlsplit(url.strip()), urlsplit(recorder_url), urlsplit(base_url)
    if (a.scheme, a.netloc) == (r.scheme, r.netloc):
        return a._replace(scheme=b.scheme, netloc=b.netloc).geturl()
    return url


def validate_location(
    location: Any, base_url: str | None, recorder_url: str | None = None
) -> dict[str, Any] | None:
    """The cleaned location, or None. A code location is file and line; a request location is
    method, URL and parameter, with the URL inside `run.base_url`."""
    if not isinstance(location, dict):
        return None
    if _text(location.get("path")):
        line = location.get("line")
        if isinstance(line, bool) or not isinstance(line, int) or line < 1:
            return None
        return {"path": location["path"].strip(), "line": line}
    method, url, param = location.get("method"), location.get("url"), location.get("param")
    if not isinstance(method, str) or method.upper() not in METHODS:
        return None
    if not _text(url) or not isinstance(param, str):
        return None
    url = canonical_url(url, base_url, recorder_url)
    if base_url is not None and not inside_base_url(url.strip(), base_url):
        return None
    return {"method": method.upper(), "url": url.strip(), "param": param or None}


def identity(kind: str, cwe: str, location: dict[str, Any]) -> str:
    """Door 5: same formula as the gate's door 2. A request: method, URL path, parameter, CWE.
    Code: path, CWE, line."""
    if "url" in location:
        path = urlsplit(location["url"]).path or "/"
        return finding_id(kind, [location["method"], path, location.get("param") or "", cwe])
    return finding_id(kind, [location["path"], cwe, location["line"]])


def validate(
    args: dict[str, Any], base_url: str | None, recorder_url: str | None = None
) -> Candidate | str:
    """A `Candidate`, or the name of the first wrong field (`rejected: <field>`)."""
    title = args.get("title")
    if not isinstance(title, str) or not (title := flat_title(title)):
        return "title"
    if args.get("kind") not in KINDS:
        return "kind"
    if args.get("severity") not in SEVERITIES:
        return "severity"
    cwe = args.get("cwe")
    if not isinstance(cwe, str) or not CWE_RE.match(cwe.strip()):
        return "cwe"
    location = validate_location(args.get("location"), base_url, recorder_url)
    if location is None:
        return "location"
    if not _text(args.get("description")):
        return "description"
    poc = args.get("poc")
    if not _text(poc) or len(poc) > POC_MAX:
        return "poc"
    evidence = quotes_mod.validate_evidence(args.get("evidence"))
    if evidence is None:
        return "evidence"
    cwe = cwe.strip()
    candidate = Candidate(
        identity(args["kind"], cwe, location),
        title,
        args["kind"],
        args["severity"],
        cwe,
        location,
        args["description"].strip(),
        poc,
    )
    candidate.evidence = evidence
    return candidate


POC_FAILED_RULE = (
    "the poc ran once in the attack box and did not exit 0, so it was not accepted; read its "
    "output, fix the script and report again. Send payloads URL-encoded, never with raw "
    "spaces or quotes in a URL: curl -G --data-urlencode 'q=...' \"$TARGET_URL/path\""
)


def rule_text(key: str, args: dict[str, Any], base_url: str | None) -> str:
    """AD-326: the rule a refused `report_finding` broke and what is allowed, for the model.
    `key` is what `{"rejected": key}` carries: the wrong field, or `limit`, `duplicate`,
    `snippet`. `args` are the arguments as the model sent them (only the location is read)."""
    if key == "kind":
        return f"kind is one of {', '.join(KINDS)}"
    if key == "severity":
        return f"severity is one of {', '.join(SEVERITIES)}"
    if key == "cwe":
        return "cwe looks like CWE-89 (the letters CWE, a dash and digits)"
    if key == "poc":
        poc = args.get("poc")
        if isinstance(poc, str) and len(poc) > POC_MAX:
            return f"poc is at most {POC_MAX} characters"
        return "poc is a non-empty shell script that exits 0 only when the flaw is present"
    if key == "location":
        loc = args.get("location")
        if (
            isinstance(loc, dict)
            and isinstance(loc.get("method"), str)
            and loc["method"].upper() in METHODS
            and _text(loc.get("url"))
        ):
            return "url must start with $TARGET_URL"
        return (
            "location is {method, url, param} with url starting with $TARGET_URL, "
            "or {path, line} with line 1 or more"
        )
    if key == "evidence":
        return quotes_mod.RULE
    if key == "limit":
        return f"at most {MAX_CANDIDATES} candidates are accepted per hunt"
    if key == "duplicate":
        return "this finding was already reported (same kind, method, path, parameter and CWE)"
    if key == "snippet":
        return (
            "snippet is code of at most 30 lines and 2000 characters, "
            "and only goes with a code location {path, line}"
        )
    if key == "poc_failed_in_box":
        return POC_FAILED_RULE
    return f"{key} is a non-empty text"


@dataclass
class Verdict:
    reproduced: bool
    reason: str | None = None


def replay_verdict(
    stopped_rc: int, stopped_timeout: bool, clean_rc: int | None, clean_timeout: bool
) -> Verdict:
    """Criterion 17; `reason` is a code of `assay.hunt.reasons` (criterion 3). `clean_rc` is None
    when the clean run did not happen (target not ready)."""
    if stopped_timeout or clean_timeout:
        return Verdict(False, reasons.TIMEOUT)
    if stopped_rc == 0:
        return Verdict(False, reasons.PASSES_WITH_TARGET_STOPPED)
    if clean_rc is None:
        return Verdict(False, reasons.TARGET_NOT_READY)
    if clean_rc != 0:
        return Verdict(False, reasons.NOT_REPRODUCED)
    return Verdict(True)


FULL, FLAKY = "full", "flaky"
INCOMPLETE = "incomplete"


@dataclass(frozen=True)
class Reliability:
    """The outcome of the K-of-N replay of one candidate (AD-320). `runs` is N, the planned
    count, whatever happened; `passed` is K; `code` is the discard code when not reproduced."""

    reproduced: bool
    code: str | None
    reliability: str | None  # full | flaky when reproduced
    passed: int
    runs: int
    detail: str = ""  # incomplete: fewer than N runs were executed


def reliability_verdict(
    stopped_rc: int,
    stopped_timeout: bool,
    runs: list[tuple[int, bool] | None],
    planned: int,
) -> Reliability:
    """Criteria 13-16, 18. The control (target stopped) decides first, as `replay_verdict` does.
    `runs` holds one entry per attempted round, in order: `(exit code, timed out)`, or None when
    the target did not come back ready (not run, not failed). Rounds never attempted (the time
    ran out) are simply absent. N of N passes is `full`, 1 to N-1 is `flaky`, none is discarded:
    `timeout` when every executed run timed out, `not_reproduced` when some ran and none passed,
    `target_not_ready` when only not-ready rounds happened, `time_limit` when no round did."""
    if stopped_timeout:
        return Reliability(False, reasons.TIMEOUT, None, 0, planned)
    if stopped_rc == 0:
        return Reliability(False, reasons.PASSES_WITH_TARGET_STOPPED, None, 0, planned)
    executed = [r for r in runs if r is not None]
    passed = sum(1 for rc, timed_out in executed if rc == 0 and not timed_out)
    if passed:
        complete = len(executed) == planned
        kind = FULL if passed == planned else FLAKY
        return Reliability(True, None, kind, passed, planned, "" if complete else INCOMPLETE)
    if executed:
        code = reasons.TIMEOUT if all(t for _, t in executed) else reasons.NOT_REPRODUCED
        return Reliability(False, code, None, 0, planned)
    if None in runs:
        return Reliability(False, reasons.TARGET_NOT_READY, None, 0, planned)
    return Reliability(False, reasons.TIME_LIMIT, None, 0, planned)


def poc_json(
    poc_path: str,
    rel: Reliability | None,
    oracle: dict[str, Any] | None = None,
    quotes: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Door 2 of hunt-proof: `poc` with the run counts. Without a reliability (a caller that
    does not replay N times) it is the old two-field object."""
    poc: dict[str, Any] = {"path": poc_path, "replayed": True}
    if rel is not None:
        poc.update({"runs": rel.runs, "passed": rel.passed, "reliability": rel.reliability})
    if oracle is not None:
        poc["oracle"] = oracle
    if quotes is not None:
        poc["quotes"] = quotes
    return poc


def finding_json(
    c: Candidate,
    poc_path: str,
    rel: Reliability | None = None,
    oracle: dict[str, Any] | None = None,
    quotes: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "id": c.id,
        "kind": c.kind,
        "severity": c.severity,
        "state": "needs_validation",
        "title": c.title,
        "rule_id": None,
        "sources": [{"tool": HUNTER, "rule_id": None}],
        "location": dict(c.location),
        "references": {"cve": None, "cwe": [c.cwe]},
        "evidence": c.description[:500],
        "poc": poc_json(poc_path, rel, oracle, quotes),
    }


def _param(value: Any) -> str:
    return value or ""


def same_problem(existing: dict[str, Any], c: Candidate) -> bool:
    """Criterion 20 for a finding whose id was built another way (ZAP and Nuclei use their rule id
    where door 5 uses the CWE): same kind and place, and the candidate's CWE is one of the
    finding's. A request is method, URL path and parameter; code is path and line."""
    if existing.get("kind") != c.kind or c.cwe not in (existing.get("references") or {}).get(
        "cwe", []
    ):
        return False
    loc, mine = existing.get("location") or {}, c.location
    if "url" in mine:
        return (
            c.kind == "dast"
            and "url" in loc
            and str(loc.get("method") or "").upper() == mine["method"]
            and (urlsplit(loc["url"]).path or "/") == (urlsplit(mine["url"]).path or "/")
            and _param(loc.get("param")) == _param(mine.get("param"))
        )
    return "path" in loc and loc["path"] == mine["path"] and loc.get("line") == mine["line"]


def merge_reproduced(
    findings: list[dict[str, Any]],
    reproduced: list[tuple[Candidate, str]],
    ground: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    ground_candidate: Callable[[dict[str, Any], Candidate], dict[str, Any]] | None = None,
    reliability: dict[str, Reliability] | None = None,
    oracles: dict[str, dict[str, Any]] | None = None,
    quotes: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """The findings list with each reproduced candidate added, or merged into the existing finding
    of the same id or the same problem (a `hunter` source and the PoC; the finding keeps its id).
    Existing findings keep their state and every other field; the result is sorted like a scan
    (severity, kind, id). A hunter finding is never confirmed or rejected (criterion 21).
    `ground`, when given, computes `grounding` (grounding S2, criterion 24) for each finding the
    hunt adds or merges into; untouched findings keep theirs. `ground_candidate` (S3) is used
    instead for a new finding, so the line resolution the candidate carries reaches its block.
    `reliability` (candidate id to `Reliability`) adds `poc.runs`, `poc.passed` and
    `poc.reliability` to the new or merged finding (criterion 20); `oracles` adds `poc.oracle`."""
    reliability = reliability or {}
    oracles = oracles or {}
    quotes = quotes or {}
    result = [dict(f) for f in findings]
    by_id = {f["id"]: f for f in result}
    for candidate, poc_path in reproduced:
        existing = by_id.get(candidate.id) or next(
            (f for f in result if same_problem(f, candidate)), None
        )
        if existing is None:
            added = finding_json(
                candidate,
                poc_path,
                reliability.get(candidate.id),
                oracles.get(candidate.id),
                quotes.get(candidate.id),
            )
            if ground_candidate is not None:
                added["grounding"] = ground_candidate(added, candidate)
            elif ground is not None:
                added["grounding"] = ground(added)
            result.append(added)
            by_id[candidate.id] = added
            continue
        sources = [dict(s) for s in existing["sources"]]
        if not any(s["tool"] == HUNTER for s in sources):
            sources.append({"tool": HUNTER, "rule_id": None})
        existing["sources"] = sources
        existing["poc"] = {
            **poc_json(
                poc_path,
                reliability.get(candidate.id),
                oracles.get(candidate.id),
                quotes.get(candidate.id),
            ),
            **({"candidate_id": candidate.id} if candidate.id != existing["id"] else {}),
        }
        if ground is not None:
            existing["grounding"] = ground(existing)
    return sorted(result, key=lambda f: (-SEVERITY_RANK[f["severity"]], f["kind"], f["id"]))
