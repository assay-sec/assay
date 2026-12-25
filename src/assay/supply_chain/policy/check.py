"""`dependency_check`: one package, before a coding agent adds it (door 2, AD-226).

Read-only and bounded: at most 1 OSV `querybatch`, 10 OSV record fetches and 2 registry calls,
each under 15 s, 45 s in all. It starts no scan, reads no directory, calls no model and writes
only the policy cache. Whatever did not answer is `unknown`; `no_signal` is only said when every
check ran and found nothing. The words clean and safe are never used."""

from __future__ import annotations

import threading
import time
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from datetime import datetime
from pathlib import Path
from typing import Any

from assay.osvscan import match as osv_match
from assay.supply_chain import osv
from assay.supply_chain.http import DEADLINE, READ_LIMITS, Http, HttpError, Response
from assay.supply_chain.model import (
    CARGO,
    GH_ACTIONS,
    GO,
    MAVEN,
    NPM,
    NUGET,
    PACKAGIST,
    PUB,
    PYPI,
    RUBYGEMS,
    SWIFT,
)
from assay.supply_chain.policy import cache, registry, rules
from assay.supply_chain.policy.guard import GUARD, Guard
from assay.supply_chain.policy.registry import Facts, clean_text
from assay.supply_chain.policy.settings import DISABLED_NOTE, PolicySettings

ANSWER_VERSION = 1
NOT_SERVED = "the registry does not serve this package (HTTP 404/410)"
NOT_SERVED_VERSION = "the registry does not serve this version (HTTP 404/410)"
NOT_FOUND_NOTE = (
    "the registry does not know this {what}: a mistyped or invented name is how a "
    "look-alike package gets installed; this is not a clean result"
)
CHECKS = ("malicious", "age", "withdrawn", "stale")
TOTAL_S = 45.0
CALL_S = 15.0
MAX_RECORDS = 10
MAX_REGISTRY_CALLS = 2
# the ecosystems OSV knows and this check accepts (CocoaPods and Docker have no OSV data)
ECOSYSTEMS = (NPM, PYPI, GO, RUBYGEMS, MAVEN, SWIFT, PUB, CARGO, PACKAGIST, NUGET, GH_ACTIONS)
SLASH_OK = frozenset({NPM, GO, PACKAGIST, GH_ACTIONS, SWIFT})
BLOCK, CAUTION, UNKNOWN, NO_SIGNAL = "block", "caution", "unknown", "no_signal"


class InvalidInput(Exception):
    """A bad request (the 422): `code` is `invalid_ecosystem`, `invalid_name`, `invalid_version`."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def canonical_ecosystem(text: str) -> str:
    wanted = text.strip().casefold() if isinstance(text, str) else ""
    for eco in ECOSYSTEMS:
        if eco.casefold() == wanted:
            return eco
    raise InvalidInput(
        "invalid_ecosystem", f"ecosystem must be one of {', '.join(ECOSYSTEMS)} (the OSV names)"
    )


def _plain_text_error(text: str) -> bool:
    return any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in text)


def validate(ecosystem: str, name: Any, version: Any) -> tuple[str, str, str | None]:
    """The canonical ecosystem, the name and the version, or `InvalidInput`. No network."""
    eco = canonical_ecosystem(ecosystem)
    if not isinstance(name, str) or not name or len(name) > registry.MAX_NAME:
        raise InvalidInput("invalid_name", f"name is empty or over {registry.MAX_NAME} characters")
    if _plain_text_error(name) or ("/" in name and eco not in SLASH_OK):
        raise InvalidInput("invalid_name", "name has a control character, a space or a '/'")
    if eco in registry.SUPPORTED and (bad := registry.name_error(eco, name)):
        raise InvalidInput("invalid_name", bad)
    if version is None:
        return eco, name, None
    if not isinstance(version, str) or not version or len(version) > registry.MAX_NAME:
        raise InvalidInput(
            "invalid_version", f"version is empty or over {registry.MAX_NAME} characters"
        )
    if _plain_text_error(version) or "/" in version:
        raise InvalidInput("invalid_version", "version has a control character, a space or a '/'")
    return eco, name, version


class Budget:
    """Wraps the seam: a call over the budget is a connection failure (so a check that wanted
    more says `unknown`), and every call runs under the 15 s limit."""

    def __init__(self, http: Http) -> None:
        self.http = http
        self.lock = threading.Lock()
        self.left = {"batch": 1, "record": MAX_RECORDS, "registry": MAX_REGISTRY_CALLS}

    def _kind(self, url: str) -> str:
        if "api.osv.dev" in url:
            return "batch" if url.endswith("/querybatch") else "record"
        return "registry"

    def __call__(
        self, method: str, url: str, body: bytes | None, headers: Mapping[str, str]
    ) -> Response:
        kind = self._kind(url)
        with self.lock:
            if self.left[kind] <= 0:
                raise HttpError("call budget of this check is used up")
            self.left[kind] -= 1
        if kind == "registry":  # the registry reader sets its own cap and deadline
            return self.http(method, url, body, headers)
        token = READ_LIMITS.set((CALL_S, registry.MAX_BODY + 1))
        stop = DEADLINE.set(time.monotonic() + CALL_S)
        try:
            return self.http(method, url, body, headers)
        finally:
            DEADLINE.reset(stop)
            READ_LIMITS.reset(token)


_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _osv_query_one(
    eco: str, name: str, version: str | None, http: Http
) -> tuple[list[str], list[str]]:
    """One OSV `/querybatch` POST returning `(mal_candidates, vuln_candidates)`.

    When `version` is supplied, the single request batches both the package-level query (for
    `MAL-` records, since OSV does not evaluate ranges for every ecosystem) and the exact-version
    query (for regular CVEs/GHSAs)."""
    queries: list[dict[str, Any]] = [{"package": {"name": name, "ecosystem": eco}}]
    if version is not None and eco != GH_ACTIONS:
        queries.append({"package": {"name": name, "ecosystem": eco}, "version": version})
    data = osv._post(http, f"{osv.API}/querybatch", {"queries": queries})
    results = data.get("results")
    if not isinstance(results, list) or len(results) != len(queries):
        raise osv.AdvisoryError("OSV querybatch answered the wrong number of results")
    mal_ids: list[str] = []
    res0 = results[0] if isinstance(results[0], dict) else {}
    for vuln in res0.get("vulns") or []:
        vid = vuln.get("id") if isinstance(vuln, dict) else None
        if (
            isinstance(vid, str)
            and (eco == GH_ACTIONS or vid.startswith("MAL-"))
            and vid not in mal_ids
        ):
            mal_ids.append(vid)
    vuln_ids: list[str] = []
    if len(results) > 1:
        res1 = results[1] if isinstance(results[1], dict) else {}
        for vuln in res1.get("vulns") or []:
            vid = vuln.get("id") if isinstance(vuln, dict) else None
            if isinstance(vid, str) and not vid.startswith("MAL-") and vid not in vuln_ids:
                vuln_ids.append(vid)
    return mal_ids, vuln_ids


def _malicious(eco: str, name: str, version: str | None, http: Http) -> dict[str, Any]:
    """OSV `MAL-` records plus regular vulnerability advisories for the exact version, sharing
    the single `/querybatch` and `MAX_RECORDS` budget (`MAL-` records are always read first)."""
    ids: list[str] = []
    notes: list[str] = []
    unknown = False
    try:
        candidates, vuln_candidates = _osv_query_one(eco, name, version, http)
    except osv.AdvisoryError as exc:
        return {
            "status": "unknown",
            "ids": [],
            "notes": [f"OSV did not answer: {_why(exc)}"],
            "vulnerabilities": {
                "status": "unknown",
                "ids": [],
                "fixed": [],
                "max_severity": None,
            },
        }
    if len(candidates) > MAX_RECORDS:
        unknown = True
        notes.append(f"{len(candidates)} OSV records; only the first {MAX_RECORDS} were read")
    fetched = 0
    for advisory_id in candidates[:MAX_RECORDS]:
        fetched += 1
        try:
            record = osv.fetch_record(advisory_id, http)
        except osv.AdvisoryError as exc:
            unknown = True
            notes.append(f"OSV record {clean_text(advisory_id)} not read: {_why(exc)}")
            continue
        if record.get("withdrawn"):
            continue
        if version is None:
            hit = bool(osv.affected_versions(record, eco, name))
        else:
            hit = osv.match_kind(record, eco, name, version) == "exact"
        if hit:
            ids.append(clean_text(advisory_id))

    vuln_info = _check_vulns(
        eco, name, version, vuln_candidates, MAX_RECORDS - fetched, http, notes
    )
    if ids:
        if version is None:
            notes.append("a MAL- record exists for this package and applies to some version")
        return {"status": "found", "ids": ids, "notes": notes, "vulnerabilities": vuln_info}
    return {
        "status": "unknown" if unknown else "none",
        "ids": [],
        "notes": notes,
        "vulnerabilities": vuln_info,
    }


def _check_vulns(
    eco: str,
    name: str,
    version: str | None,
    candidates: list[str],
    budget_left: int,
    http: Http,
    notes: list[str],
) -> dict[str, Any]:
    """Check non-`MAL-` OSV advisories for a given version within the remaining record budget."""
    if version is None or eco == GH_ACTIONS:
        return {"status": "not_checked", "ids": [], "fixed": [], "max_severity": None}
    if not candidates:
        return {"status": "none", "ids": [], "fixed": [], "max_severity": None}
    vuln_ids: list[str] = []
    fixes: list[str] = []
    max_sev: str | None = None
    unknown = False
    cap = max(0, budget_left)
    if len(candidates) > cap:
        unknown = True
        notes.append(
            f"{len(candidates)} vulnerability advisories; only the first {cap} were checked"
        )
    for advisory_id in candidates[:cap]:
        try:
            record = osv.fetch_record(advisory_id, http)
        except osv.AdvisoryError as exc:
            unknown = True
            notes.append(f"OSV record {clean_text(advisory_id)} not read: {_why(exc)}")
            continue
        if not osv_match.is_candidate(record, eco, name, version):
            continue
        canon = clean_text(osv_match.canonical(record))
        if canon not in vuln_ids:
            vuln_ids.append(canon)
        sev = osv_match.severity_of(record)
        if max_sev is None or _SEV_RANK.get(sev, 0) > _SEV_RANK.get(max_sev, 0):
            max_sev = sev
        fixed = osv_match.fix_version(record, eco, name, version)
        if fixed:
            cfix = clean_text(fixed)
            if cfix not in fixes:
                fixes.append(cfix)
    if vuln_ids:
        return {"status": "found", "ids": vuln_ids, "fixed": fixes, "max_severity": max_sev}
    return {
        "status": "unknown" if unknown else "none",
        "ids": [],
        "fixed": [],
        "max_severity": None,
    }


def _why(exc: Exception) -> str:
    return clean_text(str(exc))


def _latest_facts(eco: str, name: str, http: Http) -> tuple[str | None, Facts | None, str | None]:
    """The newest release: its version and facts, or the reason it could not be resolved. Each
    registry answers this in the one call (npm `dist-tags.latest`, PyPI `info.version`,
    RubyGems the version list, Go `@latest`)."""
    if eco == NPM:
        return _latest_npm(name, http)
    if eco == PYPI:
        return _latest_pypi(name, http)
    if eco == RUBYGEMS:
        return _latest_rubygems(name, http)
    if eco == GO:
        return _latest_go(name, http)
    return None, None, "no checker for this ecosystem"


def _guard(fn):
    def wrapper(name: str, http: Http):
        try:
            return fn(name, http)
        except registry.Removed:
            return None, None, NOT_SERVED
        except registry.FetchError as exc:
            return None, None, _why(exc)

    return wrapper


@_guard
def _latest_npm(name: str, http: Http):
    from urllib.parse import quote

    doc = registry.get_json(
        http,
        f"https://registry.npmjs.org/{quote(name, safe='@')}",
        registry.NPM_HOSTS,
        registry.NPM_MAX_BODY,
    )
    tag = (doc.get("dist-tags") or {}).get("latest") if isinstance(doc, dict) else None
    if not isinstance(tag, str) or registry.version_error(tag):
        return None, None, "the registry document has no latest tag"
    facts = registry.npm_from_document(doc, [tag])[tag]
    return tag, facts, None


@_guard
def _latest_pypi(name: str, http: Http):
    from urllib.parse import quote

    doc = registry.get_json(
        http, f"https://pypi.org/pypi/{quote(name, safe='')}/json", registry.PYPI_HOSTS
    )
    info = doc.get("info") if isinstance(doc, dict) else None
    tag = info.get("version") if isinstance(info, dict) else None
    if not isinstance(tag, str) or registry.version_error(tag):
        return None, None, "the registry document has no current version"
    return tag, registry.pypi_release({"urls": doc.get("urls"), "info": info}), None


@_guard
def _latest_rubygems(name: str, http: Http):
    from urllib.parse import quote

    doc = registry.get_json(
        http,
        f"https://rubygems.org/api/v1/versions/{quote(name, safe='')}.json",
        registry.RUBYGEMS_HOSTS,
    )
    rows = [r for r in doc if isinstance(r, dict) and r.get("prerelease") is False]
    if not isinstance(doc, list) or not rows:
        return None, None, "the registry lists no release"
    stamped = [(registry.parse_ts(str(r.get("created_at"))), r) for r in rows]
    stamped = [(t, r) for t, r in stamped if t is not None]
    if not stamped:
        return None, None, "the registry gave no readable publish time"
    row = max(stamped, key=lambda x: x[0])[1]
    return (
        row["number"],
        Facts(published=row["created_at"], yanked=False, latest_release=row["created_at"]),
        None,
    )


@_guard
def _latest_go(name: str, http: Http):
    from urllib.parse import quote

    path = quote(registry.go_escape(name), safe="/!")
    doc = registry.get_json(http, f"https://proxy.golang.org/{path}/@latest", registry.GO_HOSTS)
    tag = doc.get("Version") if isinstance(doc, dict) else None
    if not isinstance(tag, str) or registry.version_error(tag):
        return None, None, "the proxy answered no version"
    stamp = doc.get("Time") if isinstance(doc.get("Time"), str) else None
    return tag, Facts(published=stamp), None


FOUND, NOT_FOUND, LOOKUP_FAILED, NOT_CHECKED = "found", "not_found", "lookup_failed", "not_checked"


def _registry(
    eco: str, name: str, version: str | None, http: Http, root: Path, now: datetime
) -> tuple[str | None, str, Facts | None, str | None, str]:
    """(version, version_from, facts, reason it is missing, registry status). The status tells
    a registry that does not know the package or version (`not_found`) from a lookup that did
    not answer (`lookup_failed`)."""
    if version is None:
        tag, facts, why = _latest_facts(eco, name, http)
        if tag is None:
            status = NOT_FOUND if why and why.startswith(NOT_SERVED) else LOOKUP_FAILED
            return None, "unresolved", None, why, status
        return tag, "latest", facts, None, FOUND
    cached = cache.load(root, eco, name, version, now)
    if cached is not None and cached.state_known:
        return version, "given", cached, None, FOUND
    facts = registry.fetch(eco, name, [version], http)[version]
    if facts.error is not None:
        if cached is not None:  # only the publish time of the cache is trusted
            return (
                version,
                "given",
                Facts(published=cached.published, state_known=False),
                None,
                FOUND,
            )
        return version, "given", None, facts.error, LOOKUP_FAILED
    if not facts.present:
        return version, "given", None, NOT_SERVED_VERSION, NOT_FOUND
    cache.store(root, eco, name, version, facts, now)
    return version, "given", facts, None, FOUND


def _age(
    facts: Facts | None, why: str | None, now: datetime, cooldown: int
) -> tuple[dict[str, Any], str | None]:
    if facts is None:
        return _unknown_age(cooldown), why
    age = rules.age_of(facts.published, now, cooldown)
    out = {
        "status": age.status,
        "published": age.published if age.status != "unknown" else None,
        "days": age.days,
        "cooldown_days": cooldown,
    }
    return out, (age.reason if age.status == "unknown" else None)


def _unknown_age(cooldown: int) -> dict[str, Any]:
    return {"status": "unknown", "published": None, "days": None, "cooldown_days": cooldown}


def check(
    ecosystem: str,
    name: Any,
    version: Any,
    http: Http,
    settings: PolicySettings,
    root: Path,
    now: datetime,
) -> dict[str, Any]:
    """The door 2 object. Raises `InvalidInput` for a bad request, before any network call."""
    eco, name, version = validate(ecosystem, name, version)
    answer: dict[str, Any] = {
        "v": ANSWER_VERSION,
        "ecosystem": eco,
        "name": name,
        "version": version,
        "version_from": "given" if version else "unresolved",
        "answer": UNKNOWN,
        "malicious": {"status": "unknown", "ids": []},
        "vulnerabilities": {"status": "not_checked", "ids": [], "fixed": [], "max_severity": None},
        "age": _unknown_age(settings.cooldown_days),
        "withdrawn": {"status": "not_checked", "reason": None},
        "stale": {"status": "not_checked", "last_release": None},
        "registry": {"status": NOT_CHECKED},
        "checks": {"ran": [], "not_available": list(CHECKS)},
        "notes": [],
    }
    if not settings.enabled:
        answer["notes"].append(DISABLED_NOTE)
        answer["malicious"]["status"] = "not_checked"
        return answer  # every check is off: `checks.ran` is empty, the answer is `unknown`
    budget = Budget(http)
    checker = eco in registry.SUPPORTED
    notes: list[str] = answer["notes"]
    pool = ThreadPoolExecutor(max_workers=2)
    osv_future = pool.submit(_malicious, eco, name, version, budget)
    guard = Guard(TOTAL_S)  # one deadline for the whole check: no request outlives it
    reg_future = (
        pool.submit(_guarded, guard, _registry, eco, name, version, budget, root, now)
        if checker
        else None
    )
    mal: dict[str, Any] | None = None
    reg: tuple | None = None
    end = time.monotonic() + TOTAL_S
    try:
        mal = osv_future.result(timeout=TOTAL_S)
    except FutureTimeout:
        notes.append("OSV did not finish within 45 s")
    except Exception as exc:  # a bug here is `unknown`, never a pass
        notes.append(f"OSV check failed: {type(exc).__name__}")
    if reg_future is not None:
        try:
            reg = reg_future.result(timeout=max(0.0, end - time.monotonic()))
        except FutureTimeout:
            notes.append("the registry did not finish within 45 s")
        except Exception as exc:
            notes.append(f"registry check failed: {type(exc).__name__}")
    pool.shutdown(wait=False, cancel_futures=True)
    if mal is not None:
        answer["malicious"] = {"status": mal["status"], "ids": mal["ids"]}
        if "vulnerabilities" in mal:
            answer["vulnerabilities"] = mal["vulnerabilities"]
        notes.extend(mal["notes"])
    if not checker:
        notes.append(
            f"age, withdrawn and stale not checked: {eco} (no documented registry API verified)"
        )
    elif reg is not None:
        _apply_registry(answer, reg, eco, now, settings)
    elif reg_future is not None:
        notes.append("age, withdrawn and stale are unknown: the registry did not answer")
        answer["registry"]["status"] = LOOKUP_FAILED
        for key in ("withdrawn", "stale"):
            answer[key]["status"] = "unknown"
    answer["checks"] = checks_of(answer, eco, settings)
    answer["answer"] = decide(answer, eco, settings)
    return answer


def _clean(text: str | None) -> str | None:
    """Text that came from a registry or from a cache file on disk, cleaned on the way out."""
    return clean_text(text) if text else None


def _guarded(guard: Guard, fn, *args):
    token = GUARD.set(guard)
    try:
        return fn(*args)
    finally:
        GUARD.reset(token)


def _apply_registry(
    answer: dict[str, Any], reg: tuple, eco: str, now: datetime, settings: PolicySettings
) -> None:
    version, source, facts, why, status = reg
    notes = answer["notes"]
    answer["registry"] = {"status": status}
    if status == NOT_FOUND:
        notes.append(NOT_FOUND_NOTE.format(what="version" if version else "package"))
    answer["version"], answer["version_from"] = version, source
    age, reason = _age(facts, why, now, settings.cooldown_days)
    answer["age"] = age
    if reason:
        notes.append(f"age unknown: {clean_text(reason)}")
    if facts is None:
        for key in ("withdrawn", "stale"):
            answer[key]["status"] = "unknown"
        return
    if eco == GO:
        notes.append(
            "withdrawn state not checked for Go (retraction and deprecation live in go.mod)"
        )
    elif not facts.state_known:
        answer["withdrawn"]["status"] = "unknown"
        notes.append(
            "withdrawn state unknown: the cached answer is older than 24 h and the "
            "registry did not refresh it"
        )
    elif facts.yanked:
        answer["withdrawn"] = {"status": "yanked", "reason": _clean(facts.yanked_reason)}
    elif facts.deprecated:
        answer["withdrawn"] = {"status": "deprecated", "reason": _clean(facts.deprecated)}
    else:
        answer["withdrawn"] = {"status": "none", "reason": None}
    _stale(answer, facts, eco, now, settings)


def _stale(
    answer: dict[str, Any], facts: Facts, eco: str, now: datetime, s: PolicySettings
) -> None:
    notes = answer["notes"]
    if eco not in {NPM, RUBYGEMS}:
        notes.append(f"stale check not available for {eco}")
    elif s.stale_days <= 0:
        notes.append("stale check is off (stale_days 0)")
    elif not facts.state_known or facts.latest_release is None:
        answer["stale"]["status"] = "unknown"
        notes.append("stale unknown: the newest release time is not known")
    else:
        signal = rules.stale_signal(facts.latest_release, now, s.stale_days)
        answer["stale"] = {
            "status": "stale" if signal else "ok",
            "last_release": clean_text(facts.latest_release),
        }


def available_checks(eco: str, settings: PolicySettings) -> tuple[str, ...]:
    """The checks that exist for this ecosystem (and are switched on): `no_signal` means every
    one of them ran and found nothing. PyPI has no stale check (it needs a second request) and Go
    has neither stale nor withdrawn (both live in go.mod)."""
    if eco not in registry.SUPPORTED:
        return ("malicious",)
    out = ["malicious", "age"]
    if eco != GO:
        out.append("withdrawn")
    if eco in {NPM, RUBYGEMS} and settings.stale_days > 0:
        out.append("stale")
    return tuple(out)


def checks_of(answer: dict[str, Any], eco: str, settings: PolicySettings) -> dict[str, list[str]]:
    """`ran`: a check that gave a determinate result; `not_available`: no such check for this
    ecosystem (or switched off). A check that was tried and did not answer is in neither: its
    status says `unknown`."""
    exists = available_checks(eco, settings)
    ran = [c for c in exists if answer[c]["status"] not in ("unknown", "not_checked")]
    return {"ran": ran, "not_available": [c for c in CHECKS if c not in exists]}


def decide(
    answer: dict[str, Any], eco: str | None = None, settings: PolicySettings | None = None
) -> str:
    """The rule of door 2: `block` for a MAL- record that lists the version, `caution` for any
    other signal, `unknown` when nothing was found but a check that exists for the ecosystem did
    not run or did not answer, `no_signal` only when every check that exists for it ran and found
    nothing (a check the ecosystem does not have is listed in `checks.not_available`)."""
    if answer["malicious"]["status"] == "found":
        return BLOCK
    if (
        answer["age"]["status"] == "recent"
        or answer["withdrawn"]["status"] in ("deprecated", "yanked")
        or answer["stale"]["status"] == "stale"
        or (answer.get("vulnerabilities") or {}).get("status") == "found"
    ):
        return CAUTION
    if eco is None or eco not in registry.SUPPORTED:
        return UNKNOWN  # no registry check at all: the cooldown was never looked at
    settings = settings or PolicySettings()
    if answer["registry"]["status"] != FOUND:
        return UNKNOWN
    if any(
        answer[c]["status"] in ("unknown", "not_checked") for c in available_checks(eco, settings)
    ):
        return UNKNOWN
    return NO_SIGNAL


def run(
    ecosystem: str,
    name: Any,
    version: Any = None,
    http: Http | None = None,
    root: Path | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """`check` with the operator's `dependency_policy` (`~/.assay/config.yaml`; a repository has
    no say: nothing here reads one) and the real seam, cache root and clock by default. A bad
    operator config is a `UsageError`."""
    from datetime import UTC

    from assay.globalconfig import load_global
    from assay.supply_chain.code.cache import default_root
    from assay.supply_chain.http import urllib_http
    from assay.supply_chain.policy.settings import from_block

    settings = from_block(load_global().dependency_policy)
    return check(
        ecosystem,
        name,
        version,
        http or urllib_http,
        settings,
        root or default_root(),
        now or datetime.now(UTC),
    )


def exit_code(answer: dict[str, Any]) -> int:
    """The CLI's exit code (AD-089): 1 a signal (`block`, `caution`), 0 `no_signal`, 3 `unknown`."""
    return {BLOCK: 1, CAUTION: 1, NO_SIGNAL: 0}.get(answer["answer"], 3)


def render(answer: dict[str, Any]) -> str:
    """The text form of the answer, for a terminal."""
    lines = [
        f"{answer['ecosystem']} {answer['name']} {answer['version'] or '(version unresolved)'}"
        f" [{answer['version_from']}]: {answer['answer']}",
        f"  malicious: {answer['malicious']['status']}"
        + (f" ({', '.join(answer['malicious']['ids'])})" if answer["malicious"]["ids"] else ""),
    ]
    vulns = answer.get("vulnerabilities")
    if isinstance(vulns, dict) and vulns.get("status") != "not_checked":
        parts = []
        if vulns.get("ids"):
            parts.append(", ".join(vulns["ids"]))
        if vulns.get("fixed"):
            parts.append(f"fix: {', '.join(vulns['fixed'])}")
        if vulns.get("max_severity"):
            parts.append(f"max severity: {vulns['max_severity']}")
        lines.append(
            f"  vulnerabilities: {vulns['status']}" + (f" ({'; '.join(parts)})" if parts else "")
        )
    lines += [
        f"  age: {answer['age']['status']}"
        + (
            f" (published {answer['age']['published']}, {answer['age']['days']} day(s); "
            f"cooldown {answer['age']['cooldown_days']} days)"
            if answer["age"]["published"]
            else ""
        ),
        f"  withdrawn: {answer['withdrawn']['status']}"
        + (f" ({answer['withdrawn']['reason']})" if answer["withdrawn"]["reason"] else ""),
        f"  stale: {answer['stale']['status']}"
        + (
            f" (last release {answer['stale']['last_release']})"
            if answer["stale"]["last_release"]
            else ""
        ),
    ]
    lines.append(
        f"  registry: {answer['registry']['status']}; checks that ran: "
        f"{', '.join(answer['checks']['ran']) or 'none'}; not available: "
        f"{', '.join(answer['checks']['not_available']) or 'none'}"
    )
    lines += [f"  note: {n}" for n in answer["notes"]]
    return "\n".join(lines)
