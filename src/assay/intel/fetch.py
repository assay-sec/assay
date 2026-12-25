"""The fetchers: the only code of `assay.intel` that touches `Http` (door 3).

Every request is an https GET to the host list of its source, with the headers `Accept` and
`User-Agent` and nothing else, no body, and a URL that holds a public advisory id or no variable
at all. Every redirect hop is checked against the same list by `supply_chain.http`."""

from __future__ import annotations

import gzip
import io
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from assay.intel.jsonread import loads
from assay.supply_chain.http import ALLOWED_HOSTS, READ_LIMITS, Http, HttpError

USER_AGENT = "assay-intel/1"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CWE_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
OSV_URL = "https://api.osv.dev/v1/vulns/"
CAPEC_URL = "https://capec.mitre.org/data/xml/capec_latest.xml"
ATTACK_URL = (
    "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
)
HOSTS = {
    "kev": frozenset({"www.cisa.gov"}),
    "epss": frozenset({"epss.empiricalsecurity.com", "epss.cyentia.com"}),
    "osv": frozenset({"api.osv.dev"}),
    "cwe": frozenset({"cwe.mitre.org"}),
    "nvd": frozenset({"services.nvd.nist.gov"}),
    "capec": frozenset({"capec.mitre.org"}),
    "attack": frozenset({"raw.githubusercontent.com"}),
    # the OSV public bucket (AD-262): `all.zip` per ecosystem, `modified_id.csv`, one record
    "osv-dump": frozenset({"osv-vulnerabilities.storage.googleapis.com"}),
    "osv-csv": frozenset({"osv-vulnerabilities.storage.googleapis.com"}),
    "osv-file": frozenset({"osv-vulnerabilities.storage.googleapis.com"}),
}
_REGISTERED: set[str] = set()  # the hosts the alert panel's catalogue adds at import


def register_hosts(hosts: Iterable[str]) -> None:
    """Add hosts to the closed list `get(hosts=...)` accepts. Called once, at import, by
    `assay.alerts.sources` with the host of every catalogue row that has a URL."""
    _REGISTERED.update(h for h in hosts if h)


def allowed_hosts() -> frozenset[str]:
    return frozenset({h for group in HOSTS.values() for h in group} | _REGISTERED)


MIB = 1024 * 1024
# a source on a shared host may only be read under this path (attack-map, door 1)
PATH_PREFIX = {"attack": "/mitre/cti/"}
CAPS = {
    "kev": 8 * MIB,
    "epss": 32 * MIB,
    "osv": 1 * MIB,
    "cwe": 16 * MIB,
    "nvd": 4 * MIB,
    "capec": 16 * MIB,
    "attack": 80 * MIB,
    "osv-dump": 300 * MIB,
    "osv-csv": 8 * MIB,
    "osv-file": 1 * MIB,
}
EPSS_UNZIPPED_CAP = 128 * MIB
TIMEOUT_S = 30.0  # per socket operation (plan, door 3)
MAX_ALIASES = 50
MAX_LIST = 2000


class FetchError(Exception):
    """A source did not give usable data; the message is one line with no URL query and no key."""


class Unreachable(FetchError):
    """The request did not complete (connection, timeout, TLS, a refused redirect)."""


@dataclass(frozen=True)
class Answer:
    status: int
    body: bytes
    headers: Mapping[str, str] = field(default_factory=dict)


def get(
    http: Http,
    source: str,
    url: str,
    api_key: str | None = None,
    byte_range: tuple[int, int] | None = None,
    *,
    hosts: frozenset[str] | None = None,
    cap: int | None = None,
    user_agent: str | None = None,
    extra: Mapping[str, str] | None = None,
) -> Answer:
    """One GET. Raises FetchError for a refused URL, a transport failure or a body over the cap;
    any status is returned to the caller (an OSV 404 is a fact, not a failure). The keywords are
    for the alert panel's news sources (S6): their own host set and cap, the `assay-alerts`
    agent and the two validator headers `If-None-Match` and `If-Modified-Since`."""
    parts = urlsplit(url)
    if hosts is not None and not (
        isinstance(hosts, frozenset) and hosts and hosts <= allowed_hosts()
    ):
        raise FetchError("refusing a host set that is not on the registered list")
    hosts = hosts if hosts is not None else HOSTS[source]
    cap = cap if cap is not None else CAPS[source]
    if parts.scheme != "https" or (parts.hostname or "") not in hosts:
        raise FetchError(f"refusing {parts.hostname}: not an official source")
    prefix = PATH_PREFIX.get(source)
    if prefix is not None and not parts.path.startswith(prefix):
        raise FetchError(f"refusing {parts.hostname}{parts.path}: not an official source")
    token = ALLOWED_HOSTS.set(hosts)
    limits = READ_LIMITS.set((TIMEOUT_S, cap + 1))  # the read stops one byte past the cap
    try:
        headers = {"Accept": "*/*", "User-Agent": user_agent or USER_AGENT}
        for name, value in (extra or {}).items():
            if name in ("If-None-Match", "If-Modified-Since"):
                headers[name] = value
        if api_key and source == "nvd":  # the one header besides these two, to the one host
            headers["apiKey"] = api_key
        if byte_range is not None:  # a ranged GET (`modified_id.csv`): bytes first..last
            headers["Range"] = f"bytes={byte_range[0]}-{byte_range[1]}"
        resp = http("GET", url, None, headers)
    except HttpError as exc:
        raise Unreachable(str(exc).split("?")[0]) from exc
    finally:
        READ_LIMITS.reset(limits)
        ALLOWED_HOSTS.reset(token)
    if len(resp.body) > cap:
        raise FetchError(f"answer over the {cap // MIB} MiB size cap")
    return Answer(resp.status, resp.body, dict(getattr(resp, "headers", None) or {}))


def _json(body: bytes) -> Any:
    try:
        return loads(body)
    except ValueError as exc:
        raise FetchError("answer is not JSON") from exc


def _ok(answer: Answer) -> bytes:
    if answer.status != 200:
        raise FetchError(f"HTTP {answer.status}")
    return answer.body


def fetch_kev(http: Http) -> tuple[bytes, int]:
    """The KEV JSON feed and its entry count."""
    body = _ok(get(http, "kev", KEV_URL))
    data = _json(body)
    entries = data.get("vulnerabilities") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        raise FetchError("answer has no vulnerabilities array")
    return body, len(entries)


def epss_rows(data: bytes) -> tuple[int, str | None]:
    """Check a gzip EPSS file and count its rows, streaming and never holding more than one chunk:
    the read stops at the unzipped cap. Returns `(rows, None)` or `(0, reason)`."""
    total = newlines = 0
    head = b""
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as handle:
            while chunk := handle.read(MIB):
                total += len(chunk)
                if total > EPSS_UNZIPPED_CAP:
                    return 0, "file expands past the 128 MiB cap"
                newlines += chunk.count(b"\n")
                if len(head) < 512:
                    head += chunk[:512]
    except (OSError, EOFError):
        return 0, "answer is not a gzip file"
    lines = head.decode("utf-8", "replace").split("\n")
    if (
        len(lines) < 3
        or not lines[0].startswith("#model_version")
        or lines[1] != "cve,epss,percentile"
    ):
        return 0, "unexpected EPSS header"
    rows = newlines - 2
    if rows < 1:
        return 0, "file has no rows"
    return rows, None


def fetch_epss(http: Http) -> tuple[bytes, int]:
    body = _ok(get(http, "epss", EPSS_URL))
    rows, reason = epss_rows(body)
    if reason:
        raise FetchError(reason)
    return body, rows


def fetch_cwe(http: Http) -> tuple[bytes, int, str]:
    """The CWE list: the unzipped XML (stored as `cwe.xml`), the weakness count and the list
    version. A DTD, an entity, a second zip entry or an oversize entry is a FetchError."""
    from assay.intel import cwe

    try:
        xml = cwe.unzip(_ok(get(http, "cwe", CWE_URL)))
        names, version = cwe.parse(xml)
    except cwe.CweError as exc:
        raise FetchError(str(exc)) from exc
    return xml, len(names), version


def fetch_capec(http: Http) -> tuple[bytes, int]:
    """The CAPEC list (stored as `capec.xml`) and the number of attack patterns that map to an
    ATT&CK technique. A DTD, an entity or a malformed document is a FetchError."""
    from assay.attackmap import parse

    body = _ok(get(http, "capec", CAPEC_URL))
    try:
        mapped = parse.capec_to_attack(body)
    except parse.AttackMapError as exc:
        raise FetchError(str(exc)) from exc
    if not mapped:
        raise FetchError("document has no ATT&CK taxonomy mapping")
    return body, len(mapped)


def fetch_attack(http: Http) -> tuple[bytes, int]:
    """The enterprise ATT&CK bundle reduced to `{id: {name, tactics, deprecated}}` (stored as
    `attack-techniques.json`) and the technique count; only these fields are ever kept."""
    import json

    from assay.attackmap import parse

    try:
        table = parse.reduce_techniques(_ok(get(http, "attack", ATTACK_URL)))
    except parse.AttackMapError as exc:
        raise FetchError(str(exc)) from exc
    return json.dumps(table, sort_keys=True, separators=(",", ":")).encode("utf-8"), len(table)


MATCH_SAFETY_LIMIT = 200_000  # entries + ranges + events + versions of one alert record
_EVENT_KEYS = ("introduced", "fixed", "last_affected", "limit")


def _event(raw: Any) -> dict[str, str] | None:
    """One range event as `{key: "value"}`: a single known key with a string value, or `0`
    (OSV's `{"introduced": 0}`, kept as `"0"`). Anything else is dropped, so `versions.in_range`
    always gets an event it can read."""
    if not isinstance(raw, dict) or len(raw) != 1:
        return None
    key, value = next(iter(raw.items()))
    if key not in _EVENT_KEYS:
        return None
    if value == 0 and isinstance(value, int) and not isinstance(value, bool):
        value = "0"
    return {key: value[:100]} if isinstance(value, str) and value else None


def _strings(items: Any, cap: int, limit: int) -> list[str]:
    return [i[:cap] for i in items if isinstance(i, str)][:limit] if isinstance(items, list) else []


def _known_range(holder: Any) -> dict[str, Any] | None:
    """`database_specific.last_known_affected_version_range` of an `affected` entry or a range:
    the one `database_specific` key `supply_chain.osv._bounded` reads. Without it a range that has
    only `introduced` would read as open ended."""
    db = holder.get("database_specific") if isinstance(holder, dict) else None
    known = db.get("last_known_affected_version_range") if isinstance(db, dict) else None
    if isinstance(known, str) and known.strip():
        return {"last_known_affected_version_range": known[:200]}
    return None


def _affected_for_display(entries: Any) -> list[dict[str, Any]]:
    affected: list[dict[str, Any]] = []
    for entry in entries[:MAX_LIST] if isinstance(entries, list) else []:
        pkg = entry.get("package") if isinstance(entry, dict) else None
        if not isinstance(pkg, dict) or not all(
            isinstance(pkg.get(k), str) for k in ("name", "ecosystem")
        ):
            continue
        kept: dict[str, Any] = {
            "package": {"name": pkg["name"][:200], "ecosystem": pkg["ecosystem"][:60]}
        }
        ranges = []
        raw_ranges = entry.get("ranges")
        for rng in raw_ranges[:MAX_LIST] if isinstance(raw_ranges, list) else []:
            if isinstance(rng, dict) and isinstance(rng.get("type"), str):
                raw_events = rng.get("events")
                events = (
                    [e for e in (_event(x) for x in raw_events[:MAX_LIST]) if e is not None]
                    if isinstance(raw_events, list)
                    else []
                )
                kept_range: dict[str, Any] = {"type": rng["type"][:20], "events": events[:200]}
                if (known := _known_range(rng)) is not None:
                    kept_range["database_specific"] = known
                ranges.append(kept_range)
        kept["ranges"] = ranges[:20]
        if (known := _known_range(entry)) is not None:
            kept["database_specific"] = known
        if isinstance(entry.get("versions"), list):
            kept["versions"] = _strings(entry["versions"], 100, MAX_LIST)
        affected.append(kept)
    return affected[:200]


def _affected_for_matching(entries: Any) -> tuple[list[dict[str, Any]], bool]:
    """Every `affected` entry, range, event and version of the expected shape, unchanged (no
    cap, no slicing before the filter), so the stored record answers `match_kind` like the raw
    one. Only a SAFETY bound stops it (`MATCH_SAFETY_LIMIT` items in all). A cut, or an
    event that is no object, makes the second value True and the caller
    marks the record `truncated`."""
    budget = MATCH_SAFETY_LIMIT
    lossy = False
    out: list[dict[str, Any]] = []
    for entry in entries if isinstance(entries, list) else []:
        pkg = entry.get("package") if isinstance(entry, dict) else None
        if not isinstance(pkg, dict) or not all(
            isinstance(pkg.get(k), str) for k in ("name", "ecosystem")
        ):
            continue
        kept: dict[str, Any] = {"package": {"name": pkg["name"], "ecosystem": pkg["ecosystem"]}}
        ranges = []
        raw_ranges = entry.get("ranges")
        for rng in raw_ranges if isinstance(raw_ranges, list) else []:
            if not (isinstance(rng, dict) and isinstance(rng.get("type"), str)):
                continue
            events: list[dict[str, Any]] = []
            raw_events = rng.get("events")
            for event in raw_events if isinstance(raw_events, list) else []:
                if budget <= 0:
                    lossy = True
                    break
                shaped = _event_for_matching(event)
                if shaped is None:
                    lossy = True
                    continue
                budget -= 1
                events.append(shaped)
            kept_range: dict[str, Any] = {"type": rng["type"], "events": events}
            if (known := _known_range(rng)) is not None:
                kept_range["database_specific"] = known
            ranges.append(kept_range)
            budget -= 1
        kept["ranges"] = ranges
        if (known := _known_range(entry)) is not None:
            kept["database_specific"] = known
        if isinstance(entry.get("versions"), list):
            versions = []
            for v in entry["versions"]:
                if not isinstance(v, str):
                    continue
                if budget <= 0:
                    lossy = True
                    break
                budget -= 1
                versions.append(v)
            kept["versions"] = versions
        out.append(kept)
        budget -= 1
    return out, lossy


def _event_for_matching(raw: Any) -> dict[str, Any] | None:
    """An event object as it is: string keys, string values (`0` read as `"0"`). A malformed
    shape (two keys, an unknown key) is KEPT so the matcher can call the record undecided; only
    a non-object is dropped (the caller marks the record truncated)."""
    if not isinstance(raw, dict):
        return None
    out: dict[str, Any] = {}
    for key, value in raw.items():
        if not isinstance(key, str):
            return None
        if value == 0 and isinstance(value, int) and not isinstance(value, bool):
            value = "0"
        if not isinstance(value, str):
            return None
        out[key] = value
    return out


def trim_osv(record: Any, wanted: str, *, matching: bool = False) -> dict[str, Any]:
    """Keep only what the block reads (criterion 5). Strings, lists and dicts of the expected
    shape only, every list capped; the id must be the one asked for. `matching=True` is the alert
    panel's path: the `affected` data is kept whole (see `keep_osv_for_matching`).
    Never raises anything but `FetchError`, whatever the shape of `record`."""
    if not isinstance(record, dict) or str(record.get("id", "")).upper() != wanted.upper():
        raise FetchError("record id does not match the id asked for")
    out: dict[str, Any] = {"id": wanted}
    summary = record.get("summary")
    if isinstance(summary, str):
        out["summary"] = summary[:1000]
    for key in ("published", "modified", "withdrawn"):
        if isinstance(record.get(key), str):
            out[key] = record[key][:40]
    for key in ("aliases", "related"):
        if isinstance(record.get(key), list):
            out[key] = _strings(record[key], 80, MAX_ALIASES)
    severity = record.get("severity")
    if isinstance(severity, list):
        out["severity"] = [
            {"type": s["type"][:20], "score": s["score"][:300]}
            for s in severity
            if isinstance(s, dict)
            and isinstance(s.get("type"), str)
            and isinstance(s.get("score"), str)
        ][:20]
    if matching:
        affected, lossy = _affected_for_matching(record.get("affected"))
        out["affected"] = affected
        if lossy:
            out["truncated"] = True
    else:
        out["affected"] = _affected_for_display(record.get("affected"))
    db = record.get("database_specific")
    cwe_ids = db.get("cwe_ids") if isinstance(db, dict) else None
    if isinstance(cwe_ids, list):
        out["database_specific"] = {"cwe_ids": _strings(cwe_ids, 20, 50)}
    label = db.get("severity") if isinstance(db, dict) else None
    if matching and isinstance(label, str):  # the label the osv tool reads when no CVSS is given
        out.setdefault("database_specific", {})["severity"] = label[:20]
    return out


def keep_osv_for_matching(record: Any, wanted: str) -> dict[str, Any]:
    """`trim_osv` for the alert matcher: no display cap on `affected`, a
    `truncated: true` marker when only the safety bound cut something."""
    return trim_osv(record, wanted, matching=True)


def fetch_osv(http: Http, advisory_id: str) -> dict[str, Any] | None:
    """The trimmed record of one id, or None when OSV answers 404."""
    answer = get(http, "osv", OSV_URL + advisory_id)
    if answer.status == 404:
        return None
    return trim_osv(_json(_ok(answer)), advisory_id)


def fetch_nvd(http: Http, cve_id: str, api_key: str | None) -> dict[str, Any] | None:
    """The trimmed NVD record of one CVE, or None when NVD has none. 403, 429 and 5xx raise
    `nvd.NvdStop`; the message never holds the URL or the key."""
    from assay.intel import nvd

    answer = get(http, "nvd", f"{NVD_URL}?cveId={cve_id}", api_key)
    if answer.status == 404:
        return None
    if answer.status in (403, 429) or answer.status >= 500:
        raise nvd.NvdStop(f"HTTP {answer.status}")
    record = _json(_ok(answer))
    try:
        return nvd.trim(record, cve_id)
    except nvd.NvdError as exc:
        raise FetchError(str(exc)) from exc
