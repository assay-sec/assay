"""OSV: `querybatch` for the candidates, `GET /v1/vulns/<id>` for each MAL- record, then the
exact-version check on the record itself. Withdrawn records never match."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from assay.jsonguard import loads
from assay.speed.osvbatch import run_batches
from assay.supply_chain.http import Http, HttpError
from assay.supply_chain.model import GH_ACTIONS, PYPI, Dependency
from assay.supply_chain.versions import compare, in_github_range, in_range

API = "https://api.osv.dev/v1"
BATCH = 1000  # OSV's limit per querybatch, and the plan's cap (criterion 7)
HEADERS = {"Content-Type": "application/json", "Accept": "application/json"}


class AdvisoryError(Exception):
    """OSV or GitHub did not answer, or answered something unreadable."""


@dataclass(frozen=True)
class Match:
    ecosystem: str
    name: str
    version: str
    advisory: str
    published: str | None
    summary: str
    aliases: tuple[str, ...] = ()
    source: str = "osv"
    floating: bool = False  # a GitHub Actions tag with no exact version (`v3`): AD-161


def norm_name(ecosystem: str, name: str) -> str:
    if ecosystem == PYPI:
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.casefold()


def _post(http: Http, url: str, payload: dict[str, Any]) -> dict[str, Any]:
    try:
        resp = http("POST", url, json.dumps(payload).encode(), HEADERS)
    except HttpError as exc:
        raise AdvisoryError(f"OSV unreachable: {exc}") from exc
    return _json(resp.status, resp.body, url)


def _json(status: int, body: bytes, url: str) -> dict[str, Any]:
    if status != 200:
        raise AdvisoryError(f"OSV answered HTTP {status} for {url.split('?')[0]}")
    try:
        data = loads(body)
    except ValueError as exc:
        raise AdvisoryError(f"OSV answer is not JSON ({url.split('?')[0]})") from exc
    if not isinstance(data, dict):
        raise AdvisoryError(f"OSV answer is not an object ({url.split('?')[0]})")
    return data


def query_candidates(pkgs: list[tuple[str, str]], http: Http) -> dict[tuple[str, str], list[str]]:
    """Advisory ids OSV lists for each (ecosystem, name), asked without a version: OSV does not
    evaluate ranges for every ecosystem (for `GitHub Actions` a query with a version returns
    nothing), so the exact-version check is ours (`affects`). Package ecosystems keep only
    `MAL-` ids; `GitHub Actions` keeps every id, since a compromised action is a CVE/GHSA.
    One request per 1 000 packages (at most 4 in flight); a page token costs one extra request."""
    found: dict[tuple[str, str], list[str]] = {}

    def build(chunk: list[tuple[tuple[str, str], str | None]]) -> dict[str, Any]:
        queries = []
        for (eco, name), token in chunk:
            q: dict[str, Any] = {"package": {"name": name, "ecosystem": eco}}
            if token:
                q["page_token"] = token
            queries.append(q)
        return {"queries": queries}

    def absorb(
        chunk: list[tuple[tuple[str, str], str | None]], data: dict[str, Any]
    ) -> list[tuple[tuple[str, str], str]]:
        results = data.get("results")
        if not isinstance(results, list) or len(results) != len(chunk):
            raise AdvisoryError("OSV querybatch answered the wrong number of results")
        more: list[tuple[tuple[str, str], str]] = []
        for (key, _), result in zip(chunk, results, strict=True):
            result = result if isinstance(result, dict) else {}
            for vuln in result.get("vulns") or []:
                vid = vuln.get("id") if isinstance(vuln, dict) else None
                if isinstance(vid, str) and (key[0] == GH_ACTIONS or vid.startswith("MAL-")):
                    found.setdefault(key, [])
                    if vid not in found[key]:
                        found[key].append(vid)
            if result.get("next_page_token"):
                more.append((key, result["next_page_token"]))
        return more

    run_batches(pkgs, BATCH, build, lambda p: _post(http, f"{API}/querybatch", p), absorb)
    return found


def fetch_record(advisory_id: str, http: Http) -> dict[str, Any]:
    url = f"{API}/vulns/{advisory_id}"
    try:
        resp = http("GET", url, None, {"Accept": "application/json"})
    except HttpError as exc:
        raise AdvisoryError(f"OSV unreachable: {exc}") from exc
    return _json(resp.status, resp.body, url)


def _is_version_ref(ref: str) -> bool:
    return re.fullmatch(
        r"v?\d+(\.\d+)*([-.+]?[A-Za-z0-9.]+)?", ref
    ) is not None and not re.fullmatch(r"[0-9a-f]{40}", ref)


def is_floating_ref(ecosystem: str, ref: str) -> bool:
    """A GitHub Actions ref that names a series, not a version: fewer than three numeric parts
    (`v3`, `v3.1`). It moves with every release, so it is no exact-version match (AD-161)."""
    if ecosystem != GH_ACTIONS or not _is_version_ref(ref):
        return False
    m = re.match(r"v?(\d+(?:\.\d+)*)", ref)
    return m is not None and len(m.group(1).split(".")) < 3


def _bounded(version: str, entry: dict[str, Any], rng: dict[str, Any]) -> bool:
    """Is `version` inside the range, honouring the upper bound OSV keeps outside `events` when the
    range has no `fixed` or `last_affected` event (`database_specific.
    last_known_affected_version_range`, as GitHub's advisories write it)? With no bound at all the
    upper end is unknown and the range stays open, so a pinned version is never missed."""
    events = rng.get("events") or []
    if not in_range(version, events):
        return False
    if any("fixed" in e or "last_affected" in e for e in events):
        return True
    for holder in (rng, entry):
        known = (holder.get("database_specific") or {}).get("last_known_affected_version_range")
        if isinstance(known, str) and known.strip():
            return in_github_range(version, known)
    return True


def _series(ref: str) -> list[int]:
    m = re.match(r"v?(\d+(?:\.\d+)*)", ref)
    return [int(p) for p in m.group(1).split(".")] if m else []


def _in_series(version: str, series: list[int]) -> bool:
    parts = [int(p) for p in re.findall(r"\d+", version.split("-")[0].split("+")[0])]
    parts += [0] * (len(series) - len(parts))
    return parts[: len(series)] == series


def _entry_hits(entry: dict[str, Any], version: str, floating: bool) -> str | None:
    """`exact`, `floating` or None for one `affected` entry. A floating tag is `exact` only when
    the whole series lies inside an affected range (its first and last possible release are
    affected and no range event falls inside it): then every release it can resolve to is
    affected, as when a compromise retargeted every tag (tj-actions/changed-files, `v35`)."""
    listed = [v for v in entry.get("versions") or [] if isinstance(v, str)]
    if not floating:
        if any(compare(version, v) == 0 for v in listed):
            return "exact"
        for rng in entry.get("ranges") or []:
            if rng.get("type") in ("SEMVER", "ECOSYSTEM") and _bounded(version, entry, rng):
                return "exact"
        return None
    series = _series(version)
    pad = [0] * (3 - len(series))
    first = ".".join(map(str, [*series, *pad]))
    last = ".".join(map(str, [*series, *([999999] * len(pad))]))
    candidates = [first]
    inside = False
    for rng in entry.get("ranges") or []:
        for event in rng.get("events") or []:
            bound = next(iter(event.values()), None)
            if isinstance(bound, str) and bound != "0" and _in_series(bound, series):
                inside = inside or bound != first
                if "introduced" in event:
                    candidates.append(bound)
    hit = bool(listed) and any(_in_series(v, series) for v in listed)
    for rng in entry.get("ranges") or []:
        if rng.get("type") not in ("SEMVER", "ECOSYSTEM"):
            continue
        if any(_bounded(c, entry, rng) for c in candidates):
            hit = True
            if _bounded(first, entry, rng) and _bounded(last, entry, rng) and not inside:
                return "exact"
    return "floating" if hit else None


def match_kind(record: dict[str, Any], ecosystem: str, name: str, version: str) -> str | None:
    """`exact` when this exact version is listed (`versions` is exact, `ranges` are evaluated),
    `floating` when a GitHub Actions tag with fewer than three numeric parts (`v3`) could resolve
    to an affected release but not every release it can resolve to is affected, else None. A
    withdrawn record affects nothing (criterion 4)."""
    if record.get("withdrawn"):
        return None
    if ecosystem == GH_ACTIONS and not _is_version_ref(version):
        return None  # a branch or a SHA says nothing about a version range
    floating = is_floating_ref(ecosystem, version)
    wanted = norm_name(ecosystem, name)
    found: str | None = None
    for entry in record.get("affected") or []:
        pkg = entry.get("package") or {}
        if pkg.get("ecosystem") != ecosystem or norm_name(ecosystem, pkg.get("name", "")) != wanted:
            continue
        kind = _entry_hits(entry, version, floating)
        if kind == "exact":
            return "exact"
        found = found or kind
    return found


def affects(record: dict[str, Any], ecosystem: str, name: str, version: str) -> bool:
    """Is this exact version listed by the record? A floating tag is never an exact match."""
    return match_kind(record, ecosystem, name, version) == "exact"


@dataclass(frozen=True)
class OtherVersions:
    """A live MAL- record on a package of the inventory that lists other versions, not the
    locked one (S4, criterion 20)."""

    ecosystem: str
    name: str
    advisory: str
    published: str | None
    summary: str
    versions: tuple[str, ...]


@dataclass
class Advisories:
    matches: list[Match]
    others: list[OtherVersions]


MAX_LISTED_VERSIONS = 50


def affected_versions(record: dict[str, Any], ecosystem: str, name: str) -> list[str]:
    """The versions a record lists for a package: exact ones, and ranges as `>=a,<b`."""
    wanted = norm_name(ecosystem, name)
    out: list[str] = []
    for entry in record.get("affected") or []:
        pkg = entry.get("package") or {}
        if pkg.get("ecosystem") != ecosystem or norm_name(ecosystem, pkg.get("name", "")) != wanted:
            continue
        out += [v for v in entry.get("versions") or [] if isinstance(v, str)]
        for rng in entry.get("ranges") or []:
            lower = ""
            for event in rng.get("events") or []:
                if "introduced" in event:
                    lower = f">={event['introduced']}"
                elif "fixed" in event or "last_affected" in event:
                    op, val = (
                        ("<", event["fixed"])
                        if "fixed" in event
                        else ("<=", event["last_affected"])
                    )
                    out.append(f"{lower},{op}{val}" if lower else f"{op}{val}")
                    lower = ""
            if lower:
                out.append(lower)
    return list(dict.fromkeys(out))[:MAX_LISTED_VERSIONS]


def scan(deps: list[Dependency], http: Http) -> Advisories:
    """Match every dependency against live advisory records (`MAL-` for packages, any advisory
    for a GitHub Action) and list the MAL- records that cover other versions only."""
    keys = sorted({d.key() for d in deps})
    osv_name = {d.key(): d.osv_name for d in deps}
    pkgs = sorted({(k[0], osv_name[k]) for k in keys})
    candidates = query_candidates(pkgs, http)
    records: dict[str, dict[str, Any]] = {}
    matches: list[Match] = []
    matched: set[tuple[str, str, str]] = set()  # (ecosystem, osv name, advisory)
    for key in keys:
        for advisory_id in candidates.get((key[0], osv_name[key]), []):
            if advisory_id not in records:
                records[advisory_id] = fetch_record(advisory_id, http)
            record = records[advisory_id]
            kind = match_kind(record, key[0], osv_name[key], key[2])
            if kind:
                matched.add((key[0], osv_name[key], advisory_id))
                matches.append(
                    Match(
                        key[0],
                        key[1],
                        key[2],
                        advisory_id,
                        record.get("published"),
                        str(record.get("summary") or "")[:200],
                        tuple(a for a in record.get("aliases") or [] if isinstance(a, str)),
                        floating=kind == "floating",
                    )
                )
    others: list[OtherVersions] = []
    for (eco, name), ids in sorted(candidates.items()):
        if eco == GH_ACTIONS:
            continue
        for advisory_id in ids:
            record = records.get(advisory_id)
            if record is None or record.get("withdrawn") or (eco, name, advisory_id) in matched:
                continue
            versions = affected_versions(record, eco, name)
            if versions:
                others.append(
                    OtherVersions(
                        eco,
                        name,
                        advisory_id,
                        record.get("published"),
                        str(record.get("summary") or "")[:200],
                        tuple(versions),
                    )
                )
    return Advisories(matches, others)


def find_matches(deps: list[Dependency], http: Http) -> list[Match]:
    return scan(deps, http).matches
