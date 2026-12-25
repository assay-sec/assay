"""GitHub malware advisories (`GET /advisories?type=malware&affects=...`), only with a token.

The token goes in the `Authorization` header of the request and nowhere else: not in a URL, a
log line, a note or an exception message."""

from __future__ import annotations

from urllib.parse import quote

from assay.jsonguard import loads
from assay.supply_chain.http import Http, HttpError
from assay.supply_chain.model import (
    CARGO,
    GO,
    MAVEN,
    NPM,
    NUGET,
    PACKAGIST,
    PUB,
    PYPI,
    RUBYGEMS,
    SWIFT,
    Dependency,
)
from assay.supply_chain.osv import AdvisoryError, Match, norm_name
from assay.supply_chain.versions import in_github_range

API = "https://api.github.com/advisories"
SKIP_NOTE = "github malware advisories skipped: no token"
CHUNK = 50
PER_PAGE = 100
MAX_PAGES = 10

# OSV ecosystem -> GitHub advisory ecosystem
ECOSYSTEMS = {
    NPM: "npm",
    PYPI: "pip",
    RUBYGEMS: "rubygems",
    GO: "go",
    MAVEN: "maven",
    NUGET: "nuget",
    PACKAGIST: "composer",
    PUB: "pub",
    CARGO: "rust",
    SWIFT: "swift",
}


def find_matches(deps: list[Dependency], http: Http, token: str) -> list[Match]:
    keys = sorted({d.key() for d in deps if d.ecosystem in ECOSYSTEMS})
    by_pkg: dict[tuple[str, str], list[tuple[str, str, str]]] = {}
    for eco, name, version in keys:
        by_pkg.setdefault((ECOSYSTEMS[eco], norm_name(eco, name)), []).append((eco, name, version))
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    matches: dict[tuple[str, str, str, str], Match] = {}
    for start in range(0, len(keys), CHUNK):
        chunk = keys[start : start + CHUNK]
        affects = ",".join(quote(f"{name}@{version}", safe="@/") for _, name, version in chunk)
        for page in range(1, MAX_PAGES + 1):
            url = f"{API}?type=malware&per_page={PER_PAGE}&page={page}&affects={affects}"
            try:
                resp = http("GET", url, None, headers)
            except HttpError as exc:
                raise AdvisoryError(
                    f"GitHub unreachable: {exc}".replace(token, "[REDACTED]")
                ) from exc
            if resp.status != 200:
                raise AdvisoryError(f"GitHub answered HTTP {resp.status} for /advisories")
            try:
                items = loads(resp.body)
            except ValueError as exc:
                raise AdvisoryError("GitHub answer is not JSON") from exc
            if not isinstance(items, list):
                raise AdvisoryError("GitHub answer is not a list")
            for adv in items:
                _collect(adv, by_pkg, matches)
            if len(items) < PER_PAGE:
                break
    return sorted(matches.values(), key=lambda m: (m.ecosystem, m.name, m.version, m.advisory))


def _collect(
    adv: dict, by_pkg: dict[tuple[str, str], list[tuple[str, str, str]]], out: dict
) -> None:
    if adv.get("withdrawn_at"):
        return
    ghsa = adv.get("ghsa_id")
    if not isinstance(ghsa, str):
        return
    aliases = tuple(
        i.get("value")
        for i in adv.get("identifiers") or []
        if isinstance(i, dict) and isinstance(i.get("value"), str) and i.get("value") != ghsa
    )
    gh_to_eco = {v: k for k, v in ECOSYSTEMS.items()}
    for vuln in adv.get("vulnerabilities") or []:
        pkg = vuln.get("package") or {}
        gh_eco = pkg.get("ecosystem")
        assay_eco = gh_to_eco.get(gh_eco) if isinstance(gh_eco, str) else None
        if assay_eco is None:
            continue
        cands = by_pkg.get((gh_eco, norm_name(assay_eco, str(pkg.get("name", "")))))
        if not cands:
            continue
        vrange = str(vuln.get("vulnerable_version_range") or "")
        for eco, name, version in cands:
            if in_github_range(version, vrange):
                out[(eco, name, version, ghsa)] = Match(
                    eco,
                    name,
                    version,
                    ghsa,
                    adv.get("published_at"),
                    str(adv.get("summary") or "")[:200],
                    aliases,
                    source="github",
                )
