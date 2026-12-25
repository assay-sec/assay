"""`scan --intel`: write `finding.intel` and `run.intel` from the cache, never the network
(criteria 10, 17, 18, 22). Operates on the findings.json document, after the gate."""

from __future__ import annotations

import gzip
import io
from collections.abc import Callable
from datetime import date
from typing import Any

from assay.intel import cwe, fetch, resolve
from assay.intel.group import link_same
from assay.intel.ids import extract, kind_of, normalize
from assay.intel.jsonread import loads
from assay.intel.store import Store

# the kinds that get advisory data; any kind with a CWE id gets its CWE name (criterion 34)
INTEL_KINDS = ("sca", "image", "supply-chain")


def _load_kev(store: Store, wanted: set[str]) -> dict[str, dict[str, Any]] | None:
    raw = store.read_source("kev")
    if raw is None:
        return None
    try:
        entries = loads(raw)["vulnerabilities"]
        return {e["cveID"]: e for e in entries if isinstance(e, dict) and e.get("cveID") in wanted}
    except (ValueError, KeyError, TypeError, RecursionError, MemoryError):
        store.warn("intel: kev: cache failed its integrity check")
        return None


def _load_epss(store: Store, wanted: set[str]) -> dict[str, tuple[float, float]] | None:
    raw = store.read_source("epss")
    if raw is None:
        return None
    out: dict[str, tuple[float, float]] = {}
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
            text = io.TextIOWrapper(gz, encoding="utf-8", errors="replace")
            read = 0
            for line in text:
                read += len(line)
                if read > fetch.EPSS_UNZIPPED_CAP:
                    raise OSError("over cap")
                cve, _, rest = line.partition(",")
                if cve in wanted:
                    score, _, percentile = rest.strip().partition(",")
                    s, p = float(score), float(percentile)
                    if 0 <= s <= 1 and 0 <= p <= 1:
                        out[cve] = (s, p)
    except (OSError, EOFError, ValueError):
        store.warn("intel: epss: cache failed its integrity check")
        return None
    return out


def _load_cwe(store: Store, wanted: set[str]) -> dict[str, str] | None:
    raw = store.read_source("cwe")
    if raw is None:
        return None
    try:
        names, _version = cwe.parse(raw)
    except cwe.CweError:
        store.warn("intel: cwe: cache failed its integrity check")
        return None
    return {k: v for k, v in names.items() if k in wanted}


def load_data(
    store: Store, own_lists: list[list[str]], today: date, max_age_days: int
) -> resolve.Data:
    """The cache as `resolve.Data` for findings holding these id lists: OSV records on demand,
    KEV and EPSS read once, only for the CVEs the closures name."""
    cache: dict[str, dict[str, Any] | None] = {}

    def not_future(record: dict[str, Any] | None, label: str) -> dict[str, Any] | None:
        """A record dated after today is a hand edit, never "fresh forever": not used."""
        if record is not None and date.fromisoformat(record["fetched"]) > today:
            store.warn(f"intel: {label}: record is dated in the future, not used")
            return None
        return record

    def lookup(advisory_id: str) -> dict[str, Any] | None:
        if advisory_id not in cache:
            cache[advisory_id] = not_future(store.get_osv(advisory_id), f"osv {advisory_id}")
        return cache[advisory_id]

    def source_date(name: str) -> date | None:
        fetched = store.fetched(name)
        if fetched is not None and fetched > today:
            store.warn(f"intel: {name}: fetched date is in the future, not used")
            return None
        return fetched

    cves: set[str] = set()
    cwes: set[str] = set()
    for own in own_lists:
        cwes.update(i for i in own if kind_of(i) == "cwe")
        for advisory in resolve.closure(own, lookup):
            if kind_of(advisory) == "cve":
                cves.add(advisory)
            for raw in ((lookup(advisory) or {}).get("database_specific") or {}).get(
                "cwe_ids"
            ) or []:
                valid = normalize(raw)
                if valid is not None and kind_of(valid) == "cwe":
                    cwes.add(valid)
    kev_date, epss_date, cwe_date = (source_date(n) for n in ("kev", "epss", "cwe"))
    kev = _load_kev(store, cves) if cves and kev_date else None
    epss = _load_epss(store, cves) if cves and epss_date else None
    damaged = frozenset(
        name
        for name, loaded in (("kev", kev), ("epss", epss))
        if loaded is None and store.entry(name) is not None
    )
    nvd_cache: dict[str, dict[str, Any] | None] = {}

    def nvd_lookup(cve_id: str) -> dict[str, Any] | None:
        if cve_id not in nvd_cache:
            nvd_cache[cve_id] = not_future(store.get_nvd(cve_id), f"nvd {cve_id}")
        return nvd_cache[cve_id]

    return resolve.Data(
        lookup,
        nvd_lookup if store.record_count("nvd") else None,
        kev,
        epss,
        kev_date,
        epss_date,
        (store.entry("kev") or {}).get("sha256", "")[:12],
        (store.entry("epss") or {}).get("sha256", "")[:12],
        _load_cwe(store, cwes) if cwes and cwe_date else None,
        cwe_date,
        (store.entry("cwe") or {}).get("sha256", "")[:12],
        damaged,
        today,
        max_age_days,
    )


def _put(
    finding: dict[str, Any], store: Store, counts: dict[str, int], make: Callable[[], Any]
) -> None:
    """Set `finding["intel"]` from `make()`. One odd record costs this finding its block (and one
    stderr line), never the block of every other finding of the scan."""
    try:
        block = make()
    except (ValueError, TypeError, KeyError, AttributeError, RuntimeError, RecursionError):
        store.warn(f"intel: finding {finding.get('id', '?')}: its cached data could not be read")
        return
    if block is not None:
        finding["intel"] = block
        counts[block["status"]] += 1


def annotate(document: dict[str, Any], store: Store, today: date, max_age_days: int) -> list[str]:
    """Add `intel` to the findings that have an advisory id and `run.intel` to the document.
    Returns stderr lines (integrity failures). Never raises on a bad cache."""
    targets: list[tuple[dict[str, Any], list[str]]] = []
    cwe_only: list[tuple[dict[str, Any], list[str]]] = []
    for finding in document.get("findings") or []:
        own = extract(finding)
        if finding.get("kind") in INTEL_KINDS and any(kind_of(i) != "cwe" for i in own):
            targets.append((finding, own))
        elif any(kind_of(i) == "cwe" for i in own):  # criterion 34: any kind, CWE data only
            cwe_only.append((finding, [i for i in own if kind_of(i) == "cwe"]))
    data = load_data(store, [own for _f, own in [*targets, *cwe_only]], today, max_age_days)
    counts = {"found": 0, "partial": 0, "not_found": 0, "offline_stale": 0}
    for finding, own in targets:
        _put(finding, store, counts, lambda f=finding, o=own: resolve.build(f, o, data))
    for finding, own in cwe_only:
        _put(finding, store, counts, lambda o=own: resolve.build_cwe(o, data))
    link_same([f for f, _ in targets])
    document["run"]["intel"] = {
        "enabled": True,
        "stale": counts["offline_stale"],
        "not_found": counts["not_found"],
        "found": counts["found"],
        "partial": counts["partial"],
        "max_age_days": max_age_days,
    }
    return store.warnings
