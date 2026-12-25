"""`assay intel update` and `--intel-refresh`: fetch sources into the store (criteria 3-8).

A failed source leaves its previous copy untouched and is reported as `intel: <source>: <reason>`
on stderr; the other sources are still tried. Never raises for a network or data failure."""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from assay.intel import fetch, nvd, resolve
from assay.intel.ids import extract, kind_of
from assay.intel.store import Store
from assay.redact import Redactor
from assay.supply_chain.http import Http, urllib_http

SOURCES = ("kev", "epss", "osv", "cwe", "nvd", "osv-db", "capec", "attack")
DEFAULT_SOURCES = ("kev", "epss", "cwe", "osv")
MAX_IDS = 500
INTEL_KINDS = ("sca", "image", "supply-chain")
_ODD = (RecursionError, TypeError, ValueError, MemoryError, KeyError, AttributeError)


def default_http() -> Http:
    """The real https fetcher; tests patch this or pass their own."""
    return urllib_http


@dataclass
class Result:
    lines: list[str] = field(default_factory=list)  # stdout
    failures: list[str] = field(default_factory=list)  # stderr, `intel: <source>: <reason>`
    notes: list[str] = field(default_factory=list)  # stderr, not failures

    @property
    def ok(self) -> bool:
        return not self.failures


def advisory_ids(document: dict[str, Any]) -> list[str]:
    """The validated non-CWE ids of the `sca`, `image` and `supply-chain` findings of a run."""
    seen: dict[str, None] = {}
    for finding in document.get("findings") or []:
        if isinstance(finding, dict) and finding.get("kind") in INTEL_KINDS:
            for valid in extract(finding):
                if kind_of(valid) != "cwe":
                    seen[valid] = None
    return sorted(seen)


def update(
    store: Store,
    http: Http,
    now: datetime,
    sources: Iterable[str] = DEFAULT_SOURCES,
    ids: list[str] | None = None,
    force: bool = False,
    max_age_days: int = 7,
    only_stale: bool = False,
    nvd_key: str | None = None,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    ecosystems: list[str] | None = None,
) -> Result:
    """Fetch `sources`. `only_stale` (the `--intel-refresh` path) skips a bulk source that is
    still fresh; `ids` are the advisory ids for the `osv` source (none: it has nothing to do)."""
    result = Result()
    today = now.date()
    chosen = list(dict.fromkeys(sources))
    for name in [
        *(n for n in chosen if n != "nvd"),
        *(n for n in chosen if n == "nvd"),
    ]:  # nvd last
        if name in ("kev", "epss", "cwe") and (
            only_stale and store.state(name, today, max_age_days) == "fresh"
        ):
            continue
        try:  # one source's odd data never stops the others (criterion 8)
            if name in ("kev", "epss", "cwe"):
                _bulk(store, http, name, today, result)
            elif name in ("capec", "attack"):
                _attack_source(store, http, name, today, result)
            elif name == "osv":
                _osv(store, http, ids or [], now, force, max_age_days, result)
            elif name == "osv-db":
                _osv_db(store, http, ecosystems, today, result)
            elif name == "nvd":
                _nvd(store, http, ids or [], now, force, nvd_key, clock, sleep, result)
        except _ODD as exc:
            result.failures.append(f"intel: {name}: unexpected data ({type(exc).__name__})")
    explicit = any(n in chosen for n in ("capec", "attack"))
    if explicit or "cwe" in chosen:
        _attack_index(store, today, explicit, result)
    if nvd_key:  # criterion 37: the key never reaches an output, an error text included
        red = Redactor([nvd_key])
        result.lines, result.failures, result.notes = (
            [red.text(x) for x in part] for part in (result.lines, result.failures, result.notes)
        )
    return result


def _attack_source(store: Store, http: Http, name: str, today: Any, result: Result) -> None:
    """`capec` and `attack` (attack-map S1): one failing source is a failure line (exit 1) and the
    other is still fetched; the index is rebuilt after the loop."""
    try:
        if name == "capec":
            body, count = fetch.fetch_capec(http)
            store.put_source(name, body, fetch.CAPEC_URL, today)
            result.lines.append(f"capec  fresh  {count} attack patterns map to ATT&CK")
        else:
            body, count = fetch.fetch_attack(http)
            store.put_source(name, body, fetch.ATTACK_URL, today)
            result.lines.append(f"attack  fresh  {count} techniques")
    except fetch.FetchError as exc:
        result.failures.append(f"intel: {name}: {exc}")
    except OSError as exc:
        result.failures.append(f"intel: {name}: cannot write the cache: {exc.strerror}")


def _attack_index(store: Store, today: Any, explain: bool, result: Result) -> None:
    """Rebuild the CWE -> ATT&CK index after any of its three inputs was named. A missing input is
    a note (never a failure), said only when `capec` or `attack` was named."""
    from assay.attackmap import store as attack_store

    try:
        reason = attack_store.rebuild_index(store, today)
    except OSError as exc:
        result.failures.append(f"intel: attack-index: cannot write the cache: {exc.strerror}")
        return
    if reason is not None:
        if explain:
            result.notes.append(f"intel: attack-index: {reason}")
        return
    entry = store.entry("attack-index") or {}
    result.lines.append(f"attack-index  fresh  {entry.get('bytes', 0)} bytes")


def _osv_db(
    store: Store, http: Http, ecosystems: list[str] | None, today: Any, result: Result
) -> None:
    """The full `<Eco>/all.zip` dump of each ecosystem into `vulndb/osv-db/` (osv-native S4). One
    ecosystem failing is a failure line (exit 3) and the others are still done."""
    import io
    import zipfile
    from urllib.parse import quote

    from assay.osvscan import offline

    for eco in ecosystems or []:  # the CLI refuses an empty list first (exit 2)
        try:
            answer = fetch.get(http, "osv-dump", f"{offline.BASE}/{quote(eco)}/all.zip")
            if answer.status != 200:
                raise fetch.FetchError(f"HTTP {answer.status}")
            if not zipfile.is_zipfile(io.BytesIO(answer.body)):
                raise fetch.FetchError("answer is not a zip file")
            offline.put(store, eco, answer.body, today)
        except fetch.FetchError as exc:
            result.failures.append(f"intel: osv-db: {eco}: {exc}")
            continue
        result.lines.append(f"osv-db  {eco}  {len(answer.body) / fetch.MIB:.1f} MB")


def nvd_candidates(store: Store, ids: list[str]) -> list[str]:
    """The CVEs of the run with no cached CVSS (criterion 36): for each advisory id, its alias
    closure over the cached OSV records; the closure's CVEs count when no record of the closure
    carries a CVSS vector. In order, no duplicates."""
    out: dict[str, None] = {}
    for advisory_id in ids:
        closed = resolve.closure([advisory_id], store.get_osv)
        if any((store.get_osv(i) or {}).get("severity") for i in closed):
            continue
        for item in closed:
            if kind_of(item) == "cve":
                out[item] = None
    return list(out)


def _nvd(
    store: Store,
    http: Http,
    ids: list[str],
    now: datetime,
    force: bool,
    key: str | None,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
    result: Result,
) -> None:
    if not ids:
        result.notes.append("intel: nvd: nothing to fetch: pass --ids-from RUN")
        return
    wanted = [
        c for c in nvd_candidates(store, ids) if force or not store.nvd_attempted_recently(c, now)
    ]
    batch, rest = wanted[: nvd.MAX_IDS], wanted[nvd.MAX_IDS :]
    if rest:
        result.notes.append(
            f"intel: nvd: {len(rest)} id(s) over the {nvd.MAX_IDS} per call, not fetched: "
            + ", ".join(rest[:20])
            + (" ..." if len(rest) > 20 else "")
        )
    pacer = nvd.Pacer(nvd.LIMIT_WITH_KEY if key else nvd.LIMIT_NO_KEY, clock=clock, sleep=sleep)
    deadline = clock() + nvd.CEILING_S
    fetched = missing = 0
    for cve in batch:
        if not pacer.acquire(deadline):
            result.failures.append(
                f"intel: nvd: pacing cannot be met within {int(nvd.CEILING_S // 60)} minutes; "
                "stopped, the rest is for the next call"
            )
            break
        try:
            record = fetch.fetch_nvd(http, cve, key)
            store.mark_nvd_attempt(cve, now)
            if record is None:
                missing += 1
            else:
                store.put_nvd(cve, record, now.date())
                fetched += 1
        except nvd.NvdStop as exc:
            result.failures.append(f"intel: nvd: {exc}; stopped, kept what was fetched")
            break
        except fetch.Unreachable as exc:
            result.failures.append(f"intel: nvd: {exc}; stopped")
            break
        except fetch.FetchError as exc:
            result.failures.append(f"intel: nvd: {cve}: {exc}")
        except _ODD as exc:
            result.failures.append(f"intel: nvd: {cve}: unexpected data ({type(exc).__name__})")
        except OSError as exc:
            result.failures.append(f"intel: nvd: cannot write the cache: {exc.strerror}")
            break
    if batch:
        tail = f", {missing} not found" if missing else ""
        result.lines.append(f"nvd  fresh  {fetched} records fetched{tail}")


def _bulk(store: Store, http: Http, name: str, today: Any, result: Result) -> None:
    try:
        if name == "cwe":
            body, count, version = fetch.fetch_cwe(http)
            store.put_source(name, body, fetch.CWE_URL, today)
            result.lines.append(f"cwe  fresh  {count} weaknesses, CWE list {version}")
            return
        body, count = fetch.fetch_kev(http) if name == "kev" else fetch.fetch_epss(http)
        url = fetch.KEV_URL if name == "kev" else fetch.EPSS_URL
        store.put_source(name, body, url, today)
    except fetch.FetchError as exc:
        result.failures.append(f"intel: {name}: {exc}")
        return
    except OSError as exc:
        result.failures.append(f"intel: {name}: cannot write the cache: {exc.strerror}")
        return
    noun = "entries" if name == "kev" else "rows"
    result.lines.append(f"{name}  fresh  {count} {noun}")


def _osv(
    store: Store,
    http: Http,
    ids: list[str],
    now: datetime,
    force: bool,
    max_age_days: int,
    result: Result,
) -> None:
    today = now.date()
    wanted = [
        i
        for i in dict.fromkeys(ids)
        if kind_of(i) not in (None, "cwe")
        and (
            force
            or not (store.record_age_ok(i, today, max_age_days) or store.recently_not_found(i, now))
        )
    ]
    batch, rest = wanted[:MAX_IDS], wanted[MAX_IDS:]
    if rest:
        result.notes.append(
            f"intel: osv: {len(rest)} id(s) over the {MAX_IDS} per call, not fetched: "
            + ", ".join(rest[:20])
            + (" ..." if len(rest) > 20 else "")
        )
    fetched = missing = 0
    failed = False
    for advisory_id in batch:
        try:
            record = fetch.fetch_osv(http, advisory_id)
            if record is None:
                store.mark_not_found(advisory_id, now)
                missing += 1
            else:
                store.put_osv(advisory_id, record, today)
                fetched += 1
        except fetch.FetchError as exc:
            result.failures.append(f"intel: osv: {advisory_id}: {exc}")
            if isinstance(exc, fetch.Unreachable):
                failed = True
                break
        except _ODD as exc:  # one odd record: this id fails, the next ones are still tried
            result.failures.append(
                f"intel: osv: {advisory_id}: unexpected data ({type(exc).__name__})"
            )
        except OSError as exc:
            result.failures.append(f"intel: osv: cannot write the cache: {exc.strerror}")
            failed = True
            break
    if ids or fetched or missing or failed:
        tail = f", {missing} not found" if missing else ""
        cached = len(set(ids)) - len(wanted)
        result.lines.append(f"osv  fresh  {fetched} records fetched{tail}, {cached} already cached")


def refresh_for(
    document: dict[str, Any],
    store: Store,
    http: Http,
    now: datetime,
    max_age_days: int,
    nvd_on: bool = False,
    nvd_key: str | None = None,
) -> Result:
    """`--intel-refresh`: refresh the stale bulk sources and the advisory ids this run holds."""
    return update(
        store,
        http,
        now,
        (*DEFAULT_SOURCES, *(("nvd",) if nvd_on else ())),
        ids=advisory_ids(document),
        max_age_days=max_age_days,
        only_stale=True,
        nvd_key=nvd_key,
    )
