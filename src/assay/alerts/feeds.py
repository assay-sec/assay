"""The network side of `assay alerts update` (AD-262): the only module of `assay.alerts` that
touches `Http`. Local mode (the default) downloads OSV's public per-ecosystem dumps and reads the
deltas of `modified_id.csv`; every request names an ecosystem or an advisory id and nothing about
a project. API mode (opt-in) sends `ecosystem`, `name` and `version` of snapshot dependencies to
`api.osv.dev`. Records are trimmed with `intel.fetch.trim_osv` and kept in `vulndb/alerts/`.

A source that fails is reported and the others continue; nothing here raises for a network or
data problem."""

from __future__ import annotations

import gzip
import io
import json
import re
import zipfile
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Any
from urllib.parse import quote

from assay.intel import fetch, update
from assay.intel.ids import kind_of, normalize
from assay.intel.jsonread import loads
from assay.intel.store import Store
from assay.supply_chain import osv
from assay.supply_chain.http import Http, HttpError
from assay.supply_chain.model import GH_ACTIONS

BASE = "https://osv-vulnerabilities.storage.googleapis.com"
SKIPPED = {"Chainguard": "CC-BY-NC-ND", "Wolfi": "CC-BY-NC-ND"}  # AD-262: never fetched
MAX_ENTRIES = 1_000_000  # files in one all.zip
ENTRY_CAP = 1024 * 1024  # one record, unzipped (the cap of `fetch.CAPS["osv"]`)
TOTAL_CAP = 4 * 1024 * 1024 * 1024  # all unzipped bytes of one all.zip
MAX_DELTA = 2000  # more changed records than this: read the dump again
CSV_CHUNK = 64 * 1024
HEAD_BYTES = 4096
API_BATCH = osv.BATCH
SOURCES = ("osv", "kev", "epss")
_NAME = re.compile(r"[A-Za-z0-9:._-]{1,100}")
_ROW = re.compile(r"(\d{4}-\d{2}-\d{2}T[0-9:.]{8,30}Z),([A-Za-z0-9:._-]{1,100})")
EPSS_STATE = "epss-state.json"
API_FILE = "osv-api.json"
_ODD = (RecursionError, TypeError, ValueError, MemoryError, KeyError, AttributeError)


def default_http() -> Http:
    """The real https fetcher; tests patch this."""
    return update.default_http()


@dataclass
class Outcome:
    """What one source did: stdout lines, failures (exit 3), notes, bytes downloaded."""

    lines: list[str] = field(default_factory=list)
    failures: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    bytes: int = 0
    unmatched: int = 0


def mib(n: int) -> str:
    return f"{n / (1024 * 1024):.1f} MB"


def file_name(ecosystem: str) -> str:
    return "osv-" + re.sub(r"[^A-Za-z0-9.]+", "-", ecosystem) + ".json"


def ts_key(stamp: str) -> tuple[str, str]:
    """A sortable form of an RFC 3339 stamp whose fraction may have 0 to 9 digits."""
    base, _, frac = stamp.rstrip("Z").partition(".")
    return base, frac.ljust(9, "0")


# ---- the per-ecosystem index ------------------------------------------------------------------


def read_index(store: Store, ecosystem: str) -> dict[str, Any] | None:
    raw = store.read_aux(file_name(ecosystem))
    if raw is None:
        return None
    try:
        data = loads(raw)
    except ValueError:
        return None
    ok = (
        isinstance(data, dict)
        and data.get("ecosystem") == ecosystem
        and isinstance(data.get("records"), dict)
        and isinstance(data.get("packages"), list)
    )
    return data if ok else None


def _write_index(store: Store, ecosystem: str, index: dict[str, Any], today: date) -> None:
    index["packages"] = sorted(set(index["packages"]))
    body = json.dumps(index, sort_keys=True, separators=(",", ":")).encode("utf-8")
    store.put_aux(file_name(ecosystem), body, today)


def _touches(record: Mapping[str, Any], ecosystem: str, wanted: set[str]) -> bool:
    for entry in record.get("affected") or []:
        pkg = entry.get("package") or {}
        if pkg.get("ecosystem") == ecosystem and osv.norm_name(ecosystem, pkg["name"]) in wanted:
            return True
    return False


def _keep(raw: Any, ecosystem: str, wanted: set[str]) -> dict[str, Any] | None:
    """The trimmed record when it names a wanted package of the ecosystem, else None."""
    if not isinstance(raw, dict) or not isinstance(raw.get("id"), str):
        return None
    if not _NAME.fullmatch(raw["id"]):
        return None
    try:
        record = fetch.keep_osv_for_matching(raw, raw["id"])
    except fetch.FetchError:
        return None
    return record if _touches(record, ecosystem, wanted) else None


# ---- the dump -----------------------------------------------------------------------------


@dataclass
class ZipScan:
    records: dict[str, dict[str, Any]] = field(default_factory=dict)
    entries: int = 0
    skipped: int = 0  # unsafe name, oversize or unreadable entry


def scan_zip(body: bytes, ecosystem: str, wanted: set[str]) -> ZipScan:
    """The records of a dump that touch a wanted package. Nothing is written to disk: an entry
    is read in memory, so a path in its name (zip-slip) has nothing to escape to; the name must
    still be one plain `<id>.json`. At most `MAX_ENTRIES` entries, `ENTRY_CAP` bytes per entry and
    `TOTAL_CAP` bytes in all (a bomb): past a cap `FetchError`."""
    out = ZipScan()
    try:
        archive = zipfile.ZipFile(io.BytesIO(body))
    except zipfile.BadZipFile as exc:
        raise fetch.FetchError("answer is not a zip file") from exc
    with archive:
        infos = archive.infolist()
        if len(infos) > MAX_ENTRIES:
            raise fetch.FetchError(f"dump has more than {MAX_ENTRIES} entries")
        total = 0
        for info in infos:
            out.entries += 1
            name = info.filename
            stem = name[:-5] if name.endswith(".json") else ""
            if info.is_dir() or not _NAME.fullmatch(stem) or info.file_size > ENTRY_CAP:
                out.skipped += 1
                continue
            try:
                with archive.open(info) as handle:
                    data = handle.read(ENTRY_CAP + 1)
            except (zipfile.BadZipFile, OSError, EOFError, RuntimeError, NotImplementedError):
                out.skipped += 1
                continue
            total += len(data)
            if total > TOTAL_CAP:
                raise fetch.FetchError("dump expands past the size cap")
            if len(data) > ENTRY_CAP:
                out.skipped += 1
                continue
            try:
                raw = loads(data)
            except ValueError:
                out.skipped += 1
                continue
            record = _keep(raw, ecosystem, wanted)
            if record is not None and record["id"] == stem:
                out.records[stem] = record
    return out


def _csv_rows(
    http: Http, ecosystem: str, stop_at: str | None, out: Outcome
) -> list[tuple[str, str]]:
    """`(stamp, id)` rows of `<ECOSYSTEM>/modified_id.csv`, newest first. With `stop_at` the file
    is read in ranges only until the first stamp strictly older than it (criterion 15; a record at
    the very instant of the watermark may be new, so it is read and deduplicated by id); without,
    only its first lines. Total bytes stay under the 8 MiB cap."""
    url = f"{BASE}/{quote(ecosystem)}/modified_id.csv"
    rows: list[tuple[str, str]] = []
    offset, pending, total = 0, b"", 0
    while True:
        last = offset + (CSV_CHUNK if stop_at is not None else HEAD_BYTES) - 1
        answer = fetch.get(http, "osv-csv", url, byte_range=(offset, last))
        if answer.status == 416:
            break
        if answer.status not in (200, 206):
            raise fetch.FetchError(f"HTTP {answer.status}")
        out.bytes += len(answer.body)
        total += len(answer.body)
        if total > fetch.CAPS["osv-csv"]:
            raise fetch.FetchError("modified_id.csv passes its size cap")
        whole = answer.status == 200  # the server ignored the range: this is the file
        text = pending + answer.body
        lines = text.split(b"\n")
        short = whole or len(answer.body) < (last - offset + 1)
        pending = b"" if short else lines.pop()
        done = short
        for raw in lines:
            match = _ROW.fullmatch(raw.decode("ascii", "replace").strip())
            if match is None:
                continue
            stamp, advisory = match.groups()
            if stop_at is not None and ts_key(stamp) < ts_key(stop_at):  # equal: same instant, read
                done = True
                break
            rows.append((stamp, advisory))
            if stop_at is None:
                done = True
                break
        if done:
            break
        offset = last + 1
    return rows


def _sync_one(
    http: Http,
    store: Store,
    ecosystem: str,
    wanted: set[str],
    today: date,
    force: bool,
    out: Outcome,
    announce: Callable[[str], None] = lambda _m: None,
) -> None:
    index = None if force else read_index(store, ecosystem)
    covered = index is not None and wanted <= set(index["packages"]) and index.get("watermark")
    if index is not None and covered:
        rows = _csv_rows(http, ecosystem, index["watermark"], out)
        changed = list(dict.fromkeys(i for _, i in rows))
        if len(changed) <= MAX_DELTA:
            kept = 0
            for advisory in changed:
                answer = fetch.get(http, "osv-file", f"{BASE}/{quote(ecosystem)}/{advisory}.json")
                out.bytes += len(answer.body)
                if answer.status == 404:
                    index["records"].pop(advisory, None)
                    continue
                record = _keep(fetch._json(fetch._ok(answer)), ecosystem, wanted)
                if record is None:
                    index["records"].pop(advisory, None)
                else:
                    index["records"][advisory] = record
                    kept += 1
            if rows:
                index["watermark"] = rows[0][0]
            _write_index(store, ecosystem, index, today)
            out.lines.append(
                f"osv  {ecosystem}  delta: {len(changed)} changed, {kept} touch your projects"
            )
            return
    announce(_dump_notice(ecosystem, index, wanted, force))
    head = _csv_rows(http, ecosystem, None, out)  # read first: what changes later is a delta
    try:
        answer = fetch.get(http, "osv-dump", f"{BASE}/{quote(ecosystem)}/all.zip")
    except fetch.FetchError as exc:
        if "size cap" not in str(exc):
            raise
        cap = fetch.CAPS["osv-dump"]
        shown = f"{cap // fetch.MIB} MiB" if cap >= fetch.MIB else f"{cap} bytes"
        raise fetch.FetchError(
            f"the {ecosystem} dump is larger than the {shown} size cap; run "
            "`assay alerts update --mode api` to ask OSV about your packages instead"
        ) from exc
    if answer.status != 200:
        raise fetch.FetchError(f"HTTP {answer.status}")
    out.bytes += len(answer.body)
    scan = scan_zip(answer.body, ecosystem, wanted)
    fresh = {
        "v": 1,
        "ecosystem": ecosystem,
        "watermark": head[0][0] if head else None,
        "packages": sorted(wanted),
        "records": scan.records,
        "dump_bytes": len(answer.body),
    }
    _write_index(store, ecosystem, fresh, today)
    skipped = f", {scan.skipped} skipped" if scan.skipped else ""
    out.lines.append(
        f"osv  {ecosystem}  full: {mib(len(answer.body))}, {scan.entries} records read, "
        f"{len(scan.records)} touch your projects{skipped}"
    )


def _dump_notice(
    ecosystem: str, index: dict[str, Any] | None, wanted: set[str], force: bool
) -> str:
    """Said before a full dump is downloaded: why, and how big it was last time."""
    last = index.get("dump_bytes") if index else None
    size = f" ({last / fetch.MIB:.0f} MiB last time)" if isinstance(last, int) and last > 0 else ""
    if index is None and not force:
        return f"{ecosystem}: downloading the full dump for the first time{size}"
    if force:
        return f"{ecosystem}: re-reading the full dump{size} because of --force"
    new = len(wanted - set(index["packages"])) if index else 0
    if new:
        return (
            f"{ecosystem}: re-reading the full dump{size} because {new} package(s) are new "
            "to your projects"
        )
    return f"{ecosystem}: re-reading the full dump{size} because the cached index has no watermark"


def osv_local(
    http: Http,
    store: Store,
    wanted: Mapping[str, set[str]],
    today: date,
    force: bool = False,
    announce: Callable[[str], None] = lambda _m: None,
) -> Outcome:
    """Refresh the index of every ecosystem in `wanted` (`{ecosystem: normalised names}`). One
    ecosystem failing marks the source failed; the others are still done."""
    out = Outcome()
    for name, why in SKIPPED.items():
        out.notes.append(f"osv: skipped {name} ({why}: not used)")
    for ecosystem in sorted(wanted):
        if ecosystem in SKIPPED:
            continue
        try:
            _sync_one(http, store, ecosystem, set(wanted[ecosystem]), today, force, out, announce)
        except fetch.FetchError as exc:
            out.failures.append(f"alerts: osv {ecosystem}: {exc}")
        except _ODD as exc:
            out.failures.append(f"alerts: osv {ecosystem}: unexpected data ({type(exc).__name__})")
        except OSError as exc:
            out.failures.append(f"alerts: osv {ecosystem}: cannot write the cache: {exc.strerror}")
    return out


# ---- API mode -----------------------------------------------------------------------------


def api_queries(
    snapshots: Iterable[Mapping[str, Any]],
) -> tuple[list[tuple[str, str, str]], int]:
    """The distinct `(ecosystem, name, version)` of every snapshot dependency and action, and the
    number of projects that hold at least one."""
    seen: set[tuple[str, str, str]] = set()
    projects = 0
    for snap in snapshots:
        mine = {(d[0], d[1], d[2]) for d in snap.get("deps") or []}
        mine |= {(GH_ACTIONS, a[0], a[1]) for a in snap.get("actions") or []}
        projects += bool(mine)
        seen |= mine
    return sorted(seen), projects


def _query(
    http: Http, queries: list[tuple[str, str, str]]
) -> dict[tuple[str, str, str], list[str]]:
    found: dict[tuple[str, str, str], list[str]] = {}
    pending: list[tuple[tuple[str, str, str], str | None]] = [(q, None) for q in queries]
    while pending:
        chunk, pending = pending[:API_BATCH], pending[API_BATCH:]
        payload = []
        for (eco, name, version), token in chunk:
            q: dict[str, Any] = {"package": {"name": name, "ecosystem": eco}}
            if eco != GH_ACTIONS:  # OSV returns nothing for an Action queried with a version
                q["version"] = version
            if token:
                q["page_token"] = token
            payload.append(q)
        data = osv._post(http, f"{osv.API}/querybatch", {"queries": payload})
        results = data.get("results")
        if not isinstance(results, list) or len(results) != len(chunk):
            raise osv.AdvisoryError("OSV querybatch answered the wrong number of results")
        for (key, _), result in zip(chunk, results, strict=True):
            result = result if isinstance(result, dict) else {}
            for vuln in result.get("vulns") or []:
                vid = vuln.get("id") if isinstance(vuln, dict) else None
                if isinstance(vid, str) and _NAME.fullmatch(vid):
                    found.setdefault(key, [])
                    if vid not in found[key]:
                        found[key].append(vid)
            if result.get("next_page_token"):
                pending.append((key, result["next_page_token"]))
    return found


def osv_api(
    http: Http,
    store: Store,
    snapshots: list[Mapping[str, Any]],
    today: date,
    announce: Callable[[str], None],
) -> Outcome:
    """API mode: ask `api.osv.dev/v1/querybatch` which advisories hit each dependency version,
    then fetch each record once. `announce` is called with the count BEFORE any request."""
    out = Outcome()
    queries, projects = api_queries(snapshots)
    announce(
        f"alerts: api mode will send {len(queries)} packages (ecosystem, name, version) "
        f"of {projects} projects to api.osv.dev"
    )
    if not queries:
        return out
    try:
        found = _query(http, queries)
        ids = sorted({i for v in found.values() for i in v})
        records: dict[str, dict[str, Any]] = {}
        for advisory in ids:
            raw = osv.fetch_record(advisory, http)
            try:
                records[advisory] = fetch.keep_osv_for_matching(raw, advisory)
            except fetch.FetchError as exc:
                out.failures.append(f"alerts: osv api {advisory}: {exc}")
        body = json.dumps(
            {"v": 1, "records": records}, sort_keys=True, separators=(",", ":")
        ).encode()
        store.put_aux(API_FILE, body, today)
        out.lines.append(f"osv  api  {len(queries)} packages sent, {len(records)} records fetched")
    except (osv.AdvisoryError, HttpError) as exc:
        out.failures.append(f"alerts: osv api: {exc}")
    except _ODD as exc:
        out.failures.append(f"alerts: osv api: unexpected data ({type(exc).__name__})")
    except OSError as exc:
        out.failures.append(f"alerts: osv api: cannot write the cache: {exc.strerror}")
    return out


# ---- KEV and EPSS (the intel cache) ---------------------------------------------------------


def bulk(http: Http, store: Store, name: str, now: datetime) -> Outcome:
    """Fetch KEV or EPSS through the intel fetcher into the intel cache."""
    result = update.update(store, http, now, [name])
    return Outcome(lines=list(result.lines), failures=list(result.failures))


# ---- reading what the sources left ------------------------------------------------------------


def load_records(store: Store, ecosystems: Iterable[str]) -> list[dict[str, Any]]:
    """Every cached record of the local index of `ecosystems` and of the API file, by id."""
    by_id: dict[str, dict[str, Any]] = {}
    for ecosystem in sorted(set(ecosystems)):
        index = read_index(store, ecosystem)
        if index:
            by_id.update({i: r for i, r in index["records"].items() if isinstance(r, dict)})
    raw = store.read_aux(API_FILE)
    if raw is not None:
        try:
            data = loads(raw)
            by_id.update(
                {i: r for i, r in (data.get("records") or {}).items() if isinstance(r, dict)}
            )
        except (ValueError, AttributeError):
            pass
    return [by_id[i] for i in sorted(by_id)]


def load_kev(store: Store) -> dict[str, str]:
    """`{CVE id: dateAdded}` from the cached KEV catalogue (empty when not fetched)."""
    raw = store.read_source("kev")
    if raw is None:
        return {}
    try:
        data = loads(raw)
    except ValueError:
        return {}
    out: dict[str, str] = {}
    for item in (data.get("vulnerabilities") if isinstance(data, dict) else None) or []:
        cve = normalize(item.get("cveID")) if isinstance(item, dict) else None
        added = item.get("dateAdded") if isinstance(item, dict) else None
        if cve and kind_of(cve) == "cve" and isinstance(added, str) and len(added) == 10:
            out[cve] = added
    return out


def epss_scores(store: Store, cves: set[str]) -> dict[str, float]:
    """The EPSS score of each wanted CVE found in the cached daily file (streamed)."""
    raw = store.read_source("epss")
    out: dict[str, float] = {}
    if raw is None or not cves:
        return out
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as handle:
            for number, line in enumerate(handle):
                if number > 5_000_000:
                    break
                parts = line.decode("ascii", "replace").strip().split(",")
                if len(parts) >= 2 and parts[0] in cves:
                    try:
                        out[parts[0]] = float(parts[1])
                    except ValueError:
                        continue
    except (OSError, EOFError):
        return {}
    return out


def read_epss_state(store: Store) -> dict[str, float]:
    raw = store.read_aux(EPSS_STATE)
    try:
        scores = (loads(raw) if raw else {}).get("scores") or {}
    except (ValueError, AttributeError):
        return {}
    return {k: float(v) for k, v in scores.items() if isinstance(v, int | float)}


def write_epss_state(store: Store, scores: Mapping[str, float], today: date) -> None:
    body = json.dumps({"v": 1, "scores": dict(sorted(scores.items()))}, separators=(",", ":"))
    store.put_aux(EPSS_STATE, body.encode(), today)
