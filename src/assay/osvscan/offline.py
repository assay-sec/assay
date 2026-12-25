"""The offline OSV database (osv-native S4, AD-466, door 3): `<vulndb>/osv-db/<OSV ecosystem>/
all.zip`, one full dump per ecosystem, with the manifest entry `osv-db:<Eco>` (fetched date,
sha256, bytes) under `aux`. `update` writes it; the `osv` tool in offline mode reads it, opens no
socket and reads records the way the online path trims them, so both give the same findings."""

from __future__ import annotations

import io
import re
import zipfile
from datetime import date
from pathlib import Path
from typing import Any

from assay.home import write_private_bytes
from assay.intel import fetch
from assay.intel.jsonread import loads
from assay.intel.store import Store, ensure_dir, sha256
from assay.supply_chain import osv
from assay.supply_chain.model import DOCKER, ECOSYSTEMS, GH_ACTIONS, NO_OSV_ECOSYSTEM

BASE = "https://osv-vulnerabilities.storage.googleapis.com"
MAX_ENTRIES = 1_000_000  # files in one all.zip
ENTRY_CAP = 1024 * 1024  # one record, unzipped
TOTAL_CAP = 4 * 1024 * 1024 * 1024  # all unzipped bytes of one dump (a zip bomb stops here)
_ID = re.compile(r"[A-Za-z0-9:._-]{1,100}")
DIR = "osv-db"
FILE = "all.zip"
MISSING = "offline: no local OSV database for {eco}; run assay intel update --source osv-db"
# the ecosystems an inventory can hold and OSV publishes a dump for
DUMPABLE = tuple(sorted(ECOSYSTEMS - NO_OSV_ECOSYSTEM - {GH_ACTIONS, DOCKER}))
_SAFE = re.compile(r"[A-Za-z0-9.]{1,40}")


def entry_name(eco: str) -> str:
    return f"{DIR}:{eco}"


def zip_path(store: Store, eco: str) -> Path:
    if eco not in DUMPABLE or not _SAFE.fullmatch(eco):
        raise ValueError(f"no OSV dump for ecosystem {eco!r}")
    return store.root / DIR / eco / FILE


def put(store: Store, eco: str, body: bytes, today: date) -> None:
    """Write the dump, then its manifest entry (the previous copy stays until both are done)."""
    path = zip_path(store, eco)
    ensure_dir(store.root / DIR)
    ensure_dir(path.parent)
    with store.locked():
        write_private_bytes(path, body)
        manifest = store.manifest()
        manifest.setdefault("aux", {})[entry_name(eco)] = {
            "fetched": today.isoformat(),
            "sha256": sha256(body),
            "bytes": len(body),
        }
        store._save(manifest)


def _load(store: Store, eco: str) -> tuple[bytes, date] | None:
    """The dump's bytes and fetched date, read and hashed once; None when it is missing,
    unreadable or fails its hash."""
    entry = store.manifest().get("aux", {}).get(entry_name(eco))
    try:
        body = zip_path(store, eco).read_bytes()
        if sha256(body) != entry["sha256"]:
            return None
        return body, date.fromisoformat(entry["fetched"])
    except (OSError, ValueError, KeyError, TypeError):
        return None


def status(store: Store, eco: str) -> date | None:
    """The date the dump was fetched, or None when it is missing, unreadable or fails its hash."""
    loaded = _load(store, eco)
    return loaded[1] if loaded else None


def records_for(
    store: Store, eco: str, names: set[str]
) -> tuple[dict[str, dict[str, Any]], date | None]:
    """The matching-trimmed records of the dump that touch the `names` (OSV package names), and
    the dump's date; `({}, None)` when there is no usable dump. Nothing is written. The dump is
    read and hashed once."""
    loaded = _load(store, eco)
    if loaded is None:
        return {}, None
    body, fetched = loaded
    try:
        return _read(body, eco, {osv.norm_name(eco, n) for n in names}), fetched
    except (fetch.FetchError, zipfile.BadZipFile):
        return {}, None


def _read(body: bytes, eco: str, wanted: set[str]) -> dict[str, dict[str, Any]]:
    """The records of a dump that name a wanted package of the ecosystem, trimmed for matching
    like the online ones. Read in memory (a name with a path has nothing to escape to); at most
    `MAX_ENTRIES` entries, `ENTRY_CAP` bytes each and `TOTAL_CAP` in all."""
    out: dict[str, dict[str, Any]] = {}
    with zipfile.ZipFile(io.BytesIO(body)) as archive:
        infos = archive.infolist()
        if len(infos) > MAX_ENTRIES:
            raise fetch.FetchError(f"dump has more than {MAX_ENTRIES} entries")
        total = 0
        for info in infos:
            stem = info.filename[:-5] if info.filename.endswith(".json") else ""
            if info.is_dir() or not _ID.fullmatch(stem) or info.file_size > ENTRY_CAP:
                continue
            try:
                with archive.open(info) as handle:
                    data = handle.read(ENTRY_CAP + 1)
            except (zipfile.BadZipFile, OSError, EOFError, RuntimeError, NotImplementedError):
                continue
            total += len(data)
            if total > TOTAL_CAP:
                raise fetch.FetchError("dump expands past the size cap")
            if len(data) > ENTRY_CAP:
                continue
            try:
                raw = loads(data)
                touches = any(
                    isinstance(e, dict)
                    and isinstance(e.get("package"), dict)
                    and e["package"].get("ecosystem") == eco
                    and osv.norm_name(eco, str(e["package"].get("name", ""))) in wanted
                    for e in raw.get("affected") or []
                )
                if touches and raw.get("id") == stem:
                    out[stem] = fetch.keep_osv_for_matching(raw, stem)
            except (ValueError, AttributeError, TypeError, fetch.FetchError):
                continue
    return out
