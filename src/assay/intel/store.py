"""`~/.assay/vulndb/` (door 2): versioned manifest, dated and hashed source files, one trimmed
OSV record per id. Reading never raises: a missing or tampered file is `None` and a warning."""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from assay.home import DIR_MODE, assay_home, write_private, write_private_bytes
from assay.intel import fetch, nvd
from assay.intel.ids import kind_of
from assay.intel.jsonread import loads

DIR_ENV = "ASSAY_VULNDB_DIR"
MANIFEST = "manifest.json"
MANIFEST_VERSION = 1
SOURCE_FILES = {
    "kev": "kev.json",
    "epss": "epss.csv.gz",
    "cwe": "cwe.xml",
    # attack-map (door 1): the CAPEC list, the reduced ATT&CK technique table, the derived index
    "capec": "capec.xml",
    "attack": "attack-techniques.json",
    "attack-index": "attack-index.json",
}
NOT_FOUND_HOURS = 24
NVD_ATTEMPT_HOURS = 24
LOCK = ".lock"


def vulndb_dir() -> Path:
    base = os.environ.get(DIR_ENV)
    return Path(base).expanduser() if base else assay_home() / "vulndb"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def checksum(record: dict[str, Any]) -> str:
    """The sha256 of a cached record's content (everything but its own `checksum` field)."""
    body = {k: v for k, v in record.items() if k != "checksum"}
    return sha256(json.dumps(body, sort_keys=True, ensure_ascii=True).encode("utf-8"))


def ensure_dir(path: Path) -> None:
    """Create `path` (and parents) and make a directory this call created `0700`."""
    if path.is_dir():
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        path.mkdir(mode=DIR_MODE)
    except FileExistsError:
        return
    path.chmod(DIR_MODE)


@dataclass
class Store:
    root: Path = field(default_factory=vulndb_dir)
    warnings: list[str] = field(default_factory=list)
    _held: int = field(default=0, repr=False)

    # manifest ------------------------------------------------------------------------------
    def manifest(self) -> dict[str, Any]:
        """The manifest, or an empty one when it is missing, unreadable or of another version."""
        empty: dict[str, Any] = {"version": MANIFEST_VERSION, "sources": {}}
        try:
            data = loads((self.root / MANIFEST).read_bytes())
        except (OSError, ValueError):
            return empty
        if not isinstance(data, dict) or data.get("version") != MANIFEST_VERSION:
            return empty
        for key in ("sources", "not_found", "nvd_attempts", "aux"):
            if key in data and not isinstance(data[key], dict):
                data[key] = {}
        data.setdefault("sources", {})
        return data

    @contextlib.contextmanager
    def locked(self) -> Iterator[None]:
        """An exclusive `flock` on `vulndb/.lock` around a manifest read-modify-write, so two
        `intel update` runs never lose each other's entry. Re-entrant in one `Store`."""
        if self._held:
            self._held += 1
            try:
                yield
            finally:
                self._held -= 1
            return
        ensure_dir(self.root)
        fd = os.open(self.root / LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            self._held = 1
            yield
        finally:
            self._held = 0
            os.close(fd)  # closing the descriptor releases the lock

    def _save(self, manifest: dict[str, Any]) -> None:
        ensure_dir(self.root)
        write_private(self.root / MANIFEST, json.dumps(manifest, indent=2, sort_keys=True) + "\n")

    def warn(self, message: str) -> None:
        if message not in self.warnings:
            self.warnings.append(message)

    # source files --------------------------------------------------------------------------
    def put_source(self, name: str, data: bytes, url: str, today: date) -> None:
        """Write the file, then its manifest entry; the previous copy stays until both are
        replaceable (the file first, atomically, then the entry)."""
        filename = SOURCE_FILES[name]
        ensure_dir(self.root)
        with self.locked():
            write_private_bytes(self.root / filename, data)
            manifest = self.manifest()
            manifest["sources"][name] = {
                "url": url,
                "fetched": today.isoformat(),
                "sha256": sha256(data),
                "bytes": len(data),
                "file": filename,
            }
            self._save(manifest)

    def entry(self, name: str) -> dict[str, Any] | None:
        entry = self.manifest()["sources"].get(name)
        if not isinstance(entry, dict) or not isinstance(entry.get("fetched"), str):
            return None
        return entry

    def fetched(self, name: str) -> date | None:
        entry = self.entry(name)
        try:
            return date.fromisoformat(entry["fetched"]) if entry else None
        except ValueError:
            return None

    def read_source(self, name: str) -> bytes | None:
        """The bytes of a source after the sha256 check; None (with a warning) when the file is
        missing or differs from the manifest. A source never fetched is None with no warning."""
        entry = self.entry(name)
        if entry is None:
            return None
        try:
            data = (self.root / SOURCE_FILES[name]).read_bytes()
        except OSError:
            data = None
        if data is None or sha256(data) != entry.get("sha256"):
            self.warn(f"intel: {name}: cache failed its integrity check")
            return None
        return data

    def state(self, name: str, today: date, max_age_days: int) -> str:
        """`fresh`, `stale` or `missing` (never fetched or failing its integrity check)."""
        fetched = self.fetched(name)
        if fetched is None or self.read_source(name) is None:
            return "missing"
        age = (today - fetched).days
        return "stale" if age > max_age_days or age < 0 else "fresh"  # future: never fresh

    # derived files of `assay alerts` (AD-262) ----------------------------------------------
    def put_aux(self, name: str, data: bytes, today: date) -> None:
        """A file the alert panel derives from the sources, under `vulndb/alerts/`, with a
        `sha256` entry in the manifest (`aux`). `name` is one plain file name."""
        if "/" in name or name.startswith("."):
            raise ValueError(f"not a plain file name: {name!r}")
        ensure_dir(self.root / "alerts")
        with self.locked():
            write_private_bytes(self.root / "alerts" / name, data)
            manifest = self.manifest()
            aux = manifest.setdefault("aux", {})
            aux[name] = {"fetched": today.isoformat(), "sha256": sha256(data), "bytes": len(data)}
            self._save(manifest)

    def read_aux(self, name: str) -> bytes | None:
        """The bytes after the sha256 check; None when missing, with a warning when tampered."""
        entry = self.manifest().get("aux", {}).get(name)
        if not isinstance(entry, dict):
            return None
        try:
            data = (self.root / "alerts" / name).read_bytes()
        except OSError:
            data = None
        if data is None or sha256(data) != entry.get("sha256"):
            self.warn(f"alerts: {name}: cache failed its integrity check")
            return None
        return data

    # OSV records ---------------------------------------------------------------------------
    def _record_path(self, advisory_id: str) -> Path | None:
        if kind_of(advisory_id) in (None, "cwe"):
            return None
        path = self.root / "osv" / f"{advisory_id}.json"
        return path if path.parent == self.root / "osv" else None

    def put_osv(self, advisory_id: str, record: dict[str, Any], today: date) -> None:
        path = self._record_path(advisory_id)
        if path is None:
            raise ValueError(f"not a cacheable advisory id: {advisory_id!r}")
        ensure_dir(self.root / "osv")
        write_private(path, _record_text(record, today))
        with self.locked():
            manifest = self.manifest()
            manifest.get("not_found", {}).pop(advisory_id, None)
            self._save(manifest)

    def _read_record(self, path: Path, label: str) -> dict[str, Any] | None:
        """A cache record after every check: not a link, readable shallow JSON, a valid `fetched`
        day, a `checksum` that matches its content. Anything else is None and a warning."""
        try:
            if path.is_symlink():
                self.warn(f"intel: {label}: record is a link, not read")
                return None
            blob = path.read_bytes()
        except OSError:
            return None
        try:
            data = loads(blob)
        except ValueError:
            self.warn(f"intel: {label}: record is unreadable")
            return None
        if not isinstance(data, dict) or not isinstance(data.get("fetched"), str):
            return None
        try:
            date.fromisoformat(data["fetched"])
        except ValueError:
            self.warn(f"intel: {label}: record has an invalid date, not used")
            return None
        if data.get("checksum") != checksum(data):
            self.warn(f"intel: {label}: record failed its integrity check")
            return None
        data.pop("checksum", None)
        data["sha256"] = sha256(blob)[:12]  # in memory only: names the record read
        return data

    def get_osv(self, advisory_id: str, matching: bool = False) -> dict[str, Any] | None:
        """The cached record. `matching=True` (the osv tool): only a record stored whole for
        matching (`full`), with its `affected` data untouched; a display-trimmed one is a miss."""
        path = self._record_path(advisory_id)
        if path is None:
            return None
        data = self._read_record(path, f"osv {advisory_id}")
        if data is None or (matching and data.get("full") is not True):
            return None
        try:
            # the caps apply on read as well
            kept = fetch.trim_osv(data, advisory_id, matching=matching)
        except fetch.FetchError:
            self.warn(f"intel: osv {advisory_id}: record is not a record of that id")
            return None
        return {**kept, "fetched": data["fetched"], "sha256": data["sha256"]}

    # NVD records ---------------------------------------------------------------------------
    def _nvd_path(self, cve_id: str) -> Path | None:
        if kind_of(cve_id) != "cve":
            return None
        return self.root / "nvd" / f"{cve_id}.json"

    def put_nvd(self, cve_id: str, record: dict[str, Any], today: date) -> None:
        path = self._nvd_path(cve_id)
        if path is None:
            raise ValueError(f"not a cacheable CVE id: {cve_id!r}")
        ensure_dir(self.root / "nvd")
        write_private(path, _record_text(record, today))

    def get_nvd(self, cve_id: str) -> dict[str, Any] | None:
        path = self._nvd_path(cve_id)
        if path is None:
            return None
        data = self._read_record(path, f"nvd {cve_id}")
        if data is None:
            return None
        kept = nvd.reload(data, cve_id)
        if kept is None:
            self.warn(f"intel: nvd {cve_id}: record is not a record of that id")
            return None
        return {**kept, "fetched": data["fetched"], "sha256": data["sha256"]}

    def mark_nvd_attempt(self, cve_id: str, now: datetime) -> None:
        with self.locked():
            manifest = self.manifest()
            manifest.setdefault("nvd_attempts", {})[cve_id] = now.astimezone(UTC).isoformat()
            self._save(manifest)

    def nvd_attempted_recently(self, cve_id: str, now: datetime) -> bool:
        stamp = self.manifest().get("nvd_attempts", {}).get(cve_id)
        try:
            then = datetime.fromisoformat(stamp) if isinstance(stamp, str) else None
        except (ValueError, TypeError):
            return False
        return then is not None and _within(now, then, NVD_ATTEMPT_HOURS)

    def record_age_ok(self, advisory_id: str, today: date, max_age_days: int) -> bool:
        record = self.get_osv(advisory_id)
        if record is None:
            return False
        try:
            return 0 <= (today - date.fromisoformat(record["fetched"])).days <= max_age_days
        except ValueError:
            return False

    def mark_not_found(self, advisory_id: str, now: datetime) -> None:
        with self.locked():
            manifest = self.manifest()
            manifest.setdefault("not_found", {})[advisory_id] = now.astimezone(UTC).isoformat()
            self._save(manifest)

    def recently_not_found(self, advisory_id: str, now: datetime) -> bool:
        stamp = self.manifest().get("not_found", {}).get(advisory_id)
        try:
            then = datetime.fromisoformat(stamp) if isinstance(stamp, str) else None
        except (ValueError, TypeError):
            return False
        return then is not None and _within(now, then, NOT_FOUND_HOURS)

    def record_count(self, kind: str) -> int:
        try:
            return sum(1 for p in (self.root / kind).iterdir() if p.suffix == ".json")
        except OSError:
            return 0

    def empty(self) -> bool:
        return not self.manifest()["sources"] and self.record_count("osv") == 0


def _within(now: datetime, then: datetime, hours: int) -> bool:
    """`then` is at most `hours` ago: a stamp in the future (a hand edit) never counts."""
    try:
        return 0 <= (now - then).total_seconds() < hours * 3600
    except TypeError:  # a naive stamp
        return False


def _record_text(record: dict[str, Any], today: date) -> str:
    body = {k: v for k, v in record.items() if k not in ("checksum", "sha256")}
    body["fetched"] = today.isoformat()
    body["checksum"] = checksum(body)
    return json.dumps(body, sort_keys=True) + "\n"
