"""The policy cache (door 3, AD-228): `<root>/policy/<ecosystem>/<name>/<version>/facts.json`.

`published` never expires (a version's publish time does not change). `deprecated`, `yanked`
and `latest_release` are used for 24 hours from `state_fetched`, then asked again. A failed or
partial lookup is never written: caching it would turn one timeout into a permanent "no
signal". The root is the supply-chain cache root (`~/.assay/cache/supply-chain`, AD-090)."""

from __future__ import annotations

import json
import os
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import quote

from assay.supply_chain.policy.registry import Facts, clean_text, parse_ts

STATE_TTL = timedelta(hours=24)
VERSION = 1
STAMP = "%Y-%m-%dT%H:%M:%SZ"


def _segment(text: str, fold: bool = False) -> str:
    """One path segment. `fold`: an upper-case letter becomes `!` and its lower-case form (the
    Go proxy's own scheme, and `quote` never writes a literal `!`), so `Foo` and `foo` are two
    files on a case-insensitive file system too. A name with no upper-case letter keeps the
    path it always had."""
    seg = quote(text, safe="@+=,")
    if fold:
        seg = "".join("!" + c.lower() if c.isupper() else c for c in seg)
    return {"": "_", ".": "%2E", "..": "%2E%2E"}.get(seg, seg)


def entry_path(root: Path, ecosystem: str, name: str, version: str) -> Path:
    parts = (_segment(ecosystem), _segment(name, True), _segment(version, True))
    return root / "policy" / parts[0] / parts[1] / parts[2] / "facts.json"


def load(root: Path, ecosystem: str, name: str, version: str, now: datetime) -> Facts | None:
    """The cached facts, with `state_known` False when the state part is older than 24 hours
    (only `published` is then trusted). None: no usable entry."""
    try:
        doc = json.loads(entry_path(root, ecosystem, name, version).read_text(encoding="utf-8"))
        if not isinstance(doc, dict) or doc.get("v") != VERSION:
            return None
        published = doc.get("published")
        if not isinstance(published, str) or parse_ts(published) is None:
            return None
        fetched = doc.get("state_fetched")
        when = _parse_stamp(fetched) if isinstance(fetched, str) else None
        fresh = when is not None and timedelta(0) <= now - when < STATE_TTL
        yanked = doc.get("yanked")
        deprecated = doc.get("deprecated")
        reason = doc.get("yanked_reason")
        latest = doc.get("latest_release")
        latest_ver = doc.get("latest_version")
        return Facts(
            published=published,
            # a cache file is data on disk: it is cleaned again on the way out
            deprecated=clean_text(deprecated) if isinstance(deprecated, str) else None,
            yanked=yanked if isinstance(yanked, bool) else None,
            yanked_reason=clean_text(reason) if isinstance(reason, str) else None,
            latest_release=latest if isinstance(latest, str) else None,
            latest_version=clean_text(latest_ver) if isinstance(latest_ver, str) else None,
            state_known=fresh,
        )
    except (OSError, ValueError):
        return None


def _parse_stamp(text: str) -> datetime | None:
    return parse_ts(text) if text.endswith("Z") else None


def store(root: Path, ecosystem: str, name: str, version: str, facts: Facts, now: datetime) -> None:
    """Write one answer. Only a complete one is stored: a published time must be present and
    parse. Best effort: a cache that cannot be written never fails a scan."""
    if facts.error is not None or not facts.present or not facts.published:
        return
    if parse_ts(facts.published) is None:
        return
    path = entry_path(root, ecosystem, name, version)
    doc = {
        "v": VERSION,
        "published": facts.published,
        "deprecated": facts.deprecated,
        "yanked": facts.yanked,
        "yanked_reason": facts.yanked_reason,
        "latest_release": facts.latest_release,
        "latest_version": facts.latest_version,
        "state_fetched": now.astimezone(UTC).strftime(STAMP),
    }
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".facts-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(doc, handle)
            os.replace(tmp, path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
    except OSError:
        return
