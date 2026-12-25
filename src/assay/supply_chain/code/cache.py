"""The analysis cache (door 5): `<root>/<ecosystem>/<name>/<version>/<hash>/analysis.json`.

`<hash>` is the lockfile's hash (`unverified` when it has none). The file records the analyzer
versions it was produced with (GuardDog and the Assay rules); a different set re-analyses and
overwrites. Failures are never cached, except one that cannot change: a version over the size
cap (`oversize.json`, keyed by the cap). Flagged files are kept in `files/` (read-only evidence
for the triage). The root is `~/.assay/cache/supply-chain` (AD-090), or
`$ASSAY_CACHE_DIR/supply-chain`, or whatever `ToolContext.cache_dir` says (tests)."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote

from assay.home import cache_root
from assay.supply_chain.code.api import Signal, Verification
from assay.supply_chain.model import Dependency

CACHE_ENV = "ASSAY_CACHE_DIR"
MAX_KEPT_FILE = 1024 * 1024


def default_root() -> Path:
    return cache_root() / "supply-chain"


def _segment(text: str) -> str:
    seg = quote(text, safe="@+=,")
    return {"": "_", ".": "%2E", "..": "%2E%2E"}.get(seg, seg)


def entry_dir(root: Path, dep: Dependency) -> Path:
    h = dep.hash or "unverified"
    return root / _segment(dep.ecosystem) / _segment(dep.name) / _segment(dep.version) / _segment(h)


@dataclass
class Cached:
    verification: Verification
    signals: list[Signal] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)


def load(root: Path, dep: Dependency, key: dict[str, str]) -> Cached | None:
    path = entry_dir(root, dep) / "analysis.json"
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        if doc.get("key") != key:
            return None
        v = doc["verification"]
        return Cached(
            Verification(v["status"], v.get("note", "")),
            [Signal(**s) for s in doc["signals"]],
            list(doc.get("skipped", [])),
        )
    except (OSError, ValueError, KeyError, TypeError):
        return None


OVERSIZE = "oversize.json"


def load_oversize(root: Path, dep: Dependency, limit: int) -> bool:
    """Was this exact version already found to be `limit` bytes or more? A published version is
    immutable, so the answer is the same without downloading it again; a different cap re-checks."""
    try:
        doc = json.loads((entry_dir(root, dep) / OVERSIZE).read_text(encoding="utf-8"))
        return doc.get("limit") == limit
    except (OSError, ValueError, AttributeError):
        return False


def store_oversize(root: Path, dep: Dependency, limit: int) -> None:
    d = entry_dir(root, dep)
    try:
        d.mkdir(parents=True, exist_ok=True)
        tmp = d / (OVERSIZE + ".tmp")
        tmp.write_text(json.dumps({"limit": limit}), encoding="utf-8")
        tmp.chmod(0o600)
        os.replace(tmp, d / OVERSIZE)
    except OSError:
        pass  # an unwritable cache costs time, never the result


def store(
    root: Path,
    dep: Dependency,
    key: dict[str, str],
    result: Cached,
    extracted: Path | None,
) -> None:
    d = entry_dir(root, dep)
    try:
        d.mkdir(parents=True, exist_ok=True)
        doc = {
            "key": key,
            "verification": {
                "status": result.verification.status,
                "note": result.verification.note,
            },
            "signals": [s.__dict__ for s in result.signals],
            "skipped": result.skipped,
        }
        if extracted is not None:
            kept = d / "files"
            for sig in result.signals:
                src = extracted / sig.file
                p = Path(sig.file)
                if p.is_absolute() or ".." in p.parts:
                    continue
                if sig.file and src.is_file() and src.stat().st_size <= MAX_KEPT_FILE:
                    dest = kept / sig.file
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(src.read_bytes())
        tmp = d / "analysis.json.tmp"
        tmp.write_text(json.dumps(doc, indent=2), encoding="utf-8")
        tmp.chmod(0o600)
        os.replace(tmp, d / "analysis.json")
    except OSError:
        pass  # an unwritable cache costs time, never the result
