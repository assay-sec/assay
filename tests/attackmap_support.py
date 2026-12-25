"""Helpers of the attack-map tests: the trimmed MITRE fixtures, a fake `Http` for them, a seeded
vulndb and a scan whose tools are fake. No network."""

from __future__ import annotations

import io
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from assay.attackmap import store as attack_store
from assay.intel import fetch
from assay.intel.store import Store
from assay.model import Finding, Source

FIX = Path(__file__).parent / "fixtures" / "attackmap"
NOW = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)


def cwe_xml() -> bytes:
    return (FIX / "cwe.xml").read_bytes()


def cwe_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("cwec_v5.0.xml", cwe_xml())
    return buf.getvalue()


def capec_xml() -> bytes:
    return (FIX / "capec.xml").read_bytes()


def stix() -> bytes:
    return (FIX / "enterprise-attack.json").read_bytes()


def routes() -> dict[str, Any]:
    return {fetch.CWE_URL: cwe_zip(), fetch.CAPEC_URL: capec_xml(), fetch.ATTACK_URL: stix()}


def seed_map(store: Store | None = None) -> Store:
    """A store holding cwe, capec, attack and the built index (the fixtures)."""
    store = store or Store()
    today = NOW.date()
    store.put_source("cwe", cwe_xml(), fetch.CWE_URL, today)
    store.put_source("capec", capec_xml(), fetch.CAPEC_URL, today)
    import json

    from assay.attackmap import parse

    table = parse.reduce_techniques(stix())
    store.put_source("attack", json.dumps(table, sort_keys=True).encode(), fetch.ATTACK_URL, today)
    assert attack_store.rebuild_index(store, today) is None
    return store


def sast(n: int = 1, cwe: list[str] | None = None, rule: str = "python.sqli") -> Finding:
    return Finding(
        id=f"{n:016x}",
        kind="sast",
        severity="high",
        state="needs_validation",
        title=f"finding {n}",
        rule_id=rule,
        sources=[Source("semgrep", rule)],
        location={"path": "app.py", "line": n},
        cwe=["CWE-89"] if cwe is None else cwe,
    )
