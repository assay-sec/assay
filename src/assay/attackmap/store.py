"""The attack map's files in the intel store (door 1): `capec` (the CAPEC XML), `attack` (the
reduced technique table) and `attack-index` (CWE -> techniques), read through the store's sha256
check. A missing, tampered or odd file is "no map", never an error."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import date
from typing import Any

from assay.attackmap import build, parse
from assay.intel.ids import CWE_RE
from assay.intel.jsonread import loads
from assay.intel.store import Store


@dataclass(frozen=True)
class AttackMap:
    index: dict[str, list[dict[str, Any]]]
    techniques: dict[str, dict[str, Any]]

    def techniques_for(self, cwes: list[str]) -> list[dict[str, Any]]:
        return build.for_cwes(cwes, self.index, self.techniques)


def load(store: Store) -> AttackMap | None:
    """The map when both files are cached and well formed, else None."""
    raw_index, raw_table = store.read_source("attack-index"), store.read_source("attack")
    if raw_index is None or raw_table is None:
        return None
    try:
        index, table = loads(raw_index), loads(raw_table)
        if not (isinstance(index, dict) and isinstance(table, dict)):
            raise ValueError("not an object")
        for cwe, items in index.items():
            if not CWE_RE.fullmatch(cwe) or not isinstance(items, list):
                raise ValueError("odd index entry")
            for item in items:
                if not (
                    isinstance(item, dict)
                    and isinstance(item.get("technique"), str)
                    and isinstance(item.get("capec"), list)
                    and all(isinstance(c, str) and c.startswith("CAPEC-") for c in item["capec"])
                ):
                    raise ValueError("odd index item")
        for ident, entry in table.items():
            if not (
                parse.TECHNIQUE_RE.fullmatch(ident)
                and isinstance(entry, dict)
                and isinstance(entry.get("name"), str)
                and isinstance(entry.get("tactics"), list)
                and all(isinstance(t, str) for t in entry["tactics"])
            ):
                raise ValueError("odd technique")
    except (ValueError, TypeError, KeyError, AttributeError):
        store.warn("intel: attack: cache failed its integrity check")
        return None
    return AttackMap(index, table)


def rebuild_index(store: Store, today: date) -> str | None:
    """Write `attack-index.json` from the cached CWE list, CAPEC list and technique table.
    Returns None when written, or the reason it could not be (a missing source)."""
    missing = [n for n in ("cwe", "capec", "attack") if store.entry(n) is None]
    if missing:
        return "needs " + ", ".join(missing) + " cached to build the CWE index"
    cwe_xml, capec_xml, table_raw = (store.read_source(n) for n in ("cwe", "capec", "attack"))
    if cwe_xml is None or capec_xml is None or table_raw is None:
        return "a cached source failed its integrity check"
    index = build.build_index(
        parse.cwe_to_capec(cwe_xml), parse.capec_to_attack(capec_xml), loads(table_raw)
    )
    body = json.dumps(index, sort_keys=True, separators=(",", ":")).encode("utf-8")
    store.put_source("attack-index", body, "derived from cwe, capec and attack", today)
    return None
