"""`attack_techniques` on the findings of a document (S1, criteria 4 and 5). Pure but for the
store read in `annotate_document`; display only: no other field is read or written."""

from __future__ import annotations

from typing import Any

from assay.attackmap.store import AttackMap, load
from assay.intel.ids import extract, kind_of
from assay.intel.store import Store


def cwes_of(finding: dict[str, Any]) -> list[str]:
    """The valid CWE ids of a finding, from both references and intel enrichment."""
    found = [i for i in extract(finding) if kind_of(i) == "cwe"]
    intel = finding.get("intel")
    ids = intel.get("ids") if isinstance(intel, dict) else None
    intel_cwes = ids.get("cwe") if isinstance(ids, dict) else None
    if isinstance(intel_cwes, list):
        for cwe in intel_cwes:
            if isinstance(cwe, str) and kind_of(cwe) == "cwe" and cwe not in found:
                found.append(cwe)
    return found


def annotate(document: dict[str, Any], amap: AttackMap) -> int:
    """Set `attack_techniques` on each finding that has a CWE with a mapping; returns how many.
    A finding without one never carries the field (a stale value of an older pass is removed)."""
    count = 0
    for finding in document.get("findings") or []:
        if not isinstance(finding, dict):
            continue
        found = amap.techniques_for(cwes_of(finding))
        if found:
            finding["attack_techniques"] = found
            count += 1
        else:
            finding.pop("attack_techniques", None)
    return count


def annotate_document(document: dict[str, Any], store: Store) -> list[str]:
    """Annotate from the cached map when it exists; with none, change nothing and say nothing.
    Returns stderr lines (an integrity failure of the cache)."""
    amap = load(store)
    if amap is not None:
        annotate(document, amap)
    return list(store.warnings)
