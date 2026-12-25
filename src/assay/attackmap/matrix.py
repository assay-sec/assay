"""The tactic matrix of one run (S2, criteria 9, 10, 12, 13): tactics in kill-chain order, each
with its techniques and the number of distinct findings. Pure but for `load`, which reads the
findings.json and, for an older run, the cached map. Display only."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from assay import suppress
from assay.attackmap import build
from assay.attackmap import view as attack_view
from assay.attackmap.annotate import cwes_of
from assay.attackmap.store import AttackMap
from assay.attackmap.store import load as load_map
from assay.intel.store import Store
from assay.runs import read_document

HINT = "({n} unmapped: findings with a CWE that MITRE does not link to ATT&CK, so no technique)"
EMPTY = "No ATT&CK mapping for this run (run assay intel update --source capec --source attack)"


def build_matrix(findings: list[dict[str, Any]], amap: AttackMap | None = None) -> dict[str, Any]:
    """`{computed, tactics, unmapped, no_cwe}` over the findings a suppression does not silence.
    Stored `attack_techniques` are used when any finding carries them (`computed: "scan"`);
    otherwise they are computed from each finding's CWE with `amap` (`"read"`)."""
    live = [f for f in findings if isinstance(f, dict) and not suppress.is_suppressed(f)]
    stored = any(attack_view.safe(f.get("attack_techniques")) for f in live)
    per_finding: list[tuple[str, list[dict[str, Any]], bool]] = []
    for f in live:
        cwes = cwes_of(f)
        if stored:
            found = attack_view.safe(f.get("attack_techniques"))
        else:
            found = amap.techniques_for(cwes) if amap is not None and cwes else []
        per_finding.append((str(f.get("id")), found, bool(cwes)))
    tactics: dict[str, dict[str, dict[str, Any]]] = {}
    unmapped = no_cwe = 0
    for finding_id, found, has_cwe in per_finding:
        if not has_cwe and not found:
            no_cwe += 1
        elif not found:
            unmapped += 1
        for item in found:
            for tactic in item["tactics"] or []:
                row = tactics.setdefault(tactic, {}).setdefault(
                    item["id"], {"id": item["id"], "name": item["name"], "finding_ids": []}
                )
                if finding_id not in row["finding_ids"]:
                    row["finding_ids"].append(finding_id)
    out = []
    for tactic in sorted(tactics, key=build.tactic_key):
        techniques = [
            {
                "id": row["id"],
                "name": row["name"],
                "count": len(row["finding_ids"]),
                "finding_ids": sorted(row["finding_ids"]),
            }
            for _id, row in sorted(tactics[tactic].items())
        ]
        out.append({"tactic": tactic, "name": build.tactic_name(tactic), "techniques": techniques})
    return {
        "computed": "scan" if stored else "read",
        "tactics": out,
        "unmapped": unmapped,
        "no_cwe": no_cwe,
    }


def load(findings: Path, store: Store | None = None) -> dict[str, Any]:
    """`{run, computed, tactics, unmapped, no_cwe}` for the findings.json at `findings`;
    `UsageError` when it is unreadable. An older run is computed on read from the cached map."""
    document = read_document(findings)
    items = [f for f in document.get("findings") or [] if isinstance(f, dict)]
    amap = None
    if not any(f.get("attack_techniques") for f in items):
        amap = load_map(store or Store())
    payload = build_matrix(items, amap)
    return {"run": findings.resolve().parent.name, **payload}


def render(payload: dict[str, Any]) -> str:
    """The matrix as text: a tactic line, its techniques with counts, then the two totals."""
    if not payload["tactics"]:
        return "\n".join(
            [EMPTY, f"unmapped: {payload['unmapped']}", f"no CWE: {payload['no_cwe']}"]
        )
    lines: list[str] = []
    for tactic in payload["tactics"]:
        lines.append(tactic["name"])
        lines += [f"  {t['id']} {t['name']}  ({t['count']})" for t in tactic["techniques"]]
    lines += [f"unmapped: {payload['unmapped']}", f"no CWE: {payload['no_cwe']}"]
    if payload["unmapped"]:
        lines.append(HINT.format(n=payload["unmapped"]))
    return "\n".join(lines)
