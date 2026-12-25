"""The closed view of `finding.attack_techniques` that every reader uses (the pattern of
`assay.attack.view` and `assay.intel.view`): a stored block is data a file can carry, so a reader
rebuilds a copy from the closed fields within their limits and drops what does not fit. Pure."""

from __future__ import annotations

import re
from typing import Any

from assay.attackmap import build, parse
from assay.intel.text import clean

CAPEC_RE = re.compile(r"CAPEC-[1-9][0-9]{0,5}", re.ASCII)
MAX_ITEMS = 50
MAX_CAPEC = 50


def safe(value: Any) -> list[dict[str, Any]]:
    """The valid entries of a stored `attack_techniques` value, sorted by id; `[]` for anything
    that is not a list of them."""
    if not isinstance(value, list):
        return []
    out: dict[str, dict[str, Any]] = {}
    for item in value[:MAX_ITEMS]:
        if not isinstance(item, dict):
            continue
        ident, name = item.get("id"), item.get("name")
        tactics, capec = item.get("tactics"), item.get("capec")
        if not (
            isinstance(ident, str)
            and parse.TECHNIQUE_RE.fullmatch(ident)
            and isinstance(name, str)
            and isinstance(tactics, list)
            and isinstance(capec, list)
        ):
            continue
        cleaned = clean(name, parse.NAME_CAP)
        if not cleaned:
            continue
        out[ident] = {
            "id": ident,
            "name": cleaned,
            "tactics": sorted(
                {
                    t
                    for t in tactics[: parse.MAX_TACTICS]
                    if isinstance(t, str) and parse.TACTIC_RE.fullmatch(t)
                },
                key=build.tactic_key,
            ),
            "capec": sorted(
                {c for c in capec[:MAX_CAPEC] if isinstance(c, str) and CAPEC_RE.fullmatch(c)},
                key=lambda c: int(c[6:]),
            ),
        }
    return [out[k] for k in sorted(out)]


def lines(value: Any) -> list[str]:
    """The finding's techniques as text (criteria 6 and 7): one line each, none without any."""
    items = safe(value)
    if not items:
        return []
    out = ["ATT&CK:"]
    for t in items:
        tactics = ", ".join(build.tactic_name(x) for x in t["tactics"]) or "-"
        via = f" - via {', '.join(t['capec'])}" if t["capec"] else ""
        out.append(f"  {t['id']} {t['name']} - {tactics}{via}")
    return out


def note_for(finding: dict[str, Any], amap: Any) -> dict[str, Any] | None:
    """Why a finding shows no technique, when the map is installed (`amap` not None): `{"state":
    "none_linked", "cwe": [...]}` for a CWE MITRE does not link to ATT&CK, `{"state": "no_cwe"}`
    for a finding with no CWE; None when it has techniques or no map is installed."""
    if amap is None or safe(finding.get("attack_techniques")):
        return None
    from assay.attackmap.annotate import cwes_of

    cwes = cwes_of(finding)
    if not cwes:
        return {"state": "no_cwe"}
    if amap.techniques_for(cwes):
        return None
    return {"state": "none_linked", "cwe": cwes}


def note_text(note: Any) -> str | None:
    """The one-line text of a `note_for` result (en); None for anything else."""
    if not isinstance(note, dict):
        return None
    if note.get("state") == "no_cwe":
        return "ATT&CK: no CWE, so no ATT&CK link"
    cwes = note.get("cwe")
    if note.get("state") == "none_linked" and isinstance(cwes, list) and cwes:
        shown = ", ".join(c for c in cwes[:10] if isinstance(c, str) and c.startswith("CWE-"))
        if shown:
            return f"ATT&CK: none linked by MITRE for {shown}"
    return None


def for_model_finding(finding: dict[str, Any]) -> dict[str, Any]:
    """The finding with `attack_techniques` replaced by its closed view, or dropped when none is
    usable (MCP `finding_get`, criterion 7). A finding without the field is returned as it is."""
    if "attack_techniques" not in finding:
        return dict(finding)
    out = {k: v for k, v in finding.items() if k != "attack_techniques"}
    closed = safe(finding["attack_techniques"])
    if closed:
        out["attack_techniques"] = closed
    return out
