"""Official links, built from a validated id with a fixed template and nothing else
(criterion 2). Pure."""

from __future__ import annotations

from assay.intel.ids import kind_of

LINK_HOSTS = frozenset({"nvd.nist.gov", "www.cve.org", "github.com", "osv.dev", "cwe.mitre.org"})


def links_for(valid_id: str) -> list[dict[str, str]]:
    """The links of one id; `[]` for anything that is not a canonical valid id."""
    kind = kind_of(valid_id)
    if kind == "cve":
        return [
            {"kind": "nvd", "id": valid_id, "url": f"https://nvd.nist.gov/vuln/detail/{valid_id}"},
            {"kind": "cve", "id": valid_id, "url": f"https://www.cve.org/CVERecord?id={valid_id}"},
        ]
    if kind == "ghsa":
        return [
            {"kind": "ghsa", "id": valid_id, "url": f"https://github.com/advisories/{valid_id}"}
        ]
    if kind in ("mal", "osv"):
        return [{"kind": "osv", "id": valid_id, "url": f"https://osv.dev/vulnerability/{valid_id}"}]
    if kind == "cwe":
        number = valid_id.split("-", 1)[1]
        return [
            {
                "kind": "cwe",
                "id": valid_id,
                "url": f"https://cwe.mitre.org/data/definitions/{number}.html",
            }
        ]
    return []


def links_for_all(valid_ids: list[str]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for valid_id in valid_ids:
        out += links_for(valid_id)
    return out
