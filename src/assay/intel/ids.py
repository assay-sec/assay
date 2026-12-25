"""Advisory id extraction and validation (criterion 1). Pure."""

from __future__ import annotations

import re
from typing import Any

_GHSA_CHARS = "[23456789cfghjmpqrvwx]"
CVE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}", re.ASCII)
GHSA_RE = re.compile(rf"GHSA-{_GHSA_CHARS}{{4}}-{_GHSA_CHARS}{{4}}-{_GHSA_CHARS}{{4}}", re.ASCII)
MAL_RE = re.compile(r"MAL-[0-9]{4}-[0-9]+", re.ASCII)
CWE_RE = re.compile(r"CWE-[1-9][0-9]{0,5}", re.ASCII)
OSV_RE = re.compile(r"[A-Z]+-[A-Za-z0-9:._-]{1,60}", re.ASCII)
OSV_PREFIXES = ("PYSEC", "GO", "RUSTSEC", "OSV", "GSD", "UVI", "DSA", "USN", "RHSA", "ALAS")
MAX_RAW = 200


def normalize(raw: Any) -> str | None:
    """The canonical spelling of an advisory id, or None when it is not a valid one."""
    if not isinstance(raw, str) or len(raw) > MAX_RAW or not raw.isascii():
        return None
    value = raw.strip().upper()
    match = re.fullmatch(r"CWE-0*([0-9]+)", value)
    if match:
        value = f"CWE-{match.group(1)}"
    if value.startswith("GHSA-"):
        value = "GHSA-" + value[5:].lower()
    if kind_of(value) is None:
        return None
    return value


def kind_of(valid_id: str) -> str | None:
    """`cve`, `ghsa`, `mal`, `cwe` or `osv` for an id that is already in canonical form."""
    if CVE_RE.fullmatch(valid_id):
        return "cve"
    if GHSA_RE.fullmatch(valid_id):
        return "ghsa"
    if MAL_RE.fullmatch(valid_id):
        return "mal"
    if CWE_RE.fullmatch(valid_id):
        return "cwe"
    if OSV_RE.fullmatch(valid_id) and valid_id.split("-", 1)[0] in OSV_PREFIXES:
        return "osv"
    return None


def extract(finding: dict[str, Any]) -> list[str]:
    """Valid ids of a finding (a findings.json entry), in the order of criterion 1:
    `references.cve`, `references.advisory`, `rule_id`, the `sources[].rule_id` values and
    `references.cwe`. No other field is read. Duplicates are dropped."""
    refs = finding.get("references")
    refs = refs if isinstance(refs, dict) else {}
    candidates: list[Any] = [refs.get("cve"), refs.get("advisory"), finding.get("rule_id")]
    sources = finding.get("sources")
    if isinstance(sources, list):
        candidates += [s.get("rule_id") for s in sources if isinstance(s, dict)]
    cwe = refs.get("cwe")
    candidates += cwe if isinstance(cwe, list) else []
    out: list[str] = []
    for raw in candidates:
        valid = normalize(raw)
        if valid is not None and valid not in out:
            out.append(valid)
    return out
