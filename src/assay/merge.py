"""Findings with the same id are one finding (door 2): the same secret seen by Gitleaks and
TruffleHog, or the same advisory listed twice in one lockfile."""

from __future__ import annotations

import re

from assay.model import SEVERITY_RANK, Finding


def merge_by_id(findings: list[Finding]) -> list[Finding]:
    merged: dict[str, Finding] = {}
    for f in findings:
        kept = merged.get(f.id)
        if kept is None:
            merged[f.id] = Finding(**{**f.__dict__, "sources": list(f.sources), "cwe": list(f.cwe)})
            continue
        kept.evidence = _evidence(kept, f)  # before the sources merge: it tells who saw what
        kept.evidence = _opengrep_note(kept, f)
        for source in f.sources:
            if source not in kept.sources:
                kept.sources.append(source)
        if f.state == "confirmed" and kept.state == "needs_validation":
            kept.state = "confirmed"
            kept.title = f.title
        if SEVERITY_RANK[f.severity] > SEVERITY_RANK[kept.severity]:
            kept.severity = f.severity
        for cwe in f.cwe:
            if cwe not in kept.cwe:
                kept.cwe.append(cwe)
        kept.cve = kept.cve or f.cve
        kept.poc = kept.poc or f.poc  # fields are only added (sqlmap-dast)
        kept.recent = kept.recent or f.recent
        if f.references:
            merged_refs = dict(kept.references)
            for rkey, rval in f.references.items():
                if rkey == "aliases" and isinstance(rval, list):
                    prev = list(merged_refs.get("aliases") or [])
                    for a in rval:
                        if a not in prev:
                            prev.append(a)
                    merged_refs["aliases"] = prev
                elif rkey not in merged_refs or merged_refs[rkey] is None:
                    merged_refs[rkey] = rval
            kept.references = merged_refs
        if f.noise_facts:
            kept.noise_facts = _merge_facts(kept.noise_facts, f.noise_facts)
        for key, value in f.location.items():
            if kept.location.get(key) is None and value is not None:
                kept.location[key] = value
    return list(merged.values())


def _opengrep_note(kept: Finding, other: Finding) -> str | None:
    """An Opengrep finding grouped into a Semgrep one (AD-257) keeps its own rule id and message
    in the evidence (additive, within the 500 limit); its `sources` entry keeps the rule id too."""
    if not any(s.tool == "opengrep" for s in other.sources) or any(
        s.tool == "opengrep" for s in kept.sources
    ):
        return kept.evidence
    rule = next(s.rule_id for s in other.sources if s.tool == "opengrep")
    note = f"opengrep {rule}: {other.title}"
    return f"{kept.evidence} | {note}"[:500] if kept.evidence else note[:500]


def _from_sqlmap(f: Finding) -> bool:
    """sqlmap or dalfox (param-xss): the checker that proved the point puts its evidence first."""
    return any(s.tool in ("sqlmap", "dalfox") for s in f.sources)


def _evidence(kept: Finding, other: Finding) -> str | None:
    """The first evidence stays; when sqlmap saw the same injection its evidence (parameter,
    technique, DBMS, payload) goes first and the other tool's follows, within the 500 limit."""
    if not (kept.evidence and other.evidence) or kept.evidence == other.evidence:
        return kept.evidence or other.evidence
    if _from_sqlmap(other) and not _from_sqlmap(kept):
        return f"{other.evidence} | {kept.evidence}"[:500]
    if _from_sqlmap(kept) and not _from_sqlmap(other):
        return f"{kept.evidence} | {other.evidence}"[:500]
    return kept.evidence


def _merge_facts(kept: dict | None, other: dict) -> dict:
    """Two tools saw the same secret: the first one's figures stay, a real format or a placeholder
    seen by either counts (the value is never part of a fact)."""
    merged = {**other, **(kept or {})}
    for key in ("placeholder", "real_format"):
        merged[key] = bool((kept or {}).get(key) or other.get(key))
    return merged


def rule_name(rule_id: str | None) -> str:
    """The rule's own id without the folder path in front of it: Semgrep's registry writes
    `python.lang.security.audit.subprocess-shell-true.subprocess-shell-true` and Opengrep's rules
    `python.lang.security.audit.subprocess-shell-true`; both end in `subprocess-shell-true`."""
    return (rule_id or "").rsplit(".", 1)[-1]


_RULES_DIR = re.compile(r"^.*?\.opengrep-rules-[0-9a-f]+\.")


def rule_key(rule_id: str | None) -> str:
    """What two engines agree on for one rule: its first folder (the language or category) and its
    own name. Semgrep's registry writes `javascript.express.security.audit.<file>.<rule>` and
    Opengrep's rules `<install dir>.opengrep-rules-<sha>.javascript.express.security.audit.<rule>`:
    the folders in the middle and the file name differ, so only the first folder and the rule name
    (the leaf) are compared. Two rules that share only the leaf in different folders stay apart."""
    parts = _RULES_DIR.sub("", rule_id or "").split(".")
    return f"{parts[0]}.{parts[-1]}" if len(parts) > 1 else parts[0]


def link_sast(findings: list[Finding]) -> list[Finding]:
    """An Opengrep `sast` finding at the same path, line and rule name as a Semgrep one is the same
    finding (AD-257): it takes that finding's id, so `merge_by_id` keeps one finding with both
    `sources`. Nothing is dropped here; a finding that matches no Semgrep one keeps its own id."""

    def tool(f: Finding, name: str) -> bool:
        return f.kind == "sast" and any(s.tool == name for s in f.sources)

    def place(f: Finding) -> tuple[object, object, str]:
        return (f.location.get("path"), f.location.get("line"), rule_key(f.rule_id))

    semgrep = {}
    for f in sorted((x for x in findings if tool(x, "semgrep")), key=lambda x: x.id):
        semgrep.setdefault(place(f), f)
    for f in findings:
        if tool(f, "opengrep") and not tool(f, "semgrep") and place(f) in semgrep:
            f.id = semgrep[place(f)].id
    return findings


def link_sqli(findings: list[Finding]) -> list[Finding]:
    """A sqlmap SQL injection at the same method, path and parameter as a ZAP or Nuclei CWE-89
    finding is the same finding: it takes that finding's id, so `merge_by_id` keeps one with two
    `sources`. The id formula is untouched (door 2); only which id a finding carries is decided
    here. Nuclei does not know the parameter, so a finding without one matches by path alone, and
    only the first sqlmap finding (by parameter) takes such an id, so no parameter is lost."""
    from assay.tools.zap import url_path

    def place(f: Finding) -> tuple[str, str]:
        return (str(f.location.get("method") or "GET").upper(), url_path(f.location.get("url", "")))

    def is_sqlmap(f: Finding) -> bool:
        return any(s.tool == "sqlmap" for s in f.sources)

    others = [f for f in findings if f.kind == "dast" and "CWE-89" in f.cwe and not is_sqlmap(f)]
    taken: set[str] = set()
    for f in sorted(
        (x for x in findings if is_sqlmap(x)), key=lambda x: x.location.get("param") or ""
    ):
        param = f.location.get("param") or ""
        same = [
            o for o in others if place(o) == place(f) and (o.location.get("param") or "") == param
        ]
        loose = [
            o
            for o in others
            if place(o) == place(f) and not (o.location.get("param") or "") and o.id not in taken
        ]
        pick = sorted(same, key=lambda o: o.id) or sorted(loose, key=lambda o: o.id)
        if pick:
            f.id = pick[0].id
            taken.add(pick[0].id)
    return findings


def link_xss(findings: list[Finding]) -> list[Finding]:
    """A dalfox XSS finding at the same method, path and parameter as a ZAP `dast` CWE-79 finding
    is the same finding (AD-346): it takes that finding's id, so `merge_by_id` keeps one finding
    with both `sources`, the higher severity, the stronger state and the dalfox PoC. A ZAP alert
    without a parameter matches by path alone, and only the first dalfox finding (by parameter)
    takes it. Another CWE at the same place does not match."""
    from assay.tools.zap import url_path

    def place(f: Finding) -> tuple[str, str]:
        return (str(f.location.get("method") or "GET").upper(), url_path(f.location.get("url", "")))

    def is_dalfox(f: Finding) -> bool:
        return any(s.tool == "dalfox" for s in f.sources)

    others = [f for f in findings if f.kind == "dast" and "CWE-79" in f.cwe and not is_dalfox(f)]
    taken: set[str] = set()
    for f in sorted(
        (x for x in findings if is_dalfox(x)), key=lambda x: x.location.get("param") or ""
    ):
        param = f.location.get("param") or ""
        same = [
            o for o in others if place(o) == place(f) and (o.location.get("param") or "") == param
        ]
        loose = [
            o
            for o in others
            if place(o) == place(f) and not (o.location.get("param") or "") and o.id not in taken
        ]
        pick = sorted(same, key=lambda o: o.id) or sorted(loose, key=lambda o: o.id)
        if pick:
            f.id = pick[0].id
            taken.add(pick[0].id)
    return findings


def link_osv(findings: list[Finding]) -> list[Finding]:
    """An `osv` sca finding whose alias set (its OSV id, aliases and canonical advisory) holds the
    advisory of a Trivy sca finding on the same package and installed version is the same finding
    (AD-464): it takes that finding's id, so `merge_by_id` keeps the Trivy finding, adds the `osv`
    source and fills an empty `fixed_version`. The same lockfile wins when the package sits in
    several. The id formula is untouched (door 2); an osv finding that matches nothing keeps its
    own id."""

    def tool(f: Finding, name: str) -> bool:
        return f.kind == "sca" and any(s.tool == name for s in f.sources)

    def pkg(f: Finding) -> tuple[str, str]:
        raw_name = str(f.location.get("package") or "")
        raw_ver = str(f.location.get("installed_version") or "")
        norm_name = re.sub(r"[-_.]+", "-", raw_name).lower()
        norm_ver = (
            raw_ver[1:]
            if len(raw_ver) > 1 and raw_ver[0] in ("v", "V") and raw_ver[1].isdigit()
            else raw_ver
        )
        return (norm_name, norm_ver)

    trivy: dict[tuple[str, str], list[Finding]] = {}
    for f in sorted((x for x in findings if tool(x, "trivy")), key=lambda x: x.id):
        trivy.setdefault(pkg(f), []).append(f)
    for f in findings:
        if not tool(f, "osv") or tool(f, "trivy"):
            continue
        aliases = {*(f.references.get("aliases") or []), f.cve}
        same = [t for t in trivy.get(pkg(f), []) if t.cve in aliases]
        same_path = [t for t in same if t.location.get("path") == f.location.get("path")]
        pick = same_path or same
        if pick:
            f.id = pick[0].id
    return findings
