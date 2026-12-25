"""Step 10: the written findings.json converted to SARIF 2.1.0 (door 8). One `run`, one `result`
per finding - a secret seen by two tools stays one result."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from assay import __version__
from assay.attackmap import view as attackmap_view
from assay.intel import view as intel_view
from assay.intel.links import links_for
from assay.tools import canary

SARIF_SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
)
LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
JUSTIFICATION_CHARS = 200
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.0", "low": "2.0", "info": "0.0"}


def _locations(finding: dict[str, Any]) -> dict[str, Any]:
    loc = finding.get("location") or {}
    path = loc.get("path")
    if path and path != "." and finding["kind"] not in ("dast", "image"):  # `.`: no file to name
        physical: dict[str, Any] = {"artifactLocation": {"uri": path}}
        if isinstance(loc.get("line"), int) and loc["line"] > 0:
            physical["region"] = {"startLine": loc["line"]}
        return {"locations": [{"physicalLocation": physical}]}
    name = loc.get("url") or loc.get("image") or path or finding["id"]
    kind = "resource" if finding["kind"] == "dast" else "module"
    return {"locations": [{"logicalLocations": [{"fullyQualifiedName": name, "kind": kind}]}]}


CWE_COMPONENT = "CWE"


def _intel_props(block: dict[str, Any]) -> dict[str, Any]:
    props: dict[str, Any] = {
        "canonical": block["canonical"],
        "kev": block["kev"] is not None,
        "cvss": [{"score": c["score"], "vector": c["vector"]} for c in block["cvss"]],
        "fixed_in": block["fixed_in"],
    }
    if block["epss"] is not None:
        props["epss"] = block["epss"]["score"]
    return props


def _taxonomies(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One CWE taxonomy for the CWE ids the findings' intel blocks carry; the name only when the
    cache gave one (criterion 35: no cache, an id-only taxon)."""
    taxa: dict[str, dict[str, Any]] = {}
    for f in findings:
        block = intel_view.safe(f.get("intel"))
        for cwe in block["ids"]["cwe"] if block else []:
            taxon = taxa.setdefault(cwe, {"id": cwe})
            if block["cwe_names"].get(cwe):
                taxon["name"] = block["cwe_names"][cwe]
            taxon["helpUri"] = links_for(cwe)[0]["url"]
    if not taxa:
        return []
    ordered = [taxa[k] for k in sorted(taxa, key=lambda c: int(c[4:]))]
    return [
        {
            "name": CWE_COMPONENT,
            "organization": "MITRE",
            "informationUri": "https://cwe.mitre.org/",
            "taxa": ordered,
        }
    ]


def attack_tags(finding: dict[str, Any]) -> list[str]:
    """`attack/<id>` for each ATT&CK technique of the finding, sorted (attack-map S3)."""
    return [f"attack/{t['id']}" for t in attackmap_view.safe(finding.get("attack_techniques"))]


def _result(finding: dict[str, Any]) -> dict[str, Any]:
    sev = finding["severity"]
    loc = finding.get("location") or {}
    props: dict[str, Any] = {
        "security-severity": SECURITY_SEVERITY[sev],
        "state": finding["state"],
        "kind": finding["kind"],
        "severity": sev,
        "sources": finding["sources"],
    }
    if loc.get("commit"):
        props["commit"] = loc["commit"]
    refs = finding.get("references") or {}
    if refs.get("cve"):
        props["cve"] = refs["cve"]
    if refs.get("cwe"):
        props["cwe"] = refs["cwe"]
    if finding["kind"] == "supply-chain":
        for key in ("ecosystem", "package", "version", "scope", "direct", "chain"):
            if key in loc:
                props[key] = loc[key]
        for key in ("advisory", "advisory_published"):
            if refs.get(key):
                props[key] = refs[key]
    if finding["kind"] == "license":
        for key in ("package", "license"):
            if key in loc:
                props[key] = loc[key]
    if finding["kind"] == "agent-config":  # what the finding is about, never a value
        for key in ("component", "name"):
            if key in loc:
                props[key] = loc[key]
        if refs.get("doc"):
            props["doc"] = refs["doc"]
    if finding.get("recent"):
        props["recent"] = True
    if isinstance(finding.get("poc"), dict):
        props["poc_replayed"] = bool(finding["poc"].get("replayed"))
    block = finding.get("noise")
    if isinstance(block, dict):  # false-positive-reduction door 7: a hint, never `level`
        props["assay/noise"] = {
            "hint": block.get("hint"),
            "score": block.get("score"),
            "signals": [s.get("code") for s in block.get("signals", [])],
        }
    block = intel_view.safe(finding.get("intel"))
    if block is not None:  # cve-enrichment door 4; `security-severity` is never touched by CVSS
        props["intel"] = _intel_props(block)
    tags = attack_tags(finding)
    if tags:  # attack-map door 3: code scanning shows tags, `level` and `ruleId` stay as they are
        props["tags"] = tags
    out = {
        "ruleId": finding.get("rule_id") or finding["kind"],
        "level": LEVEL[sev],
        "message": {
            "text": canary.display_evidence(finding, "").strip()
            if canary.is_canary(finding)
            else finding["title"] or finding.get("rule_id") or finding["kind"]
        },
        "partialFingerprints": {"assay/v1": finding["id"]},
        **_locations(finding),
        "properties": props,
    }
    if block is not None and block["ids"]["cwe"]:
        out["taxa"] = [
            {"id": cwe, "toolComponent": {"name": CWE_COMPONENT}} for cwe in block["ids"]["cwe"]
        ]
    mark = finding.get("suppression")
    if isinstance(mark, dict):  # door 5; a document without the mark gives today's SARIF
        if mark.get("state") == "expired":
            props["suppression_expired"] = True
        else:
            out["suppressions"] = [
                {
                    "kind": "external",
                    "status": "accepted",
                    "justification": str(mark.get("reason", ""))[:JUSTIFICATION_CHARS],
                    "properties": {
                        "assay_id": mark.get("id"),
                        "assay_status": mark.get("status"),
                        "owner": mark.get("owner"),
                        "until": mark.get("until"),
                    },
                }
            ]
    return out


_CWE_RE = re.compile(r"^CWE-\d+$", re.IGNORECASE)


def _cwe_tags(finding: dict[str, Any]) -> list[str]:
    """`external/cwe/cwe-NNN` tags for GitHub Code Scanning, from references and intel."""
    seen: set[str] = set()
    refs = finding.get("references") or {}
    raw_cwe = refs.get("cwe")
    if isinstance(raw_cwe, str):
        for part in raw_cwe.split(","):
            part = part.strip()
            if _CWE_RE.fullmatch(part):
                seen.add(f"external/cwe/{part.lower()}")
    elif isinstance(raw_cwe, list):
        for item in raw_cwe:
            if isinstance(item, str) and _CWE_RE.fullmatch(item.strip()):
                seen.add(f"external/cwe/{item.strip().lower()}")
    block = intel_view.safe(finding.get("intel"))
    if block is not None:
        for item in block["ids"]["cwe"]:
            if isinstance(item, str) and _CWE_RE.fullmatch(item.strip()):
                seen.add(f"external/cwe/{item.strip().lower()}")
    return sorted(seen)


def _repo_uri(source: str) -> str | None:
    """Repository URI for SARIF provenance; avoids emitting bogus `file:///src` in containers."""
    if "://" in source:
        return source
    if source == "/src":
        server = (os.environ.get("GITHUB_SERVER_URL") or "").rstrip("/")
        repo = (os.environ.get("GITHUB_REPOSITORY") or "").strip("/")
        if server and repo:
            return f"{server}/{repo}"
        return None
    return Path(source).as_uri()


def _rules(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rules: dict[str, dict[str, Any]] = {}
    best: dict[str, tuple[float, str]] = {}  # rule -> (severity, canonical id) of the worst
    for f in findings:
        rule_id = f.get("rule_id") or f["kind"]
        rule = rules.setdefault(
            rule_id,
            {
                "id": rule_id,
                "shortDescription": {"text": f["title"] or rule_id},
                "properties": {
                    "security-severity": SECURITY_SEVERITY[f["severity"]],
                    "tags": ["security", f["kind"]],
                },
            },
        )
        if float(SECURITY_SEVERITY[f["severity"]]) > float(rule["properties"]["security-severity"]):
            rule["properties"]["security-severity"] = SECURITY_SEVERITY[f["severity"]]
        tags = rule["properties"]["tags"]
        tags[:] = [*tags[:2], *sorted({*tags[2:], *attack_tags(f), *_cwe_tags(f)})]
        block = intel_view.safe(f.get("intel"))
        if block is not None:
            weight = float(SECURITY_SEVERITY[f["severity"]])
            if rule_id not in best or weight > best[rule_id][0]:
                best[rule_id] = (weight, block["canonical"])
    for rule_id, (_weight, canonical) in best.items():
        links = links_for(canonical)
        if links:
            rules[rule_id]["helpUri"] = links[0]["url"]
    return list(rules.values())


def to_sarif(document: dict[str, Any]) -> dict[str, Any]:
    findings = document["findings"]
    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "assay",
                "version": document["run"].get("assay_version", __version__),
                "informationUri": "https://github.com/assay-sec/assay",
                "rules": _rules(findings),
            }
        },
        "results": [_result(f) for f in findings],
        "properties": {
            "coverage": document["coverage"],
            "tools": document["tools"],
            "exit_code": document["run"]["exit_code"],
        },
    }
    taxonomies = _taxonomies(findings)
    if taxonomies:
        run["taxonomies"] = taxonomies
    commit = document["target"].get("commit")
    if commit:
        source = document["target"]["source"]
        uri = _repo_uri(source)
        entry: dict[str, str] = {"revisionId": commit}
        if uri:
            entry["repositoryUri"] = uri
        run["versionControlProvenance"] = [entry]
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [run]}


def write_sarif(path: Path, document: dict[str, Any]) -> None:
    from assay.output import write_atomic

    write_atomic(path, json.dumps(to_sarif(document), indent=2, ensure_ascii=False) + "\n")
