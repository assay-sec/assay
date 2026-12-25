"""OWASP ZAP's JSON report: one `dast` finding per alert instance (criterion 36)."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

from assay import severity
from assay.model import Finding, Source, finding_id

NAME = "zap"
EVIDENCE_MAX = 500


def url_path(url: str) -> str:
    return urlsplit(url).path or "/"


def parse_report(text: str) -> list[Finding]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(str(exc)) from exc
    findings: list[Finding] = []
    for site in data.get("site") or []:
        for alert in site.get("alerts") or []:
            findings.extend(_alert(alert))
    return findings


def _alert(alert: dict[str, Any]) -> list[Finding]:
    rule = str(alert.get("pluginid") or alert.get("alertRef") or "")
    cwe_id = str(alert.get("cweid") or "")
    cwe = [f"CWE-{cwe_id}"] if cwe_id.isdigit() and int(cwe_id) > 0 else []
    sev = severity.zap(alert.get("riskcode"), alert.get("riskdesc"))
    title = alert.get("alert") or alert.get("name") or rule
    out: list[Finding] = []
    for inst in alert.get("instances") or [{}]:
        method = (inst.get("method") or "GET").upper()
        url = inst.get("uri") or ""
        param = inst.get("param") or ""
        evidence = (inst.get("evidence") or inst.get("otherinfo") or "")[:EVIDENCE_MAX] or None
        out.append(
            Finding(
                id=finding_id("dast", [method, url_path(url), param, rule]),
                kind="dast",
                severity=sev,
                state="needs_validation",
                title=title,
                rule_id=rule,
                sources=[Source(NAME, rule)],
                location={"method": method, "url": url, "param": param or None},
                cwe=cwe,
                evidence=evidence,
            )
        )
    return out
