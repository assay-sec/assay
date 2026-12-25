"""Nuclei's JSONL: one `dast` finding per matched template (criterion 37)."""

from __future__ import annotations

import json
import re
from typing import Any

from assay import severity
from assay.model import Finding, Source, finding_id
from assay.tools.zap import EVIDENCE_MAX, url_path

NAME = "nuclei"
_CWE = re.compile(r"cwe-0*(\d+)", re.I)


_ENGINE_VERSION = re.compile(r"Nuclei Engine Version:\s*(v\d+\.\d+\.\d+\S*)", re.I)
_SEMVER = re.compile(r"\bv(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.]+)?)")


def parse_version(text: str) -> str | None:
    """`nuclei -version` prints log lines (and Go warnings) around the engine line: take the
    `Nuclei Engine Version: vX.Y.Z` line, else the first `vX.Y.Z` token."""
    match = _ENGINE_VERSION.search(text or "")
    if match:
        return match.group(1).removeprefix("v")
    match = _SEMVER.search(text or "")
    return match.group(1) if match else None


def _cwes(info: dict[str, Any]) -> list[str]:
    ids = (info.get("classification") or {}).get("cwe-id") or []
    if isinstance(ids, str):
        ids = [ids]
    found: list[str] = []
    for item in ids:
        match = _CWE.search(str(item))
        if match and f"CWE-{match.group(1)}" not in found:
            found.append(f"CWE-{match.group(1)}")
    return found


def _method(item: dict[str, Any]) -> str:
    request = item.get("request") or ""
    first = request.split(" ", 1)[0].strip().upper() if request else ""
    return first if first.isalpha() else "GET"


def parse_jsonl(text: str) -> list[Finding]:
    findings: list[Finding] = []
    for raw in (text or "").splitlines():
        raw = raw.strip()
        if not raw.startswith("{"):
            continue
        try:
            item = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(str(exc)) from exc
        template = item.get("template-id") or item.get("templateID")
        if not template:
            continue
        info = item.get("info") or {}
        url = item.get("matched-at") or item.get("url") or item.get("host") or ""
        method = _method(item)
        extracted = item.get("extracted-results") or []
        evidence = ", ".join(str(x) for x in extracted)[:EVIDENCE_MAX] or None
        findings.append(
            Finding(
                id=finding_id("dast", [method, url_path(url), "", template]),
                kind="dast",
                severity=severity.nuclei(info.get("severity")),
                state="needs_validation",
                title=info.get("name") or template,
                rule_id=template,
                sources=[Source(NAME, template)],
                location={"method": method, "url": url, "param": None},
                cwe=_cwes(info),
                evidence=evidence,
            )
        )
    return findings
