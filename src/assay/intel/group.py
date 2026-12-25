"""Findings that report one advisory on one package@version (criterion 18). Pure."""

from __future__ import annotations

from typing import Any

from assay.intel.resolve import package_of


def link_same(findings: list[dict[str, Any]]) -> None:
    """Write `intel.same_as` on every finding of `findings` (JSON dicts that already carry an
    `intel` block) that shares its canonical id, package and version with another one. The
    findings themselves, their ids and severities are never touched."""
    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for finding in findings:
        block = finding.get("intel")
        _eco, name, version = package_of(finding)
        if isinstance(block, dict) and name and version:
            groups.setdefault((block["canonical"], name.casefold(), version), []).append(finding)
    for members in groups.values():
        if len(members) < 2:
            continue
        for finding in members:
            finding["intel"]["same_as"] = sorted(
                m["id"] for m in members if m["id"] != finding["id"]
            )
