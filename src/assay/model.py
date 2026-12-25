"""The findings.json v1 vocabulary (door 1) and the finding identity (door 2)."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any

SCHEMA_VERSION = 1
KINDS = ("sca", "secret", "sast", "iac", "image", "dast", "supply-chain", "agent-config", "license")
SEVERITIES = ("critical", "high", "medium", "low", "info")
STATES = ("confirmed", "needs_validation", "rejected")
STATUSES = ("ran", "skipped", "failed")
SEVERITY_RANK = {name: rank for rank, name in enumerate(reversed(SEVERITIES))}  # info=0..critical=4


def finding_id(kind: str, parts: list[Any]) -> str:
    """`sha256(kind + "\\n" + key)[:16]`, the key's parts joined by `\\n`. Never a secret value."""
    key = "\n".join("" if p is None else str(p) for p in parts)
    return hashlib.sha256(f"{kind}\n{key}".encode()).hexdigest()[:16]


@dataclass(frozen=True)
class Source:
    tool: str
    rule_id: str | None

    def to_json(self) -> dict[str, Any]:
        return {"tool": self.tool, "rule_id": self.rule_id}


_SPACE = re.compile(r"\s+")
# C0 and C1 controls (an escape code), and the marks that reorder text
_UNSAFE = re.compile("[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def flat_title(text: str) -> str:
    """A title on one line, its control characters shown as `\\uXXXX`: a terminal and a CI log
    print it, and a scanned file name or a model can write part of it."""
    flat = _SPACE.sub(" ", text).strip()
    return _UNSAFE.sub(lambda m: f"\\u{ord(m.group()):04x}", flat)


@dataclass
class Finding:
    id: str
    kind: str
    severity: str
    state: str
    title: str
    rule_id: str | None
    sources: list[Source]
    location: dict[str, Any]
    cve: str | None = None
    cwe: list[str] = field(default_factory=list)
    evidence: str | None = None
    poc: dict[str, Any] | None = None
    # optional `references` keys beyond cve and cwe (supply-chain: advisory, advisory_published)
    references: dict[str, Any] = field(default_factory=dict)
    # supply-chain S4: the matched advisory was published in the last 90 days
    recent: bool = False
    # suppressions: the mark of the user's suppression that matched (door 2); None when none did
    suppression: dict[str, Any] | None = None
    # grounding S5 (door 4): a second match key that survives a line shift; never for a secret
    snippet_fp: str | None = None
    # false-positive-reduction S2: facts a parser read from a value it holds (entropy, placeholder,
    # real_format). Transient: never written to findings.json, never the value itself
    noise_facts: dict[str, Any] | None = None

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "kind": self.kind,
            "severity": self.severity,
            "state": self.state,
            "title": flat_title(self.title),
            "rule_id": self.rule_id,
            "sources": [s.to_json() for s in self.sources],
            "location": self.location,
            "references": {"cve": self.cve, "cwe": list(self.cwe), **self.references},
        }
        if self.recent:
            out["recent"] = True
        if self.evidence is not None:
            out["evidence"] = self.evidence
        if self.poc is not None:
            out["poc"] = dict(self.poc)
        if self.suppression is not None:
            out["suppression"] = dict(self.suppression)
        if self.snippet_fp is not None:
            out["snippet_fp"] = self.snippet_fp
        return out


@dataclass
class CoverageEntry:
    tool: str
    kind: str
    status: str
    reason: str | None = None
    notes: list[str] = field(default_factory=list)
    log: str | None = None

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "tool": self.tool,
            "kind": self.kind,
            "status": self.status,
            "reason": self.reason,
        }
        if self.notes:
            out["notes"] = list(self.notes)
        if self.log is not None:
            out["log"] = self.log
        return out


def sort_findings(findings: list[Finding]) -> list[Finding]:
    """Severity descending, then `kind`, then `id` (criterion 16)."""
    return sorted(findings, key=lambda f: (-SEVERITY_RANK[f.severity], f.kind, f.id))
