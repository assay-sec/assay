"""The closed view of a `finding.intel` block that every reader uses (criteria 26-40).

`findings.json` can be edited by anyone, and its text came from public databases, so a reader
never trusts the block as stored: ids are validated again, links are rebuilt from the ids with
the fixed templates (a stored `url` is never used), numbers and dates are checked, text is
neutralised and capped again, and anything else is dropped. Pure."""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import date
from typing import Any

from assay.intel import cvss
from assay.intel.ids import kind_of, normalize
from assay.intel.links import links_for_all
from assay.intel.text import CWE_NAME_CAP, SUMMARY_CAP, clean

STATUSES = ("found", "partial", "not_found", "offline_stale")
CHECKS = ("yes", "no", "unknown")
SEVERITIES = ("none", "low", "medium", "high", "critical")
SOURCE_NAMES = ("osv", "kev", "epss", "cwe", "nvd")
ID_KINDS = ("cve", "ghsa", "osv", "mal", "cwe")
_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", re.ASCII)
_FINDING_ID = re.compile(r"[0-9a-f]{16}", re.ASCII)
_SHA = re.compile(r"[0-9a-f,]{0,64}", re.ASCII)
_MAX_LIST = 20


def _day(value: Any) -> str | None:
    return value if isinstance(value, str) and _DAY.fullmatch(value) else None


def _number(value: Any, low: float, high: float) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return float(value) if low <= value <= high else None


def _valid_ids(items: Any) -> list[str]:
    out: list[str] = []
    for raw in items if isinstance(items, list) else []:
        valid = normalize(raw)
        if valid is not None and valid == raw and valid not in out:
            out.append(valid)
    return out[:_MAX_LIST]


def age_days(as_of: str | None, today: date | None) -> int | None:
    """Whole days between `as_of` and `today`; None when either is missing."""
    if as_of is None or today is None:
        return None
    try:
        return (today - date.fromisoformat(as_of)).days
    except ValueError:
        return None


def safe(block: Any, today: date | None = None) -> dict[str, Any] | None:
    """The closed view of `block`, or None when it is not a usable block (no valid canonical id,
    another version). `today` adds `age_days` (how old the data used is)."""
    if not isinstance(block, Mapping) or block.get("v") != 1:
        return None
    canonical = normalize(block.get("canonical"))
    if canonical is None or canonical != block.get("canonical"):
        return None
    status = block.get("status")
    status = status if status in STATUSES else "partial"
    raw_ids = block.get("ids") if isinstance(block.get("ids"), Mapping) else {}
    ids = {k: [i for i in _valid_ids(raw_ids.get(k)) if kind_of(i) == k] for k in ID_KINDS}
    aliases = [i for i in _valid_ids(block.get("aliases")) if i != canonical]
    # CWE-only blocks (S3) have a CWE as canonical; its link comes with the ids.cwe links
    advisories = [] if kind_of(canonical) == "cwe" else [canonical, *aliases]
    as_of = _day(block.get("as_of"))
    out: dict[str, Any] = {
        "v": 1,
        "status": status,
        "as_of": as_of,
        "canonical": canonical,
        "ids": ids,
        "aliases": aliases,
        "links": links_for_all(advisories) + links_for_all(ids["cwe"]),
        "cvss": [],
        "kev": None,
        "epss": None,
        "published": clean(block.get("published"), 40),
        "modified": clean(block.get("modified"), 40),
        "withdrawn": block.get("withdrawn") is True,
        "fixed_in": [],
        "affected_check": block.get("affected_check")
        if block.get("affected_check") in CHECKS
        else "unknown",
        "cwe_names": {},
        "same_as": [
            i
            for i in (block.get("same_as") if isinstance(block.get("same_as"), list) else [])
            if isinstance(i, str) and _FINDING_ID.fullmatch(i)
        ][:_MAX_LIST],
        "sources": [],
    }
    for entry in block.get("cvss") if isinstance(block.get("cvss"), list) else []:
        vector = entry.get("vector") if isinstance(entry, Mapping) else None
        version = cvss.version_of(vector) if isinstance(vector, str) else None
        if version is None:
            continue
        score = _number(entry.get("score"), 0, 10)
        severity = entry.get("severity") if entry.get("severity") in SEVERITIES else None
        source = entry.get("source") if entry.get("source") in ("osv", "nvd", "ghsa") else "osv"
        out["cvss"].append(
            {
                "source": source,
                "version": version,
                "vector": vector,
                "score": score,
                "severity": severity if score is not None else None,
                "as_of": _day(entry.get("as_of")),
            }
        )
    kev = block.get("kev")
    if isinstance(kev, Mapping) and kev.get("listed") is True:
        out["kev"] = {
            "listed": True,
            "added": _day(kev.get("added")),
            "due": _day(kev.get("due")),
            "ransomware": "known" if kev.get("ransomware") == "known" else "unknown",
        }
    epss = block.get("epss")
    if isinstance(epss, Mapping):
        score, percentile = _number(epss.get("score"), 0, 1), _number(epss.get("percentile"), 0, 1)
        if score is not None and percentile is not None:
            out["epss"] = {"score": score, "percentile": percentile, "date": _day(epss.get("date"))}
    for fix in block.get("fixed_in") if isinstance(block.get("fixed_in"), list) else []:
        if not isinstance(fix, Mapping) or not isinstance(fix.get("versions"), list):
            continue
        versions = [v for v in (clean(x, 100) for x in fix["versions"]) if v][:_MAX_LIST]
        package = clean(fix.get("package"), 200)
        if versions and package:
            out["fixed_in"].append(
                {
                    "ecosystem": clean(fix.get("ecosystem"), 60) or "unknown",
                    "package": package,
                    "versions": versions,
                }
            )
    names = block.get("cwe_names") if isinstance(block.get("cwe_names"), Mapping) else {}
    for cwe, name in names.items():
        valid, text = normalize(cwe), clean(name, CWE_NAME_CAP)
        if valid is not None and kind_of(valid) == "cwe" and valid == cwe and text:
            out["cwe_names"][valid] = text
    for src in block.get("sources") if isinstance(block.get("sources"), list) else []:
        if isinstance(src, Mapping) and src.get("name") in SOURCE_NAMES:
            sha = src.get("sha256")
            out["sources"].append(
                {
                    "name": src["name"],
                    "fetched": _day(src.get("fetched")),
                    "sha256": sha[:12] if isinstance(sha, str) and _SHA.fullmatch(sha) else "",
                }
            )
    summary = clean(block.get("summary"), SUMMARY_CAP)
    if summary:
        out["summary"] = summary
    days = age_days(as_of, today)
    if days is not None:
        out["age_days"] = max(days, 0)
    return out


def for_model(block: Any) -> dict[str, Any] | None:
    """`safe` for a model reader (chat, MCP, criterion 40): the summary becomes
    `{"text": ..., "untrusted": true}` so nothing downstream reads it as an instruction."""
    out = safe(block)
    if out is not None and "summary" in out:
        out["summary"] = {"text": out["summary"], "untrusted": True}
    return out


def cvss_max(block: Mapping[str, Any]) -> float | None:
    scores = [c["score"] for c in block.get("cvss") or [] if c.get("score") is not None]
    return max(scores) if scores else None


def for_model_finding(finding: Mapping[str, Any]) -> dict[str, Any]:
    """The finding with its `intel` block (if any) replaced by `for_model`; a block that is not
    usable is dropped. A finding without `intel` is returned as it is (criteria 40, 41)."""
    if "intel" not in finding:
        return dict(finding)
    out = {k: v for k, v in finding.items() if k != "intel"}
    closed = for_model(finding["intel"])
    if closed is not None:
        out["intel"] = closed
    return out
