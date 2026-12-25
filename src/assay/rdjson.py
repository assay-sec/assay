"""reviewdog's native input: the written findings.json as `rdjson` (Reviewdog Diagnostic Format,
one `DiagnosticResult`) or `rdjsonl` (one `Diagnostic` per line). Pure: no network, no clock, no
file. Spec: https://github.com/reviewdog/reviewdog/tree/master/proto/rdf. Text comes only from the
written, already masked document; evidence, snippets and proofs are never copied.
Decisions: AD-258, AD-259."""

from __future__ import annotations

import json
from collections.abc import Collection, Mapping
from pathlib import Path
from typing import Any

from assay import suppress
from assay.intel import view as intel_view
from assay.intel.links import links_for
from assay.pr_check import plain, safe_path

SOURCE_NAME = "assay"
SOURCE_URL = "https://github.com/assay-sec/assay"
SEVERITY = {
    "critical": "ERROR",
    "high": "ERROR",
    "medium": "WARNING",
    "low": "INFO",
    "info": "INFO",
}
MESSAGE_CHARS = 300
LEFT_OUT = ("not_new", "rejected", "suppressed", "no_path", "unsafe_path")
FORMATS = ("rdjson", "rdjsonl")


def recorded_new_ids(document: Mapping[str, Any]) -> frozenset[str] | None:
    """The introduced set a `scan --baseline` run recorded, or None for a run with no baseline."""
    block = (document.get("run") or {}).get("baseline")
    if isinstance(block, Mapping) and isinstance(block.get("new_ids"), list):
        return frozenset(i for i in block["new_ids"] if isinstance(i, str))
    return None


def left_out_reason(f: Mapping[str, Any], new_ids: Collection[str] | None) -> str | None:
    if f.get("state") == "rejected":
        return "rejected"
    if new_ids is not None and f.get("id") not in new_ids:
        return "not_new"
    if suppress.is_suppressed(f):
        return "suppressed"
    loc = f.get("location")
    path = loc.get("path") if isinstance(loc, Mapping) else None
    if path is None or path == "":
        return "no_path"
    if not safe_path(path):
        return "unsafe_path"
    return None


def _code_url(f: Mapping[str, Any]) -> str | None:
    block = intel_view.safe(f.get("intel"))
    refs = f.get("references") if isinstance(f.get("references"), Mapping) else {}
    candidates = [block["canonical"]] if block is not None else []
    if isinstance(refs.get("cve"), str):
        candidates.append(refs["cve"])
    if isinstance(refs.get("cwe"), list) and refs["cwe"] and isinstance(refs["cwe"][0], str):
        candidates.append(refs["cwe"][0])
    for candidate in candidates:
        links = links_for(candidate)
        if links:
            return links[0]["url"]
    return None


def is_likely_noise(f: Mapping[str, Any]) -> bool:
    noise = f.get("noise")
    return (
        isinstance(noise, Mapping)
        and noise.get("hint") == "likely_noise"
        and not noise.get("floor")
    )


def diagnostic(f: Mapping[str, Any]) -> dict[str, Any]:
    loc = f["location"]
    location: dict[str, Any] = {"path": loc["path"]}
    line = loc.get("line")
    if type(line) is int and line >= 1:
        location["range"] = {"start": {"line": line}}
    title = plain(f.get("title") or f.get("rule_id") or f["kind"], MESSAGE_CHARS)
    if f.get("state") == "needs_validation":
        title += " (needs validation)"
    noisy = is_likely_noise(f)
    if noisy:
        title += " (likely noise)"
    code: dict[str, Any] = {"value": plain(f.get("rule_id") or f["kind"], 200)}
    url = _code_url(f)
    if url is not None:
        code["url"] = url
    sources = f.get("sources")
    tool = sources[0].get("tool") if isinstance(sources, list) and sources else None
    return {
        "message": f"{title} [assay {f['id']}]",
        "location": location,
        "severity": "INFO" if noisy else SEVERITY.get(f.get("severity"), "UNKNOWN_SEVERITY"),
        "source": {"name": f"{SOURCE_NAME}/{plain(tool, 60)}" if tool else SOURCE_NAME},
        "code": code,
    }


def build(
    document: Mapping[str, Any], new_ids: Collection[str] | None = None
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """The diagnostics in the document's order and the count left out per reason."""
    out: list[dict[str, Any]] = []
    left: dict[str, int] = {}
    for f in document.get("findings", []):
        reason = left_out_reason(f, new_ids)
        if reason is None:
            out.append(diagnostic(f))
        else:
            left[reason] = left.get(reason, 0) + 1
    return out, left


def render(diagnostics: list[dict[str, Any]], fmt: str = "rdjson") -> str:
    if fmt == "rdjsonl":
        return "".join(json.dumps(d, ensure_ascii=False) + "\n" for d in diagnostics)
    result = {
        "source": {"name": SOURCE_NAME, "url": SOURCE_URL},
        "diagnostics": diagnostics,
    }
    return json.dumps(result, indent=2, ensure_ascii=False) + "\n"


def write_diagnostics(path: Path, diagnostics: list[dict[str, Any]], fmt: str = "rdjson") -> None:
    from assay.output import write_atomic

    write_atomic(path, render(diagnostics, fmt))


def write_rdjson(
    path: Path,
    document: Mapping[str, Any],
    new_ids: Collection[str] | None = None,
    fmt: str = "rdjson",
) -> tuple[int, dict[str, int]]:
    """Write the file atomically; returns the diagnostic count and the left-out counts."""
    diagnostics, left = build(document, new_ids)
    write_diagnostics(path, diagnostics, fmt)
    return len(diagnostics), left


def left_out_text(left: Mapping[str, int]) -> str:
    return ", ".join(f"{left[k]} {k}" for k in LEFT_OUT if left.get(k))
