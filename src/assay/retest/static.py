"""Fast, Docker-free static retest for SAST, secret, IaC, SCA, agent-config, and supply-chain
findings (`assay retest <finding_id>`).

Scoped directly to the finding's file/lockfile and source tool(s), writing the same `.assay/retests`
result record shape (`fixed`, `still_reproducible`, `cannot_confirm`) without requiring a compose
recipe or Docker daemon."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any, TextIO

from assay.config import ScanOptions
from assay.hunt.run import HuntDeps
from assay.retest import reasons, store
from assay.scan import Deps as ScanDeps
from assay.scan import execute

STATIC_KINDS = frozenset({"sast", "secret", "iac", "sca", "agent-config", "supply-chain"})
STATIC_TOOLS = frozenset(
    {
        "semgrep",
        "opengrep",
        "gitleaks",
        "trufflehog",
        "trivy",
        "checkov",
        "kube-linter",
        "zizmor",
        "osv",
        "agent-config",
        "supply-chain",
    }
)


def static_tools_of(finding: Mapping[str, Any]) -> list[str]:
    """Return the static scanner tools named in `finding.sources`, preserving order."""
    out: list[str] = []
    for src in finding.get("sources") or []:
        tool = src.get("tool") if isinstance(src, Mapping) else None
        if isinstance(tool, str) and tool in STATIC_TOOLS and tool not in out:
            out.append(tool)
    return out


def is_static_retestable(finding: Mapping[str, Any]) -> bool:
    """True when a finding has no dynamic PoC, belongs to a static kind, names a static tool, and
    points to a concrete relative file path."""
    poc = finding.get("poc")
    if isinstance(poc, Mapping) and poc.get("path"):
        return False
    if finding.get("kind") not in STATIC_KINDS:
        return False
    loc = finding.get("location")
    path = loc.get("path") if isinstance(loc, Mapping) else None
    if not isinstance(path, str) or not path.strip():
        return False
    return bool(static_tools_of(finding))


def _still_present(original: Mapping[str, Any], findings: list[dict[str, Any]]) -> bool:
    orig_id = original.get("id")
    orig_kind = original.get("kind")
    orig_rule = original.get("rule_id")
    orig_loc = original.get("location") or {}
    orig_path = orig_loc.get("path")
    orig_pkg = orig_loc.get("package")

    for f in findings:
        if f.get("id") == orig_id:
            return True
        if f.get("kind") != orig_kind or f.get("rule_id") != orig_rule:
            continue
        loc = f.get("location") or {}
        if loc.get("path") != orig_path:
            continue
        if orig_pkg and loc.get("package") != orig_pkg:
            continue
        return True
    return False


def render_static(doc: dict[str, Any]) -> str:
    lines = [
        f"retest {doc['finding']}: {doc['result']}",
        f"  mode static ({doc.get('tool', '-')}) on {doc.get('path', '-')}",
    ]
    if doc["result"] == reasons.CANNOT_CONFIRM and doc["reason"]:
        lines.append(f"  reason {doc['reason']}")
    if doc["target"]["same_commit"] is True:
        lines.append("  note: code unchanged since the run")
    return "\n".join(lines)


def run_static_retest(
    *,
    finding_id: str,
    run_id: str,
    finding: Mapping[str, Any],
    repo: Path,
    deps: HuntDeps,
    started: float,
    commit: str | None,
    run_commit: str | None,
    as_json: bool,
    stdout: TextIO,
) -> int:
    """Re-run only the finding's static tool(s) scoped to its file path and record the verdict."""
    tools = static_tools_of(finding)
    loc = finding.get("location") or {}
    rel_path = str(loc.get("path") or "")
    has_commit = bool(loc.get("commit"))

    # If the target file was removed (and the finding isn't a git-history secret), it is fixed.
    target_file = repo / rel_path
    result: str
    reason: str | None = None
    detail = ""
    passed = 0

    if not has_commit and not target_file.exists():
        result = reasons.FIXED
        detail = f"target file removed: {rel_path}"
    else:
        opts = ScanOptions(
            target=str(repo),
            tools=tools,
            include=[rel_path] if not has_commit else [],
            history=has_commit,
            no_cache=True,
        )

        def _locate(tool_name: str) -> tuple[str, str] | None:
            found_bin = deps.which(tool_name)
            return (found_bin, "path") if found_bin else None

        scan_deps = ScanDeps(
            runner=deps.runner,
            locate=_locate,
            now=deps.now,
            dependency_policy="supply-chain" in tools,
            code_analysis="supply-chain" in tools,
        )
        scan_result = execute(opts, scan_deps)
        ran_any = any(c.status == "ran" for c in scan_result.coverage if c.tool in tools)
        if not ran_any:
            reasons_seen = [c.reason or c.status for c in scan_result.coverage if c.tool in tools]
            result = reasons.CANNOT_CONFIRM
            reason = reasons.INCOMPLETE
            detail = "; ".join(r for r in reasons_seen if r) or f"tools did not run: {tools}"
        else:
            rendered = [f.to_json() for f in scan_result.findings]
            if _still_present(finding, rendered):
                result = reasons.STILL_REPRODUCIBLE
                passed = 1
            else:
                result = reasons.FIXED
                passed = 0

    now = deps.now()
    sig = f"static:{','.join(tools)}:{rel_path}:{finding.get('rule_id') or ''}"
    doc = store.result_doc(
        finding=finding_id,
        run=run_id,
        result=result,
        reason=reason,
        detail=detail,
        runs=1,
        passed=passed,
        poc_sha256=hashlib.sha256(sig.encode("utf-8")).hexdigest(),
        commit=commit,
        run_commit=run_commit,
        now=now,
        seconds=int(deps.monotonic() - started),
    )
    doc["mode"] = "static"
    doc["tool"] = ",".join(tools)
    doc["path"] = rel_path
    store.write(repo, doc, None, now)
    doc["exit"] = reasons.EXIT_OF[doc["result"]]
    print(json.dumps(doc, indent=2) if as_json else render_static(doc), file=stdout)
    return int(doc["exit"])
