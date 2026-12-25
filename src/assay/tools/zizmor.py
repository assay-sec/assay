"""zizmor: static audit of GitHub Actions workflows, composite actions and Dependabot files
(template injection, excessive permissions, `pull_request_target`, unpinned actions, credential
persistence, ...). Runs offline: no GitHub API call, no token. Reads files; never runs them."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from assay import severity
from assay.model import Finding, Source, finding_id
from assay.scope import scoped_files
from assay.tools.base import ToolContext, ToolRun, failure_reason, version_of

NAME = "zizmor"
KIND = "iac"
NO_INPUTS_RC = 3
FINDING_RCS = (0, 11, 12, 13, 14)  # no findings, or the highest finding is info/low/medium/high
SKIP_REASON = "no GitHub Actions workflow, action or Dependabot file in the target"
NO_INPUTS_REASON = "zizmor collected no inputs from the target"

UNPARSED_RULE = "zizmor-unparsed-input"
UNPARSED_TITLE = "zizmor could not parse this workflow; it was not audited"

# zizmor 1.32.0 only warns on stderr for an input it cannot read, and keeps exit code 0/11-14 (3
# when nothing else was collected). A schema failure names the file; a YAML syntax failure does not
# (recorded in tests/fixtures/zizmor/, see AD-249).
_VALIDATE_WARN = re.compile(
    r"\bWARN\b.*?zizmor::registry::input: failed to validate file://(\S+) as \S+: (.+)$"
)
_PARSE_WARN = re.compile(r"\bWARN\b.*?zizmor::registry::input: failed to parse input: (.+)$")

_WORKFLOW = re.compile(r"(?:^|/)\.github/workflows/[^/]+\.ya?ml$")
_ACTION = re.compile(r"(?:^|/)action\.ya?ml$")
_DEPENDABOT = re.compile(r"(?:^|/)\.github/dependabot\.ya?ml$")
_PRE_COMMIT = re.compile(r"(?:^|/)\.pre-commit-(?:config|hooks)\.yaml$")


def audited(files: Iterable[str]) -> list[str]:
    """The files of a scan that zizmor audits (pure). Empty: the tool is skipped (AD-250)."""
    return [
        f
        for f in files
        if _WORKFLOW.search(f)
        or _ACTION.search(f)
        or _DEPENDABOT.search(f)
        or _PRE_COMMIT.search(f)
    ]


def argv(harden: bool = False) -> list[str]:
    """The closed argv (AD-249). `--offline` forbids every online audit and remote fetch;
    `--collect=all` reads inputs regardless of `.gitignore`. A hardened run (AD-251) also loads no
    `zizmor.yml` (`--no-config`) and honours no `# zizmor: ignore` comment or config ignore rule
    (`--no-ignores`)."""
    return [
        "zizmor",
        "--offline",
        "--no-progress",
        "-q",
        "--format",
        "json",
        "--collect=all",
        *(["--no-config", "--no-ignores"] if harden else []),
        ".",
    ]


def run(ctx: ToolContext) -> ToolRun:
    result = ToolRun(NAME, [KIND])
    if not audited(scoped_files(ctx.target, ctx.scope)):
        return result.skip(SKIP_REASON)
    result.notes.append("offline: no GitHub API call, no token (--offline)")
    if ctx.harden_tool_config:
        result.notes.append(
            "repo zizmor config and `# zizmor: ignore` comments: off (--no-config --no-ignores)"
        )
    out = ctx.runner(argv(ctx.harden_tool_config), cwd=ctx.target)
    result.raw_out, result.raw_err = out.stdout, out.stderr
    unparsed = unparsed_inputs(out.stderr)
    if out.rc == NO_INPUTS_RC and not out.missing and not unparsed:
        return result.skip(NO_INPUTS_REASON)
    if out.rc not in FINDING_RCS and not (out.rc == NO_INPUTS_RC and unparsed):
        return result.fail(failure_reason("zizmor", out))
    if out.rc != NO_INPUTS_RC:
        try:
            result.findings = parse(out.stdout, honor_ignores=not ctx.harden_tool_config)
        except ValueError as exc:
            return result.fail(f"zizmor output unreadable: {exc}")
    for path, reason in unparsed:
        reason = ctx.redactor.text(reason)
        result.findings.append(unparsed_finding(path, reason))
        result.notes.append(
            f"coverage gap: zizmor could not read {path or 'an input'} ({reason[:160]}); "
            "it was not audited"
        )
    result.version = version_of(ctx.runner, ["zizmor", "--version"])
    return result


def unparsed_inputs(stderr: str) -> list[tuple[str | None, str]]:
    """The inputs zizmor warned it could not read, as `(path or None, reason)` (pure). A schema
    failure carries the path; a YAML syntax failure carries only the reason."""
    found: list[tuple[str | None, str]] = []
    for line in stderr.splitlines():
        line = line.strip()
        if m := _VALIDATE_WARN.search(line):
            found.append((m.group(1).removeprefix("./"), m.group(2).strip()))
        elif m := _PARSE_WARN.search(line):
            found.append((None, m.group(1).strip()))
    return found


def unparsed_finding(path: str | None, reason: str) -> Finding:
    """A coverage gap as a finding: the workflow was not audited, so it is not known to be safe."""
    where = path or "."
    return Finding(
        id=finding_id(KIND, [where, UNPARSED_RULE, reason]),
        kind=KIND,
        severity="medium",
        state="needs_validation",
        title=UNPARSED_TITLE,
        rule_id=UNPARSED_RULE,
        sources=[Source(NAME, UNPARSED_RULE)],
        location={"path": where, "line": None},
        evidence=(
            f"zizmor: {reason}"
            + ("" if path else " (zizmor did not name the file; some input of the target)")
        )[:300],
    )


def _primary(locations: list[Any]) -> dict[str, Any]:
    for loc in locations:
        if isinstance(loc, dict) and (loc.get("symbolic") or {}).get("kind") == "Primary":
            return loc
    first = next((loc for loc in locations if isinstance(loc, dict)), None)
    return first or {}


def _path(location: dict[str, Any]) -> str:
    key = (location.get("symbolic") or {}).get("key") or {}
    local = key.get("Local") if isinstance(key, dict) else None
    path = (local or {}).get("verbatim_path") or ""
    return Path(path).as_posix().removeprefix("./")


def parse(text: str, honor_ignores: bool = True) -> list[Finding]:
    """One finding per zizmor result, on its primary location (`row` and `column` are 0-based in
    zizmor's JSON). A result zizmor flags `ignored` is dropped only when ignores are honoured:
    under `--no-ignores` zizmor still reports it, flagged, and it is kept (AD-251)."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(str(exc)) from exc
    if not isinstance(data, list):
        raise ValueError("not a JSON list")
    findings: list[Finding] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        if item.get("ignored") and honor_ignores:
            continue
        rule = item.get("ident")
        determinations = item.get("determinations") or {}
        primary = _primary(item.get("locations") or [])
        path = _path(primary)
        start = ((primary.get("concrete") or {}).get("location") or {}).get("start_point") or {}
        line = start["row"] + 1 if isinstance(start.get("row"), int) else None
        column = start["column"] + 1 if isinstance(start.get("column"), int) else None
        note = ((primary.get("symbolic") or {}).get("annotation") or "").strip()
        confidence = severity.zizmor_confidence(determinations.get("confidence"))
        evidence = f"zizmor confidence: {confidence}" + (f"; {note}" if note else "")
        title = str(item.get("desc") or rule or "GitHub Actions finding").strip()
        findings.append(
            Finding(
                id=finding_id(KIND, [path, rule, line, column]),
                kind=KIND,
                severity=severity.zizmor(determinations.get("severity")),
                state="needs_validation",
                title=title[:200],
                rule_id=rule,
                sources=[Source(NAME, rule)],
                location={"path": path, "line": line},
                evidence=evidence[:300],
            )
        )
    return findings
