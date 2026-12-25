"""Opengrep (the LGPL fork of Semgrep CE), opt-in, beside Semgrep (AD-253).

It runs the pinned `opengrep/opengrep-rules` rule set that `assay install --tools opengrep` put
next to the binary, never Semgrep's registry rules (Semgrep Rules License, AD-254). It reads the
source; it never builds or runs it."""

from __future__ import annotations

import json
import re
from pathlib import Path

from assay import severity
from assay.model import Finding, Source, finding_id
from assay.runner import Runner
from assay.scope import Scope
from assay.speed.health import RULE_TIMEOUT_ARGS, rule_timeouts, timeout_note
from assay.tools import sg_coverage
from assay.tools.base import ToolContext, ToolRun, failure_reason, version_of
from assay.tools.locate import tools_dir
from assay.tools.semgrep import cwes

NAME = "opengrep"
# The language folders of opengrep-rules that hold rules. `ai`, `problem-based-packs` and `stats`
# are not language rules, and the folder as a whole has files that fail validation (exit 7).
LANG_DIRS = (
    "apex",
    "bash",
    "c",
    "clojure",
    "csharp",
    "dockerfile",
    "elixir",
    "generic",
    "go",
    "html",
    "java",
    "javascript",
    "json",
    "kotlin",
    "ocaml",
    "php",
    "python",
    "ruby",
    "rust",
    "scala",
    "solidity",
    "swift",
    "terraform",
    "typescript",
    "yaml",
)
# Same internal option as Semgrep's (`opengrep scan --help`: "[INTERNAL] ... MAY CHANGE OR DISAPPEAR
# WITHOUT NOTICE"): ignore every `.semgrepignore` of the project tree. Used only when the installed
# Opengrep is the pinned version (AD-256).
IGNORE_FLAG = "--x-ignore-semgrepignore-files"
NOT_INSTALLED = "opengrep rules are not installed; run assay install --tools opengrep"


def _spec() -> dict:
    from assay.installer import load_manifest

    return load_manifest().tools[NAME]


def pinned_version() -> str | None:
    try:
        return str(_spec()["version"])
    except (KeyError, OSError, ValueError):
        return None


def rules_root() -> Path | None:
    """The installed, pinned rule set folder, or None when it is not there."""
    try:
        spec = _spec()
        root = tools_dir() / NAME / spec["version"] / "rules" / spec["rules"]["dir"]
    except (KeyError, OSError, ValueError):
        return None
    return root if root.is_dir() else None


def ignore_flag_allowed(runner: Runner) -> bool:
    """True when `opengrep --version` equals the pinned version (read once per run)."""
    pinned = pinned_version()
    return pinned is not None and version_of(runner, ["opengrep", "--version"]) == pinned


def argv(
    rules: Path,
    scope: Scope | None = None,
    harden: bool = False,
    ignore_files: bool = False,
    default_off: bool = False,
    threads: int | None = None,
) -> list[str]:
    scope = scope or Scope()
    configs: list[str] = []
    for lang in LANG_DIRS:
        if (rules / lang).is_dir():
            configs += ["--config", str(rules / lang)]
    scoped: list[str] = []
    for pattern in scope.semgrep_excludes():
        scoped += ["--exclude", pattern]
    for pattern in scope.semgrep_includes():
        scoped += ["--include", pattern]
    return [
        "opengrep",
        "scan",
        *configs,
        *(["--jobs", str(threads)] if threads else []),  # scan-speed S1: this tool's core share
        "--json",
        "--disable-version-check",
        *RULE_TIMEOUT_ARGS,  # scan-speed-2 S3: a rule gets time under CPU load (AD-542)
        # `--verbose` (not `--quiet`) makes the JSON carry `paths.skipped` (AD-279, AD-280)
        "--verbose",
        "--max-target-bytes",
        str(sg_coverage.MAX_TARGET_BYTES),
        # `nosem`, `nosemgrep` and `noopengrep` comments off (AD-256)
        *(["--disable-nosem"] if harden else []),
        *([IGNORE_FLAG] if (harden and ignore_files) or default_off else []),  # AD-279
        "--no-git-ignore",  # the scope passes ignored paths as `--exclude` itself
        "--exclude",
        "/.assay",  # AD-081: the run folders are results, not source
        # the repository's own `.git` (a directory or a worktree file): with the built-in ignore
        # off the engine no longer skips it, and its hook samples would read as unparsed files
        "--exclude",
        "/.git",
        *scoped,
        ".",
    ]


def run(ctx: ToolContext) -> ToolRun:
    result = ToolRun(NAME, ["sast"])
    rules = rules_root()
    if rules is None:
        return result.fail(NOT_INSTALLED)
    result.notes.append(f"rules: {rules.name}")
    default_off, default_note = ctx.opengrep_default
    if default_note:
        result.notes.append(default_note)
    out = ctx.runner(
        argv(
            rules,
            ctx.scope,
            ctx.harden_tool_config,
            ctx.opengrep_ignore_off,
            default_off,
            ctx.threads,
        ),
        cwd=ctx.target,
    )
    result.raw_out, result.raw_err = out.stdout, out.stderr
    if out.missing:
        return result.fail("opengrep is not installed; run assay install --tools opengrep")
    if out.rc not in (0, 1):
        return result.fail(failure_reason(NAME, out))
    try:
        result.findings = parse(out.stdout)
    except ValueError as exc:
        return result.fail(f"opengrep output unreadable: {exc}")
    timeouts = timeout_note(rule_timeouts(out.stdout))
    if timeouts:  # scan-speed D4: a rule lost to CPU load is said, never silent
        result.notes.append(timeouts)
    cov = sg_coverage.read(out.stdout)
    result.notes += cov.notes()
    own = sg_coverage.own_ignore_note(ctx.target, ctx.harden_tool_config, cov)
    if own:
        result.notes.append(own)
    found = sg_coverage.incomplete_finding(NAME, cov)
    if found is not None:
        result.unfiltered.append(found)
    result.version = (
        ctx.engine_version[NAME]
        if NAME in ctx.engine_version
        else version_of(ctx.runner, [NAME, "--version"])
    )
    return result


_FOLDER = re.compile(r"^.*?\bopengrep-rules-[0-9a-f]{7,40}\.")


def rule_id(check_id: str) -> str:
    """`check_id` without the dotted path of the rule folder Opengrep puts in front of it, so the
    id is the same on every machine: `python.lang.security.audit.subprocess-shell-true`."""
    return _FOLDER.sub("", check_id)


def parse(text: str) -> list[Finding]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(str(exc)) from exc
    if not isinstance(data, dict) or "results" not in data:
        raise ValueError("no `results` in opengrep output")
    findings: list[Finding] = []
    for item in data["results"]:
        rule = rule_id(item.get("check_id") or "")
        path = item.get("path", "").removeprefix("./")
        line = (item.get("start") or {}).get("line")
        extra = item.get("extra") or {}
        message = (extra.get("message") or rule or "").strip().splitlines()[0][:200]
        level, note = severity.semgrep_result(
            extra.get("severity"), (extra.get("metadata") or {}).get("category")
        )
        findings.append(
            Finding(
                id=finding_id("sast", [path, rule, line]),
                kind="sast",
                severity=level,
                evidence=note,
                state="needs_validation",
                title=message,
                rule_id=rule,
                sources=[Source(NAME, rule)],
                location={"path": path, "line": line},
                cwe=cwes((extra.get("metadata") or {}).get("cwe")),
            )
        )
    return findings
