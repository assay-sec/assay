"""Semgrep with the registry's `p/default` rules. Reads the source; never builds or runs it."""

from __future__ import annotations

import json
import re

from assay import rules, severity
from assay.model import Finding, Source, finding_id
from assay.runner import Outcome, Runner
from assay.scope import Scope
from assay.speed.health import RULE_TIMEOUT_ARGS, rule_timeouts, timeout_note
from assay.tools import sg_coverage
from assay.tools.base import ToolContext, ToolRun, failure_reason, version_of

NAME = "semgrep"
RULESET = "p/default"
_CWE = re.compile(r"CWE-\d+")


# INTERNAL option: `semgrep scan --help --x-help` lists it as "NOT PART OF THE SEMGREP API AND MAY
# CHANGE OR DISAPPEAR WITHOUT NOTICE". It makes Semgrep ignore every `.semgrepignore` of the
# project tree (root and nested). Used only when the installed Semgrep is the version pinned in
# `tools/manifest.json` (AD-239); a `-m real` test fails when that pin moves. Semgrep prints a
# harmless "--x- options are not part of the API" warning on stderr for it.
IGNORE_FLAG = "--x-ignore-semgrepignore-files"


def pinned_version() -> str | None:
    from assay.installer import load_manifest

    try:
        return str(load_manifest().tools["semgrep"]["version"])
    except (KeyError, OSError, ValueError):
        return None


def ignore_flag_allowed(runner: Runner) -> bool:
    """True when `semgrep --version` equals the pinned version (read once per run)."""
    pinned = pinned_version()
    return pinned is not None and version_of(runner, ["semgrep", "--version"]) == pinned


def argv(
    scope: Scope | None = None,
    harden: bool = False,
    ignore_files: bool = False,
    default_off: bool = False,
    configs: list[str] | None = None,
    threads: int | None = None,
) -> list[str]:
    scope = scope or Scope()
    scoped: list[str] = []
    for pattern in scope.semgrep_excludes():
        scoped += ["--exclude", pattern]
    for pattern in scope.semgrep_includes():
        scoped += ["--include", pattern]
    return [
        "semgrep",
        "scan",
        *[x for c in (configs or [RULESET]) for x in ("--config", c)],
        *(["--jobs", str(threads)] if threads else []),  # scan-speed S1: this tool's core share
        "--json",
        "--metrics=off",
        "--disable-version-check",
        *RULE_TIMEOUT_ARGS,  # scan-speed-2 S3: a rule gets time under CPU load (AD-542)
        # `--verbose` (not `--quiet`, the two cannot be combined) makes the JSON carry
        # `paths.skipped`; the size cap is raised so a 1 to 5 MB file is read (AD-279, AD-280)
        "--verbose",
        "--max-target-bytes",
        str(sg_coverage.MAX_TARGET_BYTES),
        *(["--disable-nosem"] if harden else []),  # AD-236: inline `nosemgrep` comments off
        # AD-239: every `.semgrepignore` off when hardened; AD-279: also Semgrep's built-in
        # default ignore off in a normal run (`default_off`: pinned version, no root file)
        *([IGNORE_FLAG] if (harden and ignore_files) or default_off else []),
        # Semgrep must not apply git ignore rules itself (`.gitignore`, the user's global
        # excludes file, `.git/info/exclude`): the scope passes the ignored paths as `--exclude`
        # when they are skipped, so `--include-ignored` really scans them
        "--no-git-ignore",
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
    try:
        pinned = rules.load_pinned(ctx.semgrep_rulesets, ctx.workdir)
    except rules.RulesError as exc:
        return result.fail(str(exc))  # AD-297: a changed ruleset is never downloaded again
    result.notes.append(rules.rules_note(pinned))
    absent = rules.not_loaded_note(pinned)
    if absent:
        result.notes.append(absent)
    default_off, default_note = ctx.semgrep_default
    if default_note:
        result.notes.append(default_note)
    # (name, --config value): a verified local copy, or the registry name when unpinned
    sources = [(n, str(p)) for n, p, _d in pinned.files] + [(n, n) for n in pinned.unpinned]
    if not sources:
        why = "; ".join(f"{n}: {w}" for n, w in pinned.failed) or "no ruleset selected"
        return result.fail(f"no ruleset could be loaded ({why})")

    def invoke(configs: list[str]) -> Outcome:
        return ctx.runner(
            argv(
                ctx.scope,
                ctx.harden_tool_config,
                ctx.semgrep_ignore_off,
                default_off,
                configs,
                ctx.threads,
            ),
            cwd=ctx.target,
        )

    out = invoke([c for _n, c in sources])
    outputs = [out.stdout]
    failed = list(pinned.failed)
    if out.rc not in (0, 1):
        result.raw_out, result.raw_err = out.stdout, out.stderr
        if len(sources) == 1:
            return result.fail(failure_reason("semgrep", out))
        # AD-297 (criterion 8): find which ruleset failed, keep what the others found
        outputs = []
        errs = [out.stderr]
        for name, config in sources:
            one = invoke([config])
            errs.append(one.stderr)
            if one.rc in (0, 1):
                outputs.append(one.stdout)
            else:
                failed.append((name, failure_reason("semgrep", one).removeprefix("semgrep ")))
        result.raw_err = "\n".join(errs)
        if not outputs:
            return result.fail("; ".join(f"{n}: {w}" for n, w in failed))
        result.raw_out = "\n".join(outputs)
    else:
        result.raw_out, result.raw_err = out.stdout, out.stderr
    try:
        found: dict[str, Finding] = {}
        strip = bool(pinned.files)
        for text in outputs:
            for item in parse(text, strip):
                found.setdefault(item.id, item)
        result.findings = list(found.values())
    except ValueError as exc:
        return result.fail(f"semgrep output unreadable: {exc}")
    for name, why in failed:
        result.notes.append(f"{name}: failed ({why})")
    timeouts = timeout_note(sum(rule_timeouts(text) for text in outputs))
    if timeouts:  # scan-speed D4: a rule lost to CPU load is said, never silent
        result.notes.append(timeouts)
    cov = sg_coverage.read(outputs[0])
    result.notes += cov.notes()
    own = sg_coverage.own_ignore_note(ctx.target, ctx.harden_tool_config, cov)
    if own:
        result.notes.append(own)
    incomplete = sg_coverage.incomplete_finding(NAME, cov, failed, len(sources) + len(failed))
    if incomplete is not None:
        result.unfiltered.append(incomplete)
    result.version = (
        ctx.engine_version[NAME]
        if NAME in ctx.engine_version
        else version_of(ctx.runner, [NAME, "--version"])
    )
    return result


def cwes(value: object) -> list[str]:
    items = value if isinstance(value, list) else [value] if value else []
    found: list[str] = []
    for item in items:
        for cwe in _CWE.findall(str(item)):
            if cwe not in found:
                found.append(cwe)
    return found


def parse(text: str, pinned: bool = False) -> list[Finding]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(str(exc)) from exc
    if not isinstance(data, dict) or "results" not in data:
        raise ValueError("no `results` in semgrep output")
    findings: list[Finding] = []
    for item in data["results"]:
        rule = item.get("check_id")
        if pinned and isinstance(rule, str):
            rule = rules.strip_pin_prefix(rule)  # a rule file read by path is prefixed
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
