"""TruffleHog over the git history (or the current files), with provider verification unless
`--no-verification`. `Raw`, `RawV2` and `SecretParts` are registered for masking and never leave
this module inside a finding."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from assay import severity
from assay.git_safety import GitDirError, clean_source, config_findings, history_refusal
from assay.model import Finding, Source, finding_id
from assay.noise.common import is_real_key
from assay.noise.facts import commit_epoch, facts_of
from assay.redact import Redactor
from assay.tools.base import (
    ToolContext,
    ToolRun,
    failure_reason,
    history_note,
    relative,
    shallow_history,
    version_of,
)

NAME = "trufflehog"
EXCLUDE_GIT = r"(^|/)\.git/" + "\n"


def _paths_file(ctx: ToolContext, name: str, regexes: list[str]) -> str:
    path = ctx.workdir / name
    path.write_text("".join(r + "\n" for r in regexes), encoding="utf-8")
    return str(path)


def argv(ctx: ToolContext, source: Path | None = None) -> list[str]:
    """`source`: the clean git directory the history is read through (AD-273); None reads the
    target as it is."""
    scope = ctx.scope
    if ctx.history and ctx.is_git:
        # the whole history: paths are repository-relative, and only an explicit exclude or
        # an include applies (criterion 5)
        cmd = ["trufflehog", "git", f"file://{source or ctx.target}"]
        if ctx.history_refs == "head":
            cmd += ["--branch", "HEAD"]  # the commits reachable from HEAD, not every ref
        root: str | None = None
        excludes = scope.skip_regexes(None, history=True)
    else:
        root = str(ctx.target)
        excludes = [EXCLUDE_GIT.strip(), *scope.skip_regexes(root)]
        cmd = ["trufflehog", "filesystem", root]
    if excludes:
        cmd += ["--exclude-paths", _paths_file(ctx, "trufflehog-exclude.txt", excludes)]
    includes = scope.include_regexes(root)
    if includes:
        cmd += ["--include-paths", _paths_file(ctx, "trufflehog-include.txt", includes)]
    cmd += ["--json", "--no-update"]
    if ctx.harden_tool_config:
        cmd.append("--no-ignore-tag")  # AD-236: report lines with a `trufflehog:ignore` comment
    if not ctx.verification:
        cmd.append("--no-verification")
    return cmd


def run(ctx: ToolContext) -> ToolRun:
    result = ToolRun(NAME, ["secret"])
    if not ctx.history:
        result.notes.append("history: off (--no-history)")
    elif not ctx.is_git:
        refusal = history_refusal(ctx.target, ctx.runner)
        if refusal:
            return result.fail(f"trufflehog: {refusal}")
        result.notes.append("history: not a git repository")
    else:
        shallow_note, shallow = shallow_history(ctx, NAME) if ctx.is_git else (None, None)
        result.notes.append(shallow_note or history_note(ctx.history_refs))
        if shallow is not None:
            result.unfiltered.append(shallow)
    result.notes.append("verification: on" if ctx.verification else "verification: off")
    config_found = config_findings(ctx.target, ctx.runner, NAME, ctx.redactor) if ctx.is_git else []
    result.unfiltered.extend(config_found)  # kept on a failed run with partial results too
    try:
        if ctx.history and ctx.is_git:
            # AD-273: `git log -p` runs a driver named by the repository's own config, so the
            # history is read through a clean git directory
            with clean_source(
                ctx.target, ctx.workdir, "trufflehog-git", ctx.runner, notes=result.notes
            ) as src:
                out = ctx.runner(argv(ctx, src), cwd=ctx.target)
        else:
            out = ctx.runner(argv(ctx), cwd=ctx.target)
    except GitDirError as exc:
        return result.fail(f"trufflehog cannot read the history safely: {exc}")
    result.raw_err = out.stderr
    try:
        # parse first, even on failure: every value it printed must be masked in what we keep
        findings = parse(out.stdout, ctx, ctx.redactor)
    except ValueError as exc:
        if out.rc != 0:  # AD-285: a cut last line must not cost the complete ones
            whole = complete_lines(out.stdout)
            result.raw_out = whole
            kept = parse(whole, ctx, ctx.redactor)
            return result.fail_partial(failure_reason("trufflehog", out), kept)
        result.raw_out = complete_lines(out.stdout)  # a cut line may hold a raw value
        return result.fail(f"trufflehog output unreadable: {exc}")
    result.raw_out = out.stdout
    if out.rc != 0:
        return result.fail_partial(failure_reason("trufflehog", out), findings)
    result.findings = findings
    result.version = version_of(ctx.runner, ["trufflehog", "--version"])
    return result


def complete_lines(text: str) -> str:
    """The lines of `text` that are not a cut JSON object (a timeout can stop mid-line)."""
    keep: list[str] = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if line.startswith("{"):
            try:
                json.loads(line)
            except json.JSONDecodeError:
                continue
        keep.append(raw)
    return "\n".join(keep) + "\n"


SECRET_KEY_WORDS = ("key", "secret", "password", "token", "private", "credential", "auth")


def _register(redactor: Redactor, item: dict[str, Any]) -> None:
    """Register `Raw` and `RawV2` whole, and the `SecretParts` values whose key names a secret.
    Nothing is split: usernames, hosts and database names are ordinary text."""
    redactor.add(item.get("Raw"), item.get("RawV2"))
    parts = item.get("SecretParts")
    if isinstance(parts, dict):
        redactor.add(
            *(
                v
                for k, v in parts.items()
                if isinstance(v, str) and any(w in str(k).lower() for w in SECRET_KEY_WORDS)
            )
        )


def parse(text: str, ctx: ToolContext, redactor: Redactor) -> list[Finding]:
    history = ctx.history and ctx.is_git
    findings: list[Finding] = []
    for raw_line in (text or "").splitlines():
        line_text = raw_line.strip()
        if not line_text.startswith("{"):
            continue
        try:
            item = json.loads(line_text)
        except json.JSONDecodeError as exc:
            raise ValueError(str(exc)) from exc
        if "SourceMetadata" not in item:
            continue  # a log line, not a result
        _register(redactor, item)
        data = (item.get("SourceMetadata") or {}).get("Data") or {}
        meta = data.get("Git") or data.get("Filesystem") or next(iter(data.values()), {}) or {}
        path = relative(str(meta.get("file", "")), ctx.target)
        line = meta.get("line")
        commit = (meta.get("commit") or None) if history else None
        facts = facts_of(item.get("Raw"))
        when = commit_epoch(meta.get("timestamp")) if commit else None
        if when is not None:
            facts["commit_time"] = when  # the order of commits, for history_repeat (AD-133)
        verified = bool(item.get("Verified"))
        detector = item.get("DetectorName") or str(item.get("DetectorType", "unknown"))
        location: dict[str, Any] = {"path": path, "line": line, "commit": commit}
        if item.get("VerificationError"):
            location["verification_error"] = True
        findings.append(
            Finding(
                id=finding_id("secret", [path, line, commit or "HEAD"]),
                kind="secret",
                severity=severity.secret(verified, is_real_key(facts, path)),
                state="confirmed" if verified else "needs_validation",
                title=f"Secret: {detector}" + (" (verified)" if verified else ""),
                rule_id=detector,
                sources=[Source(NAME, detector)],
                location=location,
                noise_facts=facts or None,
            )
        )
    return findings
