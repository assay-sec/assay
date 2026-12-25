"""Gitleaks over the git history (or the current files). The secret value is registered with the
run's redactor and never leaves this module inside a finding."""

from __future__ import annotations

import json
import re
from pathlib import Path

from assay import severity
from assay.git_safety import (
    GitDirError,
    clean_source,
    commits_unreadable_or_present,
    config_findings,
    history_refusal,
)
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

NAME = "gitleaks"
LEAKS_RC = 2
# AD-282: the default rules of the pinned Gitleaks without the default path allowlist
DEFAULT_RULES = Path(__file__).with_name("gitleaks_default.toml")


def pinned_version() -> str | None:
    from assay.installer import load_manifest

    try:
        return str(load_manifest().tools[NAME]["version"])
    except (KeyError, OSError, ValueError):
        return None


def own_defaults(ctx: ToolContext) -> bool:
    """True when the default rules run without Gitleaks' default path allowlist: the installed
    version is the pinned one, so the vendored copy matches its rules."""
    pinned = pinned_version()
    return pinned is not None and ctx.engine_version.get(NAME) == pinned


def default_allowlist_note(ctx: ToolContext) -> str | None:
    """The loud note when the default allowlist is in effect (a version that is not the pin)."""
    own = ctx.target / ".gitleaks.toml"
    if (own.is_file() and not ctx.harden_tool_config) or NAME not in ctx.engine_version:
        return None
    if own_defaults(ctx):
        return None
    return (
        "default allowlist: ON - Gitleaks itself skips node_modules/, lockfiles, images and "
        f"more (the installed version {ctx.engine_version[NAME] or 'unreadable'} is not the "
        f"pinned {pinned_version()}, so its default rules cannot be used without it)"
    )


def toml_string(value: str) -> str:
    """A TOML basic string: backslash, quote and every control character escaped, so no value
    can end the string early or add another one to the config."""
    out = ['"']
    for ch in value:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def scope_config(ctx: ToolContext, regexes: list[str]) -> Path:
    """`gitleaks dir` and `gitleaks git` have no exclude flag, so a config extends the target's
    own `.gitleaks.toml` (or the default rules) and allowlists the paths that are out of scope:
    the target's `.assay/` (AD-081), git-ignored paths and explicit excludes."""
    own = ctx.target / ".gitleaks.toml"
    # AD-236: a hardened run never extends the repository's own file (its allowlists hide leaks)
    base = (
        f"path = {toml_string(str(own))}"
        if own.is_file() and not ctx.harden_tool_config
        else (
            f"path = {toml_string(str(DEFAULT_RULES))}"
            if own_defaults(ctx)
            else "useDefault = true"
        )
    )
    paths = ", ".join(toml_string(r) for r in regexes)
    path = ctx.workdir / "gitleaks-scope.toml"
    allow = f"\n[[allowlists]]\npaths = [{paths}]\n" if regexes else ""
    path.write_text(f"[extend]\n{base}\n{allow}", encoding="utf-8")
    return path


def config_args(ctx: ToolContext) -> list[str]:
    """`dir` mode skips `.assay/` and the ignored paths; `git` mode reads the whole history and
    only an explicit exclude applies (criterion 5), with no config at all when there is none."""
    if ctx.history and ctx.is_git:
        regexes = ctx.scope.skip_regexes(None, history=True)
    else:
        regexes = ctx.scope.skip_regexes(str(scan_root(ctx)))
    if not regexes and not ctx.harden_tool_config and not own_defaults(ctx):
        return []
    out = ["--config", str(scope_config(ctx, regexes))]
    if ctx.harden_tool_config:
        # a folder with no .gitleaksignore, and the inline `gitleaks:allow` comments off
        out += ["--gitleaks-ignore-path", str(empty_dir(ctx)), "--ignore-gitleaks-allow"]
    return out


def empty_dir(ctx: ToolContext) -> Path:
    """A folder with no `.gitleaksignore`, used as `-i` and as the process cwd."""
    empty = ctx.workdir / "gitleaks-no-ignore"
    empty.mkdir(exist_ok=True)
    return empty


def scan_root(ctx: ToolContext) -> Path:
    """Where `dir` mode reads. Gitleaks 8.30.1 reads `<source>/.gitleaksignore` whatever `-i` and
    the cwd are (measured with a fingerprint of the absolute path, which is what a finding of
    `dir` mode carries), so a hardened run scans the target through a symlink in the run's work
    dir: the file is still found there, but its fingerprints name a path the repository's author
    cannot know (the work dir is random). Trailing slash: `dir` does not descend a bare
    symlink. `git` mode takes `<target>/.git` instead (no worktree file there), and a `.git`
    file (a linked worktree) leaves the source as it was (`tool_files` says `active`)."""
    if not ctx.harden_tool_config:
        return ctx.target
    if ctx.history and ctx.is_git:
        git_dir = ctx.target / ".git"
        return git_dir if git_dir.is_dir() else ctx.target
    link = ctx.workdir / "gitleaks-src"
    if not link.is_symlink():
        link.symlink_to(ctx.target.resolve(), target_is_directory=True)
    return link


def source_arg(ctx: ToolContext) -> str:
    root = scan_root(ctx)
    hidden_link = ctx.harden_tool_config and root.is_symlink()
    return f"{root}/" if hidden_link else str(root)


def hardened_source(target: Path, is_git: bool, history: bool, harden: bool) -> bool:
    """True when the repository's `.gitleaksignore` cannot reach this run: in `dir` mode through
    the symlink of `scan_root`, in `git` mode because the history is read through the clean git
    directory of `assay.git_safety` (AD-273), which holds no worktree file."""
    return harden


def argv(ctx: ToolContext, report: str, source: Path | None = None) -> list[str]:
    """`source`: the clean git directory the history is read through (AD-273); None reads the
    target as it is (`dir` mode, and tests of the argv alone)."""
    mode = "git" if ctx.history and ctx.is_git else "dir"
    config = config_args(ctx)
    return [
        "gitleaks",
        mode,
        str(source) if source is not None and mode == "git" else source_arg(ctx),
        *config,
        "--no-banner",
        "--report-format",
        "json",
        "--report-path",
        report,
        "--exit-code",
        str(LEAKS_RC),
        *(["--log-opts=HEAD"] if mode == "git" and ctx.history_refs == "head" else []),
    ]


def run(ctx: ToolContext) -> ToolRun:
    result = ToolRun(NAME, ["secret"])
    if not ctx.history:
        result.notes.append("history: off (--no-history)")
    elif not ctx.is_git:
        refusal = history_refusal(ctx.target, ctx.runner)
        if refusal:
            return result.fail(f"gitleaks: {refusal}")
        result.notes.append("history: not a git repository")
    else:
        shallow_note, shallow = shallow_history(ctx, NAME) if ctx.is_git else (None, None)
        result.notes.append(shallow_note or history_note(ctx.history_refs))
        if shallow is not None:
            result.unfiltered.append(shallow)
    if NAME not in ctx.engine_version:  # one `version` per run, in this tool's own thread
        ctx.engine_version[NAME] = version_of(ctx.runner, ["gitleaks", "version"])
    note = default_allowlist_note(ctx)
    if note:
        result.notes.append(note)
    report = ctx.workdir / "gitleaks.json"
    cwd = empty_dir(ctx) if ctx.harden_tool_config else ctx.target
    config_found = config_findings(ctx.target, ctx.runner, NAME, ctx.redactor) if ctx.is_git else []
    result.unfiltered.extend(config_found)  # kept on a failed run with partial results too
    unreadable: str | None = None
    try:
        if ctx.history and ctx.is_git:
            # AD-273: `git log -p` runs a driver named by the repository's own config, so the
            # history is read through a clean git directory. The tool's own files only when the
            # run trusts them (they are data, not programs).
            files = () if ctx.harden_tool_config else (".gitleaks.toml", ".gitleaksignore")
            with clean_source(
                ctx.target, ctx.workdir, "gitleaks-git", ctx.runner, files, result.notes
            ) as src:
                out = ctx.runner(argv(ctx, str(report), src), cwd=cwd)
                if out.rc in (0, LEAKS_RC) and scanned_commits(out.stderr + out.stdout) == 0:
                    unreadable = commits_unreadable_or_present(src, ctx.history_refs, ctx.runner)
        else:
            out = ctx.runner(argv(ctx, str(report)), cwd=cwd)
    except GitDirError as exc:
        return result.fail(f"gitleaks cannot read the history safely: {exc}")
    except OSError as exc:  # cannot isolate the run from the repository's ignore file: fail loud
        return result.fail(f"gitleaks could not be isolated from the repository's files: {exc}")
    result.raw_err = out.stderr
    if unreadable:
        # a ref to a missing object or a corrupt object store makes `gitleaks git` scan 0 commits
        # and exit 0 with `[]` (measured, 8.30.1): a blank result, not a clean one
        return result.fail(
            f"gitleaks scanned 0 commits but the repository has history git cannot read "
            f"({unreadable}); the history was not scanned"
        )
    if out.rc not in (0, LEAKS_RC) or not report.exists():
        result.raw_out = out.stdout
        reason = failure_reason("gitleaks", out)
        if not report.exists():
            return result.fail(reason)
        partial = report.read_text(encoding="utf-8", errors="replace")
        report.unlink()
        try:  # AD-285: a report written before the failure
            kept = parse(partial, ctx, ctx.redactor, scan_root(ctx))
        except ValueError:
            return result.fail_partial(reason, [], unreadable=True)
        result.raw_out = partial
        return result.fail_partial(reason, kept)
    text = report.read_text(encoding="utf-8", errors="replace")
    report.unlink()
    try:
        result.findings = parse(text, ctx, ctx.redactor, scan_root(ctx))
    except ValueError as exc:
        return result.fail(f"gitleaks report unreadable: {exc}")
    result.raw_out = text
    result.version = version_of(ctx.runner, ["gitleaks", "version"])
    return result


ANSI = re.compile(r"\x1b\[[0-9;]*m")
SCANNED = re.compile(r"\b(\d+) commits scanned")


def scanned_commits(text: str) -> int | None:
    """The `N commits scanned.` line `gitleaks git` logs at info level (the default), or None."""
    match = SCANNED.search(ANSI.sub("", text or ""))
    return int(match.group(1)) if match else None


def load_leaks(text: str) -> list[dict]:
    try:
        leaks = json.loads(text or "[]")
    except json.JSONDecodeError as exc:
        raise ValueError(str(exc)) from exc
    if not isinstance(leaks, list):
        raise ValueError("not a JSON list")
    return leaks


def register_secrets(text: str, redactor: Redactor) -> int:
    """Register every `Secret` of a report for masking; returns how many leaks it held. Used by
    the hunt, which masks what the scan (and the agent) can reveal."""
    leaks = load_leaks(text)
    for leak in leaks:
        redactor.add(leak.get("Secret"))
    return len(leaks)


def parse(
    text: str, ctx: ToolContext, redactor: Redactor, root: Path | None = None
) -> list[Finding]:
    """One finding per leak. `Secret` and `Match` are only registered for masking."""
    leaks = load_leaks(text)
    history = ctx.history and ctx.is_git
    findings: list[Finding] = []
    for leak in leaks:
        redactor.add(leak.get("Secret"))
        path = relative(leak.get("File", ""), root or ctx.target)
        line = leak.get("StartLine")
        commit = (leak.get("Commit") or None) if history else None
        rule = leak.get("RuleID")
        facts = facts_of(leak.get("Secret"), leak.get("Entropy"))
        when = commit_epoch(leak.get("Date")) if commit else None
        if when is not None:
            facts["commit_time"] = when  # the order of commits, for history_repeat (AD-133)
        findings.append(
            Finding(
                id=finding_id("secret", [path, line, commit or "HEAD"]),
                kind="secret",
                severity=severity.secret(verified=False, real_format=is_real_key(facts, path)),
                state="needs_validation",
                title=f"Secret: {rule}",
                rule_id=rule,
                sources=[Source(NAME, rule)],
                location={"path": path, "line": line, "commit": commit},
                # S2: figures read from the value; the value itself goes no further
                noise_facts=facts or None,
            )
        )
    return findings
