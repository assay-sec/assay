"""Checkov (Apache-2.0), opt-in: Terraform, CloudFormation, Kubernetes, Helm, Dockerfile and the
non-GitHub CI systems it knows (GitLab CI, CircleCI, Bitbucket Pipelines, Azure Pipelines, Argo
Workflows). It runs offline on a copy of the in-scope files (AD-299): no Prisma Cloud or Bridgecrew
call, no update check, no `secrets` or `sca_*` framework (Gitleaks, TruffleHog and the supply-chain
stage own those). It reads files; it never builds or runs them."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from assay import severity
from assay.model import Finding, Source, finding_id
from assay.scope import scoped_files
from assay.tools import iac_copy
from assay.tools.base import ToolContext, ToolRun, failure_reason, parse_version

NAME = "checkov"
KIND = "iac"
# the closed list (criterion 12): never `secrets`, `sca_package`, `sca_image` or `sast*`
FRAMEWORKS = (
    "kubernetes",
    "helm",
    "terraform",
    "cloudformation",
    "dockerfile",
    "gitlab_ci",
    "circleci_pipelines",
    "bitbucket_pipelines",
    "azure_pipelines",
    "argo_workflows",
)
# `checkov --help`: 0 no failed check, 1 failed checks, 2 crash (`--no-fail-on-crash`)
FINDING_RCS = (0, 1)
# No flag turns off the PyPI version check (`checkov.common.version_manager.check_for_update`, one
# GET with a 1 s timeout); the environment variable does. `BC_SKIP_MAPPING` skips the Prisma Cloud
# guidelines call. Fixed constants: nothing from the repository or the caller's environment.
OFFLINE_ENV = {"CKV_SKIP_PACKAGE_UPDATE_CHECK": "True", "BC_SKIP_MAPPING": "TRUE"}
NOT_INSTALLED = "checkov is not installed; run assay install --tools checkov"
UNPARSED_RULE = "checkov-unparsed-input"
UNPARSED_TITLE = "Checkov could not parse an input file; it was not checked"


def pinned_version() -> str | None:
    try:
        from assay.installer import load_manifest

        return str(load_manifest().tools[NAME]["version"])
    except (KeyError, OSError, ValueError):
        return None


def argv(names: bool = False) -> list[str]:
    """The closed argv (criterion 12), run with the copy as its working directory. `--skip-download`
    stops every Prisma Cloud download, `--skip-results-upload` any upload, `--quiet --compact` keep
    the JSON to failed checks without code blocks. `--quiet` also drops the `parsing_errors` file
    list, so a run that counted parse errors is repeated once with `names=True` (no `--quiet`) to
    learn which files they were."""
    flags = ["--compact"] if names else ["--quiet", "--compact"]
    return [
        NAME,
        "-d",
        ".",
        "--skip-download",
        "--skip-results-upload",
        "--framework",
        ",".join(FRAMEWORKS),
        "-o",
        "json",
        *flags,
    ]


def run(ctx: ToolContext) -> ToolRun:
    result = ToolRun(NAME, [KIND])
    probe = ctx.runner([NAME, "--version"], timeout=120)
    if probe.missing:
        return result.fail(NOT_INSTALLED)
    files = list(scoped_files(ctx.target, ctx.scope))
    if not iac_copy.candidates(NAME, ctx.target, files):
        return result.skip(iac_copy.SKIP_REASON)
    installed = parse_version(probe.stdout + "\n" + probe.stderr) if probe.rc == 0 else None
    pinned = pinned_version()
    pin_note = (
        None
        if installed is not None and installed == pinned
        else f"version {installed or 'unknown'} is not the pinned {pinned or 'unknown'}"
    )
    sanitize = ctx.harden_tool_config
    copy = iac_copy.build(NAME, ctx.target, files, ctx.workdir / "checkov-copy", sanitize=sanitize)
    result.notes.append("offline: no Prisma Cloud call, no update check (--skip-download)")
    result.notes += iac_copy.config_notes(NAME, copy, sanitize, pin_note)
    env = run_env(ctx)
    out = ctx.runner(argv(), cwd=copy.root, extra_env=env)
    result.raw_out, result.raw_err = out.stdout, out.stderr
    if out.missing:
        return result.fail(NOT_INSTALLED)
    result.version = installed
    try:
        found, seen, errors = parse(out.stdout)
    except ValueError as exc:
        if out.rc not in FINDING_RCS:
            return result.fail(failure_reason(NAME, out))
        return result.fail(f"checkov output unreadable: {exc}")
    if errors:
        paths = unparsed_paths(ctx, copy.root, env)
        found += unparsed_findings(errors, paths)
        named_list = ", ".join(paths[:5]) + (
            f" and {len(paths) - 5} more" if len(paths) > 5 else ""
        )
        result.notes.append(
            f"coverage gap: Checkov could not parse {errors} input file(s)"
            + (f" ({named_list})" if paths else " (it names none)")
            + "; they were not checked"
        )
        if len(paths) > iac_copy.MAX_FINDINGS:
            result.notes.append(
                f"coverage gap: {len(paths) - iac_copy.MAX_FINDINGS} more unparsed file(s) "
                f"(findings capped at {iac_copy.MAX_FINDINGS})"
            )
    gaps, gap_notes = iac_copy.gap_findings(NAME, copy)
    found += gaps
    result.notes += gap_notes
    result.notes.append(coverage_note(seen))
    hygiene = sum(
        1 for f in found if severity.checkov_is_hygiene(f.rule_id) and f.severity == "low"
    )
    if hygiene:
        result.notes.append(
            f"{hygiene} finding(s) rated low as hygiene (probes, limits, image pinning, RDS "
            "availability); all stay visible"
        )
    result.notes.append(iac_copy.COVERAGE_LINE)
    if out.rc not in FINDING_RCS:
        return result.fail_partial(failure_reason(NAME, out), found)
    result.findings = found
    return result


def coverage_note(seen: dict[str, dict[str, Any]]) -> str:
    """The frameworks Checkov returned a block for, with their passed and failed counts, and the
    ones of the closed list it returned nothing for (no such files, or none it recognised)."""
    if not seen:
        return "frameworks scanned: none (Checkov returned no result block)"
    scanned = ", ".join(
        f"{name} ({int(s.get('passed') or 0)} passed, {int(s.get('failed') or 0)} failed)"
        for name, s in sorted(seen.items())
    )
    silent = [f for f in FRAMEWORKS if f not in seen]
    return f"frameworks scanned: {scanned}; no result for: {', '.join(silent) or 'none'}"


def run_env(ctx: ToolContext) -> dict[str, str]:
    """The only variables passed to Checkov beyond PATH (AGENTS.md, AD-299): the two offline
    constants and `HOME`, an empty folder under the work folder. Checkov reads `~/.checkov.yaml`
    and `~/.checkov.yml` from HOME, and a user's global config must not change results; a
    repository cannot set it, so this is about reproducibility, not trust. Nothing else, and
    nothing from the repository."""
    home = ctx.workdir / "checkov-home"
    home.mkdir(exist_ok=True)
    return {**OFFLINE_ENV, "HOME": str(home)}


def unparsed_paths(ctx: ToolContext, root: Path, env: dict[str, str]) -> list[str]:
    """The files Checkov could not parse, named by a second run without `--quiet` (empty when it
    names none or the second run fails: the caller then reports the count)."""
    again = ctx.runner(argv(names=True), cwd=root, extra_env=env)
    try:
        return parse_error_paths(again.stdout, root)
    except ValueError:
        return []


def parse_error_paths(text: str, root: Path | None = None) -> list[str]:
    """The `results.parsing_errors` file list of `checkov -o json` (pure), relative to `root`."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(str(exc)) from exc
    paths: list[str] = []
    for block in _blocks(data):
        listed = (block.get("results") or {}).get("parsing_errors") or []
        for raw in listed if isinstance(listed, list) else []:
            path = str(raw)
            if root is not None:
                try:
                    path = Path(path).relative_to(root).as_posix()
                except ValueError:
                    path = path.lstrip("/")
            if path not in paths:
                paths.append(path)
    return sorted(paths)


def unparsed_finding(count: int, path: str = ".") -> Finding:
    """A gap, so not known safe. The id carries the path, so a second broken file is a new finding
    and never the one a baseline already knows (a head must not hide a finding behind it). Without
    a name (`path` is `.`) the id also carries the count."""
    key: list[Any] = [NAME, UNPARSED_RULE, path] + ([count] if path == "." else [])
    what = "an input file" if path != "." else f"{count} input file(s) (Checkov names none)"
    return Finding(
        id=finding_id(KIND, key),
        kind=KIND,
        severity="medium",
        state="needs_validation",
        title=UNPARSED_TITLE,
        rule_id=UNPARSED_RULE,
        sources=[Source(NAME, UNPARSED_RULE)],
        location={"path": path, "line": None},
        evidence=f"checkov: could not parse {what}"[:300],
    )


def unparsed_findings(errors: int, paths: list[str]) -> list[Finding]:
    """One finding per named file (at most `iac_copy.MAX_FINDINGS`), and one for the files
    Checkov counted but did not name (all of them when it named none)."""
    found = [unparsed_finding(1, p) for p in paths[: iac_copy.MAX_FINDINGS]]
    rest = errors - len(paths)
    if rest > 0 or not paths:
        found.append(unparsed_finding(max(rest, errors if not paths else 0)))
    return found


def _blocks(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return [b for b in data if isinstance(b, dict)]
    if isinstance(data, dict):
        return [data]
    raise ValueError("not a JSON object or list")


def parse(text: str) -> tuple[list[Finding], dict[str, dict[str, Any]], int]:
    """`(findings, frameworks seen, parse-error count)` from `checkov -o json`. One finding per
    failed check (pure). The JSON is one object for a single framework, a list for several, and a
    bare summary object when nothing was checked."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(str(exc)) from exc
    findings: list[Finding] = []
    seen: dict[str, dict[str, Any]] = {}
    errors = 0
    for block in _blocks(data):
        summary = block.get("summary") if isinstance(block.get("summary"), dict) else block
        errors += int(summary.get("parsing_errors") or 0)
        framework = block.get("check_type")
        if not framework:
            continue
        seen[str(framework)] = summary
        for item in (block.get("results") or {}).get("failed_checks") or []:
            findings.append(_finding(str(framework), item))
    return findings, seen, errors


def _finding(framework: str, item: dict[str, Any]) -> Finding:
    rule = str(item.get("check_id") or "")
    path = str(item.get("file_path") or "").lstrip("/")
    span = item.get("file_line_range") or []
    line = span[0] if span and isinstance(span[0], int) and span[0] > 0 else None
    resource = str(item.get("resource") or "")
    title = str(item.get("check_name") or rule or "Checkov check").strip()
    where = f"{path}:{line}" if line else path
    return Finding(
        id=finding_id(KIND, [NAME, rule, path, line]),
        kind=KIND,
        severity=severity.checkov(rule, item.get("severity")),
        state="needs_validation",
        title=title[:200],
        rule_id=rule,
        sources=[Source(NAME, rule)],
        location={"path": path, "line": line},
        evidence=f"{framework}: {rule} on {resource} ({where})"[:300],
    )
