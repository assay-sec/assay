"""The `licenses` stage (sbom-licences S2, AD-312, AD-313): Trivy's licence classifier on the
checkout, mapped to findings under a policy the user owns.

It runs `trivy fs --scanners license` (offline, the same hardening as `tools/trivy.py`) and a pure
parser maps each `Licenses` entry of the report to one `supply-chain` finding whose rule is
`license-<category>`. The policy (`licenses.allow` / `licenses.deny`) is trusted only from the
user's own config: a repository's `deny` is added (it can only tighten), its `allow` is ignored."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from assay import severity
from assay.model import Finding, Source, finding_id
from assay.scope import Scope
from assay.tools.base import ToolContext, ToolRun, failure_reason, version_of
from assay.tools.trivy import private_env

NAME = "licenses"
KINDS = ["license"]
KIND = "license"
ASSAY_DIR = ".assay"
SPDX_ID = re.compile(r"^[A-Za-z0-9.+-]{1,64}$")
MAX_ENTRIES = 200
DENIED_RULE = "license-denied"
CONFIRMED = frozenset({"forbidden", "restricted"})
KNOWN_CATEGORIES = frozenset(
    {"forbidden", "restricted", "reciprocal", "notice", "permissive", "unencumbered", "unknown"}
)
REPO_ALLOW = "a repository cannot allow its own licences (the user's config only)"
REPO_DENY_OFF = "--untrusted-repo-config: the repository's deny list is dropped"
REPO_ALLOW_OFF = "--untrusted-repo-config: the repository's allow list is dropped"
REPO_ALLOW_WHY = f"{REPO_ALLOW}; the repository may only tighten"


@dataclass(frozen=True)
class Policy:
    allow: frozenset[str] = frozenset()
    deny: frozenset[str] = frozenset()


@dataclass(frozen=True)
class Layer:
    """One source of `licenses` settings (None: not set)."""

    allow: tuple[str, ...] | None = None
    deny: tuple[str, ...] | None = None


def check_ids(values: list[str] | None) -> list[str] | None:
    """Config validation: at most 200 SPDX-shaped ids (ValueError names the problem)."""
    if values is None:
        return None
    if len(values) > MAX_ENTRIES:
        raise ValueError(f"at most {MAX_ENTRIES} entries")
    for v in values:
        if not isinstance(v, str) or not SPDX_ID.fullmatch(v):
            raise ValueError(f"{v!r} is not an SPDX licence id (letters, digits, . + -; max 64)")
    return values


def resolve(
    trusted: Layer | None, repo: Layer | None, *, untrusted: bool = False
) -> tuple[Policy, list[dict[str, str]]]:
    """`(policy, ignored)`: the trusted layer plus the repository's `deny` entries; the
    repository's `allow` is always ignored, and under `untrusted` so is its `deny`."""
    trusted, repo = trusted or Layer(), repo or Layer()
    allow, deny = set(trusted.allow or ()), set(trusted.deny or ())
    ignored: list[dict[str, str]] = []
    if repo.allow:
        reason = REPO_ALLOW_OFF if untrusted else REPO_ALLOW_WHY
        ignored.append(_row("licenses.allow", repo.allow, reason))
    if repo.deny:
        if untrusted:
            ignored.append(_row("licenses.deny", repo.deny, REPO_DENY_OFF))
        else:
            deny |= set(repo.deny)
    return Policy(frozenset(allow), frozenset(deny)), ignored


def _row(key: str, values: tuple[str, ...], reason: str) -> dict[str, str]:
    return {"key": key, "value": ",".join(values), "effective": "not applied", "reason": reason}


def argv(
    target: str,
    scope: Scope | None = None,
    neutral: tuple[str, str] | None = None,
    offline: bool = False,
) -> list[str]:
    dirs, files = (scope or Scope()).trivy_dirs_and_files()
    skips: list[str] = []
    for d in dirs:
        skips += ["--skip-dirs", d]
    for f in files:
        skips += ["--skip-files", f]
    return [
        "trivy",
        "fs",
        "--scanners",
        "license",
        "--format",
        "json",
        "--skip-dirs",
        ASSAY_DIR,
        *skips,
        *(["--ignorefile", neutral[0], "--config", neutral[1]] if neutral else []),
        "--skip-version-check",
        *(["--offline-scan"] if offline else []),
        "--quiet",
        "--exit-code",
        "0",
        target,
    ]


def parse(text: str, policy: Policy) -> tuple[list[Finding], int]:
    """`(findings, number allowed by policy)`. Raises ValueError on a document that is not a
    JSON object."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(str(exc)) from exc
    if not isinstance(data, dict):
        raise ValueError("not a JSON object")
    findings: list[Finding] = []
    allowed = 0
    for result in data.get("Results") or []:
        for entry in result.get("Licenses") or []:
            name = str(entry.get("Name") or "")
            if not name:
                continue
            if name in policy.allow and name not in policy.deny:
                allowed += 1
                continue
            findings.append(_finding(result, entry, name, policy))
    return findings, allowed


def _finding(result: Mapping[str, Any], entry: Mapping[str, Any], name: str, p: Policy) -> Finding:
    path = str(entry.get("FilePath") or result.get("Target") or "")
    package = str(entry.get("PkgName") or "")
    category = str(entry.get("Category") or "unknown").lower()
    if category not in KNOWN_CATEGORIES:
        category = "unknown"
    if name in p.deny:
        rule, sev, confirmed = DENIED_RULE, "high", True
    else:
        rule, sev = f"license-{category}", severity.license_category(category)
        confirmed = category in CONFIRMED
    label = "denied by policy" if rule == DENIED_RULE else category
    return Finding(
        id=finding_id(KIND, [path, package, name]),
        kind=KIND,
        severity=sev,
        state="confirmed" if confirmed else "needs_validation",
        title=f"{package} is licensed {name} ({label})",
        rule_id=rule,
        sources=[Source(NAME, rule)],
        location={"path": path, "package": package, "license": name},
    )


# Trivy's `Target` for licences found in installed packages, and the ecosystem each one speaks for
_INSTALLED_TARGETS = {
    "Node.js": "npm",
    "Python": "PyPI",
    "Java": "Maven",
    "Ruby": "RubyGems",
    "Rust": "crates.io",
    "PHP": "Packagist",
    ".NET": "NuGet",
}
_NO_LICENCE_ECOSYSTEMS = frozenset({"GitHub Actions", "Docker"})  # not packages with licences
READS = (
    "Trivy reads licences only from lockfiles that carry them (npm package-lock.json) and from "
    "installed packages (node_modules, site-packages, OS packages)"
)


def coverage_note(by_ecosystem: Mapping[str, set[str]], targets: set[str]) -> str | None:
    """The note for a licence stage that read no licence data. `by_ecosystem` maps each ecosystem
    of the repository's lockfiles to their paths; `targets` are the Targets of Trivy's licence
    results. Pure. None when every ecosystem got data."""
    installed = {_INSTALLED_TARGETS[t] for t in targets if t in _INSTALLED_TARGETS}
    missing = sorted(
        eco
        for eco, paths in by_ecosystem.items()
        if eco not in _NO_LICENCE_ECOSYSTEMS and eco not in installed and not paths & targets
    )
    if missing:
        return f"licenses: no licence data in {', '.join(missing)}; {READS}"
    if not any(e not in _NO_LICENCE_ECOSYSTEMS for e in by_ecosystem) and not targets:
        return f"licenses: no lockfile or installed packages found; {READS}"
    return None


def _license_targets(text: str) -> set[str]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return set()
    results = data.get("Results") if isinstance(data, dict) else None
    return {
        str(r.get("Target"))
        for r in results or []
        if isinstance(r, dict) and r.get("Class") == "license"
    }


def _ecosystem_paths(ctx: ToolContext) -> dict[str, set[str]]:
    from assay.supply_chain import inventory

    try:
        deps = inventory.build(ctx.target, ctx.scope).dependencies
    except Exception:  # a coverage note must never fail the stage
        return {}
    out: dict[str, set[str]] = {}
    for dep in deps:
        out.setdefault(dep.ecosystem, set()).add(dep.path)
    return out


def run(ctx: ToolContext) -> ToolRun:
    result = ToolRun(NAME, list(KINDS))
    neutral = None
    if ctx.harden_tool_config:
        ignore, config = ctx.workdir / "trivy-empty.ignore", ctx.workdir / "trivy-empty.yaml"
        ignore.write_text("", encoding="utf-8")
        config.write_text("{}\n", encoding="utf-8")
        neutral = (str(ignore), str(config))
    out = ctx.runner(
        argv(str(ctx.target), ctx.scope, neutral, ctx.trivy_offline),
        cwd=ctx.target,
        extra_env=private_env(ctx.workdir, NAME),
    )
    result.raw_out, result.raw_err = out.stdout, out.stderr
    if out.rc != 0 or out.missing:
        result.raw_out = ""
        return result.fail(failure_reason("trivy", out))
    policy = ctx.licenses if isinstance(ctx.licenses, Policy) else Policy()
    try:
        result.findings, allowed = parse(out.stdout, policy)
    except ValueError as exc:
        result.raw_out = ""
        return result.fail(f"trivy licence output unreadable: {exc}")
    if allowed:
        result.notes.append(f"licenses allowed by policy: {allowed}")
    note = coverage_note(_ecosystem_paths(ctx), _license_targets(out.stdout))
    if note:
        result.notes.append(note)
    result.version = version_of(ctx.runner, ["trivy", "--version"])
    return result
