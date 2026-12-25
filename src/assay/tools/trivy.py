"""Trivy on the checkout: vulnerable dependencies (sca) and insecure configuration (iac)."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

from assay import severity
from assay.model import Finding, Source, finding_id
from assay.scope import Scope
from assay.tools.base import ToolContext, ToolRun, failure_reason, version_of

NAME = "trivy"
ASSAY_DIR = ".assay"


OFFLINE_NOTE = "offline: Trivy issues no API requests to identify dependencies (--offline-scan)"
RATE_LIMIT_HINT = (
    "Maven Central answered 429 (rate limit); rerun later or with --trivy-offline "
    "(trivy-offline: true in the GitHub Action): Trivy then issues no API requests to "
    "identify dependencies"
)


def fs_argv(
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
        "vuln,misconfig",
        "--format",
        "json",
        "--skip-dirs",
        ASSAY_DIR,  # AD-081: the run folders are results, not source
        *skips,  # the scope: git-ignored paths and explicit excludes
        *(["--ignorefile", neutral[0], "--config", neutral[1]] if neutral else []),
        "--skip-version-check",
        *(["--offline-scan"] if offline else []),
        "--quiet",
        "--exit-code",
        "0",
        target,
    ]


# folders of downloaded packages Trivy reads under HOME; none of them holds a credential
PACKAGE_CACHES = (".m2/repository", ".gradle/caches", ".nuget/packages", "go/pkg/mod")


def private_env(workdir: Path, name: str = NAME) -> dict[str, str]:
    """The environment for Trivy on a repository's files. A `pom.xml` names the servers Trivy asks,
    and Trivy sends them the password `~/.m2/settings.xml` holds for that server id; a Terraform
    module source makes it run `git fetch`. So HOME is an empty folder with links to the package
    caches, the vulnerability database stays where it is, and git may use no protocol."""
    home = workdir / f"{name}-home"
    home.mkdir(exist_ok=True)
    env = {"HOME": str(home), "GIT_ALLOW_PROTOCOL": "none", "GIT_TERMINAL_PROMPT": "0"}
    if not os.environ.get("HOME"):
        return env
    real = Path(os.environ["HOME"])
    caches = "Library/Caches" if sys.platform == "darwin" else ".cache"
    env["TRIVY_CACHE_DIR"] = str(real / caches / "trivy")
    for name in PACKAGE_CACHES:
        link = home / name
        if (real / name).is_dir() and not link.is_symlink():
            link.parent.mkdir(parents=True, exist_ok=True)
            link.symlink_to(real / name)
    return env


def rate_limited(stderr: str) -> bool:
    """Pure: did Trivy fail on a Maven Central 429 (a pom lookup that was refused)?"""
    low = (stderr or "").lower()
    return "429" in low and ("maven" in low or "too many requests" in low)


def run(ctx: ToolContext) -> ToolRun:
    result = ToolRun(NAME, ["sca", "iac"])
    neutral = None
    if ctx.harden_tool_config:
        # AD-236: an empty .trivyignore and an empty trivy.yaml replace the repository's own
        ignore, config = ctx.workdir / "trivy-empty.ignore", ctx.workdir / "trivy-empty.yaml"
        ignore.write_text("", encoding="utf-8")
        config.write_text("{}\n", encoding="utf-8")
        neutral = (str(ignore), str(config))
    out = ctx.runner(
        fs_argv(str(ctx.target), ctx.scope, neutral, ctx.trivy_offline),
        cwd=ctx.target,
        extra_env=private_env(ctx.workdir),
    )
    if ctx.trivy_offline:
        result.notes.append(OFFLINE_NOTE)
    result.raw_out, result.raw_err = out.stdout, out.stderr
    if out.rc != 0:
        # a database that could not be updated makes trivy exit non-zero: never "ran" with 0
        reason = failure_reason("trivy", out)
        if rate_limited(out.stderr):
            reason = f"{reason} ({RATE_LIMIT_HINT})"
        if not out.stdout.strip():
            return result.fail(reason)
        try:
            return result.fail_partial(reason, parse_fs(out.stdout))  # AD-285
        except ValueError:
            result.raw_out = ""  # a cut JSON document may hold a raw value
            return result.fail_partial(reason, [], unreadable=True)
    try:
        result.findings = parse_fs(out.stdout)
    except ValueError as exc:
        result.raw_out = ""
        return result.fail(f"trivy output unreadable: {exc}")
    result.version = version_of(ctx.runner, ["trivy", "--version"])
    return result


def _load(text: str) -> dict[str, Any]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(str(exc)) from exc
    if not isinstance(data, dict):
        raise ValueError("not a JSON object")
    return data


def parse_fs(text: str) -> list[Finding]:
    data = _load(text)
    findings: list[Finding] = []
    for result in data.get("Results") or []:
        target = result.get("Target", "")
        for vuln in result.get("Vulnerabilities") or []:
            findings.append(_vulnerability("sca", target, vuln, {"path": target}))
        for misconf in result.get("Misconfigurations") or []:
            if misconf.get("Status", "FAIL") != "FAIL":
                continue
            line = (misconf.get("CauseMetadata") or {}).get("StartLine") or None
            rule = misconf.get("ID") or misconf.get("AVDID")
            resolution = misconf.get("Resolution")
            message = misconf.get("Message")
            refs: dict[str, Any] = {}
            if isinstance(resolution, str) and resolution.strip():
                refs["resolution"] = resolution.strip()[:500]
            evidence = (
                message.strip()[:500] if isinstance(message, str) and message.strip() else None
            )
            findings.append(
                Finding(
                    id=finding_id("iac", [target, rule, line or ""]),
                    kind="iac",
                    severity=severity.trivy(misconf.get("Severity")),
                    state="needs_validation",
                    title=misconf.get("Title") or rule or "misconfiguration",
                    rule_id=rule,
                    sources=[Source(NAME, rule)],
                    location={"path": target, "line": line},
                    evidence=evidence,
                    references=refs,
                )
            )
    return findings


def parse_image(text: str, image: str, tag: str | None = None) -> list[Finding]:
    """`trivy image` output: one `image` finding per vulnerable package (criterion 39). `tag` is
    what this run calls `image`; it changes every run, so findings do not carry it."""
    data = _load(text)
    findings: list[Finding] = []
    for result in data.get("Results") or []:
        where = result.get("Target")
        if tag and isinstance(where, str) and where.startswith(tag):
            where = image + where[len(tag) :]
        for vuln in result.get("Vulnerabilities") or []:
            findings.append(
                _vulnerability(
                    "image",
                    image,
                    vuln,
                    {"image": image, "target": where, "class": result.get("Class")},
                )
            )
    return findings


def _vulnerability(kind: str, where: str, vuln: dict[str, Any], loc: dict[str, Any]) -> Finding:
    advisory = vuln.get("VulnerabilityID")
    package = vuln.get("PkgName")
    location = {
        **loc,
        "package": package,
        "installed_version": vuln.get("InstalledVersion"),
        "fixed_version": vuln.get("FixedVersion") or None,
    }
    title = vuln.get("Title") or f"{package} {vuln.get('InstalledVersion')}: {advisory}"
    return Finding(
        id=finding_id(kind, [where, package, advisory]),
        kind=kind,
        severity=severity.trivy(vuln.get("Severity")),
        state="confirmed",
        title=title,
        rule_id=advisory,
        sources=[Source(NAME, advisory)],
        location=location,
        cve=advisory,
        cwe=list(vuln.get("CweIDs") or []),
    )
