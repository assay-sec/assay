"""`assay --version`: the version of assay and of each tool it can run."""

from __future__ import annotations

from assay.runner import Runner, run_binary
from assay.tools import nuclei
from assay.tools.base import version_of

VERSION_ARGV: dict[str, list[str]] = {
    "trivy": ["trivy", "--version"],
    "gitleaks": ["gitleaks", "version"],
    "trufflehog": ["trufflehog", "--version"],
    "semgrep": ["semgrep", "--version"],
    "opengrep": ["opengrep", "--version"],
    "codeql": ["codeql", "version", "--format=terse"],
    "zizmor": ["zizmor", "--version"],
    "checkov": ["checkov", "--version"],
    "kube-linter": ["kube-linter", "version"],
    "nuclei": ["nuclei", "-version"],
    "docker": ["docker", "--version"],
}


def tool_versions(runner: Runner = run_binary) -> dict[str, str | None]:
    parsers = {"nuclei": nuclei.parse_version}
    return {
        name: version_of(runner, argv, *([parsers[name]] if name in parsers else []))
        for name, argv in VERSION_ARGV.items()
    }


def container_tool_versions(
    runner: Runner = run_binary, sqlmap_version: str | None = None
) -> dict[str, str | None]:
    """The container tools present in the local daemon: one `docker image inspect` with a short
    timeout, no pull and no container. Instant when docker is missing."""
    from assay.container_tools import container_versions
    from assay.dynamic.docker import DockerOps

    return container_versions(DockerOps(runner), sqlmap_version)


def installed_sqlmap_version() -> str | None:
    """The manifest version of the sqlmap tree `assay install` put in place, else None."""
    from assay.installer import load_manifest
    from assay.tools.locate import ORIGIN_ASSAY, locate

    found = locate("sqlmap")
    if not found or found[1] != ORIGIN_ASSAY:
        return None
    return load_manifest().tools.get("sqlmap", {}).get("version")
