"""S11: the GitHub Action definition, the integration guides and independence
(criteria 71-76). Pure file inspection: no network, no Docker."""

from __future__ import annotations

import ast
import re
import sys
import tomllib
from pathlib import Path

import pytest
import yaml

import assay

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs" / "integrations"


@pytest.fixture(scope="module")
def action() -> dict:
    return yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))


def _steps(action: dict) -> list[dict]:
    return action["runs"]["steps"]


def test_71_inputs_and_defaults(action):
    inputs = action["inputs"]
    assert set(inputs) == {
        "untrusted-repo-config",
        "trust-repo-tool-config",
        "trust-repo-recipe",  # dynamic-trust (AD-270)
        "upload-report",
        "report-name",
        "docker-socket",
        # ci-ready: the inputs most workflows need
        "dast",
        "new-only",
        "fail-on",
        "upload-sarif",
        "config",
        "tools",
        "baseline",
        "no-repo-scope",  # paths-exclude-trust S3 (door 4)
        "history-refs",  # trial-findings S3 (AD-217)
        "no-verification",  # trial-followups (AD-221)
        "trivy-offline",
        "comment-file",
        # pr-inline S3 (door 5)
        "comment-config",
        "comment-mode",
        "comment-inline",
        "comment-max-inline",
        "comment-min-severity",
        "diff-file",
        "review-file",
        # pr-checks S2 (door 3)
        "check-file",
        "rdjson-file",  # rdjson (AD-260)
        "check-name",
        "check-blocking",
        "check-min-severity",
        "check-max-annotations",
        "image",
    }
    assert inputs["fail-on"]["default"] == "high"
    assert str(inputs["upload-sarif"]["default"]) == "false"
    assert str(inputs["docker-socket"]["default"]) == "false"
    assert inputs["dast"]["default"] == "false"  # static unless the workflow asks
    assert inputs["new-only"]["default"] == "true"
    assert inputs["config"]["default"] == ""
    assert inputs["tools"]["default"] == ""
    assert inputs["image"]["default"] == f"ghcr.io/assay-sec/assay:{assay.__version__}"


def test_71_is_composite(action):
    assert action["runs"]["using"] == "composite"
    assert all("shell" in s for s in _steps(action) if "run" in s)


def test_72_docker_run_shape_and_outputs(action):
    scan = next(s for s in _steps(action) if s.get("id") == "scan")
    script = scan["run"]
    assert "docker " in script and "run --rm" in script
    assert '-v "$GITHUB_WORKSPACE:/src"' in script
    assert "-v /var/run/docker.sock:/var/run/docker.sock" in script
    assert 'if [ "$ASSAY_DOCKER_SOCKET" = "true" ]' in script
    assert "scan /src" in script
    assert "--out /src/findings.json" in script
    assert "--sarif /src/findings.sarif" in script
    assert {"findings", "sarif", "exit-code"} <= set(action["outputs"])
    assert "steps.scan.outputs.findings" in action["outputs"]["findings"]["value"]
    assert "steps.scan.outputs.sarif" in action["outputs"]["sarif"]["value"]


def test_72_exit_code_propagates_from_the_last_step(action):
    steps = _steps(action)
    last = steps[-1]
    assert "always()" in last["if"]
    assert last["env"]["ASSAY_EXIT_CODE"] == "${{ steps.scan.outputs.exit-code }}"
    assert last["run"].startswith("exit ")
    scan = next(s for s in steps if s.get("id") == "scan")
    assert 'echo "exit-code=$code"' in scan["run"]


def test_73_upload_runs_after_a_failing_scan(action):
    steps = _steps(action)
    upload = next(s for s in steps if str(s.get("uses", "")).startswith("github/codeql-action/"))
    assert re.fullmatch(r"github/codeql-action/upload-sarif@[0-9a-f]{40}", upload["uses"])
    assert "always()" in upload["if"]
    assert "inputs.upload-sarif == 'true'" in upload["if"]
    assert upload["with"]["sarif_file"] == "${{ steps.scan.outputs.sarif }}"
    # the scan step itself never fails the job before the upload, and the finish step is last
    scan_index = next(i for i, s in enumerate(steps) if s.get("id") == "scan")
    assert scan_index < steps.index(upload) < len(steps) - 1
    assert steps[scan_index]["run"].rstrip().endswith("exit 0")


RUNTIME_DEPENDENCIES = {"jsonschema", "pydantic", "pyyaml", "typer"}


def test_76_assay_imports_only_what_it_declares():
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    # an agent or an orchestrator integrates from outside: a new dependency is a decision
    assert {re.split(r"[^A-Za-z0-9-]", d)[0] for d in data["dependencies"]} == RUNTIME_DEPENDENCIES
    deps = [*data["dependencies"], *(d for e in data["optional-dependencies"].values() for d in e)]
    declared = {re.split(r"[^A-Za-z0-9-]", d)[0].replace("-", "_") for d in deps}
    # yaml is pyyaml; accesslib is the file that is copied beside the agent into the probe container
    allowed = {*sys.stdlib_module_names, *declared, "assay", "yaml", "accesslib"}
    offenders = []
    for path in (ROOT / "src" / "assay").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                names = [node.module]
            offenders += [f"{path}: {n}" for n in names if n.split(".")[0] not in allowed]
    assert offenders == []


PAGES = ["cli", "jenkins", "github-actions", "claude-code", "mcp-clients", "orchestrators"]


@pytest.mark.parametrize("page", PAGES)
def test_74_each_page_has_the_exit_code_table(page):
    text = (DOCS / f"{page}.md").read_text(encoding="utf-8")
    assert "## Exit codes" in text
    for code, meaning in (
        ("`0`", "passed"),
        ("`1`", "gate failed"),
        ("`2`", "usage or configuration"),
        ("`3`", "incomplete"),
    ):
        assert f"| {code} | {meaning}" in text


def test_74_pages_have_complete_commands():
    assert "claude mcp add" in (DOCS / "claude-code.md").read_text(encoding="utf-8")
    jenkins = (DOCS / "jenkins.md").read_text(encoding="utf-8")
    assert "docker run" in jenkins
    assert "recordIssues" in jenkins
    assert "sarif(" in jenkins
    assert "uses: assay-sec/assay" in (DOCS / "github-actions.md").read_text(encoding="utf-8")
    mcp = (DOCS / "mcp-clients.md").read_text(encoding="utf-8")
    assert '"mcpServers"' in mcp
    assert '"args": ["mcp"]' in mcp


def test_74_github_page_says_how_to_use_a_local_image():
    text = (DOCS / "github-actions.md").read_text(encoding="utf-8")
    assert "Using a locally built image" in text


def test_75_reference_page():
    text = (DOCS / "reference.md").read_text(encoding="utf-8")
    for needle in (
        "schema_version",
        "sha256(kind",
        "partialFingerprints",
        "security-severity",
        "scan_start",
        "scan_status",
        "findings_list",
        "finding_get",
        "coverage_get",
        "unknown_finding",
        "only added",
        "## Exit codes",
    ):
        assert needle in text
    assert (DOCS / "README.md").is_file()


def test_58_providers_page_names_the_four_drivers():
    page = DOCS / "providers.md"
    assert page.exists()
    text = page.read_text(encoding="utf-8")
    for driver in ("openai", "anthropic", "claude-code", "codex"):
        assert f"`{driver}`" in text
