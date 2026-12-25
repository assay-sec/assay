"""Checkov and kube-linter (S2, criteria 17, 19): the docs name both tools, the install command, the
coverage ledger line and what no engine covers."""

from __future__ import annotations

from pathlib import Path

import pytest

from assay.tools import iac_copy

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize(
    "path",
    ["README.md", "docs/getting-started.md", "docs/reference.md", "docs/integrations/cli.md"],
)
def test_docs_name_both_engines(path: str) -> None:
    text = (ROOT / path).read_text(encoding="utf-8").lower()
    assert "checkov" in text and "kube-linter" in text


def test_getting_started_has_the_install_command_and_the_honest_ledger() -> None:
    text = (ROOT / "docs/getting-started.md").read_text(encoding="utf-8")
    assert "assay install --tools checkov,kube-linter" in text
    assert "140 MB" in text and "--require-hashes" in text
    assert iac_copy.COVERAGE_LINE in text.replace("\n", " ").replace("  ", " ") or (
        "CI/CD not covered: Jenkins (Jenkinsfile), Tekton, Drone," in text
    )
    for gap in ("Jenkinsfile with `sh", "not flagged", "not read by any engine"):
        assert gap in text


def test_the_notice_names_both_licences() -> None:
    text = (ROOT / "docker/assay/NOTICE.md").read_text(encoding="utf-8")
    assert "Checkov (Apache-2.0) and kube-linter (Apache-2.0)" in text


def test_the_coverage_line_is_the_plans_literal() -> None:
    assert iac_copy.COVERAGE_LINE == (
        "CI/CD not covered: Jenkins (Jenkinsfile), Tekton, Drone, Buildkite, TeamCity; covered "
        "with few checks: GitLab CI, CircleCI, Bitbucket Pipelines, Azure Pipelines, Argo Workflows"
    )
