"""head-config-trust S3 (criteria 21-23): the action inputs, the docs, the decisions."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from assay.cli import app
from tests.test_pf_s3 import ROOT, run_step


def test_flags_are_in_the_scan_help() -> None:
    out = CliRunner().invoke(app, ["scan", "--help"]).output
    assert "--untrusted-repo-config" in out and "--trust-repo-tool-config" in out


@pytest.mark.parametrize(
    ("var", "flag"),
    [
        ("ASSAY_UNTRUSTED_REPO_CONFIG", "--untrusted-repo-config"),
        ("ASSAY_TRUST_REPO_TOOL_CONFIG", "--trust-repo-tool-config"),
    ],
)
def test_action_input_passes_the_flag(tmp_path: Path, var: str, flag: str) -> None:
    proc, calls, _ = run_step(tmp_path, "scan", {var: "true"})
    assert proc.returncode == 0 and flag in calls[0]
    (tmp_path / "b").mkdir()
    proc, calls, _ = run_step(tmp_path / "b", "scan", {var: "false"})
    assert proc.returncode == 0 and flag not in calls[0]


@pytest.mark.parametrize(
    ("env", "name"),
    [
        ({"ASSAY_UNTRUSTED_REPO_CONFIG": "yes"}, "untrusted-repo-config"),
        ({"ASSAY_TRUST_REPO_TOOL_CONFIG": "1"}, "trust-repo-tool-config"),
        (
            {"ASSAY_UNTRUSTED_REPO_CONFIG": "true", "ASSAY_TRUST_REPO_TOOL_CONFIG": "true"},
            "trust-repo-tool-config",
        ),
    ],
)
def test_action_bad_input_exits_2_before_the_scan(
    tmp_path: Path, env: dict[str, str], name: str
) -> None:
    proc, calls, out = run_step(tmp_path, "scan", env)
    assert proc.returncode == 2 and calls == [] and out == "exit-code=2\n"
    assert f"{name} has an invalid value" in proc.stdout


def test_docs_state_the_rule() -> None:
    gha = (ROOT / "docs/integrations/github-actions.md").read_text(encoding="utf-8")
    started = (ROOT / "docs/getting-started.md").read_text(encoding="utf-8")
    cli = (ROOT / "docs/integrations/cli.md").read_text(encoding="utf-8")
    for text in (gha, started, cli):
        assert "untrusted-repo-config" in text and "trust-repo-tool-config" in text
    for needle in (".semgrepignore", "trivy:ignore", "base run", "base-ref", "Config:"):
        assert needle in gha
    assert "Known gaps, not closed" not in gha
    assert "run.repo_config" in started


def test_state_records_ad_235_to_238() -> None:
    state = (ROOT / ".specs/STATE.md").read_text(encoding="utf-8")
    for n in (235, 236, 237, 238):
        assert f"| AD-{n} |" in state
