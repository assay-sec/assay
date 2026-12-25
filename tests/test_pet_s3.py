"""paths-exclude-trust S3 (criteria 21-25): --no-repo-scope, the action input, docs, decisions."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from assay.cli import app
from assay.config import ScanOptions
from assay.gate import Baseline
from assay.globalconfig import GlobalConfig
from tests.conftest import FakeRunner, run_cli
from tests.test_pet_s1 import make_repo
from tests.test_pet_s2 import base_doc
from tests.test_pf_s3 import ROOT, run_step
from tests.test_scope_s1 import fake_gitleaks

YAML = 'paths:\n  exclude: ["src/**"]\n'


def scan(tmp_path: Path, baseline: Baseline | None = None):
    repo = make_repo(tmp_path, paths_yaml=YAML)
    opts = ScanOptions(
        target=str(repo), tools=["gitleaks"], out=tmp_path / "f.json", history=False,
        baseline=baseline, no_repo_scope=True,
    )  # fmt: skip
    res = run_cli(opts, FakeRunner({"gitleaks": fake_gitleaks}), global_config=GlobalConfig())
    return json.loads((tmp_path / "f.json").read_text()), res


def test_no_repo_scope_scans_the_files_and_records_why(tmp_path: Path) -> None:
    doc, res = scan(tmp_path)
    paths = {f["location"]["path"].removeprefix("/") for f in doc["findings"]}
    assert "src/a0.py" in paths and doc["scope"]["exclude"] == []
    assert doc["scope"]["repo"]["ignored"] == [
        {"key": "exclude", "value": "src/**", "reason": "--no-repo-scope"}
    ]
    assert "paths.exclude src/** is ignored by --no-repo-scope" in res.out + res.err


def test_with_a_baseline_it_drops_even_what_the_base_had(tmp_path: Path) -> None:
    doc, _ = scan(tmp_path, Baseline("b", base_doc(exclude=["src/**"])))
    assert doc["scope"]["exclude"] == []
    assert doc["scope"]["repo"]["ignored"][0]["reason"] == "--no-repo-scope"


def test_the_flag_is_in_the_scan_help() -> None:
    assert "--no-repo-scope" in CliRunner().invoke(app, ["scan", "--help"]).output


def test_action_input_passes_the_flag(tmp_path: Path) -> None:
    proc, calls, _ = run_step(tmp_path, "scan", {"ASSAY_NO_REPO_SCOPE": "true"})
    assert proc.returncode == 0 and "--no-repo-scope" in calls[0]
    (tmp_path / "b").mkdir()
    proc, calls, _ = run_step(tmp_path / "b", "scan", {"ASSAY_NO_REPO_SCOPE": "false"})
    assert proc.returncode == 0 and "--no-repo-scope" not in calls[0]


@pytest.mark.parametrize("bad", ["yes", "TRUE", "1"])
def test_action_input_outside_the_list_exits_2_before_the_scan(tmp_path: Path, bad: str) -> None:
    proc, calls, out = run_step(tmp_path, "scan", {"ASSAY_NO_REPO_SCOPE": bad})
    assert proc.returncode == 2 and calls == [] and out == "exit-code=2\n"
    assert "no-repo-scope has an invalid value" in proc.stdout


def test_docs_state_the_rule() -> None:
    gha = (ROOT / "docs/integrations/github-actions.md").read_text(encoding="utf-8")
    started = (ROOT / "docs/getting-started.md").read_text(encoding="utf-8")
    cli = (ROOT / "docs/integrations/cli.md").read_text(encoding="utf-8")
    for text in (gha, started, cli):
        assert "no-repo-scope" in text
    assert "base run" in gha and "base-ref" in gha and "hide" in gha
    assert "scope.repo" in started


def test_state_records_ad_148_to_150() -> None:
    state = (ROOT / ".specs/STATE.md").read_text(encoding="utf-8")
    for n in (148, 149, 150):
        assert f"| AD-{n} |" in state
