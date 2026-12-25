"""trial-followups: the Action input no-verification and the MCP option history_refs."""

from __future__ import annotations

from pathlib import Path

import pytest

from assay.config import UsageError
from assay.mcp_server import build_options
from tests.test_pf_s3 import ROOT, run_step


def test_action_input_passes_no_verification(tmp_path: Path) -> None:
    proc, calls, _ = run_step(tmp_path, "scan", {"ASSAY_NO_VERIFICATION": "true"})
    assert proc.returncode == 0 and "--no-verification" in calls[0]
    for value in ("false", ""):
        sub = tmp_path / f"v{value or 'empty'}"
        sub.mkdir()
        proc, calls, _ = run_step(sub, "scan", {"ASSAY_NO_VERIFICATION": value})
        assert proc.returncode == 0 and "--no-verification" not in calls[0]


@pytest.mark.parametrize("bad", ["yes", "TRUE", "1"])
def test_action_no_verification_outside_the_list_exits_2_before_the_scan(
    tmp_path: Path, bad: str
) -> None:
    proc, calls, out = run_step(tmp_path, "scan", {"ASSAY_NO_VERIFICATION": bad})
    assert proc.returncode == 2 and calls == [] and out == "exit-code=2\n"
    assert "no-verification has an invalid value" in proc.stdout


def test_action_default_keeps_verification_on() -> None:
    text = (ROOT / "action.yml").read_text(encoding="utf-8")
    assert "Empty or false keeps verification on" in text
    docs = (ROOT / "docs/integrations/github-actions.md").read_text(encoding="utf-8")
    assert "`no-verification`" in docs and "untrusted pull requests" in docs


def test_mcp_history_refs_defaults_to_all_and_accepts_head(tmp_path: Path) -> None:
    opts, _ = build_options(str(tmp_path), None, None)
    assert opts.history_refs == "all"
    opts, _ = build_options(str(tmp_path), None, {"history_refs": "head"})
    assert opts.history_refs == "head"


def test_mcp_history_refs_is_validated(tmp_path: Path) -> None:
    with pytest.raises(UsageError, match="must be all or head"):
        build_options(str(tmp_path), None, {"history_refs": "x"})
    with pytest.raises(UsageError, match="drop --no-history"):
        build_options(str(tmp_path), None, {"history_refs": "head", "no_history": True})


def test_the_action_passes_trivy_offline_only_when_true(tmp_path: Path) -> None:
    for index, value in enumerate(("true", "false", "", "yes")):
        sub = tmp_path / str(index)
        sub.mkdir()
        proc, calls, _ = run_step(sub, "scan", {"ASSAY_TRIVY_OFFLINE": value})
        if value == "yes":
            assert proc.returncode == 2 and not calls
            assert "trivy-offline has an invalid value" in proc.stdout
        else:
            assert proc.returncode == 0
            assert ("--trivy-offline" in calls[0]) is (value == "true")
