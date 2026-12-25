"""finding-evidence fix pass: no `exit None`, one gap table for every surface."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from assay.cli import app
from assay.grounding.applies import applicable
from assay.insight import evidence_rules as rules
from tests.evidence_support import SQLI, make_hunt_repo


def test_control_and_twin_without_an_exit_code_say_so() -> None:
    control = {"run": True, "exit": None, "timed_out": False}
    assert rules.control_summary(control) == "target stopped: no exit code recorded"
    assert rules.control_summary({**control, "timed_out": True}) == "target stopped: PoC timed out"
    assert rules.control_summary({**control, "exit": 0}) == "target stopped: PoC passed, exit 0"
    twin = {"benign_value": "b17d", "exit": None}
    assert rules.twin_summary(twin) == "benign value b17d, no exit code recorded"
    assert rules.twin_summary({**twin, "exit": 1}) == "benign value b17d, exit 1"


def test_one_gap_table_for_every_surface() -> None:  # door 3
    gaps = ["no_source", "no_poc_replay", "single_tool"]
    assert applicable(gaps, "dast") == ["no_poc_replay", "single_tool"]
    assert applicable(gaps, "sast") == ["no_source", "single_tool"]
    assert applicable(gaps, "image") == ["single_tool"]


def test_cli_lists_only_the_gaps_that_apply(tmp_path: Path) -> None:  # door 3
    repo = make_hunt_repo(tmp_path)  # a dast finding stored with no_source and single_tool
    out = CliRunner().invoke(app, ["finding", SQLI, "--repo", str(repo)]).output
    assert "gaps: single_tool" in out and "no_source" not in out
    assert "exit None" not in out
