"""pr-checks S2 (criteria 17-19): the check inputs of the main action. The step's bash runs
against a fake `docker`; nothing here touches Docker, the network or GitHub."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from tests.test_pf_s3 import ACTION, ROOT, run_step

INPUTS = ("check-file", "check-name", "check-blocking", "check-min-severity",
          "check-max-annotations")  # fmt: skip


# criterion 17
def test_check_inputs_add_their_flags_and_empty_ones_change_nothing(tmp_path: Path) -> None:
    for name in INPUTS:
        assert ACTION["inputs"][name]["default"] == ""
    proc, plain, out = run_step(tmp_path, "check", {"ASSAY_CHECK_FILE": "out/check.json"})
    assert proc.returncode == 0
    assert plain[0].split("pr-check ")[1] == "/src/findings.json --out /src/out/check.json"
    assert "check=" not in out  # the fake docker wrote nothing
    (tmp_path / "docker.log").unlink()
    env = {
        "ASSAY_CHECK_FILE": "check.json",
        "ASSAY_BASELINE": "base/findings.json",
        "ASSAY_CHECK_NAME": "Assay (api)",
        "ASSAY_CHECK_BLOCKING": "true",
        "ASSAY_CHECK_MIN_SEVERITY": "low",
        "ASSAY_CHECK_MAX_ANNOTATIONS": "1000",
    }
    proc, full, _ = run_step(tmp_path, "check", env)
    assert proc.returncode == 0
    assert full[0].split("pr-check ")[1] == (
        "/src/findings.json --out /src/check.json --baseline /src/base/findings.json "
        "--name Assay (api) --blocking --min-severity low --max-annotations 1000"
    )
    (tmp_path / "docker.log").unlink()
    _, off, _ = run_step(tmp_path, "check", {**env, "ASSAY_CHECK_BLOCKING": "false"})
    assert "--blocking" not in off[0]


def test_the_scan_and_comment_arguments_do_not_change(tmp_path: Path) -> None:
    proc, calls, _ = run_step(tmp_path, "scan", {"ASSAY_CHECK_FILE": "check.json"})
    assert proc.returncode == 0 and "check" not in calls[0]
    proc, calls, _ = run_step(tmp_path, "comment", {"ASSAY_COMMENT_FILE": "c.md"})
    assert calls[-1].endswith("pr-comment /src/findings.json --out /src/c.md")


def test_the_check_step_runs_for_a_check_file_and_exposes_its_output(tmp_path: Path) -> None:
    (tmp_path / "ws").mkdir()
    (tmp_path / "ws" / "check.json").write_text("{}")
    _, _, out = run_step(tmp_path, "check", {"ASSAY_CHECK_FILE": "check.json"})
    assert f"check={tmp_path}/ws/check.json\n" in out
    step = next(s for s in ACTION["runs"]["steps"] if s.get("id") == "check")
    assert "inputs.check-file != ''" in step["if"] and "always()" in step["if"]
    assert "steps.check.outputs.check" in ACTION["outputs"]["check"]["value"]
    assert "steps.check.outputs.check-exit-code" in ACTION["outputs"]["check-exit-code"]["value"]


# criterion 18
@pytest.mark.parametrize(
    "bad", ["/etc/passwd", "../x", "a/../../x", "a/..", "..", "./../x", "a\nb=c", "x\ry", "a\x07"]
)
def test_check_file_must_stay_in_the_workspace_exit_2_before_the_scan(
    tmp_path: Path, bad: str
) -> None:
    proc, calls, out = run_step(tmp_path, "scan", {"ASSAY_CHECK_FILE": bad})
    assert proc.returncode == 2 and calls == []
    assert "must be a relative path inside the workspace" in proc.stdout
    assert out == "exit-code=2\n"


@pytest.mark.parametrize(
    ("var", "bad"),
    [
        ("ASSAY_CHECK_BLOCKING", "yes"),
        ("ASSAY_CHECK_BLOCKING", "true\nx=1"),
        ("ASSAY_CHECK_MIN_SEVERITY", "urgent"),
        ("ASSAY_CHECK_MAX_ANNOTATIONS", "0"),
        ("ASSAY_CHECK_MAX_ANNOTATIONS", "1001"),
        ("ASSAY_CHECK_MAX_ANNOTATIONS", "5; rm -rf /"),
        ("ASSAY_CHECK_MAX_ANNOTATIONS", "-3"),
        ("ASSAY_CHECK_NAME", "[x](http://e.invalid)"),
        ("ASSAY_CHECK_NAME", "a\nb"),
        ("ASSAY_CHECK_NAME", "x" * 65),
        ("ASSAY_CHECK_NAME", " lead"),
    ],
)
def test_check_values_are_checked_exit_2_before_the_scan(
    tmp_path: Path, var: str, bad: str
) -> None:
    proc, calls, out = run_step(tmp_path, "scan", {var: bad})
    assert proc.returncode == 2 and calls == [] and out == "exit-code=2\n"
    assert "has an invalid value" in proc.stdout


@pytest.mark.parametrize(
    ("var", "good"),
    [
        ("ASSAY_CHECK_BLOCKING", "true"),
        ("ASSAY_CHECK_MIN_SEVERITY", "info"),
        ("ASSAY_CHECK_MAX_ANNOTATIONS", "1000"),
        ("ASSAY_CHECK_MAX_ANNOTATIONS", "1"),
        ("ASSAY_CHECK_NAME", "Assay (api) v1.0/x"),
        ("ASSAY_CHECK_FILE", "a..b/check.json"),
    ],
)
def test_valid_check_inputs_pass(tmp_path: Path, var: str, good: str) -> None:
    proc, calls, _ = run_step(tmp_path, "scan", {var: good})
    assert proc.returncode == 0 and len(calls) == 1


# criterion 19
def test_a_failing_pr_check_fails_the_step_visibly(tmp_path: Path) -> None:
    proc, _, out = run_step(tmp_path, "check", {"ASSAY_CHECK_FILE": "c.json"}, docker_exit=2)
    assert proc.returncode == 2
    assert "::error::assay pr-check failed with exit 2" in proc.stdout
    assert "check-exit-code=2" in out and "check=" not in out


def test_the_main_action_still_has_no_token_and_never_calls_gh() -> None:
    text = (ROOT / "action.yml").read_text(encoding="utf-8")
    assert "github-token" not in ACTION["inputs"]
    for word in ("github-token", "github.token", "GITHUB_TOKEN", "GH_TOKEN", "api.github.com"):
        assert word not in text
    assert not re.search(r"(^|[^A-Za-z])gh\s+(api|pr|issue|check)", text)
    assert {"check", "check-exit-code"} <= set(ACTION["outputs"])
