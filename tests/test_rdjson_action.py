"""rdjson S3 (criterion 11): the `rdjson-file` input and `rdjson` output of the main action. The
step's bash runs against a fake `docker`; nothing here touches Docker, the network or GitHub."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.test_pf_s3 import ACTION, run_step


def test_the_input_is_off_by_default_and_adds_only_its_flag(tmp_path: Path) -> None:
    assert ACTION["inputs"]["rdjson-file"]["default"] == ""
    proc, calls, _ = run_step(tmp_path, "scan", {})
    assert proc.returncode == 0 and "--rdjson" not in calls[0]
    (tmp_path / "docker.log").unlink()
    proc, calls, out = run_step(tmp_path, "scan", {"ASSAY_RDJSON_FILE": "out/review.rdjson"})
    assert proc.returncode == 0
    assert "--rdjson /src/out/review.rdjson" in calls[0]
    assert "rdjson=" not in out  # the fake docker wrote no file: the output stays empty


def test_an_older_file_at_the_path_is_removed_before_the_scan(tmp_path: Path) -> None:
    (tmp_path / "ws").mkdir()
    stale = tmp_path / "ws" / "stale.rdjson"
    stale.write_text("{}")
    proc, _, out = run_step(tmp_path, "scan", {"ASSAY_RDJSON_FILE": "stale.rdjson"})
    assert proc.returncode == 0 and not stale.exists() and "rdjson=" not in out


def test_the_output_is_exposed_only_when_the_file_exists() -> None:
    assert "steps.scan.outputs.rdjson" in ACTION["outputs"]["rdjson"]["value"]
    scan = next(s for s in ACTION["runs"]["steps"] if s.get("id") == "scan")
    assert (
        'if [ -n "$ASSAY_RDJSON_FILE" ] && [ -f "$GITHUB_WORKSPACE/$ASSAY_RDJSON_FILE" ]'
        in scan["run"]
    )
    assert 'echo "rdjson=$GITHUB_WORKSPACE/$ASSAY_RDJSON_FILE"' in scan["run"]


@pytest.mark.parametrize(
    "bad", ["/etc/passwd", "../x", "a/../../x", "a/..", "..", "./../x", "a\nb=c", "x\ry", "a\x07"]
)
def test_the_path_must_stay_in_the_workspace_exit_2_before_the_scan(
    tmp_path: Path, bad: str
) -> None:
    proc, calls, out = run_step(tmp_path, "scan", {"ASSAY_RDJSON_FILE": bad})
    assert proc.returncode == 2 and calls == []
    assert "rdjson-file must be a relative path inside the workspace" in proc.stdout
    assert out == "exit-code=2\n"


# criterion 12
ROOT = Path(__file__).resolve().parent.parent
SHA = "7029c2faf54e1237454cae8f1adf876c965b3d13d054f1a392206459091af4a1"


def test_the_docs_carry_the_recipe_the_trust_rule_the_pin_and_gitlab() -> None:
    text = (ROOT / "docs/integrations/github-actions.md").read_text(encoding="utf-8")
    start = text.index("### reviewdog: post the findings with reviewdog")
    section = text[start : text.index("## Option B", start)]
    assert "reviewdog -f=rdjson" in section and "-reporter=github-pr-review" in section
    assert "does not apply to reviewdog" in section and "**pin it**" in section
    assert "gitlab-mr-discussion" in section and SHA in section
    assert "sha256sum -c" in section


def test_the_example_workflow_has_the_reviewdog_step_only_as_a_comment() -> None:
    import yaml

    path = ROOT / "examples/action-full-trial/assay-full-trial.yml"
    text = path.read_text(encoding="utf-8")
    assert SHA in text and "v=0.21.3" in text and "sha256sum -c" in text
    steps = yaml.safe_load(text)["jobs"]["assay"]["steps"]
    assert all("reviewdog" not in str(step).lower() for step in steps)
    assert "rdjson" not in str(next(s for s in steps if s.get("id") == "assay")["with"])
