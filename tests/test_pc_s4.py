"""pr-checks S4 (criteria 30-32): the docs say what the code does."""

from __future__ import annotations

import json
import re

import typer.main
import yaml

from assay.cli import app
from assay.pr_check import LEFT_OUT
from tests.test_pf_s3 import ACTION, DOCS, ROOT

PAGE = (DOCS / "github-actions.md").read_text(encoding="utf-8")
CLI = (DOCS / "cli.md").read_text(encoding="utf-8")
SUB = yaml.safe_load((ROOT / "post-check" / "action.yml").read_text(encoding="utf-8"))


def pr_check_flags() -> set[str]:
    command = typer.main.get_command(app).commands["pr-check"]  # type: ignore[attr-defined]
    return {
        opt
        for p in command.params
        for opt in getattr(p, "opts", []) + getattr(p, "secondary_opts", [])
    }


# criterion 30
def test_the_page_documents_the_check_inputs_the_sub_action_and_the_rules() -> None:
    for name in ACTION["inputs"]:
        assert f"`{name}`" in PAGE, name
    for name in ACTION["outputs"]:
        assert f"`{name}`" in PAGE, name
    for name in SUB["inputs"]:
        assert f"`{name}`" in PAGE, name
    for key in LEFT_OUT:
        assert f"| `{key}` |" in PAGE, key
    for needle in (
        "checks: write",
        "post-check needs checks: write",
        "invalid check file",
        "Advisory by default",
        "`neutral`",
        '`blocking: "true"`',
        "50 annotations per request",
        "pages of 50",
        "annotation(s) could not be posted",
        "new** check",
        "reads no configuration file of",
        "never from the file",
        "Assay: could not build the check",
        "fork pull request: the token is read-only, the check was not posted",
        "unconfirmed",
        "Verified on a real runner",
    ):
        assert needle in PAGE, needle


def test_the_example_workflow_is_valid_yaml_with_checks_write_and_the_fork_guard() -> None:
    blocks = re.findall(r"```yaml\n(name: pr-checks.*?)```", PAGE, re.DOTALL)
    assert len(blocks) == 1
    workflow = yaml.safe_load(blocks[0])
    assert workflow["permissions"]["checks"] == "write"
    steps = workflow["jobs"]["assay"]["steps"]
    action_step = next(s for s in steps if s.get("id") == "assay")
    assert set(action_step["with"]) <= set(ACTION["inputs"])
    post = next(s for s in steps if "post-check@" in s.get("uses", ""))
    assert "always()" in post["if"] and "head.repo.full_name == github.repository" in post["if"]
    assert set(post["with"]) <= set(SUB["inputs"])
    assert steps[0]["with"]["ref"] == "${{ github.event.pull_request.head.sha }}"
    for s in steps:
        assert "${{" not in s.get("run", "")


# criterion 31
def test_cli_docs_cover_every_flag_the_exit_codes_and_an_example() -> None:
    flags = pr_check_flags()
    assert {"--baseline", "--blocking", "--name", "--min-severity", "--max-annotations"} <= flags
    for flag in flags - {"--help"}:
        assert f"`{flag}" in CLI, flag
    assert "Exit codes: `0` generated, `2` usage" in CLI
    block = re.search(r'```json\n(\{\n  "v": 1,\n  "name": "Assay".*?)```', CLI, re.S)
    assert block, "a check.json example"
    example = json.loads(block.group(1))
    assert list(example) == [
        "v", "name", "status", "conclusion", "output", "total_annotations", "left_out", "cap"
    ]  # fmt: skip
    assert list(example["left_out"]) == list(LEFT_OUT)
    assert list(example["output"]["annotations"][0]) == [
        "path", "start_line", "end_line", "annotation_level", "title", "message"
    ]  # fmt: skip
    assert "head_sha" not in example


# criterion 32
def test_the_readme_and_the_cli_page_link_the_command() -> None:
    assert "assay pr-check" in (ROOT / "docs" / "commands.md").read_text(encoding="utf-8")
    assert "#check-runs-annotations-on-the-pull-request-post-check" in CLI
