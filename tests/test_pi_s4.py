"""pr-inline S4 (criteria 51-53): the docs say what the code does."""

from __future__ import annotations

import json
import re

import typer.main
import yaml

from assay.cli import app
from assay.comment_keys import KEYS, SECTIONS
from assay.comment_policy import Policy
from tests.test_pf_s3 import ACTION, DOCS, ROOT

PAGE = (DOCS / "github-actions.md").read_text(encoding="utf-8")
CLI = (DOCS / "cli.md").read_text(encoding="utf-8")


def pr_comment_flags() -> set[str]:
    command = typer.main.get_command(app).commands["pr-comment"]  # type: ignore[attr-defined]
    return {
        opt
        for p in command.params
        for opt in getattr(p, "opts", []) + getattr(p, "secondary_opts", [])
    }


def key_row(key: str) -> str:
    return next(line for line in PAGE.splitlines() if line.startswith(f"| `{key}` |"))


# criterion 51
def test_the_page_documents_every_comment_key_with_its_default_and_the_trust_rule() -> None:
    defaults = Policy()
    for key in KEYS:
        row = key_row(key)
        value = getattr(defaults, key)
        if key == "include":
            assert "all sections" in row
        elif value is None:
            assert "unset" in row
        else:
            assert f"`{str(value).lower() if isinstance(value, bool) else value}`" in row, key
    for section in SECTIONS:
        assert f"`{section}`" in key_row("include")
    for needle in (
        "Who may set what",
        "only to be more verbose",
        "repository config: comment.<key> ignored: only the user config, a flag or",
        "--comment-config",
        "~/.assay/config.yaml",
        "mode: on-failure",
        "max_inline: 5",
        'git show "$BASE_SHA:assay.yaml"',
    ):
        assert needle in PAGE, needle


def test_the_page_names_every_action_input_output_and_the_sub_action_contract() -> None:
    for name in ACTION["inputs"]:
        assert f"`{name}`" in PAGE, name
    for name in ACTION["outputs"]:
        assert f"`{name}`" in PAGE, name
    sub = yaml.safe_load((ROOT / "post-comment" / "action.yml").read_text(encoding="utf-8"))
    for name in sub["inputs"]:
        assert f"`{name}`" in PAGE or name in PAGE, name
    for needle in (
        "pull-requests: write",
        "post-comment needs",
        "invalid comment file",
        "pull_request_target",
        "checks out or runs the fork's code",
        "workflow_run",
        "untrusted input from the fork",
        "github-actions[bot]",
        "unconfirmed",
        "Verified on a real runner",
        "run once on a real GitHub",
        "never deleted, hidden or answered",
        "could not build the comment",
        "1 MiB",
        "head.sha",
    ):
        assert needle in PAGE, needle
    assert "gh pr comment --edit-last --create-if-none" not in PAGE
    assert "`gh pr comment --edit-last`" in PAGE, "named only to say why it is not used"


# criterion 53
def test_the_example_workflow_is_valid_yaml_with_permissions_and_the_post_step() -> None:
    blocks = re.findall(r"```yaml\n(name: pr-feedback.*?)```", PAGE, re.DOTALL)
    assert len(blocks) == 1
    workflow = yaml.safe_load(blocks[0])
    assert workflow["permissions"]["pull-requests"] == "write"
    steps = workflow["jobs"]["assay"]["steps"]
    action_step = next(s for s in steps if s.get("id") == "assay")
    inputs = set(action_step["with"])
    assert inputs <= set(ACTION["inputs"]), inputs - set(ACTION["inputs"])
    assert {"comment-config", "diff-file", "review-file", "comment-inline"} <= inputs
    post = next(s for s in steps if "post-comment@" in s.get("uses", ""))
    assert "always()" in post["if"]
    assert set(post["with"]) <= set(
        yaml.safe_load((ROOT / "post-comment" / "action.yml").read_text(encoding="utf-8"))["inputs"]
    )
    # the head commit is what the findings and the comments refer to
    assert steps[0]["with"]["ref"] == "${{ github.event.pull_request.head.sha }}"
    # untrusted event text never reaches a script: every ${{ }} of a run block is absent
    for s in steps:
        assert "${{" not in s.get("run", ""), s.get("name")
    assert "github.event.pull_request.title" not in blocks[0]


# criterion 52
def test_cli_docs_cover_every_pr_comment_flag_the_exit_codes_and_a_review_example() -> None:
    flags = pr_comment_flags()
    assert {"--diff", "--base", "--review-json", "--comment-config", "--inline"} <= flags
    for flag in flags - {"--help"}:
        assert f"`{flag}" in CLI or f"`{flag.removeprefix('--')}" in CLI, flag
    for needle in ("Exit codes: `0` generated", "`--commit-id SHA`"):
        assert needle in CLI, needle
    block = re.search(
        r'```json\n(\{\n  "v": 1,\n  "marker": "<!-- assay-review -->".*?)```', CLI, re.S
    )
    assert block, "a review.json example"
    example = json.loads(block.group(1))
    assert list(example) == ["v", "marker", "commit_id", "cap", "comments", "left_out", "note"]
    comment = example["comments"][0]
    assert comment["side"] == "RIGHT" and comment["body"].startswith(
        f"<!-- assay-inline:{comment['id']} -->"
    )
    assert "5 000 files or 20 MB" in CLI


def test_the_integrations_page_and_the_readme_list_the_new_capability() -> None:
    index = (DOCS / "README.md").read_text(encoding="utf-8")
    assert "#the-comment-config-reference" in index and "--review-json" in index
    assert "--review-json" in (ROOT / "README.md").read_text(encoding="utf-8")
