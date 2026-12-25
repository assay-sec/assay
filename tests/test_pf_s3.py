"""pr-feedback S3 (criteria 29-35): the action inputs, the workflow page and the CLI docs. The
action's bash runs against a fake `docker` on PATH; nothing needs the network, Docker or GitHub."""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs" / "integrations"
ACTION = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
STEPS = ACTION["runs"]["steps"]


def step(step_id: str) -> dict:
    return next(s for s in STEPS if s.get("id") == step_id)


def run_step(
    tmp: Path, step_id: str, env: dict[str, str], docker_exit: int = 0
) -> tuple[subprocess.CompletedProcess[str], list[str], str]:
    """Run the step's bash with a fake docker that records its argv and, for `pr-comment`, writes
    the `--out` file. Returns the process, the docker argv lines and the GITHUB_OUTPUT text."""
    bindir = tmp / "bin"
    bindir.mkdir(exist_ok=True)
    log = tmp / "docker.log"
    fake = bindir / "docker"
    fake.write_text(
        "#!/bin/bash\n"
        f'echo "$*" >> "{log}"\n'
        "while [ $# -gt 0 ]; do\n"
        '  if [ "$1" = "--out" ] && [ "${2:0:5}" = "/src/" ] && [ "${2: -3}" = ".md" ]; then\n'
        f'    echo comment > "{tmp}/ws/${{2:5}}"\n'
        "  fi\n"
        "  shift\n"
        "done\n"
        f"exit {docker_exit}\n"
    )
    fake.chmod(0o755)
    ws = tmp / "ws"
    ws.mkdir(exist_ok=True)
    output = tmp / "github_output"
    output.write_text("")
    proc = subprocess.run(
        ["bash", "-c", step(step_id)["run"]],
        env={
            "PATH": f"{bindir}:{os.environ['PATH']}",
            "GITHUB_WORKSPACE": str(ws),
            "GITHUB_OUTPUT": str(output),
            "ASSAY_IMAGE": "assay:test",
            "ASSAY_FAIL_ON": "high",
            "ASSAY_CONFIG": "",
            "ASSAY_TOOLS": "",
            "ASSAY_BASELINE": "",
            "ASSAY_COMMENT_FILE": "",
            **env,
        },
        capture_output=True,
        text=True,
    )
    calls = log.read_text().splitlines() if log.exists() else []
    return proc, calls, output.read_text()


# criterion 29
def test_baseline_input_adds_the_flag_and_empty_changes_nothing(tmp_path: Path) -> None:
    assert ACTION["inputs"]["baseline"]["default"] == ""
    _, plain, _ = run_step(tmp_path, "scan", {})
    assert len(plain) == 1 and "--baseline" not in plain[0]
    (tmp_path / "docker.log").unlink()
    proc, with_base, _ = run_step(tmp_path, "scan", {"ASSAY_BASELINE": "base/findings.json"})
    assert proc.returncode == 0
    assert with_base[0].endswith(
        f"{plain[0].split('assay:test')[1]} --baseline /src/base/findings.json"
    )


# criterion 30
@pytest.mark.parametrize("var", ["ASSAY_BASELINE", "ASSAY_COMMENT_FILE"])
@pytest.mark.parametrize("bad", ["/etc/passwd", "../x.json", "a/../../x", "a/..", "..", "./../x"])
def test_paths_that_escape_the_workspace_fail_with_exit_2_before_the_scan(
    tmp_path: Path, var: str, bad: str
) -> None:
    proc, calls, out = run_step(tmp_path, "scan", {var: bad})
    assert proc.returncode == 2 and calls == []
    assert "must be a relative path inside the workspace" in proc.stdout + proc.stderr
    assert "exit-code=2" in out


@pytest.mark.parametrize("good", ["base/findings.json", "a..b/x.md", "./out/c.md", ".assay/x"])
def test_relative_paths_inside_the_workspace_are_accepted(tmp_path: Path, good: str) -> None:
    proc, calls, _ = run_step(tmp_path, "scan", {"ASSAY_COMMENT_FILE": good})
    assert proc.returncode == 0 and len(calls) == 1


# criteria 31 and 35: the step is checked by YAML and by running its bash against a fake docker
def test_comment_step_runs_pr_comment_in_the_same_image_and_exposes_the_output(
    tmp_path: Path,
) -> None:
    (tmp_path / "ws").mkdir()
    env = {"ASSAY_COMMENT_FILE": "out/comment.md", "ASSAY_BASELINE": "base/findings.json"}
    (tmp_path / "ws" / "out").mkdir()
    proc, calls, out = run_step(tmp_path, "comment", env)
    assert proc.returncode == 0
    assert calls == [
        f"run --rm -v {tmp_path}/ws:/src assay:test pr-comment /src/findings.json "
        "--out /src/out/comment.md --baseline /src/base/findings.json"
    ]
    assert out == f"comment={tmp_path}/ws/out/comment.md\n"
    assert "comment" in ACTION["outputs"]
    assert "steps.comment.outputs.comment" in ACTION["outputs"]["comment"]["value"]


def test_comment_step_without_a_baseline_and_with_no_file_written(tmp_path: Path) -> None:
    proc, calls, out = run_step(tmp_path, "comment", {"ASSAY_COMMENT_FILE": "c.txt"})
    assert proc.returncode == 0 and "--baseline" not in calls[0]
    assert out == "", "the fake wrote no file, so the output stays empty"


def test_comment_step_order_condition_and_the_final_exit_code(tmp_path: Path) -> None:
    ids = [s.get("id") or s["name"] for s in STEPS]
    assert ids.index("scan") < ids.index("comment") < len(STEPS) - 1
    cond = step("comment")["if"]
    assert "always()" in cond and "inputs.comment-file != ''" in cond
    assert "steps.scan.outputs.findings != ''" in cond
    assert STEPS[-1]["run"] == 'exit "${ASSAY_EXIT_CODE:-2}"'
    assert STEPS[-1]["env"]["ASSAY_EXIT_CODE"] == "${{ steps.scan.outputs.exit-code }}"


CODEQL_SARIF_SHA = "1bd86f2fdb4b86187fa4059f16f31a3202acc9ea"
UPLOAD_ARTIFACT_SHA = "cf430e030ddbb5b0abf93d22962f4752f3646cd9"


# criterion 32
def test_the_action_never_talks_to_the_github_api() -> None:
    text = (ROOT / "action.yml").read_text(encoding="utf-8")
    for word in ("api.github.com", "GITHUB_TOKEN", "github-token", "gh pr", "curl"):
        assert word not in text
    assert not re.search(r"(?<![A-Za-z])gh ", text)  # the `gh` command, not the end of `high`
    uses = [s["uses"] for s in STEPS if "uses" in s]
    assert uses == [
        f"github/codeql-action/upload-sarif@{CODEQL_SARIF_SHA}",  # v4.39.4
        f"actions/upload-artifact@{UPLOAD_ARTIFACT_SHA}",  # v7.0.2
    ]


# criterion 33
def test_the_workflow_page_has_the_pr_workflow_text() -> None:
    page = (DOCS / "github-actions.md").read_text(encoding="utf-8")
    for needle in (
        "pull-requests: write",
        "--fail-on never",
        "baseline:",
        "comment-file:",
        "assay-sec/assay/post-comment@v0.1.0",  # pr-inline S4 replaced `gh pr comment --edit-last`
        "<!-- assay-pr-comment -->",
        "fork",
        "Verified on a real runner",
    ):
        assert needle in page, needle
    block = re.search(r"```yaml\n(name: pr-feedback.*?)```", page, re.DOTALL)
    assert block, "the PR workflow is one yaml block"
    workflow = yaml.safe_load(block.group(1))
    assert workflow["permissions"]["pull-requests"] == "write"
    steps = workflow["jobs"]["assay"]["steps"]
    text = block.group(1)
    assert text.index("--fail-on never") < text.index("baseline:") < text.index("post-comment@")
    assert "pull_request.base.sha" in text
    assert any(s.get("id") == "assay" for s in steps)


# criterion 34
def test_cli_docs_and_the_integrations_table_document_the_new_commands() -> None:
    cli = (DOCS / "cli.md").read_text(encoding="utf-8")
    readme = (DOCS / "README.md").read_text(encoding="utf-8")
    for needle in ("--baseline", "pr-comment", "--max-chars", "--out", '"unchanged"', "exit"):
        assert needle in cli, needle
    assert "pr-comment" in readme and "--baseline" in readme
