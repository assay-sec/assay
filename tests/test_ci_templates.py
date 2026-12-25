"""ci-ready: the pipeline files people copy. They parse, name inputs and flags that exist, start
static, and grant no more than they use."""

from __future__ import annotations

import re
from pathlib import Path

import yaml
from typer.testing import CliRunner

from assay import __version__
from assay.cli import app

ROOT = Path(__file__).resolve().parent.parent
CI = ROOT / "examples" / "ci"
WORKFLOWS = ROOT / ".github" / "workflows"


def load(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def test_the_github_template_uses_real_inputs_and_outputs() -> None:
    steps = load(CI / "github-actions.yml")["jobs"]["assay"]["steps"]
    checkout, scan, post = steps
    assert checkout["with"]["fetch-depth"] == 0
    for step, folder in ((scan, "."), (post, "post-comment")):
        action = load(ROOT / folder / "action.yml")
        assert set(step["with"]) <= set(action["inputs"])
    outputs = set(load(ROOT / "action.yml")["outputs"])
    text = (CI / "github-actions.yml").read_text(encoding="utf-8")
    assert set(re.findall(r"steps\.assay\.outputs\.([a-z-]+)", text)) <= outputs


def test_the_other_templates_are_static_and_use_real_flags() -> None:
    usage = CliRunner().invoke(app, ["scan", "--help"], env={"COLUMNS": "200"}).output
    for name in ("gitlab-ci.yml", "bitbucket-pipelines.yml", "Jenkinsfile"):
        text = (CI / name).read_text(encoding="utf-8")
        assert "--static-only" in text and "--baseline-ref" in text and "docker.sock" not in text
        scan = text[text.index("--static-only") : text.index("--report ") + 9]
        for flag in set(re.findall(r"--[a-z][a-z-]+", scan)):
            assert flag in usage, (name, flag)
    assert load(CI / "gitlab-ci.yml")["assay"]["variables"]["GIT_DEPTH"] == "0"


def test_the_templates_name_the_current_version() -> None:
    named = r"assay-sec/assay(?:/post-comment)?(?::|@<commit-sha> # v)([\w.-]+)"
    for path in CI.iterdir():
        text = path.read_text(encoding="utf-8")
        found = re.findall(named, text)
        assert set(found) == {__version__}, path.name
        assert len(found) == len(re.findall(r"assay-sec/assay(?:/[\w-]+)?[:@]", text)), path.name


def readme_workflow() -> dict:
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    return yaml.safe_load(re.search(r"```yaml\n(# \.github/workflows/.+?)```", text, re.S).group(1))


def test_what_people_copy_passes_the_default_gate_and_blames_only_the_change() -> None:
    """A tag in `uses:` is a high finding of zizmor, a default tool; the credential include of
    checkout is one of git-config-exec; without `ref` HEAD has other people's merged commits."""
    for flow in (load(CI / "github-actions.yml"), readme_workflow()):
        steps = flow["jobs"]["assay"]["steps"]
        for step in steps:
            assert re.search(r"@([0-9a-f]{40}|<commit-sha>)$", step["uses"]), step["uses"]
        assert steps[0]["with"] == {
            "ref": "${{ github.event.pull_request.head.sha }}",
            "fetch-depth": 0,
            "persist-credentials": False,
        }


def test_our_workflows_pin_every_action_and_publish_only_by_hand() -> None:
    for path in WORKFLOWS.glob("*.yml"):
        for used in re.findall(r"uses: (\S+)", path.read_text(encoding="utf-8")):
            assert used == "./" or re.search(r"@[0-9a-f]{40}$", used), (path.name, used)
    publish = load(WORKFLOWS / "publish-image.yml")
    assert list(publish[True]) == ["workflow_dispatch"]  # YAML 1.1 reads the key `on` as true
    assert load(WORKFLOWS / "ci.yml")["permissions"] == {"contents": "read"}
