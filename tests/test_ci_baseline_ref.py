"""ci-ready: `assay scan --baseline-ref` (the base commit scanned by Assay itself) and
`--static-only` (the target is never started). Git is real, the scanners are fakes."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from assay import cli
from assay.baseline_ref import base_commit, base_options, base_tree
from assay.config import ScanOptions, UsageError
from assay.runner import run_binary
from assay.scan import Deps
from tests.conftest import FakeRunner, git
from tests.test_scope_s1 import LEAK, fake_gitleaks

RECIPE = "run:\n  compose: compose.yaml\n  base_url: http://web:8080\n"


@pytest.fixture
def pr_repo(tmp_path: Path) -> Path:
    """main: one old leak. The branch adds one file; main then moves on without it."""
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    git(repo, "init", "-q", "-b", "main")
    (repo / "src" / "old.py").write_text(LEAK)
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "base")
    git(repo, "switch", "-qc", "feature")
    (repo / "src" / "new.py").write_text("x = 1\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "feature")
    git(repo, "switch", "-q", "main")
    (repo / "later.txt").write_text("later\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "main moves on")
    git(repo, "switch", "-q", "feature")
    return repo


@pytest.fixture
def scan(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    """The real command with the scanners faked; returns (exit code, document or None, output)."""
    runner = FakeRunner({"gitleaks": fake_gitleaks})

    def deps() -> Deps:
        return Deps(runner=runner, code_analysis=False, dependency_policy=False)

    monkeypatch.setattr(cli, "Deps", deps)

    def run(repo: Path, *args: str):
        out = tmp_path / "f.json"
        argv = ["scan", str(repo), "--out", str(out), "--tools", "gitleaks,zap,nuclei"]
        result = CliRunner().invoke(cli.app, [*argv, "--fail-on", "medium", *args])
        doc = json.loads(out.read_text()) if out.exists() else None
        return result.exit_code, doc, result.output

    run.runner = runner  # type: ignore[attr-defined]
    return run


def test_an_old_problem_does_not_fail_the_change(pr_repo: Path, scan) -> None:
    assert scan(pr_repo, "--no-history")[0] == 1  # without a baseline the old leak fails the gate
    code, doc, output = scan(pr_repo, "--no-history", "--baseline-ref", "main")
    assert code == 0, output
    assert doc["run"]["baseline"]["introduced"] == 0
    assert doc["run"]["baseline"]["commit"] == git(pr_repo, "merge-base", "main", "HEAD")
    assert len(doc["findings"]) == 1  # still listed


def test_a_problem_the_change_adds_fails_it(pr_repo: Path, scan) -> None:
    (pr_repo / "src" / "new.py").write_text(LEAK)
    git(pr_repo, "commit", "-qam", "leak")
    code, doc, output = scan(pr_repo, "--no-history", "--baseline-ref", "main")
    assert code == 1, output
    assert doc["run"]["baseline"]["introduced"] == 1


def test_both_scans_read_the_history_of_head_only(pr_repo: Path, scan) -> None:
    _, doc, output = scan(pr_repo, "--baseline-ref", "main")
    assert doc is not None, output
    assert doc["run"]["options"]["history_refs"] == "head"
    history = [c for c in scan.runner.calls if c[0] == "gitleaks" and c[1] == "git"]
    assert len(history) == 2 and all("--log-opts=HEAD" in c for c in history)


def test_the_base_findings_are_kept_on_request(pr_repo: Path, scan, tmp_path: Path) -> None:
    keep = tmp_path / "base" / "findings.json"
    scan(pr_repo, "--no-history", "--baseline-ref", "main", "--baseline-out", str(keep))
    base = json.loads(keep.read_text())
    assert [f["location"]["path"] for f in base["findings"]] == ["src/old.py"]


@pytest.mark.parametrize(
    ("args", "mode"), [([], "neutralized"), (["--trust-repo-tool-config"], "honored")]
)
def test_the_ignore_files_of_the_repository_count_the_same_on_both_sides(
    pr_repo: Path, scan, tmp_path: Path, args: list[str], mode: str
) -> None:
    """Else what they already hide counts as new in a change that never touched it."""
    (pr_repo / ".gitleaks.toml").write_text("[allowlist]\npaths = ['old.py']\n")
    git(pr_repo, "add", "-A")
    git(pr_repo, "commit", "-qm", "ignore")
    (pr_repo / "README.md").write_text("docs only\n")
    git(pr_repo, "add", "-A")
    git(pr_repo, "commit", "-qm", "docs")
    keep = tmp_path / "base.json"
    ref = ["--baseline-ref", "HEAD~1", "--baseline-out", str(keep)]
    code, doc, output = scan(pr_repo, "--no-history", *ref, *args)
    assert code == 0, output
    base = json.loads(keep.read_text())
    assert [d["run"]["repo_config"]["tool_files"]["mode"] for d in (base, doc)] == [mode, mode]


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("includeIf.gitdir:/w/repo/.git.path", "/runner/_temp/git-credentials-1.config"),
        ("include.path", "/builds/g/repo.tmp/.gitlab-runner.ext.conf"),
    ],
)
def test_what_ci_writes_in_the_git_config_is_not_the_change(
    pr_repo: Path, scan, key: str, value: str
) -> None:
    git(pr_repo, "config", key, value)
    code, doc, output = scan(pr_repo, "--no-history", "--baseline-ref", "main")
    assert code == 0, output
    assert doc["run"]["baseline"]["introduced"] == 0
    found = [f for f in doc["findings"] if f["rule_id"] == "git-config-exec"]
    assert [f["severity"] for f in found] == ["high"]  # still reported


def test_a_missing_commit_runs_nothing_of_the_target(pr_repo: Path, tmp_path: Path) -> None:
    """In a partial clone git fetches a missing commit with the program of `core.sshCommand`."""
    marker, program = tmp_path / "ran", tmp_path / "ssh.sh"
    program.write_text(f"#!/bin/sh\ntouch {marker}\nexit 1\n")
    program.chmod(0o755)
    for key, value in (
        ("extensions.partialClone", "origin"),
        ("remote.origin.url", "ssh://git.example.com/r"),
        ("remote.origin.promisor", "true"),
        ("core.sshCommand", str(program)),
    ):
        git(pr_repo, "config", key, value)
    with pytest.raises(UsageError, match="is not in this checkout"):
        base_commit(pr_repo, "1" * 40, run_binary)
    assert not marker.exists()


def test_a_remote_branch_name_is_found(pr_repo: Path) -> None:
    git(pr_repo, "update-ref", "refs/remotes/origin/release", "main")
    assert base_commit(pr_repo, "release", run_binary) == git(pr_repo, "rev-parse", "main~1")


@pytest.mark.parametrize("ref", ["nope", "--upload-pack=x", "", "a b"])
def test_a_bad_ref_is_a_usage_error_with_no_findings(pr_repo: Path, scan, ref: str) -> None:
    code, doc, output = scan(pr_repo, f"--baseline-ref={ref}")
    assert code == 2 and doc is None and "--baseline-ref" in output


def test_a_shallow_checkout_says_what_to_do(pr_repo: Path, tmp_path: Path) -> None:
    shallow = tmp_path / "shallow"
    git(tmp_path, "clone", "-q", "--depth", "1", f"file://{pr_repo}", str(shallow))
    with pytest.raises(UsageError, match="fetch-depth: 0"):
        base_commit(shallow, git(pr_repo, "rev-parse", "main"), run_binary)


def test_a_folder_that_is_not_a_repository_is_a_usage_error(tmp_path: Path) -> None:
    with pytest.raises(UsageError, match="git checkout"):
        base_commit(tmp_path, "main", run_binary)


def test_the_base_tree_runs_nothing_of_the_target_and_leaves_nothing(pr_repo: Path) -> None:
    marker = pr_repo / "ran"
    git(pr_repo, "config", "filter.x.smudge", f"touch {marker}")
    (pr_repo / ".git" / "info" / "attributes").write_text("* filter=x\n")
    hook = pr_repo / ".git" / "hooks" / "post-checkout"
    hook.parent.mkdir(exist_ok=True)
    hook.write_text(f"#!/bin/sh\ntouch {marker}\n")
    hook.chmod(0o755)
    before = git(pr_repo, "for-each-ref")
    commit = git(pr_repo, "rev-parse", "main~1")
    with base_tree(pr_repo, commit, run_binary) as tree:
        assert (tree / "src" / "old.py").read_text() == LEAK
        assert not (tree / "src" / "new.py").exists()
        kept = tree
    assert not marker.exists() and not kept.exists()
    assert git(pr_repo, "for-each-ref") == before


# -- which recipe the base scan may start ---------------------------------------------------------


@pytest.mark.parametrize(
    ("kw", "static"),
    [
        ({}, True),  # the head's own recipe is not trusted, so the base stays comparable
        ({"trust_repo_recipe": True}, False),
        ({"static_only": True}, True),
    ],
)
def test_the_base_starts_the_target_only_when_the_head_does(tmp_path: Path, kw, static) -> None:
    opts = ScanOptions(target=str(tmp_path), **kw)
    assert base_options(opts, tmp_path, tmp_path / "t", tmp_path / "o").static_only is static


def test_a_config_inside_the_target_is_read_from_the_base_commit(tmp_path: Path) -> None:
    target, tree = tmp_path / "head", tmp_path / "base"
    for folder in (target, tree):
        folder.mkdir()
    (target / "ci.yaml").write_text(RECIPE)
    opts = ScanOptions(target=str(target), config=target / "ci.yaml")
    assert base_options(opts, target, tree, tmp_path / "o").config is None
    (tree / "ci.yaml").write_text("fail_on: high\n")
    made = base_options(opts, target, tree, tmp_path / "o")
    assert made.config == tree / "ci.yaml" and made.static_only


def test_a_config_outside_the_target_is_the_operators_on_both_sides(tmp_path: Path) -> None:
    target = tmp_path / "head"
    target.mkdir()
    config = tmp_path / "ops.yaml"
    config.write_text(RECIPE)
    opts = ScanOptions(target=str(target), config=config)
    made = base_options(opts, target, tmp_path / "t", tmp_path / "o")
    assert made.config == config and not made.static_only


# -- --static-only --------------------------------------------------------------------------------


def test_a_link_in_the_target_to_a_config_outside_it_starts_nothing(tmp_path: Path) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (tmp_path / "shared.yaml").write_text("run:\n  compose: c.yaml\n  base_url: http://web\n")
    link = target / "ci.yaml"
    link.symlink_to(tmp_path / "shared.yaml")
    for trust in (False, True):
        opts = ScanOptions(target=str(target), config=link, trust_repo_recipe=trust)
        made = base_options(opts, target, tmp_path / "t", tmp_path / "o")
        assert made.static_only is not trust


def test_static_only_skips_the_dynamic_tools_even_with_a_recipe(pr_repo: Path, scan) -> None:
    (pr_repo / "assay.yaml").write_text(RECIPE)  # compose.yaml is missing: it must not be read
    code, doc, output = scan(pr_repo, "--no-history", "--static-only")
    assert code == 1, output  # the leak; not 2, which is what the broken recipe gives
    reasons = {c["tool"]: (c["status"], c["reason"]) for c in doc["coverage"]}
    for tool in ("zap", "nuclei"):
        assert reasons[tool] == ("skipped", "static scan only (--static-only)")
    assert not any(c[0] == "docker" for c in scan.runner.calls)
    assert scan(pr_repo, "--no-history", "--trust-repo-recipe")[0] == 2


@pytest.mark.parametrize(
    "args",
    [
        ["--static-only", "--active"],
        ["--static-only", "--trust-repo-recipe"],
        ["--baseline-ref", "main", "--baseline", "x"],
        ["--baseline-ref", "main", "--history-refs", "all"],
        ["--baseline-out", "x"],
    ],
)
def test_contradictions_are_usage_errors(pr_repo: Path, scan, args: list[str]) -> None:
    code, doc, _ = scan(pr_repo, *args)
    assert code == 2 and doc is None
