"""history-scan-hardening S2 (AD-273), `-m real`: the real Gitleaks and TruffleHog read the history
of a repository whose own git config tries to run a program. Nothing runs, the planted secret is
found, and the config is reported."""

from __future__ import annotations

import dataclasses
import json
import os
import subprocess
from pathlib import Path

import pytest

from assay.merge import merge_by_id
from assay.redact import Redactor
from assay.runner import run_binary, tool_env
from assay.tools import gitleaks, trufflehog
from assay.tools.base import ToolContext

SECRET = 'TOKEN = "ghp_9aKd3Lx0QpZ7mVb2NcRt8YwHj4UfEs1OiGn6"\n'
IDENT = ["-c", "user.name=a", "-c", "user.email=a@a"]
VARIANTS = ("textconv", "filter", "diffcommand", "pager", "include", "subdir")


def git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, timeout=60)


def hostile(tmp_path: Path, variant: str) -> tuple[Path, Path]:
    """A committed repository, then a hostile config added; returns (repo, marker file)."""
    repo = tmp_path / "repo"
    repo.mkdir()
    marker = tmp_path / "PWNED"
    ev = tmp_path / "ev.sh"
    ev.write_text(f'#!/bin/sh\ntouch {marker}\ncat "$1" 2>/dev/null\n')
    ev.chmod(0o755)
    git(repo, "init", "-q", ".")
    place = repo / "sub" if variant == "subdir" else repo
    place.mkdir(exist_ok=True)
    attr = {"filter": "* filter=x", "diffcommand": "* diff=x"}.get(variant, "* diff=x")
    (place / ".gitattributes").write_text(attr + "\n")
    (place / "app.py").write_text(SECRET)
    (repo / "readme.txt").write_text("hello\n")
    git(repo, "add", "-A")
    git(repo, *IDENT, "commit", "-qm", "first")
    config = {
        "textconv": [("diff.x.textconv", str(ev))],
        "subdir": [("diff.x.textconv", str(ev))],
        "filter": [("filter.x.clean", str(ev)), ("filter.x.smudge", str(ev))],
        "diffcommand": [("diff.x.command", str(ev))],
        "pager": [("core.pager", str(ev)), ("diff.x.textconv", str(ev))],
    }
    if variant == "include":
        inc = tmp_path / "inc.cfg"
        inc.write_text(f'[diff "x"]\n\ttextconv = {ev}\n')
        config["include"] = [("include.path", str(inc))]
    for key, value in config[variant]:
        git(repo, "config", "--local", key, value)
    return repo, marker


def ctx_for(repo: Path, work: Path) -> ToolContext:
    work.mkdir(exist_ok=True)
    return ToolContext(repo, True, True, False, False, run_binary, Redactor(), work)


def test_the_experiment_is_real(tmp_path: Path) -> None:
    """Without the fix a plain `git log -p` with the central environment runs the driver."""
    repo, marker = hostile(tmp_path, "textconv")
    subprocess.run(
        ["git", "log", "-p", "--all"],
        cwd=repo,
        env=tool_env(),
        capture_output=True,
        timeout=60,
        check=True,
    )
    assert marker.exists()


@pytest.mark.real
@pytest.mark.parametrize("variant", VARIANTS)
def test_real_gitleaks_runs_nothing_and_finds_the_secret(tmp_path: Path, variant: str) -> None:
    repo, marker = hostile(tmp_path, variant)
    run = gitleaks.run(ctx_for(repo, tmp_path / "w"))
    assert run.status == "ran", run.reason
    assert not marker.exists()
    secrets = [f for f in run.findings if f.kind == "secret"]
    assert len(secrets) == 1 and secrets[0].location["path"].endswith("app.py")
    (cfg,) = [f for f in run.unfiltered if f.rule_id == "git-config-exec"]
    assert (cfg.kind, cfg.severity) == ("iac", "high")
    assert not (tmp_path / "w" / "gitleaks-git").exists()  # the work dir is removed


@pytest.mark.real
@pytest.mark.parametrize("variant", VARIANTS)
def test_real_trufflehog_runs_nothing_and_finds_the_secret(tmp_path: Path, variant: str) -> None:
    repo, marker = hostile(tmp_path, variant)
    run = trufflehog.run(ctx_for(repo, tmp_path / "w"))
    assert run.status == "ran", run.reason
    assert not marker.exists()
    secrets = [f for f in run.findings if f.kind == "secret"]
    assert len(secrets) >= 1 and secrets[0].location["path"].endswith("app.py")
    assert [f.rule_id for f in run.unfiltered] == ["git-config-exec"]


@pytest.mark.real
def test_both_tools_report_one_config_finding(tmp_path: Path) -> None:
    repo, _ = hostile(tmp_path, "textconv")
    a = gitleaks.run(ctx_for(repo, tmp_path / "w1"))
    b = trufflehog.run(ctx_for(repo, tmp_path / "w2"))
    merged = merge_by_id([*a.findings, *a.unfiltered, *b.findings, *b.unfiltered])
    (cfg,) = [f for f in merged if f.rule_id == "git-config-exec"]
    assert {s.tool for s in cfg.sources} == {"gitleaks", "trufflehog"}
    assert "textconv" in (cfg.evidence or "") and "ev.sh" not in (cfg.evidence or "")


@pytest.mark.real
def test_a_clean_repository_has_no_config_finding(tmp_path: Path) -> None:
    repo, _ = hostile(tmp_path, "textconv")
    git(repo, "config", "--local", "--unset", "diff.x.textconv")
    run = gitleaks.run(ctx_for(repo, tmp_path / "w"))
    assert run.status == "ran"
    assert run.unfiltered == []
    assert len([f for f in run.findings if f.kind == "secret"]) == 1


@pytest.mark.real
def test_real_gitleaks_finds_a_secret_in_a_file_marked_no_diff(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q", ".")
    (repo / ".gitattributes").write_text("* -diff\n")
    (repo / "app.py").write_text(SECRET)
    git(repo, "add", "-A")
    git(repo, *IDENT, "commit", "-qm", "x")
    run = gitleaks.run(ctx_for(repo, tmp_path / "w"))
    assert len([f for f in run.findings if f.kind == "secret"]) == 1


@pytest.mark.real
def test_real_gitleaks_still_honours_the_repository_gitleaks_toml(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q", ".")
    (repo / "app.py").write_text(SECRET)
    (repo / ".gitleaks.toml").write_text(
        '[extend]\nuseDefault = true\n[[allowlists]]\npaths = ["app.py"]\n'
    )
    git(repo, "add", "-A")
    git(repo, *IDENT, "commit", "-qm", "x")
    plain = gitleaks.run(ctx_for(repo, tmp_path / "w1"))
    assert [f for f in plain.findings if f.kind == "secret"] == []
    hard = ctx_for(repo, tmp_path / "w2")
    hard.harden_tool_config = True
    assert len([f for f in gitleaks.run(hard).findings if f.kind == "secret"]) == 1


@pytest.mark.real
def test_assays_own_git_calls_run_nothing_on_a_hostile_repository(tmp_path: Path) -> None:
    from assay import checkout, scope_trust
    from assay.git_safety import GIT, NO_DIFF_PROGRAMS
    from assay.scope import Scope

    repo, marker = hostile(tmp_path, "textconv")
    (repo / "readme.txt").write_text("changed\n")  # a dirty file under a filter or textconv
    git(repo, *IDENT, "commit", "-qam", "second")
    assert checkout.git_info(repo, run_binary)[0]
    scope_trust.tracked_hidden(repo, run_binary, Scope())
    for args in (
        ["ls-files", "-z"],
        ["rev-parse", "HEAD"],
        ["rev-list", "--parents", "-n", "1", "HEAD"],
        ["cat-file", "-e", "HEAD^{commit}"],
        ["config", "--get", "remote.origin.url"],
        ["diff", *NO_DIFF_PROGRAMS, "HEAD~1...HEAD"],
        ["diff", "--name-only", "-z", *NO_DIFF_PROGRAMS, "HEAD~1", "HEAD"],
    ):
        run_binary([*GIT, *args], cwd=repo)
    assert not marker.exists()
    assert os.path.isdir(repo)


# -- fix pass of PR 98 ------------------------------------------------------------------------

TOKEN = "ghp_" + "aB3dE5gH7jK9mN1pQ3sT5vX7zA9cE1fG3hJ5"
OTHER = "ghp_1aKd3Lx0QpZ7mVb2NcRt8YwHj4UfEs1OiGn7"


def committed(tmp_path: Path, name: str = "repo", body: str = SECRET) -> Path:
    repo = tmp_path / name
    repo.mkdir()
    git(repo, "init", "-q", ".")
    (repo / "app.py").write_text(body)
    git(repo, "add", "-A")
    git(repo, *IDENT, "commit", "-qm", "first")
    return repo


@pytest.mark.real
@pytest.mark.parametrize("tool", [gitleaks, trufflehog])
def test_f1_a_secret_only_in_a_detached_worktree_head_is_found(tmp_path: Path, tool) -> None:
    repo = committed(tmp_path, body="clean = 1\n")
    wt = tmp_path / "wt"
    git(repo, "worktree", "add", "-q", "--detach", str(wt))
    (wt / "leak.py").write_text(f'K = "{OTHER}"\n')
    git(wt, "add", "-A")
    git(wt, *IDENT, "commit", "-qm", "only in the worktree")
    out = subprocess.run(
        ["git", "branch", "--contains", "HEAD"], cwd=wt, capture_output=True, text=True
    ).stdout
    assert out.strip() == "* (no branch)" or "detached" in out  # no branch holds it
    run = tool.run(ctx_for(repo, tmp_path / "w"))
    assert run.status == "ran", run.reason
    assert any(f.location["path"].endswith("leak.py") for f in run.findings)


@pytest.mark.real
def test_f1_nothing_executable_is_carried_from_a_worktree(tmp_path: Path) -> None:
    repo, marker = hostile(tmp_path, "textconv")
    git(repo, "worktree", "add", "-q", "--detach", str(tmp_path / "wt"))
    run = gitleaks.run(ctx_for(repo, tmp_path / "w"))
    assert run.status == "ran" and not marker.exists()


@pytest.mark.real
def test_f2_an_ordinary_lfs_and_husky_checkout_is_not_high(tmp_path: Path) -> None:
    repo = committed(tmp_path)
    git(repo, "config", "--local", "filter.lfs.clean", "git-lfs clean -- %f")
    git(repo, "config", "--local", "filter.lfs.smudge", "git-lfs smudge -- %f")
    git(repo, "config", "--local", "core.hooksPath", ".husky/_")
    git(repo, "config", "--local", "credential.helper", "osxkeychain")
    for tool in (gitleaks, trufflehog):
        run = tool.run(ctx_for(repo, tmp_path / f"w-{tool.NAME}"))
        assert run.status == "ran", run.reason
        (cfg,) = [f for f in run.unfiltered if f.rule_id == "git-config-exec"]
        assert cfg.severity == "medium"
        assert any(f.kind == "secret" for f in run.findings)


@pytest.mark.real
def test_f3_a_credential_in_a_key_name_is_nowhere(tmp_path: Path) -> None:
    repo = committed(tmp_path)
    git(repo, "config", "--local", f"credential.https://u:{TOKEN}@github.com.helper", "!x")
    redactor = Redactor([TOKEN])
    ctx = ctx_for(repo, tmp_path / "w")
    ctx.redactor = redactor
    run = gitleaks.run(ctx)
    assert run.status == "ran", run.reason
    blob = json.dumps(
        [dataclasses.asdict(f) for f in [*run.findings, *run.unfiltered]], default=str
    )
    blob += (run.raw_err or "") + (run.raw_out or "") + " ".join(run.notes)
    for path in (tmp_path / "w").rglob("*"):
        if path.is_file() and not path.is_symlink():
            blob += path.read_text(errors="replace")
    assert TOKEN not in blob
    assert "credential.<redacted-subsection>.helper" in blob


def refusing_runner(argv, **kw):
    """The real binaries, with git told that the repository belongs to someone else (git's own
    test switch, the same refusal a mount owned by another user gets)."""
    return run_binary(argv, extra_env={"GIT_TEST_ASSUME_DIFFERENT_OWNER": "1"}, **kw)


@pytest.mark.real
@pytest.mark.parametrize("tool", [gitleaks, trufflehog])
def test_f4_a_repository_git_refuses_fails_loud_with_the_cause(tmp_path: Path, tool) -> None:
    repo = committed(tmp_path)
    ctx = ctx_for(repo, tmp_path / "w")
    ctx.is_git = False  # what checkout.git_info says when git refuses
    ctx.runner = refusing_runner
    run = tool.run(ctx)
    assert run.status == "failed"
    assert "dubious ownership" in run.reason and "/src" in run.reason
    assert "safe.directory" in run.reason
    assert "not a git repository" not in run.reason + " ".join(run.notes)


@pytest.mark.real
@pytest.mark.parametrize("tool", [gitleaks, trufflehog])
def test_f4_no_history_is_unaffected_by_the_refusal(tmp_path: Path, tool) -> None:
    repo = committed(tmp_path)
    ctx = ctx_for(repo, tmp_path / "w")
    ctx.is_git = False
    ctx.history = False
    ctx.runner = refusing_runner
    run = tool.run(ctx)
    assert run.status == "ran", run.reason
    assert any(f.kind == "secret" for f in run.findings)


@pytest.mark.real
def test_f4_a_plain_directory_still_says_not_a_git_repository(tmp_path: Path) -> None:
    plain = tmp_path / "plain"
    plain.mkdir()
    (plain / "app.py").write_text(SECRET)
    ctx = ctx_for(plain, tmp_path / "w")
    ctx.is_git = False
    run = gitleaks.run(ctx)
    assert run.status == "ran" and "history: not a git repository" in run.notes


@pytest.mark.real
@pytest.mark.parametrize("how", ["missing-object", "missing-object-beside-a-good-ref"])
def test_f6_gitleaks_fails_when_a_ref_blanks_the_history(tmp_path: Path, how: str) -> None:
    repo = committed(tmp_path)
    bad = "0123456789" * 4
    if how == "missing-object":
        branch = git_out(repo, "branch", "--show-current")
        (repo / ".git" / "refs" / "heads" / branch).write_text(bad + "\n")
    else:
        (repo / ".git" / "refs" / "heads" / "zz").write_text(bad + "\n")
    run = gitleaks.run(ctx_for(repo, tmp_path / "w"))
    assert run.status == "failed"
    assert "0 commits" in run.reason and "bad object" in run.reason
    assert run.findings == []


def git_out(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=repo, capture_output=True, text=True, check=True, timeout=60
    ).stdout.strip()


@pytest.mark.real
def test_f6_an_empty_repository_is_not_a_failure(tmp_path: Path) -> None:
    repo = tmp_path / "empty"
    repo.mkdir()
    git(repo, "init", "-q", ".")
    run = gitleaks.run(ctx_for(repo, tmp_path / "w"))
    assert run.status == "ran", run.reason
