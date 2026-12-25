"""history-scan-hardening S1 and S3 (AD-273, AD-274): the closed key list and the clean source."""

from __future__ import annotations

import dataclasses
import json
import subprocess
from pathlib import Path

import pytest

from assay import git_safety
from assay.git_safety import (
    GitDirError,
    build_clean_source,
    classify,
    clean_config,
    config_finding,
    config_findings,
    display_name,
    exec_keys,
    history_refusal,
    parse_list_z,
    tier,
)
from assay.runner import run_binary

IDENT = ["-c", "user.name=a", "-c", "user.email=a@a"]


def git(repo: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", *args], cwd=repo, capture_output=True, text=True, check=True, timeout=60
    )
    return done.stdout


def make_repo(path: Path, commits: int = 2) -> Path:
    path.mkdir(parents=True)
    git(path, "init", "-q", ".")
    for n in range(commits):
        (path / "a.txt").write_text(f"v{n}\n")
        git(path, "add", "-A")
        git(path, *IDENT, "commit", "-qm", f"c{n}")
    return path


# -- criteria 1 to 3: the closed list ---------------------------------------------------------


@pytest.mark.parametrize(
    "key",
    [
        "diff.x.textconv",
        "diff.x.command",
        "diff.external",
        "filter.y.clean",
        "filter.y.smudge",
        "filter.y.process",
        "core.pager",
        "core.sshcommand",
        "core.hookspath",
        "core.gitproxy",
        "core.editor",
        "core.alternaterefscommand",
        "credential.helper",
        "gpg.program",
        "include.path",
        "includeif.gitdir:/x/.path",
    ],
)
def test_exec_capable_keys_have_a_category(key: str) -> None:
    assert classify(key, "/tmp/ev.sh")


@pytest.mark.parametrize("key", ["user.name", "core.bare", "remote.origin.url", "diff.renames"])
def test_ordinary_keys_have_none(key: str) -> None:
    assert classify(key, "x") is None


def test_fsmonitor_false_is_fine_and_true_or_a_path_is_not() -> None:
    assert classify("core.fsmonitor", "false") is None
    assert classify("core.fsmonitor", "true") == "core.fsmonitor"
    assert classify("core.fsmonitor", "/tmp/ev.sh") == "core.fsmonitor"


def test_only_a_shell_alias_counts() -> None:
    assert classify("alias.l", "!x") == "alias"
    assert classify("alias.l", "log --oneline") is None


def test_exec_keys_lists_names_and_no_value(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "r")
    git(repo, "config", "diff.x.textconv", "/secret/path/ev.sh")
    git(repo, "config", "include.path", "/secret/path/inc")
    dirs, entries = git_safety.read_config(repo, run_binary)
    keys = exec_keys(entries)
    assert keys == ["diff.x.textconv", "include.path"]
    assert "secret" not in " ".join(keys)
    assert dirs.gitdir == repo / ".git"


def test_parse_list_z_reads_key_value_pairs() -> None:
    assert parse_list_z("a.b\nv\x00c.d\nw x\x00e.f\x00") == [
        ("a.b", "v"),
        ("c.d", "w x"),
        ("e.f", ""),
    ]


def test_a_key_name_is_cut_and_stripped_of_control_characters() -> None:
    key = "diff.\x1b[31m" + "ab " * 15 + ".textconv"
    (name,) = exec_keys([(key, "x")])
    assert name == "diff.[31m" + "ab " * 15 + ".textconv" and "\x1b" not in name
    (long_name,) = exec_keys([("diff." + "n" * 200 + ".textconv", "x")])
    assert long_name == "diff.<redacted-subsection>.textconv"  # F3: a subsection over 60 characters


# -- criteria 5 to 7: the clean source ---------------------------------------------------------


def test_clean_config_keeps_storage_keys_only() -> None:
    text = clean_config(
        [
            ("core.repositoryformatversion", "1"),
            ("extensions.objectformat", "sha256"),
            ("diff.x.textconv", "ev"),
            ("core.pager", "ev"),
            ("alias.l", "!ev"),
            ("extensions.evil", "a b;c"),
        ]
    )
    assert text == "[core]\n\trepositoryformatversion = 1\n[extensions]\n\tobjectformat = sha256\n"
    assert len(text.splitlines()) <= 4


def test_clean_source_has_a_small_config_and_the_same_history(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "r", commits=3)
    git(repo, "config", "diff.x.textconv", "/x/ev.sh")
    git(repo, "config", "core.pager", "/x/ev.sh")
    git(repo, "config", "alias.l", "!/x/ev.sh")
    git(repo, "config", "include.path", "/x/inc")
    (repo / ".gitattributes").write_text("* diff=x\n")
    root = build_clean_source(repo, tmp_path / "w" / "clean", run_binary)
    config = (root / ".git" / "config").read_text()
    assert len(config.splitlines()) <= 3
    for word in ("diff", "filter", "include", "pager", "alias"):
        assert word not in config
    assert not (root / ".gitattributes").exists()
    assert git(root, "rev-list", "--all", "--count").strip() == "3"
    assert git(root, "log", "-p", "--all").count("commit ") == 3


def test_clean_source_follows_a_linked_worktree(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "r", commits=2)
    git(repo, "worktree", "add", "-q", str(tmp_path / "linked"), "-b", "side")
    assert (tmp_path / "linked" / ".git").is_file()
    root = build_clean_source(tmp_path / "linked", tmp_path / "w" / "clean", run_binary)
    assert (
        git(root, "rev-list", "--all", "--count").strip()
        == git(repo, "rev-list", "--all", "--count").strip()
    )


def test_clean_source_copies_only_named_tool_files(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "r")
    (repo / ".gitleaks.toml").write_text("title='x'\n")
    (repo / "other.txt").write_text("x")
    root = build_clean_source(repo, tmp_path / "clean", run_binary, (".gitleaks.toml", "nope"))
    assert (root / ".gitleaks.toml").read_text() == "title='x'\n"
    assert not (root / "other.txt").exists() and not (root / "nope").exists()


def test_clean_source_rejects_a_missing_or_odd_git_dir(tmp_path: Path) -> None:
    plain = tmp_path / "plain"
    plain.mkdir()
    with pytest.raises(GitDirError, match=r"plain/\.git"):
        build_clean_source(plain, tmp_path / "c1", run_binary)
    odd = tmp_path / "odd"
    odd.mkdir()
    (odd / ".git").write_text("not a gitdir file\n")
    with pytest.raises(GitDirError, match=r"odd/\.git"):
        build_clean_source(odd, tmp_path / "c2", run_binary)


def test_clean_source_refuses_a_head_that_is_not_a_ref_or_commit(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "r")
    (repo / ".git" / "HEAD").write_text("ref: refs/heads/x\nevil\n")
    with pytest.raises(GitDirError, match="HEAD"):
        build_clean_source(repo, tmp_path / "c", run_binary)


def test_the_context_manager_removes_the_work_dir(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "r")
    with git_safety.clean_source(repo, tmp_path, "src", run_binary) as root:
        assert (root / ".git" / "objects").is_symlink()
    assert not (tmp_path / "src").exists()
    assert (repo / ".git" / "objects").is_dir()


# -- criterion 11: the finding -----------------------------------------------------------------


def test_the_config_finding_is_one_id_for_every_tool() -> None:
    a = config_finding(["diff.x.textconv"], "gitleaks")
    b = config_finding(["diff.x.textconv", "include.path"], "trufflehog")
    assert a.id == b.id
    assert (a.kind, a.rule_id, a.severity, a.state) == (
        "iac",
        "git-config-exec",
        "high",
        "confirmed",
    )
    assert "diff.x.textconv" in (a.evidence or "")


# -- criterion 13: the shared argv base ---------------------------------------------------------


def test_the_shared_base_and_diff_flags() -> None:
    assert git_safety.GIT == ["git", "-c", "core.fsmonitor=false"]
    assert git_safety.NO_DIFF_PROGRAMS == ["--no-ext-diff", "--no-textconv"]


# -- fix pass F2: the severity tiers -------------------------------------------------------------


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("diff.x.textconv", "/tmp/ev.sh"),
        ("diff.x.command", "/tmp/ev.sh"),
        ("diff.external", "/tmp/ev.sh"),
        ("core.sshcommand", "/tmp/ev.sh"),
        ("core.fsmonitor", "/tmp/ev.sh"),
        ("core.alternaterefscommand", "/tmp/ev.sh"),
        ("filter.x.clean", "/tmp/ev.sh"),
        ("filter.x.smudge", "git-lfs smudge"),  # only the name lfs is benign
        ("filter.lfs.clean", "/tmp/ev.sh"),  # the name lfs with a program that is not git-lfs
        ("filter.lfs.smudge", "git-lfs-evil smudge -- %f"),
        ("include.path", "/elsewhere/inc.cfg"),
        ("includeif.gitdir:/x/.path", "/elsewhere/inc.cfg"),
        ("protocol.ext.allow", "always"),
        ("uploadpack.packobjectshook", "/tmp/ev.sh"),
        ("gpg.program", "/tmp/ev.sh"),
        ("alias.l", "!/tmp/ev.sh"),
        ("credential.https://github.com.helper", "!/tmp/ev.sh"),
        ("remote.origin.uploadpack", "/tmp/ev.sh"),
        ("submodule.update", "!/tmp/ev.sh"),
    ],
)
def test_high_tier_keys_have_no_ordinary_use_in_a_checkout(key: str, value: str) -> None:
    assert tier(key, value) == "high"


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("filter.lfs.clean", "git-lfs clean -- %f"),
        ("filter.lfs.smudge", "git-lfs smudge -- %f"),
        ("filter.lfs.process", "git-lfs filter-process"),
        ("core.hookspath", ".husky/_"),
        ("core.pager", "less -R"),
        ("core.editor", "vim"),
        ("credential.helper", "osxkeychain"),
        ("include.path", "../.gitconfig"),
        ("sequence.editor", "vim"),
        ("merge.x.driver", "true"),
        ("difftool.x.cmd", "vimdiff"),
    ],
)
def test_medium_tier_keys_are_ordinary_but_stay_visible(key: str, value: str) -> None:
    assert classify(key, value)
    assert tier(key, value) == "medium"


def test_an_include_inside_the_repository_is_medium_and_outside_high(tmp_path: Path) -> None:
    repo = tmp_path / "r"
    (repo / ".git").mkdir(parents=True)
    assert tier("include.path", str(repo / ".gitconfig"), target=repo) == "medium"
    assert tier("include.path", "../.gitconfig", target=repo) == "medium"
    assert tier("include.path", "../../outside.cfg", target=repo) == "high"
    assert tier("include.path", "~/x.cfg", target=repo) == "high"


def test_a_key_that_does_not_run_anything_has_no_tier() -> None:
    assert tier("user.name", "x") is None
    assert tier("core.fsmonitor", "false") is None


def _entries(repo: Path) -> list[tuple[str, list[tuple[str, str]]]]:
    return [(label, e) for label, e in git_safety.read_config_files(repo, run_binary)[1]]


def test_ordinary_lfs_and_husky_checkout_is_medium_not_high(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "r")
    git(repo, "config", "filter.lfs.clean", "git-lfs clean -- %f")
    git(repo, "config", "filter.lfs.process", "git-lfs filter-process")
    git(repo, "config", "core.hooksPath", ".husky/_")
    git(repo, "config", "credential.helper", "osxkeychain")
    git(repo, "config", "core.editor", "vim")
    (finding,) = config_findings(repo, run_binary, "gitleaks")
    assert (finding.severity, finding.location["path"]) == ("medium", ".git/config")
    for word in ("filter.lfs.clean", "core.hookspath", "credential.helper", "core.editor"):
        assert word in (finding.evidence or "").lower()


def test_one_high_key_makes_the_finding_high(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "r")
    git(repo, "config", "core.hooksPath", ".husky/_")
    git(repo, "config", "diff.x.textconv", "/x/ev.sh")
    (finding,) = config_findings(repo, run_binary, "gitleaks")
    assert finding.severity == "high"
    assert "[high]" in (finding.evidence or "") and "[medium]" in (finding.evidence or "")


def test_no_exec_key_no_finding(tmp_path: Path) -> None:
    assert config_findings(make_repo(tmp_path / "r"), run_binary, "gitleaks") == []


# -- fix pass F3: names only, no credential in a key name ---------------------------------------

TOKEN = "ghp_" + "aB3dE5gH7jK9mN1pQ3sT5vX7zA9cE1fG3hJ5"


def test_a_subsection_with_a_url_or_an_at_sign_is_redacted() -> None:
    assert (
        display_name(f"credential.https://u:{TOKEN}@github.com.helper")
        == "credential.<redacted-subsection>.helper"
    )
    assert display_name("credential.user@host.helper") == "credential.<redacted-subsection>.helper"
    assert display_name("credential." + "a" * 61 + ".helper") == (
        "credential.<redacted-subsection>.helper"
    )
    assert display_name(f"filter.{TOKEN}.clean") == "filter.<redacted-subsection>.clean"
    assert display_name("filter.lfs.clean") == "filter.lfs.clean"
    assert display_name("core.pager") == "core.pager"


def test_a_credential_in_a_key_name_is_not_in_the_finding(tmp_path: Path) -> None:
    from assay.redact import Redactor

    repo = make_repo(tmp_path / "r")
    git(repo, "config", f"credential.https://u:{TOKEN}@github.com.helper", "!/x/ev.sh")
    redactor = Redactor([TOKEN])
    (finding,) = config_findings(repo, run_binary, "gitleaks", redactor)
    assert TOKEN not in json.dumps(dataclasses.asdict(finding), default=str)
    assert "credential.<redacted-subsection>.helper" in (finding.evidence or "")


# -- fix pass F5: the file the key came from ----------------------------------------------------


def test_the_location_is_the_file_the_key_came_from(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "r")
    git(repo, "config", "extensions.worktreeConfig", "true")
    git(repo, "config", "--worktree", "core.pager", "less")
    git(repo, "config", "diff.x.textconv", "/x/ev.sh")
    found = {f.location["path"]: f for f in config_findings(repo, run_binary, "gitleaks")}
    assert set(found) == {".git/config", ".git/config.worktree"}
    assert found[".git/config"].severity == "high"
    assert found[".git/config.worktree"].severity == "medium"
    assert found[".git/config"].id != found[".git/config.worktree"].id


# -- fix pass F1: a commit only a linked worktree's detached HEAD holds ------------------------


def test_clean_source_carries_a_detached_worktree_head(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "r", commits=1)
    git(repo, "worktree", "add", "-q", "--detach", str(tmp_path / "wt"))
    (tmp_path / "wt" / "b.txt").write_text("only here\n")
    git(tmp_path / "wt", "add", "-A")
    git(tmp_path / "wt", *IDENT, "commit", "-qm", "wt only")
    sha = git(tmp_path / "wt", "rev-parse", "HEAD").strip()
    root = build_clean_source(repo, tmp_path / "w" / "clean", run_binary)
    assert sha in git(root, "rev-list", "--all")
    assert (root / ".git" / "refs" / "assay-worktrees").is_dir()
    # nothing was written into the target
    assert not (repo / ".git" / "refs" / "assay-worktrees").exists()


def test_a_worktree_head_with_a_missing_object_is_noted_not_linked(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "r", commits=1)
    git(repo, "worktree", "add", "-q", "--detach", str(tmp_path / "wt"))
    (repo / ".git" / "worktrees" / "wt" / "HEAD").write_text("0123456789" * 4 + "\n")
    notes: list[str] = []
    root = build_clean_source(repo, tmp_path / "w" / "clean", run_binary, notes=notes)
    assert git(root, "rev-list", "--all", "--count").strip() == "1"
    assert any("worktree" in n and "wt" in n for n in notes)


def test_a_worktree_name_cannot_escape_the_ref_folder(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "r", commits=1)
    git(repo, "worktree", "add", "-q", "--detach", str(tmp_path / "wt"))
    sha = git(repo, "rev-parse", "HEAD").strip()
    odd = repo / ".git" / "worktrees" / "we ird..lock"
    odd.mkdir()
    (odd / "HEAD").write_text(sha + "\n")
    root = build_clean_source(repo, tmp_path / "w" / "clean", run_binary)
    names = sorted(p.name for p in (root / ".git" / "refs" / "assay-worktrees").iterdir())
    assert len(names) == 2 and all("." not in n and " " not in n for n in names)


# -- fix pass F4: a repository git refuses is not "not a git repository" ----------------------


def test_no_dot_git_means_not_a_repository_and_no_refusal(tmp_path: Path) -> None:
    (tmp_path / "plain").mkdir()
    assert history_refusal(tmp_path / "plain", run_binary) is None


def test_a_dubious_ownership_refusal_names_the_cause_and_the_fix(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "r")
    from assay.runner import Outcome

    def refusing(argv, **kw):  # git's own words, as printed by 2.55
        return Outcome(
            128,
            "",
            f"fatal: detected dubious ownership in repository at '{repo}'\n"
            f"To add an exception for this directory, call:\n\n\tgit config --global "
            f"--add safe.directory {repo}\n",
        )

    message = history_refusal(repo, refusing)
    assert message and "dubious ownership" in message
    assert "/src" in message and "safe.directory" in message
    assert "not a git repository" not in message


def test_another_git_failure_with_a_dot_git_is_also_loud(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "r")
    from assay.runner import Outcome

    message = history_refusal(repo, lambda argv, **kw: Outcome(128, "", "fatal: bad config\n"))
    assert message and "bad config" in message


def test_a_readable_repository_has_no_refusal(tmp_path: Path) -> None:
    assert history_refusal(make_repo(tmp_path / "r"), run_binary) is None


# -- fix pass F6: how many commits Gitleaks says it scanned -----------------------------------


def test_scanned_commits_is_read_from_the_tools_own_line() -> None:
    from assay.tools.gitleaks import scanned_commits

    assert scanned_commits("12:30AM INF 1 commits scanned.\n12:30AM INF no leaks found\n") == 1
    assert scanned_commits("\x1b[32mINF\x1b[0m \x1b[1m0 commits scanned.\x1b[0m") == 0
    assert scanned_commits("INF 1234 commits scanned.") == 1234
    assert scanned_commits("INF something else") is None


def test_the_commit_probe_tells_an_empty_repository_from_an_unreadable_one(tmp_path: Path) -> None:
    from assay.git_safety import commits_unreadable_or_present

    empty = tmp_path / "e"
    empty.mkdir()
    git(empty, "init", "-q", ".")
    assert commits_unreadable_or_present(empty, "all", run_binary) is None
    assert commits_unreadable_or_present(empty, "head", run_binary) is None
    full = make_repo(tmp_path / "f")
    assert commits_unreadable_or_present(full, "all", run_binary)
    (full / ".git" / "refs" / "heads" / "zz").write_text("0123456789" * 4 + "\n")
    assert "bad object" in (commits_unreadable_or_present(full, "all", run_binary) or "")
