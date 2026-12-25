"""triggers S2 (criteria 26-40): `assay hook install|uninstall|status`.

Every test builds temporary git repositories and runs with a temporary `HOME` and `ASSAY_HOME`:
no real hook, `~/.gitconfig` or `~/.assay` is read or written. The hooks run under the real `sh`
with a fake `assay` executable that records what it receives."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from assay import cli_triggers
from assay.cli import app
from assay.runner import run_binary
from assay.triggers import hookfile
from tests.conftest import git

ROOT = Path(__file__).parent.parent
FOREIGN = '#!/bin/sh\necho foreign hook ran >> "$FOREIGN_LOG"\nexit ${FOREIGN_EXIT:-0}\n'


@pytest.fixture(autouse=True)
def _temp_home(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A temporary HOME (so a global git config is ours to write) and a temporary git identity."""
    home = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("HOME", str(home))
    for var in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_CONFIG_GLOBAL"):
        monkeypatch.delenv(var, raising=False)
    return home


@pytest.fixture
def fake_assay(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An `assay` that records its arguments and stdin, installed as the hook's executable."""
    exe = tmp_path / "bin dir" / "assay"  # a space: the hook must quote the path
    exe.parent.mkdir()
    exe.write_text(
        '#!/bin/sh\necho "$@" >> "$ASSAY_LOG"\ncat >> "$ASSAY_LOG.stdin"\nexit ${ASSAY_EXIT:-0}\n'
    )
    exe.chmod(0o755)
    monkeypatch.setattr(hookfile, "assay_executable", lambda: str(exe))
    return exe


@pytest.fixture
def repo(tmp_path: Path, fake_assay: Path) -> Path:
    path = tmp_path / "repo-with-a-distinctive-name"
    path.mkdir()
    git(path, "init", "-q", "-b", "main")
    (path / "a.py").write_text("x = 1\n")
    git(path, "add", "a.py")
    git(path, "commit", "-q", "-m", "first")
    return path


def hooks(repo: Path) -> Path:
    return repo / ".git" / "hooks"


def cli(*args: str):
    return CliRunner().invoke(app, ["hook", *args])


def tree_bytes(*roots: Path) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    for root in roots:
        for path in sorted(root.rglob("*")) if root.is_dir() else [root]:
            if path.is_file() and not path.is_symlink():
                out[str(path)] = path.read_bytes()
    return out


def foreign_hook(repo: Path, event: str = "pre-push", text: str = FOREIGN) -> Path:
    path = hooks(repo) / event
    path.write_text(text)
    path.chmod(0o755)
    return path


def remote_for(tmp_path: Path, repo: Path) -> Path:
    bare = tmp_path / "remote.git"
    subprocess.run(["git", "init", "-q", "--bare", str(bare)], check=True)
    git(repo, "remote", "add", "origin", str(bare))
    return bare


def push(repo: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), "push", "-q", "origin", "main"],
        capture_output=True,
        text=True,
        env={**os.environ, **env},
    )


# -- criterion 26: install writes the hook ------------------------------------------------------


def test_install_writes_an_executable_pre_push_hook_and_prints_its_path(repo: Path, fake_assay):
    res = cli("install", str(repo))
    assert res.exit_code == 0, res.output
    hook = hooks(repo) / "pre-push"
    assert res.output.strip() == str(hook.resolve()) or res.output.strip() == str(hook)
    assert hook.stat().st_mode & 0o777 == 0o755
    lines = hook.read_text().splitlines()
    assert lines[0] == "#!/bin/sh"
    assert lines[1] == "# assay-hook v1 (managed by assay; remove with: assay hook uninstall)"
    assert not (hooks(repo) / "post-commit").exists()


def test_install_events_writes_each_requested_event(repo: Path):
    res = cli("install", str(repo), "--events", "pre-push,post-commit")
    assert res.exit_code == 0, res.output
    assert (hooks(repo) / "pre-push").is_file() and (hooks(repo) / "post-commit").is_file()
    assert cli("install", str(repo), "--events", "pre-merge").exit_code == 2


def test_install_default_events_come_from_the_global_triggers_block(repo: Path):
    home = Path(os.environ["ASSAY_HOME"])
    home.mkdir(parents=True, exist_ok=True)
    (home / "config.yaml").write_text("triggers:\n  events: [post-commit]\n")
    assert cli("install", str(repo)).exit_code == 0
    assert (hooks(repo) / "post-commit").is_file() and not (hooks(repo) / "pre-push").exists()


def test_the_installed_hooks_work_in_a_real_push_and_a_real_commit(
    tmp_path: Path, repo: Path, fake_assay: Path
):
    assert cli("install", str(repo), "--events", "pre-push,post-commit").exit_code == 0
    log = tmp_path / "assay.log"
    env = {"ASSAY_LOG": str(log)}
    remote_for(tmp_path, repo)
    done = push(repo, env)
    assert done.returncode == 0, done.stderr
    calls = log.read_text().splitlines()
    top = str(repo.resolve())
    assert any(
        c.startswith("hook run --from-hook --event pre-push --repo ")
        and c.split("--repo ")[1].split(" ")[0] == top
        for c in calls
    ), calls
    assert "refs/heads/main" in Path(f"{log}.stdin").read_text()  # the ref lines reached assay
    (repo / "b.py").write_text("y = 2\n")
    git(repo, "add", "b.py")
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-q", "-m", "second"],
        check=True,
        env={**os.environ, **env, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
             "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"},
    )  # fmt: skip
    assert any("--event post-commit" in c for c in log.read_text().splitlines())


# -- criterion 27: core.hooksPath --------------------------------------------------------------


def test_a_local_core_hooks_path_refuses_and_prints_the_line_to_add_by_hand(repo: Path, tmp_path):
    other = tmp_path / "shared-hooks"
    other.mkdir()
    git(repo, "config", "core.hooksPath", str(other))
    before = tree_bytes(repo / ".git" / "config", other, hooks(repo))
    res = cli("install", str(repo))
    assert res.exit_code == 2
    assert "core.hooksPath is set (" in res.output and str(other.resolve()) in res.output
    assert "assay will not edit git config or write there. Add this line to your hook by hand:" in (
        res.output
    )
    assert "hook run --from-hook --event pre-push" in res.output
    assert tree_bytes(repo / ".git" / "config", other, hooks(repo)) == before
    assert not (other / "pre-push").exists()


def test_a_global_core_hooks_path_refuses_too(repo: Path, tmp_path: Path, _temp_home: Path):
    other = tmp_path / "global-hooks"
    other.mkdir()
    (_temp_home / ".gitconfig").write_text(f"[core]\n\thooksPath = {other}\n")
    res = cli("install", str(repo))
    assert res.exit_code == 2 and "core.hooksPath is set" in res.output
    assert not (other / "pre-push").exists() and not (hooks(repo) / "pre-push").exists()
    status = json.loads(cli("status", str(repo), "--json").output)
    assert status["hooks_path"] is not None


# -- criterion 28, 29, 30: a foreign hook ---------------------------------------------------------


def test_a_foreign_hook_is_never_overwritten_without_chain(repo: Path):
    foreign_hook(repo)
    before = tree_bytes(hooks(repo))
    res = cli("install", str(repo))
    assert res.exit_code == 2
    assert (
        "pre-push already exists and is not Assay's; rerun with --chain to keep it, "
        "or remove it first"
    ) in res.output
    assert tree_bytes(hooks(repo)) == before


def test_one_foreign_event_stops_the_whole_install_untouched(repo: Path):
    foreign_hook(repo, "post-commit")
    before = tree_bytes(hooks(repo))
    assert cli("install", str(repo), "--events", "pre-push,post-commit").exit_code == 2
    assert tree_bytes(hooks(repo)) == before and not (hooks(repo) / "pre-push").exists()


def test_chain_moves_the_foreign_hook_with_its_mode_and_writes_ours(repo: Path):
    foreign = foreign_hook(repo)
    foreign.chmod(0o750)
    res = cli("install", str(repo), "--chain")
    assert res.exit_code == 0, res.output
    kept = hooks(repo) / "pre-push.pre-assay"
    assert kept.read_text() == FOREIGN and kept.stat().st_mode & 0o777 == 0o750
    assert hookfile.is_ours((hooks(repo) / "pre-push").read_text())


def test_chain_with_an_occupied_pre_assay_exits_2_and_changes_nothing(repo: Path):
    foreign_hook(repo)
    (hooks(repo) / "pre-push.pre-assay").write_text("#!/bin/sh\n")
    before = tree_bytes(hooks(repo))
    res = cli("install", str(repo), "--chain")
    assert res.exit_code == 2 and "pre-push.pre-assay already exists" in res.output
    assert tree_bytes(hooks(repo)) == before


def test_a_chained_foreign_hook_runs_first_and_its_failure_stops_the_push(
    tmp_path: Path, repo: Path
):
    foreign_hook(repo)
    assert cli("install", str(repo), "--chain").exit_code == 0
    remote_for(tmp_path, repo)
    log, flog = tmp_path / "assay.log", tmp_path / "foreign.log"
    env = {"ASSAY_LOG": str(log), "FOREIGN_LOG": str(flog)}
    failed = push(repo, {**env, "FOREIGN_EXIT": "1"})
    assert failed.returncode != 0 and flog.exists() and not log.exists()  # assay did not run
    ok = push(repo, {**env, "FOREIGN_EXIT": "0"})
    assert ok.returncode == 0 and log.exists()


def test_the_chained_hook_and_assay_receive_the_same_stdin_lines(tmp_path: Path, repo: Path):
    foreign_hook(repo, text='#!/bin/sh\ncat > "$FOREIGN_LOG.stdin"\nexit 0\n')  # reads all of stdin
    assert cli("install", str(repo), "--chain").exit_code == 0
    remote_for(tmp_path, repo)
    log, flog = tmp_path / "assay.log", tmp_path / "foreign.log"
    assert push(repo, {"ASSAY_LOG": str(log), "FOREIGN_LOG": str(flog)}).returncode == 0
    seen_by_foreign = Path(f"{flog}.stdin").read_text()
    assert seen_by_foreign.startswith("refs/heads/main ")
    assert Path(f"{log}.stdin").read_text() == seen_by_foreign


# -- criterion 31: idempotent, versions ------------------------------------------------------------


def test_installing_twice_says_already_installed_and_does_not_rewrite(repo: Path):
    assert cli("install", str(repo)).exit_code == 0
    hook = hooks(repo) / "pre-push"
    before_mtime = hook.stat().st_mtime_ns
    res = cli("install", str(repo))
    assert res.exit_code == 0 and "already installed" in res.output
    assert hook.stat().st_mtime_ns == before_mtime


def test_an_older_version_of_our_hook_is_rewritten(repo: Path, fake_assay: Path):
    old = (
        "#!/bin/sh\n# assay-hook v0 (managed by assay; remove with: assay hook uninstall)\nexit 0\n"
    )
    foreign_hook(repo, text=old)
    res = cli("install", str(repo))
    assert res.exit_code == 0, res.output
    assert (hooks(repo) / "pre-push").read_text() == hookfile.render("pre-push", str(fake_assay))


def test_an_edited_hook_of_ours_is_not_overwritten_by_install(repo: Path):
    cli("install", str(repo))
    hook = hooks(repo) / "pre-push"
    hook.write_text(hook.read_text() + "echo mine\n")
    res = cli("install", str(repo))
    assert res.exit_code == 2 and "was edited" in res.output and "echo mine" in hook.read_text()


# -- criterion 32: no git config ----------------------------------------------------------------


def test_install_and_uninstall_never_run_git_config_or_touch_configs_and_other_hooks(
    repo: Path, _temp_home: Path, monkeypatch: pytest.MonkeyPatch
):
    (_temp_home / ".gitconfig").write_text("[user]\n\tname = t\n")
    other = hooks(repo) / "commit-msg"
    other.write_text("#!/bin/sh\nexit 0\n")
    watched = [repo / ".git" / "config", _temp_home / ".gitconfig", other]
    before = tree_bytes(*watched)
    argvs: list[list[str]] = []

    def spy(argv, **kw):  # type: ignore[no-untyped-def]
        argvs.append(list(argv))
        return run_binary(argv, **kw)

    monkeypatch.setattr(cli_triggers, "run_binary", spy)
    assert cli("install", str(repo), "--events", "pre-push").exit_code == 0
    assert cli("uninstall", str(repo)).exit_code == 0
    assert argvs and all("config" not in a[3:5] and a[3] == "rev-parse" for a in argvs)
    assert tree_bytes(*watched) == before
    assert not (hooks(repo) / "post-commit").exists()


# -- criterion 33, 34: what the hook holds, and a vanished executable -----------------------------


def test_the_hook_holds_the_installers_absolute_path_and_nothing_from_the_repository(
    repo: Path, fake_assay: Path
):
    (repo / "assay.yaml").write_text("hunt:\n  model: do-not-copy-me\n")
    git(repo, "config", "user.name", "do-not-copy-me-either")
    cli("install", str(repo))
    text = (hooks(repo) / "pre-push").read_text()
    assert f"ASSAY='{fake_assay}'" in text
    assert str(repo) not in text and "distinctive" not in text and "do-not-copy-me" not in text
    assert '--repo "$(git rev-parse --show-toplevel)"' in text
    assert hookfile.recorded_executable(text) == str(fake_assay)


def test_a_vanished_executable_makes_the_hook_say_so_and_exit_0(tmp_path: Path, repo: Path):
    cli("install", str(repo), "--events", "pre-push,post-commit")
    exe = Path(hookfile.recorded_executable((hooks(repo) / "pre-push").read_text()))  # type: ignore[arg-type]
    exe.unlink()
    for event in ("pre-push", "post-commit"):
        done = subprocess.run(
            [str(hooks(repo) / event), "origin", "url"],
            cwd=repo,
            input="refs/heads/main " + "a" * 40 + " refs/heads/main " + "0" * 40 + "\n",
            capture_output=True,
            text=True,
        )
        assert done.returncode == 0
        assert f"assay: {exe} not found; hook skipped" in done.stderr


def test_assay_hook_0_makes_the_installed_hook_exit_0_without_running_assay(
    tmp_path: Path, repo: Path
):
    cli("install", str(repo))
    log = tmp_path / "assay.log"
    done = subprocess.run(
        [str(hooks(repo) / "pre-push")],
        cwd=repo,
        input="",
        capture_output=True,
        text=True,
        env={**os.environ, "ASSAY_HOOK": "0", "ASSAY_LOG": str(log)},
    )
    assert done.returncode == 0 and not log.exists()


# -- criterion 35: dry run ----------------------------------------------------------------------


def test_dry_run_prints_path_and_content_and_writes_nothing(repo: Path, fake_assay: Path):
    before = tree_bytes(hooks(repo))
    res = cli("install", str(repo), "--events", "pre-push,post-commit", "--dry-run")
    assert res.exit_code == 0
    assert hookfile.render("pre-push", str(fake_assay)) in res.output
    assert hookfile.render("post-commit", str(fake_assay)) in res.output
    assert str(hooks(repo) / "pre-push") in res.output.replace(
        str(hooks(repo).resolve()), str(hooks(repo))
    )
    assert tree_bytes(hooks(repo)) == before
    assert not (hooks(repo) / "pre-push").exists()


# -- criterion 36, 37: uninstall ----------------------------------------------------------------


def test_uninstall_removes_only_ours_and_restores_the_chained_hook(repo: Path):
    foreign_hook(repo)
    cli("install", str(repo), "--chain")
    res = cli("uninstall", str(repo))
    assert res.exit_code == 0, res.output
    assert (hooks(repo) / "pre-push").read_text() == FOREIGN
    assert not (hooks(repo) / "pre-push.pre-assay").exists()
    assert (hooks(repo) / "pre-push").stat().st_mode & 0o111


def test_uninstall_without_ours_is_not_installed_exit_0_and_leaves_a_foreign_hook(repo: Path):
    assert "not installed" in cli("uninstall", str(repo)).output
    foreign_hook(repo)
    res = cli("uninstall", str(repo))
    assert res.exit_code == 0 and "not installed" in res.output
    assert (hooks(repo) / "pre-push").read_text() == FOREIGN


def test_uninstall_only_touches_the_requested_events(repo: Path):
    cli("install", str(repo), "--events", "pre-push,post-commit")
    assert cli("uninstall", str(repo), "--events", "post-commit").exit_code == 0
    assert (hooks(repo) / "pre-push").is_file() and not (hooks(repo) / "post-commit").exists()


def test_an_edited_hook_needs_force_to_be_uninstalled(repo: Path):
    cli("install", str(repo))
    hook = hooks(repo) / "pre-push"
    hook.write_text(hook.read_text() + "echo mine\n")
    res = cli("uninstall", str(repo))
    assert res.exit_code == 2 and "pre-push was edited; use --force to remove it" in res.output
    assert hook.exists()
    assert cli("uninstall", str(repo), "--force").exit_code == 0 and not hook.exists()


# -- criterion 38: status -----------------------------------------------------------------------


def test_status_names_each_event_state_and_json_carries_the_same(repo: Path):
    cli("install", str(repo), "--events", "pre-push")
    foreign_hook(repo, "post-commit")
    states = json.loads(cli("status", str(repo), "--json").output)["events"]
    assert states == {"pre-push": "installed", "post-commit": "foreign"}
    text = cli("status", str(repo)).output
    assert "pre-push: installed" in text and "post-commit: foreign" in text

    (hooks(repo) / "post-commit").unlink()
    foreign_hook(repo, "pre-push", text=FOREIGN)  # replaces ours: foreign
    cli("install", str(repo), "--chain")
    assert json.loads(cli("status", str(repo), "--json").output)["events"]["pre-push"] == "chained"
    hook = hooks(repo) / "pre-push"
    hook.write_text(hook.read_text() + "# edit\n")
    assert json.loads(cli("status", str(repo), "--json").output)["events"]["pre-push"] == "edited"
    hook.unlink()
    assert json.loads(cli("status", str(repo), "--json").output)["events"]["pre-push"] == "absent"


def test_status_shows_core_hooks_path_when_set(repo: Path, tmp_path: Path):
    other = tmp_path / "elsewhere"
    other.mkdir()
    git(repo, "config", "core.hooksPath", str(other))
    res = cli("status", str(repo))
    assert res.exit_code == 0 and "core.hooksPath:" in res.output and "elsewhere" in res.output


# -- criterion 39: not a git work tree ------------------------------------------------------------


def test_outside_a_git_work_tree_every_subcommand_exits_2(tmp_path: Path):
    plain = tmp_path / "plain"
    plain.mkdir()
    bare = tmp_path / "bare.git"
    subprocess.run(["git", "init", "-q", "--bare", str(bare)], check=True)
    for target in (plain, bare):
        for sub in ("install", "uninstall", "status"):
            res = cli(sub, str(target))
            assert res.exit_code == 2 and "not a git work tree" in res.output, (sub, target)


# -- criterion 40: the docs -----------------------------------------------------------------------


def test_the_docs_cover_the_hook_its_exit_codes_and_the_safety_notes():
    page = (ROOT / "docs" / "integrations" / "triggers.md").read_text()
    for needle in (
        "assay hook install",
        "assay hook uninstall",
        "assay hook status",
        "--no-verify",
        "ASSAY_HOOK=0",
        "always exits 0",
        "~/.assay/config.yaml",
        "refused in a repository's `assay.yaml`",
        "`PATH`",
        "Exit codes",
        "core.hooksPath",
        "--chain",
    ):
        assert needle in page, needle
    cli_page = (ROOT / "docs" / "integrations" / "cli.md").read_text()
    assert "assay hook" in cli_page and "triggers.md" in cli_page
