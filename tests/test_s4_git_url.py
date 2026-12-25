"""S4: a git URL target, at the asked commit, read-only (criteria 27-29)."""

from __future__ import annotations

import base64
import json
import os
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

from assay.checkout import github_auth_env, strip_credentials
from assay.config import ScanOptions
from assay.runner import Outcome, run_binary, tool_env
from tests.conftest import EMPTY_TRIVY, FakeRunner, git, run_cli, trivy_handler

TOKEN = "ghp_FAKEtokenFAKEtokenFAKEtokenFAKEtok00"


@pytest.fixture
def upstream(tmp_path: Path) -> dict[str, str]:
    """A repo with two commits on `main` and a branch `feature` one commit ahead."""
    repo = tmp_path / "upstream"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    (repo / "a.txt").write_text("1\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "one")
    first = git(repo, "rev-parse", "HEAD")
    (repo / "a.txt").write_text("2\n")
    git(repo, "commit", "-qam", "two")
    head = git(repo, "rev-parse", "HEAD")
    git(repo, "checkout", "-q", "-b", "feature")
    (repo / "b.txt").write_text("3\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "three")
    feature = git(repo, "rev-parse", "HEAD")
    git(repo, "checkout", "-q", "main")
    return {"url": f"file://{repo}", "first": first, "head": head, "feature": feature}


class Probe:
    """A trivy stand-in that records what it saw of the checkout."""

    def __init__(self) -> None:
        self.path: Path | None = None
        self.writable: bool | None = None
        self.history: str | None = None

    def __call__(self, argv: list[str]) -> Outcome:
        if argv[1] == "--version":
            return Outcome(0, "Version: 0.74.0")
        self.path = Path(argv[-1])
        self.writable = os.access(self.path / "a.txt", os.W_OK) or os.access(self.path, os.W_OK)
        self.history = run_binary(["git", "-C", str(self.path), "log", "--format=%s"]).stdout
        return Outcome(0, EMPTY_TRIVY)


def scan(target: str, tmp: Path, runner: FakeRunner, ref: str | None = None):
    out = tmp / "f.json"
    opts = ScanOptions(target=target, ref=ref, out=out, tools=["trivy"])
    result = run_cli(opts, runner)
    doc = json.loads(out.read_text()) if out.exists() else None
    return doc, result


# criterion 27
def test_url_is_cloned_full_history_outside_cwd_read_only_and_removed(
    upstream: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    cwd = tmp_path / "work"
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    probe = Probe()
    doc, result = scan(upstream["url"], tmp_path, FakeRunner({"trivy": probe}))
    assert result.code == 0, result.err
    assert probe.path is not None
    assert not probe.path.resolve().is_relative_to(cwd.resolve())
    assert probe.writable is False
    assert probe.history is not None and probe.history.split() == ["two", "one"]
    assert not probe.path.exists()
    assert doc["target"]["commit"] == upstream["head"]
    assert doc["target"]["source"] == upstream["url"]


def test_ref_full_sha_is_the_examined_commit(upstream: dict[str, str], tmp_path: Path):
    doc, _ = scan(upstream["url"], tmp_path, FakeRunner({"trivy": Probe()}), upstream["first"])
    assert doc["target"]["commit"] == upstream["first"]
    assert doc["target"]["ref"] == upstream["first"]


def test_ref_branch_resolves_to_its_sha(upstream: dict[str, str], tmp_path: Path):
    doc, _ = scan(upstream["url"], tmp_path, FakeRunner({"trivy": Probe()}), "feature")
    assert doc["target"]["commit"] == upstream["feature"]


def test_checkout_removed_when_the_scan_fails(upstream: dict[str, str], tmp_path: Path):
    seen: dict[str, Path] = {}

    def boom(argv: list[str]) -> Outcome:
        seen["path"] = Path(argv[-1])
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        scan(upstream["url"], tmp_path, FakeRunner({"trivy": boom}))
    assert not seen["path"].exists()
    assert not seen["path"].parent.exists()


def test_local_path_with_ref_is_a_usage_error(tmp_path: Path):
    _, result = scan(str(tmp_path), tmp_path, FakeRunner({"trivy": Probe()}), "main")
    assert result.code == 2


# criterion 28
def test_unreachable_url_exits_2_without_file(tmp_path: Path):
    doc, result = scan(f"file://{tmp_path}/nope.git", tmp_path, FakeRunner({"trivy": Probe()}))
    assert result.code == 2
    assert doc is None
    assert result.err.startswith("assay: error: cannot clone")
    assert len(result.err.strip().splitlines()) == 1


def test_unknown_ref_exits_2(upstream: dict[str, str], tmp_path: Path):
    doc, result = scan(upstream["url"], tmp_path, FakeRunner({"trivy": Probe()}), "no-such-ref")
    assert result.code == 2
    assert "no-such-ref" in result.err
    assert doc is None


def test_error_message_has_no_credentials_nor_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setenv("GITHUB_TOKEN", TOKEN)
    url = "https://alice:s3cr3tpassw0rd@127.0.0.1:9/repo.git"
    _, result = scan(url, tmp_path, FakeRunner({"trivy": Probe()}))
    assert result.code == 2
    assert "s3cr3tpassw0rd" not in result.err
    assert "alice" not in result.err
    assert TOKEN not in result.err
    assert "https://127.0.0.1:9/repo.git" in result.err


def test_strip_credentials():
    assert strip_credentials("https://u:p@github.com/o/r.git") == "https://github.com/o/r.git"
    assert strip_credentials("https://github.com/o/r") == "https://github.com/o/r"
    assert strip_credentials("git@github.com:o/r.git") == "git@github.com:o/r.git"


# criterion 29
def test_token_goes_only_to_the_clone_command(
    upstream: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setenv("GITHUB_TOKEN", TOKEN)
    github_url = "https://github.com/example/repo.git"

    class Recorder(FakeRunner):
        def __call__(
            self,
            argv: Sequence[str],
            *,
            cwd: Path | None = None,
            timeout: float = 0,
            extra_env: Mapping[str, str] | None = None,
        ) -> Outcome:
            argv = [upstream["url"] if a == github_url else a for a in argv]
            return super().__call__(argv, cwd=cwd, timeout=timeout, extra_env=extra_env)

    runner = Recorder({"trivy": trivy_handler(EMPTY_TRIVY)})
    _, result = scan(github_url, tmp_path, runner)
    assert result.code == 0, result.err
    basic = base64.b64encode(f"x-access-token:{TOKEN}".encode()).decode()
    with_token = [
        (call, env)
        for call, env in zip(runner.calls, runner.envs, strict=True)
        if env and any(basic in v or TOKEN in v for v in env.values())
    ]
    assert len(with_token) == 1
    assert with_token[0][0][:2] == ["git", "clone"]
    assert all(TOKEN not in " ".join(c) and basic not in " ".join(c) for c in runner.calls)
    names = {"HOME", "TRIVY_CACHE_DIR", "GIT_ALLOW_PROTOCOL", "GIT_TERMINAL_PROMPT"}
    scans = [e for c, e in zip(runner.calls, runner.envs, strict=True) if c[:2] == ["trivy", "fs"]]
    assert scans and all(set(e or {}) == names for e in scans)


def test_scanner_environment_never_carries_the_token(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("GITHUB_TOKEN", TOKEN)
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "x" * 20)
    env = tool_env()
    assert set(env) <= {
        "PATH",
        "HOME",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_KEY_0",
        "GIT_CONFIG_VALUE_0",
    }
    assert env.get("GIT_CONFIG_KEY_0") == "core.fsmonitor"  # the only git config, no credential
    assert TOKEN not in " ".join(env.values())


def test_github_auth_env_only_for_github_https():
    env = {"GITHUB_TOKEN": TOKEN}
    assert github_auth_env("https://github.com/o/r.git", env)["GIT_CONFIG_KEY_0"] == (
        "http.https://github.com/.extraheader"
    )
    assert github_auth_env("https://gitlab.com/o/r.git", env) == {}
    assert github_auth_env("https://github.com/o/r.git", {}) == {}
