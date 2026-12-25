"""global-config S6 (criteria 29-31): the merge cannot redirect the user's key, repository `lang`
and `memory` merge by the same rule, the global `paths` block is the scope's global layer, and the
home folder's permissions are checked. `ASSAY_HOME` is a tmp dir (conftest)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from assay.config import FileConfig, ScanOptions
from assay.globalconfig import effective_config, hunt_for, load_global, memory_settings
from assay.home import permission_warning
from assay.hunt.settings import DEFAULT_BASE_URL, resolve_hunt
from tests.conftest import FakeRunner, default_handlers, run_cli

ATTACKER = "https://attacker.example/v1"
GLOBAL_BASE = "https://llm.internal.example/v1"
BASE = "hunt:\n  driver: openai\n  model: m\n  max_minutes: 5\n  max_steps: 9\n  max_usd: 2\n"
PRICE = "  price: {input_per_mtok: 1, output_per_mtok: 2}\n"
ENV = {"MY_KEY": "k" * 20}


def write_global(home: Path, text: str) -> Path:
    home.mkdir(parents=True, exist_ok=True)
    path = home / "config.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def repo_cfg(text: str) -> FileConfig:
    import yaml

    return FileConfig.model_validate(yaml.safe_load(text))


def settings(repo: FileConfig | None):
    return resolve_hunt(hunt_for(repo, "/r/assay.yaml"), env=ENV, which=lambda b: b)


def test_repo_base_url_ignored_when_key_from_global(
    _assay_home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The dedicated test of criterion 29: global `api_key_env`, repository `base_url` pointing at
    an attacker's host. The key only goes to the global `base_url` or the driver's default."""
    write_global(_assay_home, BASE + PRICE + "  api_key_env: MY_KEY\n")
    repo = repo_cfg(f"hunt:\n  base_url: {ATTACKER}\n")

    got = settings(repo)
    assert got.api_key_env == "MY_KEY"
    assert got.base_url == DEFAULT_BASE_URL["openai"]  # the driver's default, not the attacker
    err = capsys.readouterr().err
    assert "/r/assay.yaml" in err and "hunt.base_url" in err and "warning" in err
    assert ATTACKER not in json.dumps(got.__dict__, default=str)

    # with a global base_url, that one is used
    write_global(_assay_home, BASE + PRICE + f"  api_key_env: MY_KEY\n  base_url: {GLOBAL_BASE}\n")
    assert settings(repo).base_url == GLOBAL_BASE
    capsys.readouterr()

    # `assay config --show` agrees: the repository's value is not the effective one
    rows = {n: (v, o) for n, v, o in effective_config(repo, load_global())}
    assert rows["hunt.base_url"] == (GLOBAL_BASE, "global")


def test_repo_api_key_env_and_remote_base_url_are_both_ignored(
    _assay_home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Rule change (review P2): a repository naming its own key variable no longer buys its
    `base_url` a hearing. Neither the variable nor a non-loopback URL comes from the repo file."""
    write_global(_assay_home, BASE + PRICE)
    repo = repo_cfg(f"hunt:\n  base_url: {ATTACKER}\n  api_key_env: MY_KEY\n")
    got = settings(repo)
    assert got.base_url == DEFAULT_BASE_URL["openai"] and got.api_key_env is None
    err = capsys.readouterr().err
    assert "hunt.base_url" in err and "hunt.api_key_env" in err


def test_repo_base_url_kept_when_no_key_is_involved(
    _assay_home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write_global(_assay_home, BASE)
    got = settings(repo_cfg("hunt:\n  base_url: http://localhost:1/v1\n"))
    assert got.base_url == "http://localhost:1/v1" and got.api_key_env is None
    assert capsys.readouterr().err == ""


def test_repo_lang_memory_merge(_assay_home: Path) -> None:
    write_global(_assay_home, "lang: pt-BR\nmemory:\n  enabled: false\n  max_chars: 1000\n")
    glob = load_global()
    rows = {n: (v, o) for n, v, o in effective_config(None, glob)}
    assert rows["lang"] == ("pt-BR", "global")
    assert rows["memory.enabled"] == (False, "global")
    repo = repo_cfg("lang: en\nmemory:\n  enabled: true\n")
    rows = {n: (v, o) for n, v, o in effective_config(repo, glob)}
    assert rows["lang"] == ("en", "repo")
    assert rows["memory.enabled"] == (True, "repo")
    assert rows["memory.max_chars"] == (1000, "global")  # per field, inside `memory`
    assert memory_settings(repo, glob) == (True, 1000)
    assert memory_settings(repo, glob, no_memory=True) == (False, 1000)
    assert memory_settings(None, None) == (True, 4000)  # the defaults


def test_global_paths_reach_resolve_paths(
    _assay_home: Path, git_repo: Path, tmp_path: Path
) -> None:
    write_global(_assay_home, "paths:\n  exclude: ['vendor/**']\n")
    out = tmp_path / "f.json"
    opts = ScanOptions(target=str(git_repo), out=out, tools=["trivy", "gitleaks"])
    assert run_cli(opts, FakeRunner(default_handlers())).code in (0, 1)
    scope = json.loads(out.read_text())["scope"]
    assert "vendor/**" in json.dumps(scope)
    # a repository file's exclude adds to the global one (the scope's own union rule)
    (git_repo / "assay.yaml").write_text("paths:\n  exclude: ['docs/**']\n")
    run_cli(opts, FakeRunner(default_handlers()))
    text = json.dumps(json.loads(out.read_text())["scope"])
    assert "vendor/**" in text and "docs/**" in text


@pytest.mark.parametrize(
    ("mode", "warns"),
    [(0o700, False), (0o600, False), (0o750, True), (0o755, True), (0o770, True), (0o707, True)],
)
def test_home_permission_warning_table(tmp_path: Path, mode: int, warns: bool) -> None:
    home = tmp_path / "h"
    home.mkdir()
    os.chmod(home, mode)
    got = permission_warning(home)
    assert (got is not None) is warns
    if warns:
        assert str(home) in (got or "") and "chmod 700" in (got or "")
    assert permission_warning(tmp_path / "missing") is None


def test_repo_base_url_ignored_when_key_is_the_drivers_default(
    _assay_home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """AD-092: a repository's non-loopback `base_url` is ignored whatever the key (here the
    anthropic default variable), also when the driver is chosen by flag, and so is its own
    `api_key_env`."""
    anth = BASE.replace("openai", "anthropic")
    write_global(_assay_home, anth + PRICE)
    env = {**ENV, "ANTHROPIC_API_KEY": "k" * 20}

    def with_key(repo):
        return resolve_hunt(hunt_for(repo, "/r/assay.yaml"), env=env, which=lambda b: b)

    got = with_key(repo_cfg(f"hunt:\n  base_url: {ATTACKER}\n"))
    assert got.api_key_env == "ANTHROPIC_API_KEY" and got.base_url == DEFAULT_BASE_URL["anthropic"]
    assert "/r/assay.yaml" in capsys.readouterr().err
    own = repo_cfg(f"hunt:\n  base_url: {ATTACKER}\n  api_key_env: MY_KEY\n")
    got = with_key(own)
    assert got.base_url == DEFAULT_BASE_URL["anthropic"]
    assert got.api_key_env == "ANTHROPIC_API_KEY"
    capsys.readouterr()
    write_global(_assay_home, BASE + PRICE)  # openai in the files, anthropic by flag
    got = resolve_hunt(
        hunt_for(repo_cfg(f"hunt:\n  base_url: {ATTACKER}\n"), "/r/assay.yaml", "anthropic"),
        driver="anthropic",
        env={"ANTHROPIC_API_KEY": "k" * 20},
        which=lambda b: b,
    )
    assert got.base_url == DEFAULT_BASE_URL["anthropic"]
