"""global-config S4 (criteria 16-21, 32): the wizards. Every test runs with `ASSAY_HOME` in a tmp
dir (conftest). Questions are answered through `CliRunner` input; the terminal check and the
recipe test's Docker are the two seams."""

from __future__ import annotations

import stat
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from assay.cli import app
from assay.config import load_config
from assay.init_wizard import InitDeps, detect_lockfiles
from tests.test_s5_dynamic import FakeClock, FakeDocker

runner = CliRunner()

KEY_SHAPE = "sk-ant-api03-" + "x" * 30  # a key value pasted by mistake (a test string only)


@pytest.fixture
def tty(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("assay.wizard.stdin_is_tty", lambda: True)
    monkeypatch.setattr("assay.init_wizard.stdin_is_tty", lambda: True)


def lines(*answers: str) -> str:
    return "\n".join(answers) + "\n"


def global_file(home: Path) -> dict[str, Any]:
    return yaml.safe_load((home / "config.yaml").read_text())


# -- C16: the config wizard --------------------------------------------------------------------


def test_config_wizard_asks_and_writes(
    tty: None, _assay_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "set-in-this-shell")
    answers = lines(
        "anthropic",  # driver
        "claude-sonnet-5-5",  # model
        "20",  # minutes
        "30",  # steps
        "",  # base url: default
        "3",  # price input
        "15",  # price output
        "4",  # max usd
        "",  # key variable: the default ANTHROPIC_API_KEY
        "pt-BR",  # language
        "all",  # tools
        "y",  # scan test folders
        "",  # presets to skip: none
        "y",  # write
    )
    result = runner.invoke(app, ["config"], input=answers)
    assert result.exit_code == 0, result.output
    for question in ("Driver", "Model", "minutes", "steps", "Price", "USD per hunt", "Environment"):
        assert question in result.output
    assert "Language" in result.output and "Tools" in result.output
    data = global_file(_assay_home)
    assert data["hunt"] == {
        "driver": "anthropic",
        "model": "claude-sonnet-5-5",
        "max_minutes": 20.0,
        "max_steps": 30,
        "max_usd": 4.0,
        "api_key_env": "ANTHROPIC_API_KEY",
        "price": {"input_per_mtok": 3.0, "output_per_mtok": 15.0},
    }
    assert data["lang"] == "pt-BR" and "tools" not in data
    assert stat.S_IMODE((_assay_home / "config.yaml").stat().st_mode) == 0o600
    assert "set-in-this-shell" not in (_assay_home / "config.yaml").read_text()


def test_config_wizard_keeps_keys_it_does_not_ask(tty: None, _assay_home: Path) -> None:
    _assay_home.mkdir(parents=True, exist_ok=True)
    (_assay_home / "config.yaml").write_text("fail_on: low\npaths:\n  exclude: ['vendor/**']\n")
    answers = lines("claude-code", "m", "5", "9", "2", "en", "all", "y", "", "y")
    result = runner.invoke(app, ["config"], input=answers)
    assert result.exit_code == 0, result.output
    data = global_file(_assay_home)
    assert data["fail_on"] == "low" and data["paths"] == {"exclude": ["vendor/**"]}
    assert data["hunt"]["driver"] == "claude-code" and data["hunt"]["max_usd"] == 2.0


# -- C17: a missing key variable --------------------------------------------------------------


def test_config_wizard_missing_env_var(
    tty: None, _assay_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("UNSET_ONE", raising=False)
    monkeypatch.setenv("SET_ONE", "value-never-written")
    base = ["openai", "qwen3:8b", "", "", "http://localhost:11434/v1", ""]
    # declined: asked again, then a variable that exists is taken; a pasted key is refused
    answers = lines(*base, "UNSET_ONE", "n", KEY_SHAPE, "SET_ONE", "en", "all", "y", "", "y")
    result = runner.invoke(app, ["config"], input=answers)
    assert result.exit_code == 0, result.output
    assert "UNSET_ONE is not set" in result.output and "Write it anyway?" in result.output
    assert "not an environment variable name" in result.output
    text = (_assay_home / "config.yaml").read_text()
    assert global_file(_assay_home)["hunt"]["api_key_env"] == "SET_ONE"
    assert "UNSET_ONE" not in text and KEY_SHAPE not in text and "value-never-written" not in text

    # accepted: written although the variable is not set
    answers = lines(*base, "UNSET_ONE", "y", "en", "all", "y", "", "y")
    result = runner.invoke(app, ["config"], input=answers)
    assert result.exit_code == 0, result.output
    assert global_file(_assay_home)["hunt"]["api_key_env"] == "UNSET_ONE"


def test_config_wizard_key_value_flag_refused(_assay_home: Path) -> None:
    result = runner.invoke(
        app,
        ["config", "--driver", "openai", "--model", "m", "--max-usd", "1", "--price-input", "1",
         "--price-output", "2", "--api-key-env", KEY_SHAPE, "--yes"],
    )  # fmt: skip
    assert result.exit_code == 2
    assert KEY_SHAPE not in result.output
    assert not (_assay_home / "config.yaml").exists()


# -- C18: init detection -----------------------------------------------------------------------

LOCKFILE_TABLE = [
    ("package-lock.json", "npm"),
    ("yarn.lock", "npm"),
    ("pnpm-lock.yaml", "npm"),
    ("bun.lock", "npm"),
    ("poetry.lock", "PyPI"),
    ("requirements.txt", "PyPI"),
    ("go.sum", "Go"),
    ("Gemfile.lock", "RubyGems"),
    ("pom.xml", "Maven"),
    ("gradle.lockfile", "Maven"),
    ("Package.resolved", "SwiftURL"),
    ("Podfile.lock", "CocoaPods"),
    ("pubspec.lock", "Pub"),
    ("Cargo.lock", "crates.io"),
    ("composer.lock", "Packagist"),
    ("packages.lock.json", "NuGet"),
]


@pytest.mark.parametrize(("name", "ecosystem"), LOCKFILE_TABLE)
def test_init_detects_lockfiles_table(name: str, ecosystem: str) -> None:
    assert detect_lockfiles(["README.md", f"app/{name}", "x/other.txt"]) == {
        ecosystem: [f"app/{name}"]
    }


def test_init_detects_all_eleven_ecosystems() -> None:
    found = detect_lockfiles([name for name, _ in LOCKFILE_TABLE])
    assert set(found) == {eco for _, eco in LOCKFILE_TABLE} and len(found) == 11


COMPOSE = """services:
  web:
    image: nginx:1.27
    ports: ["8080:80"]
  db:
    image: postgres:16
"""


def make_repo(tmp: Path, *, compose: bool = True) -> Path:
    repo = tmp / "app"
    (repo / "src").mkdir(parents=True)
    (repo / "lib").mkdir()
    (repo / "tests").mkdir()
    (repo / "src" / "main.py").write_text("print(1)\n")
    (repo / "lib" / "util.py").write_text("x = 1\n")
    (repo / "tests" / "test_x.py").write_text("def test(): pass\n")
    (repo / "package-lock.json").write_text("{}\n")
    if compose:
        (repo / "compose.yaml").write_text(COMPOSE)
    return repo


def test_init_proposes_recipe_and_shows_yaml(tty: None, tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    answers = lines(
        "",  # include: the proposal
        "",  # exclude: none
        "y",  # scan test folders
        "",  # presets to skip: none
        "y",  # set up a recipe
        "",  # service: web
        "",  # port: 80 (container port of 8080:80)
        "/health",  # readiness path
        "",  # status 200
        "y",  # login
        "header",
        "APP_AUTH",
        "y",  # write
    )
    result = runner.invoke(app, ["init", str(repo), "--no-test"], input=answers)
    assert result.exit_code == 0, result.output
    out = result.output
    assert "npm: package-lock.json" in out and "compose files: compose.yaml" in out
    assert out.index("will contain") < out.index("Write it?") < out.index("wrote ")
    assert "base_url: http://web:80" in out  # shown before it is written
    cfg = load_config(repo / "assay.yaml")
    assert cfg.run is not None
    assert (cfg.run.compose, cfg.run.base_url) == ("compose.yaml", "http://web:80")
    assert (cfg.run.ready.path, cfg.run.ready.status) == ("/health", 200)
    assert cfg.run.auth is not None and cfg.run.auth.method == "header"
    assert cfg.run.auth.users.user.header_env == "APP_AUTH"


def test_init_declined_write_leaves_nothing(tty: None, tmp_path: Path) -> None:
    repo = make_repo(tmp_path, compose=False)
    result = runner.invoke(app, ["init", str(repo)], input=lines("", "", "y", "", "n"))
    assert result.exit_code == 0 and "nothing written" in result.output
    assert not (repo / "assay.yaml").exists()


# -- C32: paths --------------------------------------------------------------------------------


def test_init_asks_paths_include_exclude(tty: None, tmp_path: Path) -> None:
    repo = make_repo(tmp_path, compose=False)
    first = runner.invoke(
        app, ["init", str(repo)], input=lines("src/**", "src/gen/**", "n", "docs", "y")
    )
    assert first.exit_code == 0, first.output
    assert "Folders to include" in first.output and "Folders to exclude" in first.output
    assert "lib/**, src/**, package-lock.json" in first.output  # the proposal, as the default
    paths = yaml.safe_load((repo / "assay.yaml").read_text())["paths"]
    assert paths == {
        "include": ["src/**"],
        "exclude": ["src/gen/**"],
        "skip": ["tests", "docs"],
    }

    # accepting the proposal: the detected code folders (tests/ is not one) and the lockfile
    second = runner.invoke(app, ["init", str(repo), "--force"], input=lines("", "", "y", "", "y"))
    assert second.exit_code == 0, second.output
    paths = yaml.safe_load((repo / "assay.yaml").read_text())["paths"]
    assert paths == {"include": ["lib/**", "src/**", "package-lock.json"]}


# -- C19: testing the recipe -------------------------------------------------------------------


def patch_docker(monkeypatch: pytest.MonkeyPatch, docker: FakeDocker, clock: FakeClock) -> None:
    deps = InitDeps(docker=docker, clock=clock)
    monkeypatch.setattr("assay.init_wizard.default_deps", lambda: deps)


INIT_FLAGS = ["--service", "web", "--yes", "--include", "src/**"]


def test_init_recipe_test_exit_3_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = make_repo(tmp_path)
    clock = FakeClock()
    docker = FakeDocker(clock=clock, ready_after=1e9)  # never answers 200
    patch_docker(monkeypatch, docker, clock)
    result = runner.invoke(app, ["init", str(repo), *INIT_FLAGS])
    assert result.exit_code == 3, result.output
    assert "target not ready" in result.output and "/ did not answer 200" in result.output
    assert not (repo / "assay.yaml").exists()
    assert ("network-create", docker.network) in docker.calls  # the test ran on the internal net
    assert docker.calls[-1][0] == "network-rm" and ("compose", "down") in [
        c[:2] for c in docker.calls
    ]  # and cleaned up

    # a start failure is exit 3 with its reason too
    docker = FakeDocker(clock=clock, up_rc=1)
    patch_docker(monkeypatch, docker, clock)
    result = runner.invoke(app, ["init", str(repo), *INIT_FLAGS])
    assert result.exit_code == 3 and "target failed to start" in result.output
    assert not (repo / "assay.yaml").exists()


def test_init_recipe_test_passes_then_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = make_repo(tmp_path)
    clock = FakeClock()
    docker = FakeDocker(clock=clock)
    patch_docker(monkeypatch, docker, clock)
    result = runner.invoke(app, ["init", str(repo), *INIT_FLAGS])
    assert result.exit_code == 0, result.output
    assert load_config(repo / "assay.yaml").run is not None
    assert "compose" in [c[0] for c in docker.calls]


def test_init_no_test_never_touches_docker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = make_repo(tmp_path)
    clock = FakeClock()
    docker = FakeDocker(clock=clock, ready_after=1e9)
    patch_docker(monkeypatch, docker, clock)
    result = runner.invoke(app, ["init", str(repo), *INIT_FLAGS, "--no-test"])
    assert result.exit_code == 0, result.output
    assert docker.calls == [] and (repo / "assay.yaml").exists()


# -- C20: an existing file ---------------------------------------------------------------------


def test_init_existing_file_exit_2_force_overwrites(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, compose=False)
    (repo / "assay.yaml").write_text("fail_on: low\n")
    result = runner.invoke(app, ["init", str(repo), "--yes"])
    assert result.exit_code == 2 and "already exists" in result.output
    assert (repo / "assay.yaml").read_text() == "fail_on: low\n"
    result = runner.invoke(app, ["init", str(repo), "--yes", "--force", "--include", "src/**"])
    assert result.exit_code == 0, result.output
    assert yaml.safe_load((repo / "assay.yaml").read_text()) == {"paths": {"include": ["src/**"]}}


# -- C21: no terminal --------------------------------------------------------------------------


def test_wizards_no_tty_exit_2(tmp_path: Path, _assay_home: Path) -> None:
    result = runner.invoke(app, ["config"])
    assert result.exit_code == 2 and "--driver" in result.output and "--model" in result.output
    result = runner.invoke(app, ["config", "--driver", "anthropic", "--model", "m"])
    assert result.exit_code == 2 and "--price-input" in result.output
    assert "--max-usd" in result.output
    assert not (_assay_home / "config.yaml").exists()

    repo = make_repo(tmp_path)
    result = runner.invoke(app, ["init", str(repo)])
    assert result.exit_code == 2 and "--yes" in result.output and "--service" in result.output
    assert not (repo / "assay.yaml").exists()

    # every answer by flag: both wizards write without a terminal
    result = runner.invoke(
        app, ["config", "--driver", "claude-code", "--model", "m", "--max-usd", "3", "--yes"]
    )
    assert result.exit_code == 0, result.output
    assert global_file(_assay_home)["hunt"]["driver"] == "claude-code"
    result = runner.invoke(app, ["init", str(repo), "--yes", "--no-recipe", "--include", "src/**"])
    assert result.exit_code == 0, result.output
    assert yaml.safe_load((repo / "assay.yaml").read_text()) == {"paths": {"include": ["src/**"]}}
