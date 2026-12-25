"""Scope presets (AD-120): `worktrees` is skipped by default, the other presets only when the user
says so (`paths.skip`, `paths.scan`, `--skip`, `--scan`); the ledger and the summary name what was
skipped and how many files; `paths.include` brings a preset back."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from assay.config import PathsConfig, ScanOptions
from assay.globalconfig import GlobalConfig, load_global
from assay.scope import (
    DEFAULT_SKIP,
    PRESETS,
    GlobError,
    Scope,
    build_scope,
    check_presets,
    count_skipped,
    effective_presets,
    resolve_paths,
)
from assay.wizard import ConfigFlags, run_config_wizard
from tests.conftest import FakeRunner, git, run_cli
from tests.test_scope_s1 import LEAK, fake_gitleaks

VULN = "import pickle\npickle.loads(data)\n"


def make_repo(tmp_path: Path) -> Path:
    """The same seeded secret and vulnerable file in `src/`, in a agent worktree copy, and under
    one folder of every preset."""
    repo = tmp_path / "repo"
    git_dir = repo
    for rel in (
        "src/app.py",
        ".claude/worktrees/x/src/app.py",
        "tests/test_app.py",
        "docs/guide.md",
        "vendor/lib/a.py",
        "dist/app.min.js",
        "logs/run.log",
    ):
        f = git_dir / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(LEAK + VULN)
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "first")
    return repo


def scan(repo: Path, tmp_path: Path, global_cfg: GlobalConfig | None = None, **kw):
    opts = ScanOptions(
        target=str(repo), tools=["gitleaks"], out=tmp_path / "f.json", history=False, **kw
    )
    result = run_cli(
        opts, FakeRunner({"gitleaks": fake_gitleaks}), global_config=global_cfg or GlobalConfig()
    )
    assert result.code in (0, 1), result.err
    return json.loads((tmp_path / "f.json").read_text()), result


def paths_of(doc: dict) -> set[str]:
    return {f["location"]["path"].removeprefix("/") for f in doc["findings"]}


def under(doc: dict, prefix: str) -> bool:
    return any(prefix in p for p in paths_of(doc))


# -- the worktree default (agent worktrees) ---------------------------------------------------


def test_worktree_copy_is_not_reported_but_src_is(tmp_path: Path):
    doc, _ = scan(make_repo(tmp_path), tmp_path)
    assert "src/app.py" in paths_of(doc)
    assert not under(doc, ".claude/worktrees")
    # tests stay scanned: no silent false negatives
    assert under(doc, "tests/test_app.py")


def test_ledger_names_the_default_exclusion_and_its_files(tmp_path: Path):
    doc, result = scan(make_repo(tmp_path), tmp_path)
    assert doc["scope"]["skipped"] == [
        {"preset": "worktrees", "globs": [".claude/worktrees/"], "files": 1}
    ]
    assert "skipped by preset: worktrees (1 files)" in result.out + result.err


def test_include_re_includes_the_worktrees(tmp_path: Path):
    doc, _ = scan(make_repo(tmp_path), tmp_path, include=[".claude/worktrees/**"])
    assert under(doc, ".claude/worktrees/x/src/app.py")
    assert doc["scope"]["skipped"] == []


def test_include_pointing_inside_a_worktree_re_includes_it():
    scope = build_scope(Path("."), False, lambda *a, **k: None, include=(".claude/worktrees/x/**",))
    assert scope.presets == ()


def test_scan_flag_brings_worktrees_back(tmp_path: Path):
    doc, _ = scan(make_repo(tmp_path), tmp_path, scan=["worktrees"])
    assert under(doc, ".claude/worktrees/x/src/app.py")


def test_git_history_scan_also_skips_the_worktree_path():
    scope = Scope(presets=DEFAULT_SKIP)
    assert not scope.in_scope(".claude/worktrees/x/a.py", history=True)
    assert scope.in_scope("src/a.py", history=True)
    regexes = scope.skip_regexes(None, history=True)
    assert any("worktrees" in r for r in regexes)


# -- each preset -----------------------------------------------------------------------------

PRESET_PATHS = {
    "tests": ["tests/test_app.py", "src/__tests__/a.js", "a/b_test.go", "x.spec.ts", "test_x.py"],
    "docs": ["docs/guide.md", "README.md"],
    "vendor": ["vendor/lib/a.py", "node_modules/x/i.js", "third_party/a.c"],
    "generated": ["dist/app.js", "static/app.min.js", "a.bundle.js", "coverage/l.json"],
    "logs": ["logs/run.log", "a/b.log", "log/x.txt"],
    "worktrees": [".claude/worktrees/x/a.py"],
}


@pytest.mark.parametrize("preset", list(PRESETS))
def test_each_preset_skips_its_paths_and_only_them(preset: str):
    scope = Scope(presets=(preset,))
    for path in PRESET_PATHS[preset]:
        assert not scope.in_scope(path), path
    for other, paths in PRESET_PATHS.items():
        if other != preset and other != "docs":
            for path in paths:
                assert scope.in_scope(path), path
    assert scope.in_scope("src/app.py")


@pytest.mark.parametrize("preset", [p for p in PRESETS if p not in DEFAULT_SKIP])
def test_other_presets_are_off_by_default(preset: str):
    assert preset not in resolve_paths().skip


def test_every_preset_translates_to_every_tool_regex():
    scope = Scope(presets=tuple(PRESETS))
    assert len(scope.skip_regexes("/r")) == 1 + sum(len(g) for g in PRESETS.values())
    assert "**/tests" in scope.trivy_dirs_and_files()[0]
    assert "tests/" in scope.semgrep_excludes()
    assert "exclude:**/tests" in scope.codeql_filters()


def test_tests_preset_end_to_end_and_counted(tmp_path: Path):
    repo = make_repo(tmp_path)
    doc, result = scan(repo, tmp_path, skip=["tests", "docs"])
    assert not under(doc, "tests/test_app.py") and not under(doc, "docs/guide.md")
    assert under(doc, "vendor/lib/a.py") and "src/app.py" in paths_of(doc)
    skipped = {s["preset"]: s["files"] for s in doc["scope"]["skipped"]}
    assert skipped == {"tests": 1, "docs": 1, "worktrees": 1}
    assert "tests (1 files)" in result.out + result.err


def test_count_skipped_counts_a_file_once(tmp_path: Path):
    repo = make_repo(tmp_path)
    scope = build_scope(repo, True, FakeRunner(), skip=("tests", "vendor", "generated", "logs"))
    scope.skipped_files = count_skipped(repo, scope)
    assert scope.skipped_files == {"tests": 1, "vendor": 1, "generated": 1, "logs": 1}


# -- precedence and the flags ----------------------------------------------------------------


def test_precedence_flag_over_repo_over_global_over_default():
    g = {"skip": ["tests", "docs"]}
    assert set(resolve_paths(global_layer=g).skip) == {"tests", "docs", "worktrees"}
    # the repository overrides the user's default
    assert "tests" not in resolve_paths(global_layer=g, repo={"scan": ["tests"]}).skip
    assert "docs" in resolve_paths(global_layer=g, repo={"scan": ["tests"]}).skip
    # the flags override both: --scan wins over --skip and over the files
    r = resolve_paths(global_layer=g, repo={"scan": ["tests"]}, flag_skip=["tests"])
    assert "tests" in r.skip
    r = resolve_paths(global_layer=g, repo={"skip": ["vendor"]}, flag_scan=["docs", "worktrees"])
    assert set(r.skip) == {"tests", "vendor"}
    # inside one layer, scan wins over skip
    assert "tests" not in resolve_paths(repo={"skip": ["tests"], "scan": ["tests"]}).skip


def test_origins_say_which_layer_decided():
    r = resolve_paths(global_layer={"skip": ["docs"]}, repo={"skip": ["tests"]}, flag_skip=["logs"])
    assert r.skip_origins == {
        "tests": "repo",
        "docs": "global",
        "logs": "flag",
        "worktrees": "default",
    }


def test_global_file_skip_applies_to_a_scan(tmp_path: Path):
    glob = GlobalConfig(paths=PathsConfig(skip=["tests"]))
    doc, _ = scan(make_repo(tmp_path), tmp_path, global_cfg=glob)
    assert not under(doc, "tests/test_app.py")
    doc, _ = scan(make_repo(tmp_path / "b"), tmp_path / "b", global_cfg=glob, scan=["tests"])
    assert under(doc, "tests/test_app.py")


def test_repo_assay_yaml_skip_is_applied_and_disclosed(tmp_path: Path):
    repo = make_repo(tmp_path)
    (repo / "assay.yaml").write_text(yaml.safe_dump({"paths": {"skip": ["tests"]}}))
    doc, result = scan(repo, tmp_path)
    assert not under(doc, "tests/test_app.py")
    assert "from the repository's assay.yaml" in result.out + result.err  # never silent


def test_unknown_preset_is_a_usage_error(tmp_path: Path):
    with pytest.raises(GlobError, match="unknown preset 'nope'"):
        check_presets(["nope"])
    with pytest.raises(ValueError, match="unknown preset"):
        PathsConfig(skip=["nope"])


def test_include_naming_a_preset_folder_re_includes_it(tmp_path: Path):
    doc, _ = scan(make_repo(tmp_path), tmp_path, skip=["tests"], include=["tests/**"])
    assert under(doc, "tests/test_app.py")
    assert [s["preset"] for s in doc["scope"]["skipped"]] == ["worktrees"]


# -- the wizard ------------------------------------------------------------------------------


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    h = tmp_path / "assayhome"
    monkeypatch.setenv("ASSAY_HOME", str(h))
    return h


def wizard_flags(**kw) -> ConfigFlags:
    return ConfigFlags(
        driver="openai", model="m", max_minutes=1, max_steps=1, max_usd=1.0, base_url="http://localhost:1/v1",
        price_input=0.0, price_output=0.0, lang="en", tools="gitleaks", yes=True, **kw
    )  # fmt: skip


def test_config_wizard_flag_writes_paths_skip(home: Path):
    assert run_config_wizard(wizard_flags(skip="tests, docs"), tty=False) == 0
    assert load_global().paths.skip == ["tests", "docs"]


def test_config_wizard_without_the_flag_keeps_the_file(home: Path):
    run_config_wizard(wizard_flags(skip="logs"), tty=False)
    run_config_wizard(wizard_flags(), tty=False)
    assert load_global().paths.skip == ["logs"]
    run_config_wizard(wizard_flags(skip="none"), tty=False)
    assert load_global().paths is None


def test_config_wizard_rejects_a_bad_preset(home: Path):
    assert run_config_wizard(wizard_flags(skip="nope"), tty=False) == 2


def test_config_wizard_asks_the_question(home: Path, monkeypatch: pytest.MonkeyPatch):
    answers = iter(["n", "vendor, logs"])  # "scan test folders?" no; other presets
    monkeypatch.setattr("typer.confirm", lambda *a, **k: next(answers) == "y")
    monkeypatch.setattr("typer.prompt", lambda *a, **k: next(answers))
    from assay import preset_prompt

    assert preset_prompt.ask_skip([]) == ["tests", "vendor", "logs"]


def test_init_wizard_writes_the_choice():
    from assay.init_wizard import build_repo_yaml

    data = build_repo_yaml(
        include=[], exclude=[], skip=["tests"], compose=None, base_url=None,
        ready_path="/", ready_status=200, auth=None,
    )  # fmt: skip
    assert data["paths"] == {"skip": ["tests"]}


def test_a_bare_double_star_include_does_not_bring_presets_back():
    assert effective_presets(("tests", "worktrees"), ("**", "src/**")) == ("tests", "worktrees")
