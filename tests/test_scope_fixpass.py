"""scan-scope fix pass (review.md P1-P7): each test fails on the code the review found."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from assay.cli import app
from assay.config import ScanOptions
from assay.runner import run_binary
from assay.scan import Deps
from assay.scope import Scope, glob_regex, list_ignored
from assay.tools import codeql, gitleaks, semgrep, trivy, trufflehog
from tests.conftest import FakeRunner, arg_after, default_handlers, git, run_cli
from tests.test_scope_s1 import LEAK, scan, tool_ctx
from tests.timing_support import assert_scales_linearly

NASTY = ["Q''','''", "ends'''", "line\nbreak.env", "tab\there"]


def values(argv: list[str], flag: str) -> list[str]:
    return [argv[i + 1] for i, a in enumerate(argv) if a == flag]


# -- P1: Semgrep never applies git ignore rules itself ----------------------------------------


@pytest.mark.parametrize("mode", ["skip", "scan"])
def test_semgrep_never_uses_git_ignore(mode: str):
    scope = Scope(ignored=("dist/", "a.env"), git_ignored=mode)
    argv = semgrep.argv(scope)
    assert "--no-git-ignore" in argv
    assert "--use-git-ignore" not in argv
    excludes = values(argv, "--exclude")
    assert ("/dist/" in excludes) is (mode == "skip")
    assert ("/a.env" in excludes) is (mode == "skip")
    assert "--no-git-ignore" in semgrep.argv()


# -- P2: crafted names cannot reach a tool's exclude list unescaped ---------------------------


def test_nasty_names_never_inject_into_the_gitleaks_config(tmp_path: Path):
    root = tmp_path / "t"
    root.mkdir()
    scope = Scope(ignored=tuple(NASTY))
    ctx = tool_ctx(root, tmp_path / "w", scope)
    cfg = tomllib.loads(
        Path(arg_after(gitleaks.argv(ctx, "r.json"), "--config")).read_text(encoding="utf-8")
    )
    patterns = cfg["allowlists"][0]["paths"]
    assert not any(re.search(p, f"{root}/real_secret.env") for p in patterns)
    assert not any(re.search(p, f"{root}/src/app.py") for p in patterns)
    assert any(re.search(p, f"{root}/Q''','''") for p in patterns)
    assert any(re.search(p, f"{root}/ends'''") for p in patterns)
    assert len(patterns) == 1 + 2  # .assay and the two quote names; the tab one is left out


def test_control_character_names_are_not_passed_to_any_tool(tmp_path: Path):
    root = tmp_path / "t"
    root.mkdir()
    scope = Scope(ignored=("line\nbreak.env", "dir\nx/", "ok.env"))
    # in_scope still drops findings for them (the normalization filter)
    assert not scope.in_scope("line\nbreak.env")
    assert not scope.in_scope("dir\nx/a.py")
    ctx = tool_ctx(root, tmp_path / "w", scope)
    cfg = Path(arg_after(gitleaks.argv(ctx, "r.json"), "--config")).read_text(encoding="utf-8")
    exclude_file = Path(arg_after(trufflehog.argv(ctx), "--exclude-paths")).read_text()
    t = trivy.fs_argv(str(root), scope)
    everything = [
        cfg,
        exclude_file,
        *values(t, "--skip-dirs"),
        *values(t, "--skip-files"),
        *values(semgrep.argv(scope), "--exclude"),
        scope.codeql_filters(),
    ]
    assert not any("break" in x or "dir\nx" in x or "dirx" in x for x in everything)
    assert any("ok" in x for x in everything)
    # one regex per line: no stray line from a split name
    assert len(exclude_file.splitlines()) == 3  # .git, .assay and ok.env


def test_a_real_secret_is_found_next_to_nasty_ignored_names(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    (repo / ".gitignore").write_text("Q*\nends*\nline*\n")
    (repo / "real_secret.env").write_text(LEAK)
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "first")
    baseline = scan(repo, tmp_path)
    assert {f["location"]["path"] for f in baseline["findings"]} == {"real_secret.env"}
    for name in NASTY[:3]:
        (repo / name).write_text(LEAK)
    doc = scan(repo, tmp_path)
    assert {f["location"]["path"] for f in doc["findings"]} == {"real_secret.env"}
    assert doc["run"]["exit_code"] == baseline["run"]["exit_code"]
    assert doc["scope"]["ignored_skipped"] == 3


# -- P3: nothing left to scan, and the scope line --------------------------------------------


def test_zero_files_in_scope_exits_2_naming_the_source(plain_dir: Path, tmp_path: Path):
    (plain_dir / "assay.yaml").write_text("paths:\n  exclude: ['**']\n")
    opts = ScanOptions(target=str(plain_dir), tools=["trivy"], out=tmp_path / "f.json")
    result = run_cli(opts, FakeRunner(default_handlers()))
    assert result.code == 2
    assert "no file to scan" in result.err
    assert "assay.yaml" in result.err and "'**'" in result.err
    assert not (tmp_path / "f.json").exists()
    (plain_dir / "assay.yaml").unlink()
    opts = ScanOptions(
        target=str(plain_dir), tools=["trivy"], out=tmp_path / "f.json", exclude=["app.js"]
    )
    result = run_cli(opts, FakeRunner(default_handlers()))
    assert result.code == 2 and "flags" in result.err and "app.js" in result.err


def test_summary_prints_a_scope_line_for_the_repos_own_paths(plain_dir: Path, tmp_path: Path):
    (plain_dir / "docs").mkdir()
    (plain_dir / "docs" / "a.md").write_text("x\n")
    (plain_dir / "assay.yaml").write_text("paths:\n  exclude: [docs/]\n")
    opts = ScanOptions(target=str(plain_dir), tools=["trivy"], out=tmp_path / "f.json")
    result = run_cli(opts, FakeRunner(default_handlers()))
    assert result.code in (0, 1), result.err
    (line,) = [x for x in result.out.splitlines() if x.startswith("scope:")]
    assert "exclude ['docs/']" in line and "include ['**']" in line
    assert "git-ignored paths skipped" in line and "findings dropped" in line
    # the default scope prints no such line
    (plain_dir / "assay.yaml").unlink()
    opts = ScanOptions(target=str(plain_dir), tools=["trivy"], out=tmp_path / "g.json")
    result = run_cli(opts, FakeRunner(default_handlers()))
    assert not [x for x in result.out.splitlines() if x.startswith("scope:")]


# -- P5: the central property and the wiring --------------------------------------------------


def test_a_tracked_file_matching_gitignore_is_still_scanned(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    (repo / ".gitignore").write_text("*.secret\nvendor/\n")
    (repo / "tracked.secret").write_text(LEAK)
    (repo / "vendor").mkdir()
    (repo / "vendor" / "forced.env").write_text(LEAK)
    (repo / "untracked.secret").write_text(LEAK)
    git(repo, "add", "-f", "tracked.secret", "vendor/forced.env")
    git(repo, "commit", "-qm", "first")
    entries, warning = list_ignored(repo, run_binary)
    assert warning is None
    assert "tracked.secret" not in entries and "vendor/" not in entries
    assert "untracked.secret" in entries
    scope = Scope(ignored=tuple(entries))
    assert scope.in_scope("tracked.secret") and scope.in_scope("vendor/forced.env")
    assert not scope.in_scope("untracked.secret")


def test_cli_include_ignored_reaches_the_scan(plain_dir: Path, tmp_path: Path):
    git(plain_dir, "init", "-q")
    (plain_dir / ".gitignore").write_text("gen/\n")
    (plain_dir / "gen").mkdir()
    (plain_dir / "gen" / "x.js").write_text("x\n")
    git(plain_dir, "add", "-A")
    git(plain_dir, "commit", "-qm", "first")
    skipped = {}
    for flags in ([], ["--include-ignored"]):
        out = tmp_path / "f.json"
        argv = ["scan", str(plain_dir), "--tools", "trivy", "--out", str(out), "--no-history"]
        runner = FakeRunner(default_handlers())
        with patch("assay.cli.Deps", lambda r=runner: Deps(runner=r, code_analysis=False)):
            result = CliRunner().invoke(app, argv + flags)
        assert result.exit_code in (0, 1), result.output
        scope = json.loads(out.read_text())["scope"]
        skipped[tuple(flags)] = (scope["git_ignored"], scope["ignored_skipped"])
    assert skipped[()] == ("skip", 1)
    assert skipped[("--include-ignored",)] == ("scan", 0)


@pytest.mark.parametrize(
    ("glob", "path", "expected"),
    [
        ("**/fixtures", "fixtures/x", True),
        ("**/fixtures", "a/b/fixtures/x", True),
        ("**/fixtures", "afixtures/x", False),
        ("**/fixtures", "a/xfixtures", False),
        ("apps/*/src", "apps/api/src/x.py", True),
        ("apps/*/src", "x/apps/api/src/x.py", False),
        ("docs/guide", "x/docs/guide/a", False),
        ("docs/guide", "docs/guide/a", True),
    ],
)
def test_glob_anchoring(glob: str, path: str, expected: bool):
    assert (re.match(glob_regex(glob), path) is not None) is expected


# -- P6: the ignored lookup scales ------------------------------------------------------------


@pytest.mark.speed
def test_is_ignored_scales_with_many_entries():
    entries = tuple(f"gen/f{i}.py" for i in range(10_000)) + tuple(
        f"cache{i}/" for i in range(10_000)
    )
    scope = Scope(ignored=entries)
    paths = [f"gen/f{i}.py" for i in range(10_000)] + [f"src/m{i}/x.py" for i in range(10_000)]
    hits = sum(scope.is_ignored(p) for p in paths)
    assert hits == 10_000

    def lookups(n: int) -> None:  # n lookups against the full table: linear in n if each is O(1)
        for p in paths[:n]:
            scope.is_ignored(p)

    assert_scales_linearly(lookups, 2_500)
    assert scope.is_ignored("cache7/deep/er/x.py") and scope.is_ignored("cache7/")
    assert not scope.is_ignored("cache7x/a.py") and not scope.is_ignored("gen/f1.pyc")


# -- P7: glob metacharacters in ignored names -------------------------------------------------


def test_ignored_names_with_glob_characters_are_escaped(tmp_path: Path):
    scope = Scope(ignored=("[x].env", "a*b?.txt", "we[ir]d/"))
    t = trivy.fs_argv(str(tmp_path), scope)
    assert r"\[x\].env" in values(t, "--skip-files")
    assert r"a\*b\?.txt" in values(t, "--skip-files")
    assert r"we\[ir\]d" in values(t, "--skip-dirs")
    lines = scope.codeql_filters().splitlines()
    assert r"exclude:\[x\].env" in lines and r"exclude:a\*b\?.txt" in lines
    assert r"exclude:we\[ir\]d" in lines
    ctx = tool_ctx(tmp_path, tmp_path / "w", scope)
    runner = FakeRunner()
    ctx.runner = runner
    codeql._build(ctx, codeql._Job("python"), 0)
    assert any(r"exclude:\[x\].env" in (e or {}).get("LGTM_INDEX_FILTERS", "") for e in runner.envs)
