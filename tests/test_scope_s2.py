"""scan-scope S2 (criteria 6-10, 12; 11 waits for `assay init`): choose the folders with
`paths.include`, `paths.exclude` and the flags."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

import pytest

from assay.config import ScanOptions, UsageError, load_config
from assay.model import Finding, Source
from assay.redact import Redactor
from assay.runner import Outcome
from assay.scan import Deps, execute
from assay.scope import (
    GlobError,
    Scope,
    build_scope,
    check_glob,
    filter_findings,
    glob_regex,
    resolve_paths,
    resolve_scope,
)
from assay.supply_chain import inventory
from assay.tools import codeql, gitleaks, semgrep, trivy, trufflehog
from assay.tools.base import ToolContext
from tests.conftest import FakeRunner, arg_after, default_handlers, run_cli
from tests.test_sc_s1 import lock


def matches(glob: str, path: str) -> bool:
    return re.match(glob_regex(glob), path) is not None


# -- the pure rule (C11, C18) ---------------------------------------------------------------


def test_include_and_exclude_rule():
    only_api = Scope(include=("apps/api/**",))
    assert only_api.in_scope("apps/api/x.py")
    assert not only_api.in_scope("apps/web/x.py")
    assert not only_api.in_scope("README.md")
    both = Scope(include=("src/**",), exclude=("**/fixtures/**",))
    assert both.in_scope("src/a.py")
    assert not both.in_scope("src/fixtures/a.py")  # exclude wins


@pytest.mark.parametrize(
    ("glob", "path", "expected"),
    [
        ("fixtures", "a/fixtures/x", True),
        ("fixtures", "fixtures/x", True),
        ("fixtures", "afixtures/x", False),
        ("/build", "build/x", True),
        ("/build", "a/build/x", False),
        ("apps/*/src", "apps/api/src/x.py", True),
        ("apps/*/src", "apps/a/b/src/x.py", False),
        ("**/x/**", "a/b/x/c", True),
        ("*.pem", "keys/a.pem", True),
        ("docs/", "docs/a.md", True),
    ],
)
def test_glob_semantics(glob: str, path: str, expected: bool):
    assert matches(glob, path) is expected


# -- normalization (C12) -------------------------------------------------------------------


def finding(path: str, tool: str) -> Finding:
    return Finding(
        id=path.replace("/", "")[:16].ljust(16, "0"),
        kind="sast",
        severity="low",
        state="needs_validation",
        title="t",
        rule_id="r",
        sources=[Source(tool, "r")],
        location={"path": path, "line": 1},
    )


def test_normalization_drops_out_of_scope_findings(plain_dir: Path, tmp_path: Path):
    runner = FakeRunner(default_handlers())
    runner.handlers["semgrep"] = lambda argv: Outcome(0, json.dumps({"results": []}))
    (plain_dir / "apps" / "api").mkdir(parents=True)
    (plain_dir / "apps" / "api" / "a.py").write_text("x = 1\n")
    opts = ScanOptions(
        target=str(plain_dir),
        tools=["trivy", "semgrep"],
        out=tmp_path / "f.json",
        include=["apps/**"],
    )
    result = run_cli(opts, runner)
    assert result.code in (0, 1), result.err
    doc = json.loads((tmp_path / "f.json").read_text())
    assert doc["scope"]["include"] == ["apps/**"]
    # the recorded trivy output reports files outside apps/: the tool ignored the include
    assert doc["scope"]["findings_dropped"]["trivy"] >= 1
    assert doc["scope"]["findings_dropped"]["semgrep"] == 0
    assert doc["findings"] == []
    # the pure function: one dropped, one kept
    kept_one = finding("apps/api/a.py", "semgrep")
    stray = finding("apps/web/b.py", "semgrep")
    kept, dropped = filter_findings([kept_one, stray], Scope(include=("apps/api/**",)))
    assert kept == [kept_one] and dropped == 1


# -- merge (C13) ----------------------------------------------------------------------------


def test_merge_rule():
    glob = {"include": ["packages/**"], "exclude": ["dist/"], "git_ignored": "scan"}
    repo = {"include": ["apps/**"], "exclude": ["**/fixtures/**", "dist/"], "git_ignored": "skip"}
    # the repository's include replaces the global one; flags add to it
    r = resolve_paths(repo=repo, global_layer=glob, flag_include=["tools/**"])
    assert r.include == ("apps/**", "tools/**")
    # with no repository include, the global one applies, and flags still add
    r = resolve_paths(repo={"exclude": ["a"]}, global_layer=glob, flag_include=["tools/**"])
    assert r.include == ("packages/**", "tools/**")
    # with nothing, flags alone; with no flags either, everything
    assert resolve_paths(flag_include=["x/**"]).include == ("x/**",)
    assert resolve_paths().include == ("**",)
    # exclude: global + repository + flags, in that order, no duplicates
    r = resolve_paths(repo=repo, global_layer=glob, flag_exclude=["tmp/", "dist/"])
    assert r.exclude == ("dist/", "**/fixtures/**", "tmp/")
    # git_ignored: flag > repository > global > default
    assert resolve_paths(repo=repo, global_layer=glob).git_ignored == "skip"
    assert resolve_paths(global_layer=glob).git_ignored == "scan"
    assert resolve_paths().git_ignored == "skip"
    assert resolve_paths(repo=repo, global_layer=glob, include_ignored=True).git_ignored == "scan"


# -- exit 2 (C14, C15) ----------------------------------------------------------------------


@pytest.mark.parametrize("bad", ["", "!x", "[a", "../x"])
def test_invalid_glob_exits_2(bad: str, plain_dir: Path, tmp_path: Path):
    with pytest.raises(GlobError):
        check_glob(bad)
    (plain_dir / "assay.yaml").write_text(f"paths:\n  exclude: [{json.dumps(bad)}]\n")
    with pytest.raises(UsageError) as err:
        load_config(plain_dir / "assay.yaml")
    assert "invalid glob" in str(err.value)
    # through the whole scan: exit 2, the glob named, no tool ran
    runner = FakeRunner(default_handlers())
    opts = ScanOptions(target=str(plain_dir), tools=["trivy"], out=tmp_path / "f.json")
    result = run_cli(opts, runner)
    assert result.code == 2
    assert not (tmp_path / "f.json").exists()


def test_include_matching_nothing(plain_dir: Path, tmp_path: Path):
    runner = FakeRunner(default_handlers())
    # from a flag: exit 2, naming the glob
    opts = ScanOptions(
        target=str(plain_dir), tools=["trivy"], out=tmp_path / "f.json", include=["nowhere/**"]
    )
    result = run_cli(opts, runner)
    assert result.code == 2 and "nowhere/**" in result.err
    # from the repository file: exit 2
    (plain_dir / "assay.yaml").write_text("paths:\n  include: [missing/**]\n")
    opts = ScanOptions(target=str(plain_dir), tools=["trivy"], out=tmp_path / "f.json")
    result = run_cli(opts, runner)
    assert result.code == 2 and "missing/**" in result.err
    assert not (tmp_path / "f.json").exists()
    # from the global layer: a warning in the ledger and the scan runs
    (plain_dir / "assay.yaml").unlink()
    deps = Deps(runner=runner, code_analysis=False, global_paths={"include": ["gone/**"]})
    opts = ScanOptions(target=str(plain_dir), tools=["trivy"], out=tmp_path / "g.json")
    result = execute(opts, deps)
    warnings = result.document["scope"]["warnings"]
    assert warnings == ["global include 'gone/**' matches no file in this target"]


def test_paths_block_in_assay_yaml(tmp_path: Path):
    ok = tmp_path / "assay.yaml"
    ok.write_text(
        "paths:\n  include: [apps/api/**, packages/]\n  exclude: ['**/fixtures/**']\n"
        "  git_ignored: scan\n"
    )
    paths = load_config(ok).paths
    assert paths is not None
    assert paths.include == ["apps/api/**", "packages/"]
    assert paths.exclude == ["**/fixtures/**"]
    assert paths.git_ignored == "scan"
    for bad in ("paths:\n  git_ignored: maybe\n", "paths:\n  folders: [a]\n"):
        ok.write_text(bad)
        with pytest.raises(UsageError):
            load_config(ok)


def test_cli_flags_reach_the_scope(plain_dir: Path, tmp_path: Path):
    from typer.testing import CliRunner

    from assay.cli import app

    (plain_dir / "assay.yaml").write_text("paths:\n  exclude: [vendor/]\n")
    (plain_dir / "apps").mkdir()
    (plain_dir / "apps" / "a.js").write_text("x\n")
    out = tmp_path / "f.json"
    argv = [
        "scan",
        str(plain_dir),
        "--tools",
        "trivy",
        "--out",
        str(out),
        "--include",
        "apps/**",
        "--exclude",
        "**/fixtures/**",
        "--no-history",
    ]
    from unittest.mock import patch

    runner = FakeRunner(default_handlers())
    with patch("assay.cli.Deps", lambda: Deps(runner=runner, code_analysis=False)):
        result = CliRunner().invoke(app, argv)
    assert result.exit_code in (0, 1), result.output
    scope = json.loads(out.read_text())["scope"]
    assert scope["include"] == ["apps/**"]
    assert scope["exclude"] == ["vendor/", "**/fixtures/**"]  # file, then flags
    bad = CliRunner().invoke(app, ["scan", str(plain_dir), "--exclude", "!x"])
    assert bad.exit_code == 2


# -- adapters (C16) -------------------------------------------------------------------------


def test_adapters_translate_include_and_exclude(tmp_path: Path):
    root = tmp_path / "t"
    root.mkdir()
    scope = Scope(include=("apps/api/**",), exclude=("**/fixtures",))
    s = semgrep.argv(scope)
    assert s[s.index("--include") + 1] == "apps/api/**"
    assert "**/fixtures" in [s[i + 1] for i, a in enumerate(s) if a == "--exclude"]
    work = tmp_path / "w"
    work.mkdir()
    ctx = ToolContext(root, False, False, False, False, FakeRunner(), Redactor(), work, scope=scope)
    include_file = Path(arg_after(trufflehog.argv(ctx), "--include-paths"))
    regexes = include_file.read_text().splitlines()
    assert any(re.search(r, f"{root}/apps/api/x.py") for r in regexes)
    assert not any(re.search(r, f"{root}/apps/web/x.py") for r in regexes)
    t = trivy.fs_argv(str(root), scope)
    assert "**/fixtures" in [t[i + 1] for i, a in enumerate(t) if a == "--skip-dirs"]
    assert "**/fixtures" in [t[i + 1] for i, a in enumerate(t) if a == "--skip-files"]
    runner = FakeRunner()
    ctx.runner = runner
    codeql._build(ctx, codeql._Job("python"), 0)
    (env,) = [
        e
        for a, e in zip(runner.calls, runner.envs, strict=True)
        if a[:3] == ["codeql", "database", "create"]
    ]
    assert "exclude:**/fixtures" in env["LGTM_INDEX_FILTERS"].splitlines()
    # gitleaks in history mode gets the explicit exclude only
    ctx.history = ctx.is_git = True
    cfg = tomllib.loads(
        Path(arg_after(gitleaks.argv(ctx, "r.json"), "--config")).read_text(encoding="utf-8")
    )
    (pattern,) = cfg["allowlists"][0]["paths"]
    assert re.search(pattern, "a/fixtures/k.env")


def test_lockfile_search_honors_include(tmp_path: Path):
    root = tmp_path / "mono"
    for sub in ("apps/api", "apps/web"):
        (root / sub).mkdir(parents=True)
        (root / sub / "package-lock.json").write_text(lock({"lodash": "4.17.21"}))
    runner = FakeRunner()
    scope = resolve_scope(
        root, False, runner, resolve_paths(flag_include=["apps/api/**"], flag_exclude=[])
    )
    inv = inventory.build(root, scope)
    assert [x.path for x in inv.lockfiles] == ["apps/api/package-lock.json"]
    assert build_scope(root, False, runner).include == ("**",)
