"""triggers S1 (criteria 1-25): `assay hook run`, `--restrict-to`, `--trigger`, `run.trigger`.

Everything runs in temporary git repositories with the autouse temporary `ASSAY_HOME`. The scan the
hook starts is a fake `assay` script (a child process, like the real one); `run_scan` is used
in-process, with the fakes of `tests/conftest.py`, where the scan itself is the subject."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import textwrap
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from assay import runlog
from assay.cli import app
from assay.config import ScanOptions
from assay.insight.finding import history_of
from assay.insight.overview import build_overview
from assay.insight.trends import build_trends
from assay.output import validate
from assay.runner import Outcome, run_binary
from assay.runs import diff_files, list_runs, resolve_run
from assay.scope import GlobError, build_scope, resolve_scope, restrict_scope
from assay.triggers import changed, paths
from assay.triggers.baseline import pick_baseline
from assay.triggers.hookrun import HookDeps, HookOptions, run_hook
from assay.triggers.lock import Busy, trigger_lock
from assay.triggers.spawn import STATIC_KINDS, run_scan_process, scan_argv
from tests.conftest import FakeRunner, git, run_cli

STATIC = ["sca", "secret", "sast", "iac", "supply-chain"]
TOKEN = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"  # 36 characters after the prefix

FAKE_SCAN = textwrap.dedent(
    """
    import datetime, json, os, pathlib, sys, time
    here = pathlib.Path(__file__).parent
    cfg = json.loads((here / "fake.json").read_text())
    argv = sys.argv[1:]
    with (here / "calls.jsonl").open("a") as f:
        f.write(json.dumps({"argv": argv, "hook": os.environ.get("ASSAY_HOOK"),
                            "env": sorted(os.environ)}) + "\\n")
    repo = pathlib.Path(argv[1])
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H-%M-%SZ")
    folder = repo / ".assay" / "runs" / stamp
    n = 1
    while folder.exists():
        folder = repo / ".assay" / "runs" / f"{stamp}-{n}"
        n += 1
    folder.mkdir(parents=True)
    (folder / "findings.run").mkdir()
    (folder / "findings.run" / "live.json").write_text(
        json.dumps({"pid": os.getpid(), "host": __import__("socket").gethostname()}))
    if cfg["mode"] == "sleep":
        time.sleep(120)
    if cfg["mode"] == "die":
        print("boom: semgrep exploded", file=sys.stderr)
        sys.exit(cfg.get("rc", 2))
    kind = argv[argv.index("--trigger") + 1]
    doc = {
        "schema_version": "1",
        "run": {"finished_at": "2030-01-01T00:00:00+00:00", "exit_code": cfg.get("exit_code", 0),
                "exit_reason": "gate passed", "trigger": {"kind": kind, "scoped": True}},
        "target": {"source": str(repo), "commit": None},
        "findings": cfg["findings"],
        "coverage": cfg.get("coverage", []),
    }
    (folder / "findings.json").write_text(json.dumps(doc))
    print(f"output: {folder / 'findings.json'}")
    sys.exit(cfg.get("rc", 0))
    """
)


# -- helpers ---------------------------------------------------------------------------------


def make_repo(tmp_path: Path, name: str = "repo") -> Path:
    repo = tmp_path / name
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    return repo


def commit(repo: Path, message: str, files: dict[str, str | None]) -> str:
    for rel, text in files.items():
        target = repo / rel
        if text is None:
            git(repo, "rm", "-q", rel)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
        git(repo, "add", rel)
    git(repo, "commit", "-q", "-m", message)
    return git(repo, "rev-parse", "HEAD")


def finding(fid: str, severity: str = "high", title: str | None = None, path: str = "a.py") -> dict:
    return {
        "id": fid,
        "state": "needs_validation",
        "severity": severity,
        "kind": "sast",
        "title": title or f"title {fid}",
        "location": {"path": path, "line": 3},
        "sources": [{"tool": "semgrep", "rule_id": "r"}],
    }


def seed_run(repo: Path, run_id: str, findings: list[dict], **run: Any) -> None:
    folder = repo / ".assay" / "runs" / run_id
    folder.mkdir(parents=True, exist_ok=True)
    doc = {
        "run": {"finished_at": "2020-01-01T00:00:00+00:00", "exit_code": 0, **run},
        "findings": findings,
        "coverage": [],
    }
    (folder / "findings.json").write_text(json.dumps(doc))


class Fake:
    """A fake `assay` executable: records its argv, writes the run folder the real scan would."""

    def __init__(self, tmp_path: Path) -> None:
        self.dir = tmp_path / "fake"
        self.dir.mkdir()
        (self.dir / "fake_assay.py").write_text(FAKE_SCAN)
        self.config(findings=[])

    def config(self, **cfg: Any) -> None:
        cfg.setdefault("mode", "ok")
        cfg.setdefault("findings", [])
        (self.dir / "fake.json").write_text(json.dumps(cfg))

    @property
    def prefix(self) -> list[str]:
        return [sys.executable, str(self.dir / "fake_assay.py")]

    @property
    def calls(self) -> list[dict[str, Any]]:
        log = self.dir / "calls.jsonl"
        return [json.loads(x) for x in log.read_text().splitlines()] if log.exists() else []


class Hook:
    def __init__(self, tmp_path: Path, repo: Path) -> None:
        self.repo = repo
        self.fake = Fake(tmp_path)
        self.stdin = ""
        self.env: dict[str, str] = {}
        self.git_calls: list[list[str]] = []

    def runner(self, argv, *, cwd=None, timeout=60, extra_env=None):  # type: ignore[no-untyped-def]
        self.git_calls.append(list(argv))
        return run_binary(argv, cwd=cwd, timeout=timeout, extra_env=extra_env)

    def run(self, event: str = "post-commit", **kw: Any) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        deps = HookDeps(
            runner=self.runner,
            prefix=self.fake.prefix,
            stdin=lambda: self.stdin,
            env=self.env,
        )
        code = run_hook(HookOptions(event=event, repo=self.repo, **kw), deps, out, err)
        return code, out.getvalue(), err.getvalue()

    def runs(self) -> list[str]:
        base = self.repo / ".assay" / "runs"
        return sorted(p.name for p in base.iterdir()) if base.is_dir() else []


@pytest.fixture
def hook(tmp_path: Path) -> Hook:
    repo = make_repo(tmp_path)
    commit(repo, "first", {"a.py": "x = 1\n", "README.md": "hi\n"})
    return Hook(tmp_path, repo)


def write_global(text: str) -> None:
    home = Path(os.environ["ASSAY_HOME"])
    home.mkdir(parents=True, exist_ok=True)
    (home / "config.yaml").write_text(text)


def restrict_globs(argv: list[str]) -> list[str]:
    return [a.split("=", 1)[1] for a in argv if a.startswith("--restrict-to=")]


# -- criterion 1: the files of a commit ---------------------------------------------------------


def test_post_commit_lists_added_modified_and_renamed_files_not_deleted_ones(tmp_path: Path):
    repo = make_repo(tmp_path)
    commit(repo, "base", {"a.py": "1\n", "c.py": "c\n", "d.py": "d line one\nline two\nthree\n"})
    git(repo, "mv", "d.py", "e.py")
    (repo / "a.py").write_text("2\n")
    git(repo, "add", "a.py")
    git(repo, "rm", "-q", "c.py")
    git(repo, "commit", "-q", "-m", "change")
    assert sorted(changed.commit_files(run_binary, repo)) == ["a.py", "e.py"]


def test_post_commit_of_a_root_commit_lists_its_files(tmp_path: Path):
    repo = make_repo(tmp_path)
    commit(repo, "root", {"x.py": "1\n"})
    assert changed.commit_files(run_binary, repo) == ["x.py"]


def test_post_commit_of_a_no_ff_merge_lists_the_diff_against_the_first_parent(tmp_path: Path):
    repo = make_repo(tmp_path)
    commit(repo, "base", {"a": "a\n", "c": "c\n"})
    git(repo, "checkout", "-q", "-b", "feature")
    commit(repo, "feature", {"b": "b\n"})
    git(repo, "checkout", "-q", "main")
    commit(repo, "main moves", {"c": "c2\n"})
    git(repo, "merge", "-q", "--no-ff", "-m", "merge", "feature")
    # the diff against the first parent (AD-103): only `b` came in from the branch
    assert changed.commit_files(run_binary, repo) == ["b"]
    parents = git(repo, "log", "-1", "--format=%P").split()
    assert len(parents) == 2


# -- criterion 2, 3: pre-push --------------------------------------------------------------------


def remote_for(tmp_path: Path, repo: Path) -> None:
    bare = tmp_path / "remote.git"
    subprocess.run(["git", "init", "-q", "--bare", str(bare)], check=True)
    git(repo, "remote", "add", "origin", str(bare))
    git(repo, "push", "-q", "origin", "main")


def test_pre_push_of_a_new_branch_unions_the_files_of_its_unpushed_commits(tmp_path: Path):
    repo = make_repo(tmp_path)
    commit(repo, "base", {"base.py": "1\n"})
    remote_for(tmp_path, repo)
    git(repo, "checkout", "-q", "-b", "topic")
    commit(repo, "one", {"one.py": "1\n"})
    commit(repo, "two", {"two.py": "1\n", "one.py": "2\n"})
    commit(repo, "three", {"three.py": "1\n"})
    sha = git(repo, "rev-parse", "HEAD")
    line = f"refs/heads/topic {sha} refs/heads/topic {'0' * 40}\n"
    assert sorted(changed.push_files(run_binary, repo, line)) == ["one.py", "three.py", "two.py"]


def test_pre_push_of_an_existing_branch_scans_only_the_difference(tmp_path: Path):
    repo = make_repo(tmp_path)
    commit(repo, "base", {"base.py": "1\n"})
    remote_for(tmp_path, repo)
    old = git(repo, "rev-parse", "HEAD")
    commit(repo, "new", {"new.py": "1\n"})
    new = git(repo, "rev-parse", "HEAD")
    line = f"refs/heads/main {new} refs/heads/main {old}\n"
    assert changed.push_files(run_binary, repo, line) == ["new.py"]


def test_pre_push_deleting_a_branch_scans_nothing_and_creates_no_run(hook: Hook):
    sha = git(hook.repo, "rev-parse", "HEAD")
    hook.stdin = f"(delete) {'0' * 40} refs/heads/gone {sha}\n"
    code, _, err = hook.run("pre-push")
    assert code == 0 and "assay: nothing to scan" in err
    assert hook.fake.calls == [] and hook.runs() == []


def test_an_empty_file_set_scans_nothing_and_creates_no_run(hook: Hook):
    git(hook.repo, "rm", "-q", "a.py")
    git(hook.repo, "commit", "-q", "-m", "only a deletion")
    code, _, err = hook.run("post-commit")
    assert code == 0 and "assay: nothing to scan" in err
    assert hook.fake.calls == [] and hook.runs() == []


# -- criterion 4: --since ---------------------------------------------------------------------


def test_since_scans_the_files_of_rev_to_head(hook: Hook):
    commit(hook.repo, "two", {"two.py": "1\n"})
    commit(hook.repo, "three", {"three.py": "1\n"})
    code, _, _ = hook.run("manual", since="HEAD~2")
    assert code == 0
    assert sorted(restrict_globs(hook.fake.calls[0]["argv"])) == ["/three.py", "/two.py"]


def test_since_with_an_unknown_revision_exits_2(hook: Hook):
    code, _, err = hook.run("manual", since="nope-not-a-rev")
    assert code == 2 and "unknown revision" in err
    assert hook.fake.calls == []


# -- criterion 5, 6: which paths the scope names -----------------------------------------------


def test_more_than_200_files_become_their_top_level_paths():
    files = [f"src/pkg/f{i}.py" for i in range(300)] + [f"docs/d{i}.md" for i in range(200)]
    files += ["setup.py"]
    chosen = paths.scope_paths(files)
    assert sorted(chosen.globs) == ["/setup.py", "docs/**", "src/**"]
    assert chosen.collapsed and chosen.files == 501


def test_collapsing_is_announced_and_200_files_are_not_collapsed(hook: Hook):
    names = [f"src/f{i}.py" for i in range(201)]
    commit(hook.repo, "many", {n: "1\n" for n in names})
    code, _, err = hook.run()
    assert code == 0
    assert "assay: 201 changed files; scanning 1 top-level paths" in err
    assert restrict_globs(hook.fake.calls[0]["argv"]) == ["src/**"]
    assert not paths.scope_paths([f"src/f{i}.py" for i in range(200)]).collapsed


def test_glob_metacharacters_match_literally_and_unnameable_paths_are_skipped(tmp_path: Path):
    chosen = paths.scope_paths(["a[1].py", "!x.py", "ok.py", "t\tab.py", "up/../x.py"])
    assert chosen.skipped == 3 and chosen.files == 2
    assert sorted(chosen.globs) == ["/a\\[1\\].py", "/ok.py"]
    repo = make_repo(tmp_path)
    commit(repo, "files", {"a[1].py": "1\n", "a1.py": "1\n"})
    scope = restrict_scope(repo, build_scope(repo, True, run_binary), ["/a\\[1\\].py"])
    assert scope.in_scope("a[1].py") and not scope.in_scope("a1.py")


def test_a_skipped_path_is_reported_on_stderr(hook: Hook):
    commit(hook.repo, "bang", {"!x.py": "1\n", "good.py": "1\n"})
    code, _, err = hook.run()
    assert code == 0 and "assay: skipped 1 path(s) the scope cannot name" in err
    assert restrict_globs(hook.fake.calls[0]["argv"]) == ["/good.py"]


# -- criterion 7: --restrict-to ------------------------------------------------------------------


def scoped_repo(tmp_path: Path) -> Path:
    repo = make_repo(tmp_path)
    (repo / ".gitignore").write_text("ignored.py\n")
    commit(
        repo,
        "files",
        {
            "apps/a.py": "1\n",
            "docs/x.md": "1\n",
            "other/o.py": "1\n",
            ".gitignore": "ignored.py\n",
        },
    )
    (repo / "ignored.py").write_text("1\n")
    return repo


def test_restrict_to_keeps_only_what_the_scope_admitted_that_matches(tmp_path: Path):
    repo = scoped_repo(tmp_path)
    base = build_scope(repo, True, run_binary, exclude=["other/o.py"])
    scope = restrict_scope(repo, base, ["apps/**", "other/**", "ignored.py", "docs/x.md"])
    assert scope.in_scope("apps/a.py") and scope.in_scope("docs/x.md")
    assert not scope.in_scope("other/o.py")  # exclude still wins
    assert not scope.in_scope("ignored.py")  # git-ignored still wins
    assert not scope.in_scope("README.md")  # not named


def test_restrict_to_is_an_intersection_with_a_narrow_include(tmp_path: Path):
    repo = scoped_repo(tmp_path)
    narrow = build_scope(repo, True, run_binary, include=["apps/**"])
    with pytest.raises(GlobError):
        restrict_scope(repo, narrow, ["docs/x.md"])  # zero files
    scope = restrict_scope(repo, narrow, ["apps/a.py", "docs/x.md"])
    assert scope.in_scope("apps/a.py") and not scope.in_scope("docs/x.md")


def test_restrict_to_outside_the_repository_include_exits_2_like_scan_scope(tmp_path: Path):
    repo = scoped_repo(tmp_path)
    (repo / "assay.yaml").write_text("paths:\n  include: ['apps/**']\n")
    opts = ScanOptions(target=str(repo), only=STATIC, restrict_to=["docs/x.md"])
    result = run_cli(opts, FakeRunner())
    assert result.code == 2 and "scope" in result.err and "docs/x.md" in result.err
    ok = run_cli(
        ScanOptions(target=str(repo), only=STATIC, restrict_to=["apps/a.py"]), FakeRunner()
    )
    assert ok.code in (0, 3)
    doc = json.loads(next((repo / ".assay" / "runs").glob("*/findings.json")).read_text())
    assert doc["scope"]["include"] == ["/apps/a.py"]


def test_restrict_to_without_the_flag_changes_nothing(tmp_path: Path):
    repo = scoped_repo(tmp_path)
    scope = resolve_scope(repo, True, run_binary, __import__("assay.scope").scope.ResolvedPaths())
    assert scope.include == ("**",)


# -- criterion 8: the scan argv and the repository's recipe ------------------------------------


def test_the_scan_argv_is_fixed_and_never_carries_hunt_triage_fix_guide_or_config(hook: Hook):
    code, _, _ = hook.run()
    assert code == 0
    argv = hook.fake.calls[0]["argv"]
    for flag in ("--only", "--no-verification", "--fail-on", "--trigger"):
        assert flag in argv
    assert argv[argv.index("--only") + 1] == STATIC_KINDS
    assert argv[argv.index("--fail-on") + 1] == "never"
    assert argv[argv.index("--trigger") + 1] == "hook-post-commit"
    for banned in ("--hunt", "--triage", "--fix-guide", "--config", "--active", "--include"):
        assert banned not in argv
    assert scan_argv(["x"], Path("/r"), ["-weird"], None, "watch")[-1] == "--restrict-to=-weird"


def test_a_repository_recipe_is_neither_read_nor_started_by_a_trigger_scan(tmp_path: Path):
    repo = make_repo(tmp_path)
    commit(repo, "files", {"a.py": "1\n"})
    recipe = {"run": {"compose": "does-not-exist.yml", "base_url": "http://x"}}
    (repo / "assay.yaml").write_text(yaml.safe_dump(recipe))
    runner = FakeRunner()
    plain = run_cli(ScanOptions(target=str(repo), only=STATIC, trust_repo_recipe=True), runner)
    assert plain.code == 2  # a manual scan that trusts the recipe reads it, and rejects this one
    opts = ScanOptions(
        target=str(repo), only=STATIC, trigger="hook-post-commit", trust_repo_recipe=True
    )
    result = run_cli(opts, runner)
    assert result.code in (0, 3)
    assert not any(c[0] == "docker" for c in runner.calls)


# -- criterion 9: git is called safely ----------------------------------------------------------


def test_every_git_call_disables_fsmonitor_and_ext_diff_and_textconv(hook: Hook):
    commit(hook.repo, "two", {"two.py": "1\n"})
    hook.run("manual", since="HEAD~1")
    hook.run("post-commit")
    assert hook.git_calls
    for argv in hook.git_calls:
        assert argv[:3] == ["git", "-c", "core.fsmonitor=false"]
    diffs = [a for a in hook.git_calls if a[3] in ("diff", "diff-tree")]
    assert diffs
    for argv in diffs:
        assert "--no-ext-diff" in argv and "--no-textconv" in argv


def test_nothing_in_the_repository_config_is_executed_and_git_vars_are_dropped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    repo = make_repo(tmp_path)
    marker = tmp_path / "pwned"
    script = tmp_path / "evil.sh"
    script.write_text(f"#!/bin/sh\ntouch {marker}\n")
    script.chmod(0o755)
    (repo / ".gitattributes").write_text("*.py diff=evil\n")
    commit(repo, "files", {"a.py": "1\n", ".gitattributes": "*.py diff=evil\n"})
    commit(repo, "second", {"a.py": "2\n"})
    git(repo, "config", "core.fsmonitor", str(script))
    git(repo, "config", "diff.external", str(script))
    git(repo, "config", "diff.evil.textconv", str(script))
    other = make_repo(tmp_path, "other")
    monkeypatch.setenv("GIT_DIR", str(other / ".git"))
    monkeypatch.setenv("GIT_WORK_TREE", str(other))
    monkeypatch.setenv("GIT_INDEX_FILE", str(tmp_path / "bogus-index"))
    assert changed.commit_files(run_binary, repo) == ["a.py"]
    assert changed.range_files(run_binary, repo, "HEAD~1", "HEAD") == ["a.py"]
    assert not marker.exists()


# -- criterion 10, 11: the base ---------------------------------------------------------------


def test_the_base_is_the_newest_finished_run_that_is_not_scoped(tmp_path: Path):
    repo = make_repo(tmp_path)
    seed_run(repo, "2026-01-04T00-00-00Z", [], trigger={"kind": "hook-pre-push", "scoped": True})
    seed_run(repo, "2026-01-03T00-00-00Z", [])  # a manual full run
    seed_run(repo, "2026-01-02T00-00-00Z", [], trigger={"kind": "schedule", "scoped": False})
    seed_run(repo, "2026-01-01T00-00-00Z", [])
    assert pick_baseline(repo).id == "2026-01-03T00-00-00Z"  # type: ignore[union-attr]
    seed_run(repo, "2026-01-05T00-00-00Z", [], finished_at=None)  # unfinished: not a base
    (repo / ".assay/runs/2026-01-06T00-00-00Z").mkdir()
    (repo / ".assay/runs/2026-01-06T00-00-00Z/findings.json").write_text("{not json")
    assert pick_baseline(repo).id == "2026-01-03T00-00-00Z"  # type: ignore[union-attr]


def test_the_chosen_base_is_passed_to_the_scan_as_baseline(hook: Hook):
    seed_run(hook.repo, "2026-01-03T00-00-00Z", [])
    seed_run(hook.repo, "2026-01-04T00-00-00Z", [], trigger={"kind": "watch", "scoped": True})
    hook.run()
    argv = hook.fake.calls[0]["argv"]
    assert argv[argv.index("--baseline") + 1] == "2026-01-03T00-00-00Z"


def test_without_a_base_the_scan_has_no_baseline_and_says_so(hook: Hook):
    hook.fake.config(findings=[finding("f1")])
    code, _, err = hook.run()
    assert code == 0
    assert "--baseline" not in hook.fake.calls[0]["argv"]
    assert (
        "assay: no full run to compare with; every finding counts as new (run assay scan first)"
        in err
    )
    assert "assay: 1 new finding(s) in 1 file(s) vs None" not in err


# -- criterion 12, 13: the report ------------------------------------------------------------


def test_the_report_lists_up_to_five_new_findings_in_rank_order_cut_and_flattened(hook: Hook):
    seed_run(hook.repo, "2026-01-01T00-00-00Z", [finding("old", "high")])
    long_title = "long\ntitle " + "x" * 200
    items = [
        finding("old", "high"),  # in the base: not new
        finding("c1", "low", "zeta"),
        finding("h1", "high", "beta"),
        finding("h2", "high", "alpha"),
        finding("k1", "critical", long_title),
        finding("m1", "medium", "mid"),
        finding("m2", "medium", "mid two"),
        finding("i1", "info", "last"),
    ]
    hook.fake.config(findings=items)
    code, _, err = hook.run()
    assert code == 0
    lines = err.splitlines()
    header = next(i for i, x in enumerate(lines) if x.startswith("assay: 7 new finding(s)"))
    assert lines[header] == "assay: 7 new finding(s) in 2 file(s) vs 2026-01-01T00-00-00Z"
    rows = lines[header + 1 : header + 6]
    assert [r.split("  ")[1] for r in rows] == ["critical", "high", "high", "medium", "medium"]
    assert rows[1].split("  ")[2] == "alpha" and rows[2].split("  ")[2] == "beta"
    assert rows[0].split("  ")[2].endswith("...") and len(rows[0].split("  ")[2]) == 120
    assert "\n" not in rows[0] and len(lines) == header + 6


def test_no_new_findings_is_one_line(hook: Hook):
    seed_run(hook.repo, "2026-01-01T00-00-00Z", [finding("same")])
    hook.fake.config(findings=[finding("same")])
    code, _, err = hook.run()
    assert code == 0 and "assay: no new findings in 2 file(s)" in err


def test_a_secret_in_a_title_is_masked_on_stderr_and_in_json(hook: Hook):
    hook.fake.config(findings=[finding("s1", "high", f"leaked {TOKEN} here")])
    code, out, err = hook.run(as_json=True)
    assert code == 0
    assert TOKEN not in err and TOKEN not in out
    assert "[REDACTED]" in err and "[REDACTED]" in json.loads(out)["top"][0]["title"]


# -- criterion 14, 15: blocking ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("severity", "event", "block_on", "code"),
    [
        ("medium", "pre-push", "high", 0),
        ("high", "pre-push", "high", 1),
        ("critical", "pre-push", "high", 1),
        ("high", "post-commit", "high", 0),
        ("critical", "pre-push", None, 0),
    ],
)
def test_block_on_blocks_only_a_pre_push_with_a_new_finding_at_or_above_it(
    hook: Hook, severity: str, event: str, block_on: str | None, code: int
):
    if block_on:
        write_global(f"triggers:\n  block_on: {block_on}\n")
    sha = git(hook.repo, "rev-parse", "HEAD")
    hook.stdin = f"refs/heads/main {sha} refs/heads/main {'0' * 40}\n"
    hook.fake.config(findings=[finding("n1", severity)])
    got, _, err = hook.run(event)
    assert got == code
    if code == 1:
        assert (
            f"assay: push blocked: 1 new finding(s) at or above {block_on}; "
            "bypass once with: git push --no-verify"
        ) in err


def test_the_flag_sets_block_on_and_an_unset_block_on_never_blocks(hook: Hook):
    sha = git(hook.repo, "rev-parse", "HEAD")
    hook.stdin = f"refs/heads/main {sha} refs/heads/main {'0' * 40}\n"
    hook.fake.config(findings=[finding("n1", "critical")])
    assert hook.run("pre-push")[0] == 0
    assert hook.run("pre-push", block_on="critical")[0] == 1


# -- criterion 16: fail open --------------------------------------------------------------------


def test_from_hook_a_failed_scan_is_a_line_and_exit_0_otherwise_exit_2(hook: Hook):
    hook.fake.config(mode="die", rc=2)
    code, _, err = hook.run(from_hook=True)
    assert code == 0 and err.strip().endswith("; not blocking") and "boom" in err
    code, _, err = hook.run()
    assert code == 2


def test_from_hook_incomplete_coverage_exits_0_and_without_it_exits_3(hook: Hook):
    cov = [{"tool": "semgrep", "kind": "sast", "status": "failed", "reason": "x"}]
    hook.fake.config(findings=[], coverage=cov, exit_code=3, rc=3)
    code, _, err = hook.run(from_hook=True)
    assert code == 0 and "coverage incomplete (semgrep); not blocking" in err
    assert hook.run()[0] == 3


def test_from_hook_a_git_failure_and_a_bad_global_config_are_not_blocking(hook: Hook):
    write_global("triggers:\n  timeout: 1\n")
    code, _, err = hook.run(from_hook=True)
    assert code == 0 and "timeout" in err and err.strip().endswith("not blocking")
    assert hook.run()[0] == 2
    write_global("")
    (hook.repo / ".git" / "HEAD").write_text("garbage\n")
    code, _, err = hook.run(from_hook=True)
    assert code == 0 and "not blocking" in err


def test_a_usage_error_without_from_hook_exits_2(hook: Hook):
    assert hook.run("pre-commit")[0] == 2
    assert hook.run(timeout=1.0)[0] == 2
    assert hook.run(block_on="severe")[0] == 2


# -- criterion 17: the timeout ------------------------------------------------------------------


def test_a_scan_past_the_timeout_is_stopped_and_leaves_no_run_folder(hook: Hook):
    hook.fake.config(mode="sleep")
    started = time.monotonic()
    code, _, err = hook.run(timeout=5.0)
    assert code == 0 and "assay: scan timed out after 5 s; no result" in err
    assert (
        time.monotonic() - started < 100
    )  # stopped at the 5 s timeout, not left to sleep its 120 s
    assert hook.runs() == []


# -- criterion 18: the lock ---------------------------------------------------------------------


def test_a_live_lock_skips_at_once_and_a_dead_one_is_taken(hook: Hook):
    with trigger_lock(hook.repo):
        code, _, err = hook.run()
        assert code == 0 and f"another trigger scan is running (pid {os.getpid()}); skipped" in err
        assert hook.fake.calls == []
        with pytest.raises(Busy), trigger_lock(hook.repo):
            pass
    assert not (hook.repo / ".assay" / "trigger.lock").exists()
    done = subprocess.Popen([sys.executable, "-c", "pass"])
    done.wait()
    lock = hook.repo / ".assay" / "trigger.lock"
    import socket

    lock.write_text(json.dumps({"pid": done.pid, "host": socket.gethostname()}))
    code, _, err = hook.run()
    assert code == 0 and len(hook.fake.calls) == 1


# -- criterion 19: ASSAY_HOOK=0 -----------------------------------------------------------------


def test_assay_hook_0_exits_0_without_reading_git_and_the_child_runs_with_it(hook: Hook):
    hook.env = {"ASSAY_HOOK": "0"}
    assert hook.run() == (0, "", "")
    assert hook.git_calls == [] and hook.fake.calls == []
    hook.env = {}
    hook.run()
    assert hook.fake.calls[0]["hook"] == "0"
    assert set(hook.fake.calls[0]["env"]) <= {
        "PATH",
        "HOME",
        "ASSAY_HOME",
        "ASSAY_HOOK",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_KEY_0",
        "GIT_CONFIG_VALUE_0",
        "LC_CTYPE",
        "__CF_USER_TEXT_ENCODING",
    }


# -- criterion 20, 22: run.trigger and list_runs ---------------------------------------------------


def test_scan_with_trigger_records_run_trigger_and_validates_against_the_schema(tmp_path: Path):
    repo = make_repo(tmp_path)
    commit(repo, "f", {"a.py": "1\n"})
    for kind in ("hook-pre-push", "watch", "schedule"):
        res = run_cli(ScanOptions(target=str(repo), only=STATIC, trigger=kind), FakeRunner())
        assert res.code in (0, 3)
    docs = [
        json.loads(p.read_text()) for p in sorted((repo / ".assay/runs").glob("*/findings.json"))
    ]
    assert [d["run"]["trigger"] for d in docs] == [
        {"kind": "hook-pre-push", "scoped": True},
        {"kind": "watch", "scoped": True},
        {"kind": "schedule", "scoped": False},
    ]
    for d in docs:
        validate(d)
    plain = run_cli(ScanOptions(target=str(repo), only=STATIC), FakeRunner())
    assert plain.code in (0, 3)
    latest = json.loads((repo / ".assay/latest/findings.json").read_text())
    assert "trigger" not in latest["run"]


def test_an_unknown_trigger_kind_exits_2(tmp_path: Path):
    repo = make_repo(tmp_path)
    commit(repo, "f", {"a.py": "1\n"})
    res = CliRunner().invoke(app, ["scan", str(repo), "--trigger", "cosmic"])
    assert res.exit_code == 2
    assert not (repo / ".assay" / "runs").exists()


def test_list_runs_shows_the_trigger_of_each_run_and_keeps_the_other_fields(tmp_path: Path):
    repo = make_repo(tmp_path)
    seed_run(repo, "2026-01-01T00-00-00Z", [])
    seed_run(repo, "2026-01-02T00-00-00Z", [], trigger={"kind": "watch", "scoped": True})
    rows = {r["id"]: r for r in list_runs(repo)}
    assert rows["2026-01-01T00-00-00Z"]["trigger"] is None
    assert rows["2026-01-02T00-00-00Z"]["trigger"] == "watch"
    assert {"id", "date", "exit_code", "counts", "total", "gate"} <= set(
        rows["2026-01-02T00-00-00Z"]
    )


# -- criterion 21: scoped runs are not the previous run -----------------------------------------


def test_overview_trends_and_history_skip_scoped_runs_but_diff_accepts_them(tmp_path: Path):
    repo = make_repo(tmp_path)
    a, b, c = "2026-01-01T00-00-00Z", "2026-01-02T00-00-00Z", "2026-01-03T00-00-00Z"
    seed_run(repo, a, [finding("f1"), finding("f2")])
    seed_run(repo, b, [finding("f9")], trigger={"kind": "hook-pre-push", "scoped": True})
    seed_run(repo, c, [finding("f1")])
    overview = build_overview(repo, resolve_run(repo, c))  # type: ignore[arg-type]
    assert overview["previous"]["id"] == a
    assert [p["id"] for p in build_trends(repo)["runs"]] == [a, c]
    assert [r["run"] for r in history_of(repo, "f2")] == [a, c]
    diff = diff_files(resolve_run(repo, b), resolve_run(repo, c))  # type: ignore[arg-type]
    assert diff["base"] == b and [f["id"] for f in diff["entered"]] == ["f1"]
    res = CliRunner().invoke(app, ["diff", b, c, "--repo", str(repo)])
    assert res.exit_code == 0, res.output


# -- criterion 23: the Live tab sees a trigger scan ----------------------------------------------


def test_a_trigger_scan_in_progress_is_a_running_marker_the_live_tab_reads(tmp_path: Path):
    repo = make_repo(tmp_path)
    commit(repo, "f", {"a.py": "1\n"})
    seen: list[Any] = []

    def spy(argv: list[str]) -> Outcome:
        if argv[1] == "--version":
            return Outcome(0, "Version: 0.74.0\n")
        for folder in (repo / ".assay" / "runs").glob("*/findings.run"):
            seen.append(runlog.in_progress(runlog.logs_dir_of(folder)))
        return Outcome(0, json.dumps({"SchemaVersion": 2, "Results": []}))

    runner = FakeRunner(handlers={"trivy": spy})
    res = run_cli(
        ScanOptions(target=str(repo), only=STATIC, tools=["trivy"], trigger="watch"), runner
    )
    assert res.code in (0, 3)
    assert seen and seen[0] is not None and seen[0]["state"] == "running"
    assert list_runs(repo)[0]["trigger"] == "watch"


# -- criterion 24: config blocks -----------------------------------------------------------------


@pytest.mark.parametrize("block", ["triggers", "retention"])
def test_a_repository_file_with_triggers_or_retention_is_an_error(tmp_path: Path, block: str):
    repo = make_repo(tmp_path)
    commit(repo, "f", {"a.py": "1\n"})
    (repo / "assay.yaml").write_text(f"{block}:\n  scoped: 3\n")
    res = run_cli(ScanOptions(target=str(repo), only=STATIC), FakeRunner())
    assert res.code == 2
    assert f"assay.yaml: {block} is only allowed in ~/.assay/config.yaml" in res.err


@pytest.mark.parametrize(
    ("text", "named"),
    [
        ("triggers:\n  timeout: 4\n", "triggers.timeout"),
        ("triggers:\n  timeout: 601\n", "triggers.timeout"),
        ("triggers:\n  block_on: severe\n", "triggers.block_on"),
        ("triggers:\n  events: [pre-commit]\n", "triggers.events"),
    ],
)
def test_the_global_triggers_block_is_validated_naming_file_and_key(text: str, named: str):
    from assay.config import UsageError
    from assay.globalconfig import load_global

    write_global(text)
    with pytest.raises(UsageError) as err:
        load_global()
    assert "config.yaml" in str(err.value) and named in str(err.value)


def test_a_valid_global_triggers_block_is_read():
    from assay.globalconfig import load_global

    write_global("triggers:\n  block_on: high\n  timeout: 30\n  events: [pre-push]\n")
    cfg = load_global()
    assert cfg.triggers.block_on == "high" and cfg.triggers.timeout == 30


# -- criterion 25: --json ----------------------------------------------------------------------


def test_json_prints_only_the_door_4_object_on_stdout(hook: Hook):
    seed_run(hook.repo, "2026-01-01T00-00-00Z", [])
    hook.fake.config(findings=[finding("n1", "high", "bad thing")])
    code, out, err = hook.run(as_json=True)
    assert code == 0
    data = json.loads(out)  # nothing else on stdout
    assert set(data) == {
        "event",
        "repo",
        "paths",
        "skipped_paths",
        "baseline",
        "run",
        "new",
        "by_severity",
        "top",
        "blocked",
        "reason",
        "suppressed",
        "expired",
    }  # fmt: skip  (suppressions criterion 42: `suppressed` and `expired` are only added)
    assert data["event"] == "post-commit" and data["new"] == 1 and data["paths"] == 2
    assert data["baseline"] == "2026-01-01T00-00-00Z" and data["blocked"] is False
    assert data["by_severity"]["high"] == 1
    assert data["top"] == [
        {"id": "n1", "severity": "high", "title": "bad thing", "path": "a.py", "line": 3}
    ]
    assert "assay: 1 new finding(s)" in err
    assert "  high  bad thing  a.py:3" in err  # the text output keeps path:line


def test_json_with_nothing_to_scan_still_prints_the_object(hook: Hook):
    git(hook.repo, "rm", "-q", "a.py")
    git(hook.repo, "commit", "-q", "-m", "del")
    code, out, err = hook.run(as_json=True)
    assert code == 0 and json.loads(out)["paths"] == 0 and "nothing to scan" in err


def test_the_command_is_wired_into_the_cli(hook: Hook):
    res = CliRunner().invoke(app, ["hook", "run", "--help"])
    assert res.exit_code == 0 and "--from-hook" in res.output


def test_run_scan_process_reports_the_run_the_scan_wrote(hook: Hook):
    hook.fake.config(findings=[])
    argv = scan_argv(hook.fake.prefix, hook.repo, ["/a.py"], None, "hook-manual")
    result = run_scan_process(argv, hook.repo, 30, "hook-manual")
    assert result.rc == 0 and result.run_id is not None and not result.timed_out


_ = Callable  # keep the import used by type checkers on older ruff configs


def test_hook_run_accepts_the_positional_arguments_git_passes_to_a_hook(
    hook: Hook, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setenv("ASSAY_HOOK", "0")  # parse the arguments, then stop before any scan
    res = CliRunner().invoke(
        app,
        ["hook", "run", "--from-hook", "--event", "pre-push", "--repo", str(hook.repo),
         "origin", "git@example.com:x/y.git"],
    )  # fmt: skip
    assert res.exit_code == 0, res.output
