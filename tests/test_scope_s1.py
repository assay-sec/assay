"""scan-scope S1 (criteria 1-5, 13): the static stage skips what the repository's own .gitignore
files ignore, and `--include-ignored` brings it back."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

import pytest

from assay.config import ScanOptions
from assay.model import Finding, Source
from assay.redact import Redactor
from assay.runner import Outcome, run_binary
from assay.scope import Scope, build_scope, filter_findings, list_ignored
from assay.supply_chain import inventory
from assay.tools import codeql, gitleaks, semgrep, trivy, trufflehog
from assay.tools.base import ToolContext
from tests.conftest import FakeRunner, arg_after, git, run_cli
from tests.test_sc_s1 import FakeNet, lock

WORKTREE = ".claude/worktrees/agent-1"
LEAK = "aws_access_key_id = AKIAZ3MSJV4WWMEXEUFW\n"


def make_repo(tmp_path: Path) -> Path:
    """A repository with agent worktrees: a tracked lockfile, and an ignored worktree folder that
    holds another lockfile and a secret."""
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / WORKTREE).mkdir(parents=True)
    git(repo, "init", "-q")
    (repo / ".gitignore").write_text(".claude/worktrees/\n.env.local\n")
    (repo / "package-lock.json").write_text(lock({"lodash": "4.17.21"}))
    (repo / "src" / "app.py").write_text("x = 1\n")
    (repo / WORKTREE / "package-lock.json").write_text(lock({"lodash": "4.17.21"}))
    (repo / WORKTREE / ".env").write_text(LEAK)
    (repo / ".env.local").write_text(LEAK)
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "first")
    return repo


def real_runner() -> FakeRunner:
    return FakeRunner()  # `git` runs for real; every other binary is "not installed"


# -- the pure rule (C1) --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "history", "expected"),
    [
        (".claude/worktrees/agent-1/uv.lock", False, False),  # under an ignored directory
        (".env.local", False, False),  # an ignored file
        ("uv.lock", False, True),  # tracked, at the root
        (".claude/settings.json", False, True),  # a sibling of the ignored directory
        (".assay/runs/x/findings.json", False, False),  # AD-081, always out
        (".assay/runs/x/findings.json", True, False),
    ],
)
def test_ignored_paths_are_out_of_scope(path: str, history: bool, expected: bool):
    scope = Scope(ignored=(".claude/worktrees/", ".env.local"))
    assert scope.in_scope(path, history=history) is expected


def test_git_ignored_scan_keeps_ignored_paths():
    scope = Scope(ignored=(".claude/worktrees/",), git_ignored="scan")
    assert scope.in_scope(".claude/worktrees/agent-1/uv.lock")


# -- the listing (C2, C3, C4) ---------------------------------------------------------------


def test_listing_names_the_ignored_worktree(tmp_path: Path):
    repo = make_repo(tmp_path)
    entries, warning = list_ignored(repo, run_binary)
    assert warning is None
    assert ".claude/worktrees/" in entries
    assert ".env.local" in entries
    assert "package-lock.json" not in entries


def _isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.delenv("GIT_CONFIG_GLOBAL", raising=False)
    return home


def test_global_excludes_file_is_not_honored(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    home = _isolated_home(tmp_path, monkeypatch)
    (home / "global-ignore").write_text("*.pem\n")
    (home / ".gitconfig").write_text(f"[core]\n\texcludesFile = {home / 'global-ignore'}\n")
    repo = make_repo(tmp_path)
    (repo / "a.pem").write_text("not ignored by the repository\n")
    # sanity: plain git does honor the user's file here, so the test would catch a leak
    plain = run_binary(["git", "ls-files", "--others", "--ignored", "--exclude-standard"], cwd=repo)
    assert "a.pem" in plain.stdout
    entries, _ = list_ignored(repo, run_binary)
    assert "a.pem" not in entries
    assert Scope(ignored=tuple(entries)).in_scope("a.pem")


def test_info_exclude_is_not_honored(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    _isolated_home(tmp_path, monkeypatch)
    repo = make_repo(tmp_path)
    (repo / ".git" / "info" / "exclude").write_text("local.txt\n")
    (repo / "local.txt").write_text("x\n")
    entries, _ = list_ignored(repo, run_binary)
    assert "local.txt" not in entries


# -- the lockfile search (C5) ---------------------------------------------------------------


def test_lockfile_search_skips_ignored(tmp_path: Path):
    repo = make_repo(tmp_path)
    entries, _ = list_ignored(repo, run_binary)
    inv = inventory.build(repo, Scope(ignored=tuple(entries)))
    assert [x.path for x in inv.lockfiles] == ["package-lock.json"]
    assert [d.path for d in inv.dependencies] == ["package-lock.json"]
    everything = inventory.build(repo)
    assert sorted(x.path for x in everything.lockfiles) == [
        f"{WORKTREE}/package-lock.json",
        "package-lock.json",
    ]


# -- the adapters (C6) ----------------------------------------------------------------------

IGNORED = Scope(ignored=(".claude/worktrees/", ".env.local"))


def tool_ctx(target: Path, work: Path, scope: Scope, history: bool = False, is_git: bool = False):
    work.mkdir(exist_ok=True)
    return ToolContext(
        target, is_git, history, False, False, FakeRunner(), Redactor(), work, scope=scope
    )


def test_adapters_pass_the_ignored_paths(tmp_path: Path):
    root = tmp_path / "t"
    root.mkdir()
    # trivy: the directory under --skip-dirs, the file under --skip-files
    t = trivy.fs_argv(str(root), IGNORED)
    skip_dirs = [t[i + 1] for i, a in enumerate(t) if a == "--skip-dirs"]
    skip_files = [t[i + 1] for i, a in enumerate(t) if a == "--skip-files"]
    assert ".claude/worktrees" in skip_dirs and ".assay" in skip_dirs
    assert skip_files == [".env.local"]
    # semgrep
    s = semgrep.argv(IGNORED)
    excludes = [s[i + 1] for i, a in enumerate(s) if a == "--exclude"]
    assert excludes[0] == "/.assay"
    assert "/.claude/worktrees/" in excludes and "/.env.local" in excludes
    # gitleaks (dir mode) and trufflehog (filesystem mode): the regexes match the ignored file
    # and not a source file
    ctx = tool_ctx(root, tmp_path / "w", IGNORED)
    cfg = tomllib.loads(
        Path(arg_after(gitleaks.argv(ctx, "r.json"), "--config")).read_text(encoding="utf-8")
    )
    patterns = cfg["allowlists"][0]["paths"]
    tf = trufflehog.argv(ctx)
    exclude_file = Path(arg_after(tf, "--exclude-paths")).read_text().splitlines()
    for regexes in (patterns, exclude_file):
        assert any(re.search(r, f"{root}/{WORKTREE}/.env") for r in regexes)
        assert any(re.search(r, f"{root}/.env.local") for r in regexes)
        assert not any(re.search(r, f"{root}/src/app.py") for r in regexes)
    # codeql
    runner = FakeRunner()
    ctx.runner = runner
    codeql._build(ctx, codeql._Job("python"), 0)
    (env,) = [
        e
        for a, e in zip(runner.calls, runner.envs, strict=True)
        if a[:3] == ["codeql", "database", "create"]
    ]
    assert "exclude:.claude/worktrees" in env["LGTM_INDEX_FILTERS"].splitlines()
    assert "exclude:.assay" in env["LGTM_INDEX_FILTERS"].splitlines()


def test_codeql_language_detection_ignores_ignored_paths(tmp_path: Path):
    (tmp_path / ".claude" / "worktrees" / "a").mkdir(parents=True)
    (tmp_path / ".claude" / "worktrees" / "a" / "x.py").write_text("x = 1\n")
    (tmp_path / "b.js").write_text("var a;\n")
    assert codeql.detect_languages(tmp_path, IGNORED) == ["javascript"]


# -- end to end (C7, C8, C9) ----------------------------------------------------------------


def fake_gitleaks(argv: list[str]) -> Outcome:
    """What gitleaks does with the argv it is given: read every file under the target, except
    the paths its --config allowlists, and report a leak where it finds the secret."""
    if argv[1] == "version":
        return Outcome(0, "8.30.1\n")
    root = Path(argv[2])
    allowed: list[str] = []
    if "--config" in argv:
        cfg = tomllib.loads(Path(arg_after(argv, "--config")).read_text(encoding="utf-8"))
        allowlists = cfg.get("allowlists") or []
        allowed = allowlists[0].get("paths", []) if allowlists else []
    leaks = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or ".git" in path.relative_to(root).parts[:1]:
            continue
        if any(re.search(r, str(path)) for r in allowed) or "AKIA" not in path.read_text():
            continue
        leaks.append(
            {
                "RuleID": "aws-access-token",
                "StartLine": 1,
                "File": str(path),
                "Secret": "AKIAZ3MSJV4WWMEXEUFW",
                "Commit": "",
            }
        )
    Path(arg_after(argv, "--report-path")).write_text(json.dumps(leaks), encoding="utf-8")
    return Outcome(2 if leaks else 0)


def scan(repo: Path, tmp_path: Path, **kw):
    runner = FakeRunner({"gitleaks": fake_gitleaks})
    opts = ScanOptions(
        target=str(repo),
        tools=["gitleaks", "supply-chain"],
        out=tmp_path / "f.json",
        history=False,
        **kw,
    )
    result = run_cli(opts, runner, http=FakeNet())
    assert result.code in (0, 1), result.err
    return json.loads((tmp_path / "f.json").read_text())


def paths_of(doc: dict) -> set[str]:
    return {f["location"].get("path") for f in doc["findings"]}


def lockfiles_read(doc: dict) -> list[str]:
    notes = [n for c in doc["coverage"] if c["tool"] == "supply-chain" for n in c["notes"]]
    return sorted(
        {re.sub(r" \(.*", "", n.removeprefix("lockfile read: ")) for n in notes if "read:" in n}
    )


def test_worktree_lockfile_and_secret_skipped(tmp_path: Path):
    repo = make_repo(tmp_path)
    doc = scan(repo, tmp_path)
    assert lockfiles_read(doc) == ["package-lock.json"]
    secret_paths = {f["location"]["path"] for f in doc["findings"] if f["kind"] == "secret"}
    assert secret_paths == set()  # .env.local and the worktree .env are both ignored
    assert not any(WORKTREE in (p or "") for p in paths_of(doc))


def test_include_ignored_brings_them_back(tmp_path: Path):
    repo = make_repo(tmp_path)
    doc = scan(repo, tmp_path, include_ignored=True, scan=["worktrees"])  # AD-120
    assert lockfiles_read(doc) == [f"{WORKTREE}/package-lock.json", "package-lock.json"]
    secret_paths = {f["location"]["path"] for f in doc["findings"] if f["kind"] == "secret"}
    assert secret_paths == {f"{WORKTREE}/.env", ".env.local"}
    assert doc["scope"]["git_ignored"] == "scan"
    assert doc["scope"]["ignored_skipped"] == 0


def test_ledger_scope_counts_ignored(tmp_path: Path):
    repo = tmp_path / "r"
    repo.mkdir()
    git(repo, "init", "-q")
    (repo / ".gitignore").write_text("dist/\n")
    (repo / "dist").mkdir()
    (repo / "dist" / "bundle.js").write_text("x\n")
    (repo / "a.txt").write_text("x\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "first")
    doc = scan(repo, tmp_path)
    scope = doc["scope"]
    assert scope["include"] == ["**"]
    assert scope["exclude"] == []
    assert scope["git_ignored"] == "skip"
    assert scope["ignored_skipped"] == 1


def test_non_git_target_has_no_ignored_paths(plain_dir: Path, tmp_path: Path):
    runner = FakeRunner({"gitleaks": fake_gitleaks})
    opts = ScanOptions(
        target=str(plain_dir), tools=["gitleaks"], out=tmp_path / "f.json", history=False
    )
    result = run_cli(opts, runner)
    assert result.code in (0, 1), result.err
    doc = json.loads((tmp_path / "f.json").read_text())
    assert doc["scope"]["ignored_skipped"] == 0
    assert not any("ls-files" in call for call in runner.calls)
    scope = build_scope(plain_dir, False, runner)
    assert scope.ignored == ()


# -- history (C10) ------------------------------------------------------------------------


def finding(path: str, commit: str | None) -> Finding:
    return Finding(
        id="0" * 16,
        kind="secret",
        severity="high",
        state="needs_validation",
        title="Secret",
        rule_id="r",
        sources=[Source("gitleaks", "r")],
        location={"path": path, "line": 1, "commit": commit},
    )


def test_history_findings_survive_ignored_paths(tmp_path: Path):
    scope = Scope(ignored=(".claude/worktrees/",))
    in_history = finding(f"{WORKTREE}/.env", "abc123")
    in_files = finding(f"{WORKTREE}/.env", None)
    kept, dropped = filter_findings([in_history, in_files], scope)
    assert kept == [in_history] and dropped == 1
    # history mode: no ignored-path regex reaches gitleaks or trufflehog
    root = tmp_path / "t"
    root.mkdir()
    ctx = tool_ctx(root, tmp_path / "w", IGNORED, history=True, is_git=True)
    assert "--config" not in gitleaks.argv(ctx, "r.json")
    assert "--exclude-paths" not in trufflehog.argv(ctx)
