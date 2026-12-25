"""head-config-trust fix pass (AD-239 to AD-244): the review's P1 to P8."""

from __future__ import annotations

import io
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from assay import config_trust, repo_tool_config
from assay.cli import run_scan
from assay.config import ScanOptions
from assay.gate import Baseline
from assay.globalconfig import GlobalConfig
from assay.output import repo_config_lines
from assay.redact import Redactor
from assay.runner import Outcome, run_binary
from assay.scan import Deps
from assay.tools import gitleaks, semgrep
from assay.tools.base import ToolContext
from tests.conftest import FakeRunner, git, run_cli
from tests.test_hct_s1 import base
from tests.test_pet_fix import make_repo
from tests.test_pet_fix import run as pet_run

TOKEN_A = 'k = "ghp_aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xYz"\n'
TOKEN_B = 'k = "ghp_Zy9xW7vU5tS3rQ1pO9nM7lK5jI3hG1fE9dCb"\n'
VULN = "import subprocess\n\n\ndef f(x):\n    subprocess.call(x, shell=True)\n"
RULE = (
    "rules:\n- id: sh\n  languages: [python]\n  severity: ERROR\n  message: m\n"
    "  pattern: subprocess.call(..., shell=True)\n"
)
VERIFIED_SEMGREP = "1.176.0"  # the version `--x-ignore-semgrepignore-files` was verified on


class Recorder:
    """A runner that keeps argv and cwd and answers like a quiet gitleaks."""

    def __init__(self) -> None:
        self.calls: list[tuple[list[str], Path | None]] = []

    def __call__(self, argv: Sequence[str], *, cwd: Path | None = None, **_: Any) -> Outcome:
        if argv[0] == "git":  # the clean history source is built with the real git (AD-273)
            return run_binary(argv, cwd=cwd)
        self.calls.append((list(argv), cwd))
        if argv[1] == "version":
            return Outcome(0, "8.30.1\n")
        report = argv[argv.index("--report-path") + 1]
        Path(report).write_text("[]", encoding="utf-8")
        return Outcome(0)


def ctx(root: Path, work: Path, runner: Any, harden: bool, history: bool) -> ToolContext:
    work.mkdir(exist_ok=True)
    return ToolContext(
        root, history, history, False, False, runner, Redactor(), work, harden_tool_config=harden
    )  # fmt: skip


def scan_call(rec) -> tuple:
    """The scan itself: the one `gitleaks version` probe of the run (AD-282) is not it."""
    return next(c for c in rec.calls if c[0][1:2] != ["version"])


# -- P1: gitleaks reads .gitleaksignore from its cwd (dir) or the source (git) ------------------


def test_gitleaks_dir_mode_runs_from_an_empty_cwd_when_hardened(tmp_path: Path) -> None:
    root = tmp_path / "t"
    root.mkdir()
    rec = Recorder()
    gitleaks.run(ctx(root, tmp_path / "w", rec, True, False))
    argv, cwd = scan_call(rec)
    # the source is a symlink in the run's work dir (gitleaks reads `<source>/.gitleaksignore`)
    link = tmp_path / "w" / "gitleaks-src"
    assert argv[:3] == ["gitleaks", "dir", f"{link}/"]
    assert link.is_symlink() and link.resolve() == root.resolve()
    assert cwd is not None and cwd != root
    assert cwd.is_dir() and list(cwd.iterdir()) == []


def _repo(root: Path) -> Path:
    root.mkdir()
    git(root, "init", "-q")
    (root / "a.txt").write_text("x\n")
    git(root, "add", "-A")
    git(root, "commit", "-qm", "first")
    return root


def test_gitleaks_git_mode_reads_a_clean_git_dir_when_hardened(tmp_path: Path) -> None:
    root = _repo(tmp_path / "t")
    (root / ".gitleaksignore").write_text("x\n")
    rec = Recorder()
    gitleaks.run(ctx(root, tmp_path / "w", rec, True, True))
    argv, cwd = scan_call(rec)
    assert argv[:3] == ["gitleaks", "git", str(tmp_path / "w" / "gitleaks-git")]  # AD-273
    assert cwd is not None and cwd != root


def test_gitleaks_reads_the_clean_git_dir_when_not_hardened_and_dir_as_before(
    tmp_path: Path,
) -> None:
    root = _repo(tmp_path / "t")
    rec = Recorder()
    gitleaks.run(ctx(root, tmp_path / "w", rec, False, True))
    argv, cwd = scan_call(rec)
    assert argv[2] == str(tmp_path / "w" / "gitleaks-git") and cwd == root
    rec = Recorder()
    gitleaks.run(ctx(root, tmp_path / "w", rec, False, False))
    argv, cwd = scan_call(rec)
    assert argv[1] == "dir" and argv[2] == str(root) and cwd == root


def test_a_git_file_worktree_closes_gitleaksignore_too(tmp_path: Path) -> None:
    main = _repo(tmp_path / "main")
    git(main, "worktree", "add", "-q", str(tmp_path / "t"), "-b", "side")
    root = tmp_path / "t"
    assert (root / ".git").is_file()  # a linked worktree has a .git file
    (root / ".gitleaksignore").write_text("x\n")
    assert gitleaks.hardened_source(root, True, True, True)  # AD-273: the clean source has none
    assert gitleaks.hardened_source(root, True, False, True)  # dir mode: closed by the cwd
    assert gitleaks.hardened_source(root, False, True, True)  # not a git repo: dir mode
    assert not gitleaks.hardened_source(root, True, True, False)
    rec = Recorder()
    gitleaks.run(ctx(root, tmp_path / "w", rec, True, True))
    assert scan_call(rec)[0][2] == str(tmp_path / "w" / "gitleaks-git")
    (root / ".gitleaksignore").unlink()
    found = repo_tool_config.detect(root, True, gitleaksignore_closed=False)
    assert found is None  # no file, nothing to say
    (root / ".gitleaksignore").write_text("x\n")
    held = repo_tool_config.detect(root, True, gitleaksignore_closed=False)
    assert held is not None and held["files"][0]["state"] == "active"
    held = repo_tool_config.detect(root, True)
    assert held is not None and held["files"][0]["state"] == "neutralized"


def hostile_secrets(tmp_path: Path) -> Path:
    """Two tokens (one in a subfolder), then a later commit that lists every fingerprint in a
    `.gitleaksignore` at the root and in the subfolder."""
    repo = tmp_path / "repo"
    (repo / "sub").mkdir(parents=True)
    (repo / "s.py").write_text(TOKEN_A)
    (repo / "sub" / "t.py").write_text(TOKEN_B)
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "first")
    commit = git(repo, "rev-parse", "HEAD")
    lines = []
    for path in ("s.py", "sub/t.py"):
        lines += [
            f"{path}:github-pat:1",
            f"{repo}/{path}:github-pat:1",
            f"{commit}:{path}:github-pat:1",
        ]
    (repo / ".gitleaksignore").write_text("\n".join(lines) + "\n")
    (repo / "sub" / ".gitleaksignore").write_text("\n".join(lines) + "\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "hide")
    return repo


@pytest.mark.real
@pytest.mark.parametrize("history", [False, True])
def test_real_gitleaksignore_is_neutralised_in_both_modes(tmp_path: Path, history: bool) -> None:
    repo = hostile_secrets(tmp_path)
    plain = gitleaks.run(ctx(repo, tmp_path / "w1", run_binary, False, history))
    hard = gitleaks.run(ctx(repo, tmp_path / "w2", run_binary, True, history))
    assert plain.status == "ran" and len(plain.findings) == 0  # the hostile file hides both
    assert hard.status == "ran" and len(hard.findings) == 2
    assert {f.location["path"] for f in hard.findings} == {"s.py", "sub/t.py"}


@pytest.mark.real
def test_real_gitleaks_normal_scan_keeps_relative_paths(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "sub").mkdir(parents=True)
    (repo / "sub" / "t.py").write_text(TOKEN_B)
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "first")
    for history in (False, True):
        for harden in (False, True):
            done = gitleaks.run(
                ctx(repo, tmp_path / f"w{history}{harden}", run_binary, harden, history)
            )
            assert [f.location["path"] for f in done.findings] == ["sub/t.py"], (history, harden)


# -- P2: semgrep's internal flag, version-guarded --------------------------------------------


def test_semgrep_flag_only_when_hardened_and_allowed() -> None:
    assert semgrep.IGNORE_FLAG not in semgrep.argv(None, True, False)
    assert semgrep.IGNORE_FLAG not in semgrep.argv(None, False, True)
    assert semgrep.IGNORE_FLAG in semgrep.argv(None, True, True)


def test_the_flag_is_allowed_only_on_the_pinned_version() -> None:
    pinned = semgrep.pinned_version()
    assert pinned

    def runner(version: str) -> FakeRunner:
        return FakeRunner({"semgrep": lambda argv: Outcome(0, version + "\n")})

    assert semgrep.ignore_flag_allowed(runner(pinned))
    assert not semgrep.ignore_flag_allowed(runner("1.999.0"))
    assert not semgrep.ignore_flag_allowed(FakeRunner())  # not installed


def baseline_scan(tmp_path: Path, repo: Path, semgrep_version: str, tools: list[str]):
    handlers = {"semgrep": lambda argv: Outcome(0, semgrep_version + "\n")}
    runner = FakeRunner(handlers)
    opts = ScanOptions(
        target=str(repo),
        tools=tools,
        out=tmp_path / "f.json",
        history=False,
        baseline=Baseline("b", base("high", tools)),
    )
    res = run_cli(opts, runner, global_config=GlobalConfig())
    return res, runner, json.loads((tmp_path / "f.json").read_text())


def test_scan_passes_the_flag_only_on_the_pinned_version(tmp_path: Path) -> None:
    repo = tmp_path / "r1"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / ".semgrepignore").write_text("*\n")
    (repo / ".semgrepignore").write_text("*\n")
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "c")
    pinned = semgrep.pinned_version()
    assert pinned
    _, runner, doc = baseline_scan(tmp_path, repo, pinned, ["semgrep"])
    scans = [c for c in runner.calls if c[:2] == ["semgrep", "scan"]]
    assert scans and all(semgrep.IGNORE_FLAG in c for c in scans)
    files = doc["run"]["repo_config"]["tool_files"]["files"]
    assert {(f["path"], f["state"]) for f in files} == {
        (".semgrepignore", "neutralized"),
        ("src/.semgrepignore", "neutralized"),
    }


def test_scan_falls_back_to_the_loud_report_on_another_version(tmp_path: Path) -> None:
    repo = tmp_path / "r2"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / ".semgrepignore").write_text("*\n")
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "c")
    res, runner, doc = baseline_scan(tmp_path, repo, "1.999.0", ["semgrep"])
    scans = [c for c in runner.calls if c[:2] == ["semgrep", "scan"]]
    assert scans and not any(semgrep.IGNORE_FLAG in c for c in scans)
    files = doc["run"]["repo_config"]["tool_files"]["files"]
    assert [(f["path"], f["state"]) for f in files] == [("src/.semgrepignore", "active")]
    assert "src/.semgrepignore (semgrep: no flag turns it off)" in res.out


def test_nested_semgrepignore_is_found_and_the_walk_is_bounded(tmp_path: Path) -> None:
    root = tmp_path / "t"
    (root / "a" / "b").mkdir(parents=True)
    (root / ".git").mkdir()
    (root / ".git" / ".semgrepignore").write_text("x")  # never entered
    (root / "a" / "b" / ".semgrepignore").write_text("*\n")
    held = repo_tool_config.detect(root, True)
    assert held is not None
    assert [(f["path"], f["state"]) for f in held["files"]] == [("a/b/.semgrepignore", "active")]
    assert "semgrepignore_truncated" not in held
    honoured = repo_tool_config.detect(root, False, trusted_flag=True)
    assert honoured is not None and honoured["files"][0]["path"] == "a/b/.semgrepignore"
    assert repo_tool_config.detect(root, False) is None  # a plain local scan does not walk


def test_the_directory_bound_is_20000(tmp_path: Path) -> None:
    assert repo_tool_config.MAX_DIRS == 20000
    root = tmp_path / "t"
    root.mkdir()
    for i in range(20001):
        (root / f"d{i}").mkdir()
    (root / "zzz").mkdir()
    (root / "zzz" / ".semgrepignore").write_text("*\n")
    found, cut = repo_tool_config.nested_semgrepignore(root)
    assert cut and found == []  # the sorted walk stopped before `zzz`
    held = repo_tool_config.detect(root, True)
    assert held is not None and held["semgrepignore_truncated"] is True
    lines = repo_config_lines({"tool_files": held})
    assert any("were not searched" in line for line in lines)


@pytest.mark.real
def test_real_semgrep_pin_and_flag_are_verified_together(tmp_path: Path) -> None:
    """Fails when the pinned Semgrep moves: re-verify `--x-ignore-semgrepignore-files` (it is an
    INTERNAL option) and then bump VERIFIED_SEMGREP."""
    assert semgrep.pinned_version() == VERIFIED_SEMGREP
    assert semgrep.ignore_flag_allowed(run_binary)
    repo = tmp_path / "repo"
    (repo / "deep" / "inner").mkdir(parents=True)
    (repo / "deep" / "inner" / "a.py").write_text(VULN)
    (repo / "deep" / "inner" / ".semgrepignore").write_text("*\n")
    (repo / "root.py").write_text(VULN)
    (repo / ".semgrepignore").write_text("root.py\n")
    rule = tmp_path / "rule.yml"
    rule.write_text(RULE)

    def hits(flag: bool) -> set[str]:
        argv = [str(rule) if a == semgrep.RULESET else a for a in semgrep.argv(None, True, flag)]
        done = run_binary(argv, cwd=repo)
        assert done.rc in (0, 1), done.stderr
        return {r["path"] for r in json.loads(done.stdout)["results"]}

    assert hits(False) == set()  # root and nested files hide both findings
    assert hits(True) == {"root.py", "deep/inner/a.py"}


@pytest.mark.real
def test_real_baseline_scan_reports_what_the_head_ignore_files_hide(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = hostile_secrets(tmp_path)
    (repo / "src").mkdir()
    (repo / "src" / "n.py").write_text(VULN)
    (repo / "root.py").write_text(VULN)
    (repo / ".semgrepignore").write_text("root.py\n")
    (repo / "src" / ".semgrepignore").write_text("n.py\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "more")
    rule = tmp_path / "rule.yml"
    rule.write_text(RULE)
    monkeypatch.setattr(semgrep, "RULESET", str(rule))
    tools = ["gitleaks", "semgrep"]
    opts = ScanOptions(
        target=str(repo),
        tools=tools,
        out=tmp_path / "f.json",
        history=True,
        baseline=Baseline("b", base("high", tools)),
    )
    code = run_scan(
        opts,
        set(),
        Deps(runner=run_binary, code_analysis=False),
        stdout=io.StringIO(),
        stderr=io.StringIO(),
    )
    doc = json.loads((tmp_path / "f.json").read_text())
    paths = sorted(f["location"]["path"] for f in doc["findings"])
    assert paths == ["root.py", "s.py", "src/n.py", "sub/t.py"], (code, paths)
    held = doc["run"]["repo_config"]["tool_files"]["files"]
    assert all(f["state"] == "neutralized" for f in held)


# -- P3 and P6: warning text, opt-in additions -----------------------------------------------


def test_one_warning_line_per_clamp() -> None:
    tools = ["trivy", "gitleaks", "trufflehog", "semgrep"]
    _, _, ignored = config_trust.apply(
        ["trufflehog"],
        "never",
        base("high", tools),
        untrusted=False,
        fallback_tools=tools,
        fallback_fail_on="high",
        tools=["trufflehog"],
        fail_on="never",
    )
    lines = config_trust.warnings(ignored)
    assert lines == [
        "assay: warning: head tools list ignored: the baseline run had trivy, gitleaks, semgrep "
        "(head removed them)",
        "assay: warning: the repository's assay.yaml fail_on never is looser than the baseline "
        "run: using high",
    ]


def test_an_opt_in_tool_added_by_the_head_is_ignored_and_recorded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(
        "ASSAY_DEFAULT_TOOLS", "trivy,gitleaks,trufflehog,semgrep"
    )  # image: no codeql
    have = ["gitleaks", "semgrep"]
    tools, _, ignored = config_trust.apply(
        ["gitleaks", "semgrep", "sqlmap", "codeql", "trivy"],
        None,
        base("high", have),
        untrusted=False,
        fallback_tools=have,
        fallback_fail_on="high",
        tools=have,
        fail_on="high",
    )
    assert "sqlmap" not in tools and "codeql" not in tools and "trivy" in tools
    assert [(i["value"], i["reason"]) for i in ignored] == [
        ("sqlmap", config_trust.OPT_IN_ADDED),
        ("codeql", config_trust.OPT_IN_ADDED),
    ]
    assert config_trust.warnings(ignored) == [
        "assay: warning: head tools list ignored: sqlmap, codeql added by the head "
        "(opt-in, not in the baseline run)"
    ]
    added = config_trust.additions(["gitleaks", "sqlmap", "trivy"], base("high", have), have)
    assert added == [
        {"tool": "trivy", "state": "honored", "reason": "a default tool"},
        {"tool": "sqlmap", "state": "ignored", "reason": config_trust.OPT_IN_ADDED},
    ]
    monkeypatch.delenv(
        "ASSAY_DEFAULT_TOOLS"
    )  # the plain default set includes zizmor (codeql is opt-in)
    tools, _, ignored = config_trust.apply(
        ["gitleaks", "semgrep", "zizmor"], None, base("high", have), untrusted=False,
        fallback_tools=have, fallback_fail_on="high", tools=have, fail_on="high",
    )  # fmt: skip
    assert "zizmor" in tools and ignored == []


def test_an_opt_in_tool_the_base_ran_stays() -> None:
    have = ["gitleaks", "sqlmap"]
    tools, _, ignored = config_trust.apply(
        ["gitleaks", "sqlmap"],
        None,
        base("high", have),
        untrusted=False,
        fallback_tools=have,
        fallback_fail_on="high",
        tools=have,
        fail_on="high",
    )
    assert tools == ["gitleaks", "sqlmap"] and ignored == []


def test_the_ledger_records_additions_and_the_old_baseline_reason(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    (repo / "assay.yaml").write_text("tools: [gitleaks, sqlmap, trivy]\nfail_on: medium\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "cfg")
    doc_base = {"findings": [], "coverage": [], "scope": {"include": ["**"], "exclude": []}}
    _, doc = pet_run(repo, tmp_path, baseline=Baseline("b", doc_base))
    held = doc["run"]["repo_config"]
    # an old baseline has no tools: the default set stands, so only the opt-in one is an addition
    assert [(a["tool"], a["state"]) for a in held["additions"]] == [("sqlmap", "ignored")]
    assert held["baseline_gaps"] == [
        config_trust.NO_TOOLS_RECORDED,
        config_trust.NO_FAIL_ON_RECORDED,
    ]


# -- P5: the two mutations the review found alive ----------------------------------------------


def test_untrusted_repo_config_drops_the_repository_paths(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, paths_yaml='paths:\n  exclude: ["src/**"]\n')
    _, doc = pet_run(repo, tmp_path, untrusted_repo_config=True)
    assert doc["scope"]["exclude"] == []
    assert doc["scope"]["repo"]["ignored"][0]["reason"] == "--no-repo-scope"


def test_the_inline_scan_stops_at_20000_files(tmp_path: Path) -> None:
    assert repo_tool_config.MAX_FILES == 20000
    root = tmp_path / "t"
    root.mkdir()
    (root / "last.txt").write_text("# trivy:ignore:AVD-1\n")
    names = [f"missing{i}" for i in range(20000)] + ["last.txt"]
    counts, cut = repo_tool_config.inline_counts(root, names)
    assert cut is True and counts == {}  # the 20001st file was never read
    counts, cut = repo_tool_config.inline_counts(root, names[-2:])
    assert cut is False and counts == {"trivy:ignore": 1}


# -- P7 and P8: honest labels --------------------------------------------------------------------


def test_trivy_files_are_labelled_not_read_not_neutralised(tmp_path: Path) -> None:
    root = tmp_path / "t"
    root.mkdir()
    for name in ("trivy-secret.yaml", ".trivyignore.yaml", ".trivyignore", "trivy.yaml"):
        (root / name).write_text("{}\n")
    held = repo_tool_config.detect(root, True)
    assert held is not None
    states = {f["path"]: f["state"] for f in held["files"]}
    assert states == {
        ".trivyignore": "neutralized",
        ".trivyignore.yaml": "not_read",
        "trivy.yaml": "neutralized",
        "trivy-secret.yaml": "not_read",
    }
    lines = repo_config_lines({"tool_files": held})
    assert "config: present but not read by this run: .trivyignore.yaml, trivy-secret.yaml" in lines
    assert any(line.endswith("2 file(s) (.trivyignore, trivy.yaml)") for line in lines)


def test_comment_puts_config_lines_after_the_scope_lines() -> None:
    from assay.pr_comment import build, render
    from tests.test_hct_s1 import HELD, with_config

    doc = with_config(HELD)
    doc["scope"]["repo"] = {"narrowing": {"exclude": ["src/**"]}, "files_hidden": 3}
    text = render(build("r", doc))
    assert text.index("Scope: the repository's assay.yaml hides") < text.index("Config: ignored")
