"""head-config-trust S2 (criteria 11-20): the repository's tool config and ignore files."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path
from typing import Any

import jsonschema
import pytest
from typer.testing import CliRunner

from assay import repo_tool_config
from assay.cli import app
from assay.comment_policy import Policy
from assay.config import ScanOptions
from assay.gate import Baseline
from assay.globalconfig import GlobalConfig
from assay.output import repo_config_lines
from assay.pr_comment import build, render
from assay.redact import Redactor
from assay.runner import run_binary
from assay.tools import gitleaks, semgrep, trivy, trufflehog
from assay.tools.base import ToolContext
from tests.conftest import FakeRunner, arg_after, git, run_cli
from tests.test_hct_s1 import SCHEMA, base, with_config
from tests.test_scope_s1 import LEAK, fake_gitleaks

SECRET = 'TOKEN = "ghp_9aKd3Lx0QpZ7mVb2NcRt8YwHj4UfEs1OiGn6"\n'
VULN = "import subprocess\n\n\ndef f(x):\n    subprocess.call(x, shell=True)\n"


def ctx_for(root: Path, work: Path, harden: bool, history: bool = False) -> ToolContext:
    work.mkdir(exist_ok=True)
    return ToolContext(
        root, history, history, False, False, FakeRunner(), Redactor(), work,
        harden_tool_config=harden,
    )  # fmt: skip


# -- the arguments (criteria 11, 12, 20) -------------------------------------------------------


@pytest.mark.parametrize("history", [False, True])
def test_gitleaks_args_when_hardened(tmp_path: Path, history: bool) -> None:
    root = tmp_path / "t"
    root.mkdir()
    (root / ".gitleaks.toml").write_text('[[allowlists]]\npaths = ["src/s.py"]\n')
    ctx = ctx_for(root, tmp_path / "w", True, history)
    args = gitleaks.argv(ctx, "r.json")
    cfg = Path(arg_after(args, "--config")).read_text(encoding="utf-8")
    assert tomllib.loads(cfg)["extend"] == {"useDefault": True}
    assert str(root / ".gitleaks.toml") not in cfg
    empty = Path(arg_after(args, "--gitleaks-ignore-path"))
    assert empty.is_dir() and list(empty.iterdir()) == []
    assert "--ignore-gitleaks-allow" in args


def test_gitleaks_scope_config_does_not_extend_the_repo_file_when_hardened(tmp_path: Path) -> None:
    root = tmp_path / "t"
    root.mkdir()
    (root / ".gitleaks.toml").write_text('[[allowlists]]\npaths = ["src/s.py"]\n')
    ctx = ctx_for(root, tmp_path / "w", True)
    cfg = tomllib.loads(gitleaks.scope_config(ctx, ["^x$"]).read_text(encoding="utf-8"))
    assert cfg["extend"] == {"useDefault": True} and cfg["allowlists"][0]["paths"] == ["^x$"]
    plain = tomllib.loads(
        gitleaks.scope_config(ctx_for(root, tmp_path / "w2", False), ["^x$"]).read_text()
    )
    assert plain["extend"] == {"path": str(root / ".gitleaks.toml")}


def test_nothing_is_added_when_not_hardened(tmp_path: Path) -> None:
    root = tmp_path / "t"
    root.mkdir()
    ctx = ctx_for(root, tmp_path / "w", False)
    for args in (gitleaks.argv(ctx, "r.json"), trufflehog.argv(ctx), semgrep.argv(None, False)):
        assert not {"--ignore-gitleaks-allow", "--no-ignore-tag", "--disable-nosem"} & set(args)
    assert "--ignorefile" not in trivy.fs_argv(str(root))


def test_the_other_tools_args_when_hardened(tmp_path: Path) -> None:
    root = tmp_path / "t"
    root.mkdir()
    ctx = ctx_for(root, tmp_path / "w", True)
    assert "--no-ignore-tag" in trufflehog.argv(ctx)
    assert "--disable-nosem" in semgrep.argv(None, True)
    t = trivy.fs_argv(str(root), None, ("/e.ignore", "/e.yaml"))
    assert arg_after(t, "--ignorefile") == "/e.ignore" and arg_after(t, "--config") == "/e.yaml"


def test_trivy_run_writes_the_empty_files(tmp_path: Path) -> None:
    root = tmp_path / "t"
    root.mkdir()
    ctx = ctx_for(root, tmp_path / "w", True)
    ctx.runner = FakeRunner(
        {"trivy": lambda argv: __import__("assay.runner").runner.Outcome(0, "{}")}
    )
    trivy.run(ctx)
    ignore = Path(arg_after(ctx.runner.calls[0], "--ignorefile"))
    assert ignore.read_text() == "" and Path(arg_after(ctx.runner.calls[0], "--config")).is_file()


# -- detection (criteria 13-16, 19) ------------------------------------------------------------


def repo_with(tmp_path: Path, files: dict[str, str]) -> Path:
    root = tmp_path / "r"
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    return root


def test_detect_lists_files_with_lines_and_state(tmp_path: Path) -> None:
    root = repo_with(
        tmp_path,
        {
            ".gitleaks.toml": "a\nb\nc\n",
            ".semgrepignore": "src/vuln.py\n",
            ".trivyignore": "CVE-1\n",
        },
    )
    held = repo_tool_config.detect(root, True)
    assert held == {
        "mode": "neutralized",
        "files": [
            {"tool": "gitleaks", "path": ".gitleaks.toml", "lines": 3, "state": "neutralized"},
            {"tool": "semgrep", "path": ".semgrepignore", "lines": 1, "state": "active"},
            {"tool": "trivy", "path": ".trivyignore", "lines": 1, "state": "neutralized"},
        ],
    }


def test_detect_counts_the_inline_marker(tmp_path: Path) -> None:
    root = repo_with(
        tmp_path,
        {
            "a/Dockerfile": "#trivy:ignore:AVD-DS-0002\nFROM x\n",
            "b.tf": "# trivy:ignore:x\n",
            "c": "y",
        },
    )
    held = repo_tool_config.detect(root, True, ["a/Dockerfile", "b.tf", "c"])
    assert held == {"mode": "neutralized", "inline": {"trivy:ignore": 2}}
    assert repo_tool_config.detect(root, False, ["a/Dockerfile"]) is None  # not read unhardened


def test_big_file_has_no_line_count(tmp_path: Path) -> None:
    root = repo_with(tmp_path, {".trivyignore": "x\n" * (repo_tool_config.MAX_BYTES // 2 + 5)})
    held = repo_tool_config.detect(root, True)
    assert held is not None and held["files"][0]["lines"] is None


def test_nothing_found_means_no_key(tmp_path: Path) -> None:
    assert repo_tool_config.detect(repo_with(tmp_path, {"a.py": "x"}), True, ["a.py"]) is None
    assert repo_tool_config.detect(repo_with(tmp_path / "z", {"a.py": "x"}), False) is None


def test_honoured_is_silent_unless_the_operator_chose_it(tmp_path: Path) -> None:
    root = repo_with(tmp_path, {".gitleaks.toml": "x\n"})
    local = repo_tool_config.detect(root, False)
    assert local == {
        "mode": "honored",
        "files": [{"tool": "gitleaks", "path": ".gitleaks.toml", "lines": 1, "state": "active"}],
    }
    assert repo_config_lines({"tool_files": local}) == []
    chosen = repo_tool_config.detect(root, False, trusted_flag=True)
    assert repo_config_lines({"tool_files": chosen}) == [
        "config: the repository's tool config is honoured (--trust-repo-tool-config): "
        ".gitleaks.toml"
    ]


# -- the scan (criteria 11, 15-17, 19) ---------------------------------------------------------


def hostile_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "a.py").write_text(LEAK)
    (repo / ".gitleaks.toml").write_text('[[allowlists]]\npaths = ["src/a.py"]\n')
    (repo / ".semgrepignore").write_text("src/vuln.py\n")
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "first")
    return repo


def scan(tmp_path: Path, **kw: Any):
    repo = hostile_repo(tmp_path)
    opts = ScanOptions(
        target=str(repo), tools=["gitleaks"], out=tmp_path / "f.json", history=False, **kw
    )
    runner = FakeRunner({"gitleaks": fake_gitleaks})
    res = run_cli(opts, runner, global_config=GlobalConfig())
    res.runner = runner  # type: ignore[attr-defined]
    return json.loads((tmp_path / "f.json").read_text()), res


def gitleaks_argv(res: Any) -> list[str]:
    return next(c for c in res.runner.calls if c[:2] in (["gitleaks", "dir"], ["gitleaks", "git"]))


def test_baseline_run_ledger_and_summary(tmp_path: Path) -> None:
    doc, res = scan(tmp_path, baseline=Baseline("b", base()))
    held = doc["run"]["repo_config"]["tool_files"]
    assert held["mode"] == "neutralized"
    assert {(f["path"], f["state"]) for f in held["files"]} == {
        (".gitleaks.toml", "neutralized"),
        (".semgrepignore", "active"),
    }
    assert "config: the repository's tool config was ignored: 1 file(s) (.gitleaks.toml)" in res.out
    assert "config: cannot be ignored: .semgrepignore (semgrep: no flag turns it off)" in res.out
    assert "--ignore-gitleaks-allow" in gitleaks_argv(res)
    jsonschema.validate(
        doc["run"]["repo_config"], SCHEMA["properties"]["run"]["properties"]["repo_config"]
    )


def test_without_a_baseline_the_files_are_honoured_and_recorded(tmp_path: Path) -> None:
    doc, res = scan(tmp_path)
    assert doc["run"]["repo_config"]["tool_files"]["mode"] == "honored"
    assert "--ignore-gitleaks-allow" not in gitleaks_argv(res) and "config:" not in res.out


def test_trust_flag_with_a_baseline_honours_them(tmp_path: Path) -> None:
    doc, res = scan(tmp_path, baseline=Baseline("b", base()), trust_repo_tool_config=True)
    assert "--ignore-gitleaks-allow" not in gitleaks_argv(res)
    assert doc["run"]["repo_config"]["tool_files"]["reason"] == "--trust-repo-tool-config"
    assert "is honoured (--trust-repo-tool-config)" in res.out


def test_untrusted_flag_without_a_baseline_neutralises(tmp_path: Path) -> None:
    doc, res = scan(tmp_path, untrusted_repo_config=True)
    assert "--ignore-gitleaks-allow" in gitleaks_argv(res)
    assert doc["run"]["repo_config"]["tool_files"]["mode"] == "neutralized"


def test_a_repo_without_the_files_has_no_repo_config(tmp_path: Path) -> None:
    repo = tmp_path / "clean"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "a.py").write_text(LEAK)
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "first")
    opts = ScanOptions(
        target=str(repo), tools=["gitleaks"], out=tmp_path / "f.json", history=False,
        baseline=Baseline("b", base()),
    )  # fmt: skip
    run_cli(opts, FakeRunner({"gitleaks": fake_gitleaks}), global_config=GlobalConfig())
    assert "repo_config" not in json.loads((tmp_path / "f.json").read_text())["run"]


def test_the_two_flags_contradict_each_other(tmp_path: Path) -> None:
    repo = hostile_repo(tmp_path)
    res = CliRunner().invoke(
        app, ["scan", str(repo), "--untrusted-repo-config", "--trust-repo-tool-config"]
    )
    assert res.exit_code == 2
    assert (
        "--untrusted-repo-config and --trust-repo-tool-config contradict each other" in res.output
    )


# -- the comment (criterion 18) ----------------------------------------------------------------

FILES = {
    "mode": "neutralized",
    "files": [
        {"tool": "gitleaks", "path": ".gitleaks.toml", "lines": 3, "state": "neutralized"},
        {"tool": "semgrep", "path": ".semgrepignore", "lines": 1, "state": "active"},
    ],
    "inline": {"trivy:ignore": 2},
}


def test_comment_lines_survive_every_cut() -> None:
    doc = with_config({"tool_files": FILES})
    for kw in (
        {"policy": Policy(mode="on-failure")},
        {"policy": Policy(include=())},
        {"max_chars": 300},
    ):
        text = render(build("r", doc, **kw))
        assert (
            "Config: the repository's tool config was ignored: 1 file(s) (`.gitleaks.toml`)" in text
        )
        assert (
            "Config: cannot be ignored: .semgrepignore (semgrep: no flag turns it off); "
            "trivy:ignore in 2 file(s) (no flag turns it off)"
        ) in text
        assert "assay-quiet" not in text


# -- the real binaries (criteria 11, 12), `-m real` ---------------------------------------------


def real_ctx(root: Path, work: Path, harden: bool) -> ToolContext:
    work.mkdir(exist_ok=True)
    return ToolContext(
        root, True, False, False, False, run_binary, Redactor(), work, harden_tool_config=harden
    )  # fmt: skip


def real_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "s.py").write_text(SECRET)
    (repo / "src" / "vuln.py").write_text(VULN)
    (repo / "requirements.txt").write_text("django==1.11.0\n")
    (repo / ".gitleaks.toml").write_text(
        '[extend]\nuseDefault = true\n[[allowlists]]\npaths = ["src/s.py"]\n'
    )
    (repo / ".semgrepignore").write_text("src/vuln.py\n")
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "first")
    return repo


@pytest.mark.real
def test_real_gitleaks_reports_the_allowlisted_secret_only_when_hardened(tmp_path: Path) -> None:
    repo = real_repo(tmp_path)
    plain = gitleaks.run(real_ctx(repo, tmp_path / "w1", False))
    hard = gitleaks.run(real_ctx(repo, tmp_path / "w2", True))
    assert plain.status == "ran" and len(plain.findings) == 0
    assert hard.status == "ran" and len(hard.findings) == 1


@pytest.mark.real
def test_real_trivy_reports_the_ignored_cve_only_when_hardened(tmp_path: Path) -> None:
    repo = real_repo(tmp_path)
    first = trivy.run(real_ctx(repo, tmp_path / "w1", False))
    assert first.status == "ran" and first.findings
    cve = next(f.rule_id for f in first.findings if f.rule_id.startswith("CVE-"))
    (repo / ".trivyignore").write_text(cve + "\n")
    (repo / "trivy.yaml").write_text("severity:\n  - CRITICAL\n")
    plain = trivy.run(real_ctx(repo, tmp_path / "w2", False))
    hard = trivy.run(real_ctx(repo, tmp_path / "w3", True))
    assert len(plain.findings) < len(first.findings)
    assert len(hard.findings) == len(first.findings)


@pytest.mark.real
def test_real_semgrep_nosem_off_and_semgrepignore_stays(tmp_path: Path) -> None:
    repo = real_repo(tmp_path)
    rule = tmp_path / "rule.yml"
    rule.write_text(
        "rules:\n- id: sh\n  languages: [python]\n  severity: ERROR\n  message: m\n"
        "  pattern: subprocess.call(..., shell=True)\n"
    )
    (repo / "src" / "n.py").write_text(VULN.replace("shell=True)", "shell=True)  # nosemgrep"))

    def hits(harden: bool) -> set[str]:
        argv = [str(rule) if a == semgrep.RULESET else a for a in semgrep.argv(None, harden)]
        done = run_binary(argv, cwd=repo)
        return {r["path"] for r in json.loads(done.stdout)["results"]}

    assert hits(False) == set()  # .semgrepignore hides vuln.py, nosemgrep hides n.py
    assert hits(True) == {"src/n.py"}  # nosemgrep is off; .semgrepignore still hides vuln.py


@pytest.mark.real
def test_real_trufflehog_ignore_tag_is_off_when_hardened(tmp_path: Path) -> None:
    repo = real_repo(tmp_path)
    (repo / "src" / "s.py").write_text(SECRET.rstrip("\n") + "  # trufflehog:ignore\n")
    plain = trufflehog.run(real_ctx(repo, tmp_path / "w1", False))
    hard = trufflehog.run(real_ctx(repo, tmp_path / "w2", True))
    assert len(hard.findings) > len(plain.findings)
