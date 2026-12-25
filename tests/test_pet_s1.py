"""paths-exclude-trust S1 (criteria 1-9): every scan says what the repository's assay.yaml hid."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import jsonschema

from assay.comment_policy import Policy
from assay.config import PathsConfig, ScanOptions
from assay.globalconfig import GlobalConfig
from assay.output import repo_scope_lines
from assay.pr_comment import build, render
from tests.conftest import FakeRunner, git, run_cli
from tests.test_pf_s1 import jf
from tests.test_scope_s1 import LEAK, fake_gitleaks

SCHEMA = json.loads((Path(__file__).parents[1] / "schema" / "findings.v1.json").read_text())


def make_repo(tmp_path: Path, n_src: int = 3, paths_yaml: str = "") -> Path:
    repo = tmp_path / "repo"
    for i in range(n_src):
        f = repo / "src" / f"a{i}.py"
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(LEAK)
    for rel in ("tests/t.py", "keep/k.py"):
        f = repo / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(LEAK)
    if paths_yaml:
        (repo / "assay.yaml").write_text(paths_yaml)
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "first")
    return repo


def scan(repo: Path, tmp_path: Path, global_cfg: GlobalConfig | None = None, **kw: Any):
    opts = ScanOptions(
        target=str(repo), tools=["gitleaks"], out=tmp_path / "f.json", history=False, **kw
    )
    res = run_cli(
        opts, FakeRunner({"gitleaks": fake_gitleaks}), global_config=global_cfg or GlobalConfig()
    )
    assert res.code in (0, 1), res.err
    return json.loads((tmp_path / "f.json").read_text()), res


def test_exclude_counts_the_hidden_files_and_names_the_glob(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, paths_yaml='paths:\n  exclude: ["src/**"]\n')
    doc, _ = scan(repo, tmp_path)
    r = doc["scope"]["repo"]
    assert r["files_hidden"] == 3
    assert r["narrowing"]["exclude"] == ["src/**"]
    assert r["hidden_sample"] == ["src/a0.py", "src/a1.py", "src/a2.py"]
    assert r["ignored"] == []
    jsonschema.validate(doc, SCHEMA)


def test_sample_is_capped_at_ten_and_an_empty_match_counts_zero(tmp_path: Path) -> None:
    doc, _ = scan(make_repo(tmp_path, 12, 'paths:\n  exclude: ["src/**"]\n'), tmp_path)
    assert doc["scope"]["repo"]["files_hidden"] == 12
    assert len(doc["scope"]["repo"]["hidden_sample"]) == 10
    other = tmp_path / "o"
    other.mkdir()
    doc, _ = scan(make_repo(other, 1, 'paths:\n  exclude: ["nothing/**"]\n'), other)
    assert doc["scope"]["repo"]["files_hidden"] == 0
    assert doc["scope"]["repo"]["narrowing"]["exclude"] == ["nothing/**"]


def test_skip_preset_and_narrow_include_are_counted(tmp_path: Path) -> None:
    doc, _ = scan(make_repo(tmp_path, paths_yaml="paths:\n  skip: [tests]\n"), tmp_path)
    r = doc["scope"]["repo"]
    assert r["narrowing"]["skip"] == ["tests"] and r["files_hidden"] == 1
    assert r["hidden_sample"] == ["tests/t.py"]
    other = tmp_path / "o"
    other.mkdir()
    doc, _ = scan(make_repo(other, paths_yaml='paths:\n  include: ["keep/**"]\n'), other)
    r = doc["scope"]["repo"]
    assert r["narrowing"]["include"] == ["keep/**"]
    assert r["files_hidden"] == 5  # three in src, one in tests and assay.yaml itself


def test_widening_only_or_no_block_writes_no_repo_key(tmp_path: Path) -> None:
    doc, _ = scan(make_repo(tmp_path, paths_yaml="paths:\n  scan: [worktrees]\n"), tmp_path)
    assert "repo" not in doc["scope"]
    other = tmp_path / "o"
    other.mkdir()
    doc, _ = scan(make_repo(other), other)
    assert "repo" not in doc["scope"]


def test_a_flag_or_the_global_file_narrowing_is_not_the_repository(tmp_path: Path) -> None:
    doc, _ = scan(make_repo(tmp_path), tmp_path, exclude=["src/**"])
    assert "repo" not in doc["scope"] and doc["scope"]["exclude"] == ["src/**"]
    other = tmp_path / "o"
    other.mkdir()
    glob = GlobalConfig(paths=PathsConfig(exclude=["tests/**"]))
    doc, _ = scan(make_repo(other), other, glob)
    assert "repo" not in doc["scope"]


def test_terminal_summary_prints_the_hidden_line(tmp_path: Path) -> None:
    _, res = scan(make_repo(tmp_path, paths_yaml='paths:\n  exclude: ["src/**"]\n'), tmp_path)
    assert (
        "scope hidden by the repository's assay.yaml: 3 file(s) in the working tree not "
        "scanned (exclude ['src/**']); Gitleaks and TruffleHog history scans get the excludes "
        "too" in res.out
    )
    assert "(from the repository's assay.yaml)" in res.out  # the existing line stays


def test_summary_lines_are_empty_without_the_key() -> None:
    assert repo_scope_lines(None) == [] and repo_scope_lines({}) == []


def doc_with(repo: dict[str, Any] | None, findings: list[dict[str, Any]] | None = None) -> dict:
    scope: dict[str, Any] = {"include": ["**"], "exclude": []}
    if repo is not None:
        scope["repo"] = repo
    return {
        "findings": findings or [],
        "coverage": [{"tool": "semgrep", "kind": "sast", "status": "ran", "reason": None}],
        "run": {"exit_code": 0, "exit_reason": "ok"},
        "target": {"commit": "abc"},
        "scope": scope,
    }


REPO = {
    "narrowing": {"include": [], "exclude": ["src/**"], "skip": []},
    "files_hidden": 3,
    "hidden_sample": ["src/a0.py"],
    "ignored": [],
}


def test_comment_carries_the_notice_even_when_quiet_or_cut() -> None:
    text = render(build("r", doc_with(REPO), policy=Policy(mode="on-failure")))
    assert (
        "Scope: the repository's assay.yaml hides 3 file(s) in the working tree from this scan "
        "(exclude `src/**`); Gitleaks and TruffleHog history scans get the excludes too" in text
    )
    assert "assay-quiet" not in text
    short = render(build("r", doc_with(REPO, [jf("1")]), max_chars=300))
    assert "hides 3 file(s)" in short
    narrow = render(build("r", doc_with(REPO), policy=Policy(include=())))
    assert "hides 3 file(s)" in narrow


def test_comment_without_the_key_is_quiet_and_has_no_scope_line() -> None:
    model = build("r", doc_with(None), policy=Policy(mode="on-failure"))
    assert "scope_notice" not in model and "Scope:" not in render(model)
    assert "assay-quiet" in render(model)


def test_scope_text_is_masked() -> None:
    repo = {**REPO, "narrowing": {"exclude": ["a/AKIAZ3MSJV4WWMEXEUFW/**"]}}
    from assay.redact import Redactor

    red = Redactor()
    red.add("AKIAZ3MSJV4WWMEXEUFW")
    text = red.text("\n".join(repo_scope_lines(repo)))
    assert "AKIAZ3MSJV4WWMEXEUFW" not in text
