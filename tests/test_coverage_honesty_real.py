"""coverage-honesty with the real binaries (criteria 1, 3, 5-8). Opt-in:
`uv run pytest -m real tests/test_coverage_honesty_real.py`. A missing binary skips the test."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

from assay.redact import Redactor
from assay.runner import run_binary
from assay.tools import gitleaks, trufflehog
from assay.tools.base import ToolContext, ToolRun, version_of

pytestmark = pytest.mark.real

TOKEN = "ghp_aB3dE5gH7jK9mN1pQ3sT5vX7zA9cF1hJ3kL5"
INTEGRITY = "sha512-Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFy"
PATHS = {
    "vendor/a.js",
    "src/a.js",
    "node_modules/x/a.js",
    "package-lock.json",
    "yarn.lock",
    "a.svg",
}


def need(binary: str) -> None:
    if shutil.which(binary) is None:
        pytest.skip(f"{binary} is not installed")


def six_paths(root: Path) -> None:
    for rel in ("vendor/a.js", "src/a.js", "node_modules/x/a.js", "a.svg"):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(f'token = "{TOKEN}"\n', encoding="utf-8")
    line = f'  "resolved": "https://x:{TOKEN}@registry.example.com/a.tgz",\n'
    (root / "package-lock.json").write_text("{\n" + line + f'"integrity": "{INTEGRITY}"\n}}\n')
    (root / "yarn.lock").write_text(f"a@^1:\n{line}  integrity {INTEGRITY}\n")


def context(root: Path, work: Path, history: bool, is_git: bool) -> ToolContext:
    work.mkdir(exist_ok=True)
    ctx = ToolContext(root, is_git, history, False, False, run_binary, Redactor(), work)
    ctx.engine_version["gitleaks"] = version_of(run_binary, ["gitleaks", "version"])
    return ctx


def hit_paths(run: ToolRun) -> set[str]:
    return {f.location["path"] for f in run.findings if f.kind == "secret"}


def test_gitleaks_reads_the_six_paths(tmp_path: Path) -> None:  # criterion 1
    need("gitleaks")
    root = tmp_path / "t"
    six_paths(root)
    run = gitleaks.run(context(root, tmp_path / "w", False, False))
    assert run.status == "ran", run.reason
    assert hit_paths(run) == PATHS
    assert not [n for n in run.notes if n.startswith("default allowlist")]


def test_vendored_rules_equal_the_binarys_except_the_path_allowlist() -> None:  # criterion 3
    need("gitleaks")
    exe = shutil.which("gitleaks") or ""
    blob = Path(exe).read_bytes()
    start = blob.find(b'title = "gitleaks config"')
    text = blob[start : blob.find(b"\x00", start)].decode()
    real = text[text.index("[[rules]]") :]
    ours = gitleaks.DEFAULT_RULES.read_text(encoding="utf-8")
    assert ours[ours.index("[[rules]]") :] == real
    assert len(re.findall(r"^\[\[rules\]\]", real, re.M)) == 222
    assert version_of(run_binary, ["gitleaks", "version"]) == gitleaks.pinned_version()


def shallow_fixture(tmp_path: Path, extra_commits: int = 0) -> Path:
    """A local repo whose OLDEST commit holds the token, cloned with depth 1 (or more)."""
    src = tmp_path / "src"
    src.mkdir(parents=True)

    def g(repo: Path, *a: str) -> None:
        subprocess.run(
            ["git", "-C", str(repo), "-c", "user.email=t@t", "-c", "user.name=t", *a],
            check=True,
            capture_output=True,
        )

    g(src, "init", "-q")
    (src / "old.js").write_text(f'token = "{TOKEN}"\n', encoding="utf-8")
    g(src, "add", "-A")
    g(src, "commit", "-qm", "old")
    (src / "old.js").write_text("clean = 1\n", encoding="utf-8")
    for i in range(1 + extra_commits):
        (src / f"f{i}.txt").write_text(str(i))
        g(src, "add", "-A")
        g(src, "commit", "-qm", f"c{i}")
    clone = tmp_path / "clone"
    depth = 1 + extra_commits
    subprocess.run(
        ["git", "clone", "-q", "--depth", str(depth), f"file://{src}", str(clone)],
        check=True,
        capture_output=True,
    )
    return clone


SHALLOW1 = "history: shallow clone, 1 commit(s) scanned (use fetch-depth: 0)"


@pytest.mark.parametrize("mod, binary", [(gitleaks, "gitleaks"), (trufflehog, "trufflehog")])
def test_shallow_clone_is_said(mod, binary: str, tmp_path: Path) -> None:  # criteria 5, 6, 7
    need(binary)
    clone = shallow_fixture(tmp_path)
    ctx = context(clone, tmp_path / "w", True, True)
    run = mod.run(ctx)
    assert run.status == "ran", run.reason
    assert SHALLOW1 in run.notes and "history: all refs" not in run.notes
    assert not [f for f in run.findings if f.kind == "secret"]
    own = [f for f in (*run.findings, *run.unfiltered) if f.rule_id == "secret-history-shallow"]
    assert len(own) == 1 and own[0].severity == "info" and own[0].state == "needs_validation"
    assert own[0].location["path"] == "."
    again = mod.run(context(clone, tmp_path / "w2", True, True))
    assert [f.id for f in again.unfiltered if f.rule_id == "secret-history-shallow"] == [own[0].id]


def test_shallow_with_three_commits_has_no_finding(tmp_path: Path) -> None:  # criterion 7
    need("gitleaks")
    clone = shallow_fixture(tmp_path, extra_commits=2)
    run = gitleaks.run(context(clone, tmp_path / "w", True, True))
    assert "history: shallow clone, 3 commit(s) scanned (use fetch-depth: 0)" in run.notes
    assert not [f for f in run.unfiltered if f.rule_id == "secret-history-shallow"]


def test_full_clone_has_no_shallow_note(tmp_path: Path) -> None:  # criterion 8
    need("gitleaks")
    src = shallow_fixture(tmp_path / "x", 0)
    full = tmp_path / "full"
    subprocess.run(["git", "clone", "-q", str(tmp_path / "x" / "src"), str(full)], check=True)
    assert src.exists()
    run = gitleaks.run(context(full, tmp_path / "w", True, True))
    assert "history: all refs" in run.notes
    assert not [n for n in run.notes if "shallow" in n]
    assert hit_paths(run) == {"old.js"}


def test_codeql_python_repo_has_no_incomplete_finding(tmp_path: Path) -> None:  # criterion 13
    need("codeql")
    from assay.tools import codeql

    root = tmp_path / "t"
    root.mkdir()
    (root / "a.py").write_text("import os\n\nos.system(input())\n", encoding="utf-8")
    ctx = context(root, tmp_path / "w", False, False)
    run = codeql.run(ctx)
    assert run.status == "ran", run.reason
    assert "analyzed: python" in run.notes
    assert not [f for f in run.findings if f.rule_id == "codeql-incomplete-analysis"]


def git_in(repo: Path, *a: str, env: dict[str, str] | None = None) -> None:
    import os

    subprocess.run(
        ["git", "-C", str(repo), "-c", "user.email=t@t", "-c", "user.name=t", *a],
        check=True,
        capture_output=True,
        env={**os.environ, **(env or {})},
    )


def one_commit_repo(root: Path) -> Path:
    root.mkdir(parents=True)
    git_in(root, "init", "-q")
    (root / "a.txt").write_text("one\n")
    git_in(root, "add", "-A")
    git_in(root, "commit", "-qm", "only")
    return root


def test_one_real_commit_that_is_not_shallow_has_no_finding(tmp_path: Path) -> None:
    need("gitleaks")
    repo = one_commit_repo(tmp_path / "r")
    run = gitleaks.run(context(repo, tmp_path / "w", True, True))
    assert run.status == "ran", run.reason
    assert "history: all refs" in run.notes
    assert not [n for n in run.notes if "shallow" in n]
    assert not [
        f for f in (*run.findings, *run.unfiltered) if f.rule_id == "secret-history-shallow"
    ]


def test_shallow_since_clone_is_shallow(tmp_path: Path) -> None:
    need("gitleaks")
    src = tmp_path / "src"
    src.mkdir()
    git_in(src, "init", "-q")
    old = {"GIT_AUTHOR_DATE": "2020-01-01T00:00:00", "GIT_COMMITTER_DATE": "2020-01-01T00:00:00"}
    (src / "a.txt").write_text("old\n")
    git_in(src, "add", "-A")
    git_in(src, "commit", "-qm", "old", env=old)
    (src / "b.txt").write_text("new\n")
    git_in(src, "add", "-A")
    git_in(src, "commit", "-qm", "new")
    clone = tmp_path / "clone"
    subprocess.run(
        ["git", "clone", "-q", "--shallow-since=2024-01-01", f"file://{src}", str(clone)],
        check=True,
        capture_output=True,
    )
    shallow = subprocess.run(
        ["git", "-C", str(clone), "rev-parse", "--is-shallow-repository"],
        capture_output=True,
        text=True,
    ).stdout.strip()
    assert shallow == "true"
    run = gitleaks.run(context(clone, tmp_path / "w", True, True))
    assert SHALLOW1 in run.notes and "history: all refs" not in run.notes
    assert [f for f in run.unfiltered if f.rule_id == "secret-history-shallow"]


def test_linked_worktree_with_a_git_file(tmp_path: Path) -> None:
    need("gitleaks")
    repo = one_commit_repo(tmp_path / "r")
    linked = tmp_path / "linked"
    git_in(repo, "worktree", "add", "-q", str(linked))
    assert (linked / ".git").is_file()
    run = gitleaks.run(context(linked, tmp_path / "w", True, True))
    assert run.status == "ran", run.reason
    assert "history: all refs" in run.notes
    assert not [
        f for f in (*run.findings, *run.unfiltered) if f.rule_id == "secret-history-shallow"
    ]
