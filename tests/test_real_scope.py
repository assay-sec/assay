"""scan-scope against the real binaries (review P1, P2, P5): `uv run pytest -m real -k scope`."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from tests.conftest import git
from tests.test_real_tools import FAKE_AWS, FAKE_AWS_SECRET, LOCK, SQLI_JS

pytestmark = pytest.mark.real

SECRET = f"aws_access_key_id = {FAKE_AWS}\naws_secret_access_key = {FAKE_AWS_SECRET}\n"


def scan(repo: Path, out: Path, *args: str) -> tuple[dict, str]:
    done = subprocess.run(
        [sys.executable, "-m", "assay", "scan", str(repo), "--out", str(out), *args],
        cwd=out.parent,
        capture_output=True,
        text=True,
        check=False,
        timeout=900,
    )
    assert out.exists(), done.stdout + done.stderr
    text = out.read_text()
    assert FAKE_AWS not in text + done.stdout + done.stderr
    return json.loads(text), done.stdout + done.stderr


def paths(doc: dict, kind: str) -> set[str]:
    return {f["location"].get("path") for f in doc["findings"] if f["kind"] == kind}


def repo_with_ignored(tmp_path: Path, name: str = "ignored") -> Path:
    repo = tmp_path / "repo"
    (repo / name).mkdir(parents=True)
    git(repo, "init", "-q")
    (repo / ".gitignore").write_text(f"{name}/\n")
    (repo / "ok.txt").write_text("nothing here\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "first")
    return repo


def test_scope_real_semgrep_include_ignored(tmp_path: Path):
    """P1: Semgrep must not apply git ignore rules itself, with or without the flag."""
    repo = repo_with_ignored(tmp_path)
    (repo / "ignored" / "app.js").write_text(SQLI_JS)  # untracked, matches .gitignore
    args = ("--tools", "semgrep", "--only", "sast", "--no-history")
    skipped, _ = scan(repo, tmp_path / "a.json", *args)
    assert not any("ignored/" in (p or "") for p in paths(skipped, "sast"))
    assert skipped["scope"]["ignored_skipped"] == 1
    included, _ = scan(repo, tmp_path / "b.json", *args, "--include-ignored")
    assert "ignored/app.js" in paths(included, "sast")
    assert included["scope"]["git_ignored"] == "scan"


def test_scope_real_semgrep_ignores_the_global_excludes_file(tmp_path: Path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    (home / "global-ignore").write_text("*.js\n")
    (home / ".gitconfig").write_text(f"[core]\n\texcludesFile = {home / 'global-ignore'}\n")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("GIT_CONFIG_GLOBAL", raising=False)
    repo = repo_with_ignored(tmp_path)
    (repo / "app.js").write_text(SQLI_JS)  # ignored only by the user's global file
    doc, _ = scan(repo, tmp_path / "f.json", "--tools", "semgrep", "--only", "sast", "--no-history")
    assert "app.js" in paths(doc, "sast")


def test_scope_real_gitleaks_quote_triple_name(tmp_path: Path):
    """P2: an ignored file named `Q''','''` must not turn into an allowlist of every path."""
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    (repo / ".gitignore").write_text("Q*\n")
    (repo / "real_secret.env").write_text(SECRET)
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "first")
    args = ("--tools", "gitleaks", "--no-history")
    base, _ = scan(repo, tmp_path / "a.json", *args)
    assert paths(base, "secret") == {"real_secret.env"}
    (repo / "Q''','''").write_text(SECRET)
    (repo / "Qends'''").write_text(SECRET)
    doc, out = scan(repo, tmp_path / "b.json", *args)
    assert paths(doc, "secret") == {"real_secret.env"}
    assert doc["run"]["exit_code"] == base["run"]["exit_code"]
    assert [c["status"] for c in doc["coverage"] if c["tool"] == "gitleaks"] == ["ran"], out


def test_scope_real_trivy_skip_dirs(tmp_path: Path):
    repo = repo_with_ignored(tmp_path)
    (repo / "ignored" / "package-lock.json").write_text(json.dumps(LOCK))
    args = ("--tools", "trivy", "--no-history")
    skipped, _ = scan(repo, tmp_path / "a.json", *args)
    assert not any("ignored/" in (p or "") for p in paths(skipped, "sca"))
    included, _ = scan(repo, tmp_path / "b.json", *args, "--include-ignored")
    assert "ignored/package-lock.json" in paths(included, "sca")
    # an explicit exclude goes through --skip-dirs too
    (repo / "libs").mkdir()
    (repo / "libs" / "package-lock.json").write_text(json.dumps(LOCK))
    both, _ = scan(repo, tmp_path / "c.json", *args, "--include-ignored")
    assert "libs/package-lock.json" in paths(both, "sca")
    excluded, _ = scan(repo, tmp_path / "d.json", *args, "--include-ignored", "--exclude", "libs/")
    assert "libs/package-lock.json" not in paths(excluded, "sca")
    assert "ignored/package-lock.json" in paths(excluded, "sca")


def test_scope_real_trufflehog_exclude_paths(tmp_path: Path):
    repo = repo_with_ignored(tmp_path)
    (repo / "ignored" / "a.ini").write_text(SECRET)
    (repo / "kept").mkdir()
    (repo / "kept" / "k.ini").write_text(SECRET)
    (repo / "skipme").mkdir()
    (repo / "skipme" / "s.ini").write_text(SECRET)
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "more")
    args = ("--tools", "trufflehog", "--no-history", "--no-verification")
    plain, _ = scan(repo, tmp_path / "a.json", *args)
    assert paths(plain, "secret") == {"kept/k.ini", "skipme/s.ini"}  # ignored/ skipped
    scoped, _ = scan(repo, tmp_path / "b.json", *args, "--exclude", "skipme/", "--include-ignored")
    assert paths(scoped, "secret") == {"kept/k.ini", "ignored/a.ini"}
    only, _ = scan(repo, tmp_path / "c.json", *args, "--include", "kept/**")
    assert paths(only, "secret") == {"kept/k.ini"}
