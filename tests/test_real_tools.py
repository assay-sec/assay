"""The real binaries on the host. Opt-in: `uv run pytest -m real`."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from tests.conftest import git

pytestmark = pytest.mark.real

FAKE_AWS = "AKIAZ3MSJV4WWMEXEUFW"
FAKE_AWS_SECRET = "Xw2pBf8sPq1LmNv7Ty0RcEe4KjHgUi6OaZdYs9Wq"
LOCK = {
    "name": "t",
    "version": "1.0.0",
    "lockfileVersion": 2,
    "requires": True,
    "packages": {
        "": {"name": "t", "version": "1.0.0", "dependencies": {"lodash": "4.17.15"}},
        "node_modules/lodash": {"version": "4.17.15"},
    },
    "dependencies": {"lodash": {"version": "4.17.15"}},
}


@pytest.fixture
def vulnerable_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "vuln"
    repo.mkdir()
    git(repo, "init", "-q")
    (repo / "package-lock.json").write_text(json.dumps(LOCK))
    (repo / "Dockerfile").write_text("FROM ubuntu:latest\nRUN apt-get update\n")
    (repo / "config.ini").write_text(f"aws_access_key_id = {FAKE_AWS}\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "a")
    return repo


def assay(*args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "assay", *args], cwd=cwd, capture_output=True, text=True, check=False
    )


def test_s1_real_trivy_and_gitleaks(vulnerable_repo: Path, tmp_path: Path):
    out = tmp_path / "f.json"
    done = assay(
        "scan", str(vulnerable_repo), "--out", str(out), "--tools", "trivy,gitleaks", cwd=tmp_path
    )
    assert done.returncode == 1, done.stderr
    doc = json.loads(out.read_text())
    kinds = {f["kind"] for f in doc["findings"]}
    assert {"sca", "iac", "secret"} <= kinds
    assert FAKE_AWS not in out.read_text() + done.stdout + done.stderr


def test_s2_real_history_secret_merged(tmp_path: Path):
    repo = tmp_path / "h"
    repo.mkdir()
    git(repo, "init", "-q")
    (repo / "a.txt").write_text("x\n")
    (repo / "old.ini").write_text(
        f"aws_access_key_id = {FAKE_AWS}\naws_secret_access_key = {FAKE_AWS_SECRET}\n"
    )
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "A")
    commit_a = git(repo, "rev-parse", "HEAD")
    git(repo, "rm", "-q", "old.ini")
    git(repo, "commit", "-qm", "B")
    out = tmp_path / "f.json"
    done = assay(
        "scan",
        str(repo),
        "--out",
        str(out),
        "--tools",
        "gitleaks,trufflehog",
        "--no-verification",
        cwd=tmp_path,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    doc = json.loads(out.read_text())
    old = [f for f in doc["findings"] if f["location"].get("path") == "old.ini"]
    assert all(f["location"]["commit"] == commit_a for f in old)
    first = [f for f in old if f["location"]["line"] == 1]
    assert len(first) == 1, old
    assert {s["tool"] for s in first[0]["sources"]} == {"gitleaks", "trufflehog"}
    assert FAKE_AWS not in out.read_text() + done.stdout + done.stderr


SQLI_JS = """const express = require('express');
const mysql = require('mysql');
const app = express();
const db = mysql.createConnection({host: 'localhost'});
app.get('/user', (req, res) => {
  db.query("SELECT * FROM users WHERE id = '" + req.query.id + "'", (e, rows) => res.send(rows));
});
app.listen(3000);
"""


def test_s3_real_semgrep_and_codeql(tmp_path: Path):
    import os

    target = tmp_path / "js"
    target.mkdir()
    (target / "app.js").write_text(SQLI_JS)
    codeql_dir = Path(__file__).resolve().parents[1] / ".tools" / "codeql"
    env = {**os.environ, "PATH": f"{codeql_dir}:{os.environ['PATH']}"}
    out = tmp_path / "f.json"
    done = subprocess.run(
        [
            sys.executable,
            "-m",
            "assay",
            "scan",
            str(target),
            "--out",
            str(out),
            "--only",
            "sast",
            "--tools",
            "semgrep,codeql",
        ],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=1800,
    )
    doc = json.loads(out.read_text())
    assert {t["name"] for t in doc["tools"]} == {"semgrep", "codeql"}, done.stdout + done.stderr
    assert any("CWE-89" in f["references"]["cwe"] for f in doc["findings"])


JUICE_SHOP = "https://github.com/juice-shop/juice-shop.git"
JUICE_SHOP_SHA = "266448ab"  # resolved to the full sha by git; see benchmark/juice-shop/case.yaml


def test_s4_real_clone_by_url_and_ref(tmp_path: Path):
    import tempfile

    before = set(Path(tempfile.gettempdir()).glob("assay-checkout-*"))
    out = tmp_path / "f.json"
    done = assay(
        "scan",
        JUICE_SHOP,
        "--ref",
        JUICE_SHOP_SHA,
        "--out",
        str(out),
        "--tools",
        "trivy",
        "--only",
        "sca",
        cwd=tmp_path,
    )
    assert done.returncode in (0, 1), done.stderr
    doc = json.loads(out.read_text())
    assert doc["target"]["commit"].startswith(JUICE_SHOP_SHA)
    assert len(doc["target"]["commit"]) == 40
    assert set(Path(tempfile.gettempdir()).glob("assay-checkout-*")) == before
