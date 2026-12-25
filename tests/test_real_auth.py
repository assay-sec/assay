"""authenticated-target S1 against the real Docker daemon: a tiny target that prints a token and
answers 401 without it. Opt-in: `uv run pytest -m docker tests/test_real_auth.py`."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
import yaml

pytestmark = pytest.mark.docker

TOKEN = "tok_Zq9Lm3Xv7TpR2sKd8"
SERVER = Path(__file__).parent / "fixtures" / "auth_target" / "server.py"
COMPOSE = {
    "services": {
        "web": {
            "image": "python:3.12-slim",
            "command": ["python", "-u", "/srv/server.py"],
            "environment": {"TARGET_TOKEN": TOKEN},
            "volumes": ["./server.py:/srv/server.py:ro"],
        }
    }
}
AUTH = {"method": "log_token", "service": "web", "token_regex": "token=([A-Za-z0-9_-]+)"}


@pytest.fixture
def tmp_path() -> Iterator[Path]:
    """Colima only mounts paths under $HOME: a git-ignored `.tools/`."""
    base = Path(__file__).resolve().parent.parent / ".tools" / "real-auth" / uuid.uuid4().hex[:8]
    base.mkdir(parents=True)
    try:
        yield base
    finally:
        shutil.rmtree(base, ignore_errors=True)


def scan(tmp_path: Path, name: str, auth: dict | None, *extra: str):
    target = tmp_path / name
    target.mkdir()
    shutil.copy(SERVER, target / "server.py")
    (target / "compose.yaml").write_text(yaml.safe_dump(COMPOSE))
    run = {
        "compose": "compose.yaml",
        "base_url": "http://web:8000",
        "ready": {"path": "/", "status": 401, "timeout_s": 120},
    }
    if auth is not None:
        run["auth"] = auth
    (target / "assay.yaml").write_text(yaml.safe_dump({"run": run}))
    out = tmp_path / f"{name}-out" / "f.json"
    done = subprocess.run(
        [
            *[sys.executable, "-m", "assay", "scan", str(target), "--out", str(out)],
            *["--tools", "zap,nuclei", "--only", "dast", "--trust-repo-recipe", *extra],
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=3600,
    )
    return done, json.loads(out.read_text()), out.parent


def entry(doc: dict, tool: str) -> dict:
    return next(c for c in doc["coverage"] if c["tool"] == tool)


def test_zap_reaches_a_page_only_the_token_shows_and_nothing_leaks(tmp_path: Path):
    done, doc, outdir = scan(tmp_path, "authed", AUTH)
    assert entry(doc, "zap")["status"] == "ran", done.stdout
    assert entry(doc, "nuclei")["status"] == "ran", done.stdout
    assert "auth: log_token, identities: user" in entry(doc, "zap")["notes"]
    urls = (outdir / "f.run" / "dast" / "urls.txt").read_text()
    assert "http://web:8000/w/secret/page" in urls
    leaked = [
        p for p in outdir.rglob("*") if p.is_file() and TOKEN in p.read_text(errors="replace")
    ]
    assert leaked == [] and TOKEN not in done.stdout + done.stderr
    assert "token=[REDACTED]" in (outdir / "f.run" / "target" / "web.log").read_text()

    # control: the same target without run.auth only sees the 401 door
    _done, plain, plain_dir = scan(tmp_path, "plain", None)
    assert entry(plain, "zap")["status"] == "ran"
    plain_urls = (plain_dir / "f.run" / "dast" / "urls.txt").read_text()
    assert "/w/secret/page" not in plain_urls


def test_a_wrong_token_regex_fails_the_login_and_leaves_nothing_behind(
    tmp_path: Path, new_docker_objects
):
    bad = {**AUTH, "token_regex": "never-printed=([a-z]+)"}
    done, doc, _ = scan(tmp_path, "bad", {**bad, "service": "web"})
    assert entry(doc, "zap")["reason"] == "login failed: token not found in web log", done.stdout
    assert done.returncode == 3
    assert new_docker_objects() == set()
