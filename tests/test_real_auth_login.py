"""authenticated-target S2 and S4 against the real Docker daemon: a tiny target with a JSON login,
a form login, sessions that expire, and a page only JavaScript links to (ZAP logs in by itself,
logs in again when the session drops, and runs the AJAX spider). Opt-in:
`uv run pytest -m docker tests/test_real_auth_login.py`."""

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

SERVER = Path(__file__).parent / "fixtures" / "auth_target" / "server.py"
PASSWORDS = ("alice-pw-123456", "root-pw-7654321")
USERS = {
    "user": {"username": "alice", "password": PASSWORDS[0]},
    "admin": {"username": "root", "password": PASSWORDS[1]},
}
JSON_LOGIN = {
    "method": "login",
    "url": "/login",
    "format": "json",
    "fields": {"username": "email", "password": "password"},
    "token_from": "json:authentication.token",
    "users": USERS,
}
FORM_LOGIN = {
    "method": "login",
    "url": "/form-login",
    "format": "form",
    "fields": {"username": "username", "password": "password"},
    "token_from": "cookie:sid",
    "users": USERS,
}


@pytest.fixture
def tmp_path() -> Iterator[Path]:
    """Colima only mounts paths under $HOME: a git-ignored `.tools/`."""
    base = Path(__file__).resolve().parent.parent / ".tools" / "real-login" / uuid.uuid4().hex[:8]
    base.mkdir(parents=True)
    try:
        yield base
    finally:
        shutil.rmtree(base, ignore_errors=True)


def scan(tmp_path: Path, name: str, auth: dict, tools: str = "zap", **env: str):
    target = tmp_path / name
    target.mkdir()
    shutil.copy(SERVER, target / "server.py")
    compose = {
        "services": {
            "web": {
                "image": "python:3.12-slim",
                "command": ["python", "-u", "/srv/server.py"],
                "environment": env,
                "volumes": ["./server.py:/srv/server.py:ro"],
            }
        }
    }
    (target / "compose.yaml").write_text(yaml.safe_dump(compose))
    run = {
        "compose": "compose.yaml",
        "base_url": "http://web:8000",
        "ready": {"path": "/", "status": 401, "timeout_s": 120},
        "auth": auth,
    }
    (target / "assay.yaml").write_text(yaml.safe_dump({"run": run}))
    out = tmp_path / f"{name}-out" / "f.json"
    done = subprocess.run(
        [
            *[sys.executable, "-m", "assay", "scan", str(target), "--out", str(out)],
            *["--tools", tools, "--only", "dast", "--trust-repo-recipe"],
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=3600,
    )
    doc = json.loads(out.read_text())
    return done, doc, out.parent


def entry(doc: dict, tool: str) -> dict:
    return next(c for c in doc["coverage"] if c["tool"] == tool)


def nothing_leaks(outdir: Path, done: subprocess.CompletedProcess) -> None:
    files = [p for p in outdir.rglob("*") if p.is_file()]
    for secret in PASSWORDS:
        leaked = [p for p in files if secret in p.read_text("utf-8", "replace")]
        assert leaked == [], (secret, leaked)
        assert secret not in done.stdout + done.stderr


def test_json_login_with_two_users_relogin_ajax_spider_and_no_leak(tmp_path: Path):
    done, doc, outdir = scan(
        tmp_path, "json", JSON_LOGIN, tools="zap,nuclei", TOKEN_LIFE="30", PAGES="80"
    )
    zap = entry(doc, "zap")
    assert zap["status"] == "ran", done.stdout
    assert entry(doc, "nuclei")["status"] == "ran", done.stdout
    for tool in ("zap", "nuclei"):
        assert "auth: login, identities: user, admin" in entry(doc, tool)["notes"]
    assert "zap: ajax spider" in zap["notes"]
    urls = (outdir / "f.run" / "dast" / "urls.txt").read_text()
    assert "/w/secret/page" in urls
    assert "/w/js-only" in urls  # only the AJAX spider can click that button
    assert "/w/p80" in urls  # more pages than one session lives: ZAP logged in again
    assert "/logout" not in urls
    log = (outdir / "f.run" / "target" / "web.log").read_text()
    assert "LOGOUT REQUESTED" not in log
    assert log.count("login alice") >= 3  # assay's check, ZAP's login, at least one re-login
    nothing_leaks(outdir, done)


def test_form_login_sets_a_cookie_session(tmp_path: Path):
    done, doc, outdir = scan(tmp_path, "form", FORM_LOGIN)
    assert entry(doc, "zap")["status"] == "ran", done.stdout
    urls = (outdir / "f.run" / "dast" / "urls.txt").read_text()
    assert "/w/secret/page" in urls and "/w/js-only" in urls
    nothing_leaks(outdir, done)


def test_a_refused_login_names_the_identity_and_leaves_nothing_behind(
    tmp_path: Path, new_docker_objects
):
    bad = {**JSON_LOGIN, "users": {"user": {**USERS["user"], "password": "wrong-password-1"}}}
    done, doc, _ = scan(tmp_path, "bad", bad)
    assert entry(doc, "zap")["reason"] == "login failed: user: status 401", done.stdout
    assert done.returncode == 3
    assert new_docker_objects() == set()
