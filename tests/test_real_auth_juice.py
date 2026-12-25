"""authenticated-target F3 against the real OWASP Juice Shop (v20.4.0, the benchmark case): ZAP
logs in with the seeded account, and the logged-in endpoints that the single-page app never links
to are reached through `run.auth.visit`, each answering 200 (ZAP warns in zap.log otherwise).
Needs the image `bkimminich/juice-shop:v20.4.0` already local (the test is skipped when it is
not, to spare the disk). Opt-in: `uv run pytest -m docker tests/test_real_auth_juice.py`."""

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

IMAGE = "bkimminich/juice-shop:v20.4.0"
PASSWORDS = ("ncc-1701", "admin123")
VISIT = ["/rest/user/whoami", "/rest/basket/1", "/rest/basket/2"]


@pytest.fixture
def tmp_path() -> Iterator[Path]:
    base = Path(__file__).resolve().parent.parent / ".tools" / "real-juice" / uuid.uuid4().hex[:8]
    base.mkdir(parents=True)
    try:
        yield base
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_zap_reaches_logged_in_juice_shop_endpoints_with_a_200(tmp_path: Path) -> None:
    have = subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True, check=False)
    if have.returncode != 0:
        pytest.skip(f"{IMAGE} is not local")
    target = tmp_path / "juice"
    target.mkdir()
    compose = {"services": {"juice-shop": {"image": IMAGE}}}
    (target / "compose.yaml").write_text(yaml.safe_dump(compose))
    auth = {
        "method": "login",
        "url": "/rest/user/login",
        "format": "json",
        "fields": {"username": "email", "password": "password"},
        "token_from": "json:authentication.token",
        "visit": VISIT,
        "users": {
            "user": {"username": "jim@juice-sh.op", "password": PASSWORDS[0]},
            "admin": {"username": "admin@juice-sh.op", "password": PASSWORDS[1]},
        },
    }
    run = {
        "compose": "compose.yaml",
        "base_url": "http://juice-shop:3000",
        "ready": {"path": "/", "status": 200, "timeout_s": 180},
        "auth": auth,
    }
    (target / "assay.yaml").write_text(yaml.safe_dump({"run": run}))
    out = tmp_path / "out" / "f.json"
    argv = [sys.executable, "-m", "assay", "scan", str(target), "--out", str(out)]
    argv += ["--tools", "zap", "--only", "dast", "--trust-repo-recipe"]
    done = subprocess.run(
        argv,
        capture_output=True,
        text=True,
        check=False,
        timeout=3600,
    )
    doc = json.loads(out.read_text())
    zap = next(c for c in doc["coverage"] if c["tool"] == "zap")
    assert zap["status"] == "ran", zap
    assert "auth: login, identities: user, admin" in zap["notes"]
    run_dir = out.parent / "f.run"
    urls = (run_dir / "dast" / "urls.txt").read_text()
    for path in VISIT:
        assert f"http://juice-shop:3000{path}\n" in urls, path
    log = (run_dir / "tools" / "zap.log").read_text()
    assert "Difference in response code" not in log  # every visited endpoint answered 200
    files = [p for p in out.parent.rglob("*") if p.is_file()]
    for secret in PASSWORDS:
        assert secret not in done.stdout + done.stderr
        assert not [p for p in files if secret in p.read_text("utf-8", "replace")]
