"""authenticated-target S5 against the real Docker daemon: the attack box reaches a page only the
token holder sees, through `$ASSAY_AUTH_USER_HEADER`, and nothing leaks. A scripted driver stands in
for the model. Opt-in: `uv run pytest -m docker tests/test_real_auth_hunt.py`."""

from __future__ import annotations

import io
import json
import shutil
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml

from assay.hunt.run import HuntDeps, HuntFlags, run_hunt
from assay.hunt.tools import HuntTools
from assay.output import run_dir_for
from tests.fixtures.hunt_hardening.frames import unframe
from tests.test_h1_hunt_session import FakeDriver, FakeEndpoint, document
from tests.test_real_auth import AUTH, COMPOSE, SERVER, TOKEN

pytestmark = pytest.mark.docker

RECIPE = {
    "run": {
        "compose": "compose.yaml",
        "base_url": "http://web:8000",
        "ready": {"path": "/", "status": 401, "timeout_s": 120},
        "auth": AUTH,
    },
    "hunt": {
        "driver": "claude-code",
        "model": "m",
        "max_minutes": 5,
        "max_steps": 20,
        "max_usd": 1,
    },
}
HOME = 'curl -s -H "$ASSAY_AUTH_USER_HEADER" $TARGET_URL/w/home/'
POC = HOME + " | grep -q board"


@pytest.fixture
def tmp_path() -> Iterator[Path]:
    """Colima only mounts paths under $HOME: a git-ignored `.tools/`."""
    base = (
        Path(__file__).resolve().parent.parent / ".tools" / "real-hunt-auth" / uuid.uuid4().hex[:8]
    )
    base.mkdir(parents=True)
    try:
        yield base
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_hunter_reaches_the_protected_page_and_nothing_leaks(
    tmp_path: Path, new_docker_objects
) -> None:
    target = tmp_path / "app"
    target.mkdir()
    shutil.copy(SERVER, target / "server.py")
    (target / "compose.yaml").write_text(yaml.safe_dump(COMPOSE))
    (target / "assay.yaml").write_text(yaml.safe_dump(RECIPE))
    out = tmp_path / "findings.json"
    out.write_text(json.dumps(document(str(target))))
    run_dir_for(out).mkdir()
    results: dict[str, Any] = {}

    def script(tools: HuntTools) -> None:
        results["anon"] = tools.box_exec(
            "curl -s -o /dev/null -w '%{http_code}' $TARGET_URL/w/home/", 30
        )
        results["home"] = tools.box_exec(HOME, 30)
        results["env"] = tools.box_exec("env | grep -c '^ASSAY_AUTH_'", 30)
        results["echo"] = tools.box_exec('echo "$ASSAY_AUTH_USER_HEADER"', 30)
        results["restart"] = tools.target_restart()
        results["again"] = tools.box_exec(HOME, 30)
        tools.report_finding(
            title="Board reachable with the user session",
            kind="dast",
            severity="low",
            cwe="CWE-200",
            location={"method": "GET", "url": "http://web:8000/w/home/", "param": ""},
            description="the user session reads the board",
            poc=POC,
        )

    deps = HuntDeps(
        env={"ANTHROPIC_API_KEY": "k" * 20},
        which=lambda b: b,
        driver_factory=lambda s, sink: FakeDriver(script),
        endpoint_factory=FakeEndpoint,
    )
    stdout = io.StringIO()
    code = run_hunt(out, HuntFlags(open=True), deps, stdout=stdout, stderr=io.StringIO())
    assert "anon" in results, (code, stdout.getvalue())  # the session opened
    assert unframe(results["anon"]["stdout"]) == "401"
    assert "board" in unframe(results["home"]["stdout"])
    assert unframe(results["env"]["stdout"]).strip() == "1"  # only in the shell of box_exec
    assert TOKEN not in unframe(results["echo"]["stdout"])  # the tool answer is masked
    assert results["restart"] == {"status": "ready"}
    assert "board" in unframe(results["again"]["stdout"])  # the refreshed file still works
    doc = json.loads(out.read_text())
    hunter = next(c for c in doc["coverage"] if c["tool"] == "hunter")
    assert hunter["status"] == "ran" and hunter["reproduced"] == 1, (code, stdout.getvalue())
    leaked = [
        p
        for p in [out, *run_dir_for(out).rglob("*")]
        if p.is_file() and TOKEN in p.read_text(errors="replace")
    ]
    assert leaked == [] and TOKEN not in stdout.getvalue()
    assert new_docker_objects() == set()
