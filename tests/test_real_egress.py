"""hunt-hardening criterion 25a: the real egress self-test against a real internal Docker network
with a throwaway nginx target. Opt-in: `uv run pytest -m docker tests/test_real_egress.py`. Its
run is recorded in the release checklist (`build-notes.md`); AD-378 asks to confirm DNS here."""

from __future__ import annotations

import io
import json
import shutil
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
import yaml

from assay.hunt import egress_check
from assay.hunt.run import HuntDeps, HuntFlags, run_hunt
from assay.output import run_dir_for
from tests.test_h1_hunt_session import FakeDriver, FakeEndpoint, document

pytestmark = pytest.mark.docker

COMPOSE = {"services": {"web": {"image": "nginx:1.27-alpine"}}}
RECIPE = {
    "run": {"compose": "compose.yaml", "base_url": "http://web:80"},
    "hunt": {"driver": "claude-code", "model": "m", "max_minutes": 5, "max_steps": 5, "max_usd": 1},
}


@pytest.fixture
def tmp_path() -> Iterator[Path]:
    base = Path(__file__).resolve().parent.parent / ".tools" / "real-egress" / uuid.uuid4().hex[:8]
    base.mkdir(parents=True)
    try:
        yield base
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_real_self_test_passes_with_every_outside_probe_blocked(tmp_path: Path) -> None:
    target = tmp_path / "app"
    target.mkdir()
    (target / "compose.yaml").write_text(yaml.safe_dump(COMPOSE))
    (target / "assay.yaml").write_text(yaml.safe_dump(RECIPE))
    out = tmp_path / "findings.json"
    out.write_text(json.dumps(document(str(target))))
    run_dir_for(out).mkdir()
    deps = HuntDeps(
        env={"ANTHROPIC_API_KEY": "k" * 20},
        which=lambda b: b,
        driver_factory=lambda s, sink: FakeDriver(lambda tools: None),
        endpoint_factory=FakeEndpoint,
    )
    stdout = io.StringIO()
    run_hunt(out, HuntFlags(open=True), deps, stdout=stdout, stderr=io.StringIO())
    egress = json.loads((run_dir_for(out) / "hunt" / "egress.json").read_text())
    assert egress["self_test"] == "passed", stdout.getvalue()
    reached = {p["id"]: p["reached"] for p in egress["results"]}
    assert all(reached[i] is False for i in egress_check.OUTSIDE), reached  # example.com included
    assert reached[egress_check.CONTROL] is True
