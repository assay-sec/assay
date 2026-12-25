"""app-controls S3b against the real Docker daemon: the three fixture apps of
tests/fixtures/controls_probes/ run on a `--internal` network, the probe program runs in a
throwaway container on that network, and the findings are replayed through `assay.hunt.replay`
(target stopped, then a recreated target) with no model. Opt-in:
`uv run pytest -m docker tests/test_controls_probes_docker.py`; needs a working daemon (Colima
with `DOCKER_HOST`, see AGENTS.md AD-100) and the pinned python image, which it pulls."""

from __future__ import annotations

import shutil
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
import yaml

from assay.config import RunRecipe
from assay.controls.probes import merge
from assay.dynamic import probes_stage
from assay.dynamic.docker import SQLMAP_IMAGE, DockerOps
from assay.dynamic.recipe import Compose, isolated
from assay.dynamic.stage import Clock
from assay.dynamic.target import TargetStack
from assay.redact import Redactor
from assay.runner import run_binary

pytestmark = pytest.mark.docker

FIX = Path(__file__).parent / "fixtures" / "controls_probes"
BLOCK = {
    "standard": "ASVS 5.0.0",
    "level": 1,
    "counts": {"passed": 0, "failed": 0, "unknown": 2, "accepted": 0},
    "results": [
        {
            "id": cid,
            "asvs": cid[5:-2],
            "level": 1,
            "title": cid,
            "status": "unknown",
            "evidence": [],
            "reason": "x",
            "accepted": None,
        }
        for cid in ("CTRL-V6.3.1-1", "CTRL-V6.2.1-1")
    ],
}


@pytest.fixture
def work() -> Iterator[Path]:
    """Colima only mounts paths under $HOME: a git-ignored `.tools/`."""
    root = Path(__file__).resolve().parent.parent / ".tools" / "probes-docker"
    base = root / uuid.uuid4().hex[:8]
    base.mkdir(parents=True)
    try:
        yield base
    finally:
        shutil.rmtree(base, ignore_errors=True)


def run_app(work: Path, name: str):
    """Probe one fixture app on a fresh internal network; returns the merged result."""
    ops = DockerOps(run_binary)
    if not ops.daemon_ok():
        pytest.skip("no Docker daemon")
    target = work / name
    target.mkdir()
    shutil.copy(FIX / name / "app.py", target / "app.py")
    compose = {
        "services": {
            "web": {
                "image": "python:3.12-slim",
                "command": ["python", "-u", "/srv/app.py"],
                "volumes": ["./app.py:/srv/app.py:ro"],
            }
        }
    }
    (target / "compose.yaml").write_text(yaml.safe_dump(compose))
    recipe = RunRecipe.model_validate(
        {
            "compose": "compose.yaml",
            "base_url": "http://web:8080",
            "ready": {"path": "/", "status": 200, "timeout_s": 90},
        }
    )
    run_id = uuid.uuid4().hex[:8]
    project, network = f"assay-pt-{run_id}", f"assay-pt-{run_id}-net"
    comp = Compose(target / "compose.yaml", target, compose)
    file = work / f"{name}.assay.yaml"
    file.write_text(yaml.safe_dump(isolated(comp, network, project), sort_keys=False))
    stack = TargetStack(ops, comp, recipe, project, network, file, Clock())
    assert stack.pull() is None
    assert ops.pull(SQLMAP_IMAGE).rc == 0
    assert ops.network_create(network).rc == 0
    try:
        assert stack.up().rc == 0 and stack.wait_ready()
        redactor = Redactor()
        result = probes_stage.run(
            ops, stack, recipe, network, redactor, "GET http://web:8080/login\n", [], work / name,
            Clock().now,
        )  # fmt: skip
        assert result.skipped is None
        return merge.apply(BLOCK, result.outcome, result.replayed), result
    finally:
        stack.down()
        ops.network_rm(network)


def verdict(merged, cid):
    return next(r for r in merged.block["results"] if r["id"] == cid)


def test_no_rate_limit_app_is_confirmed_by_the_replay(work):
    merged, _ = run_app(work, "norate")
    assert verdict(merged, "CTRL-V6.3.1-1")["status"] == "failed"
    f = next(x for x in merged.findings if x.rule_id == "controls-no-rate-limit")
    assert f.state == "confirmed" and f.poc["replayed"] is True


def test_limited_app_passes_with_response_12(work):
    merged, _ = run_app(work, "limited")
    row = verdict(merged, "CTRL-V6.3.1-1")
    assert row["status"] == "passed" and "attempt 12" in row["reason"]


def test_lockout_app_passes_with_the_lockout_text(work):
    merged, _ = run_app(work, "lockout")
    assert verdict(merged, "CTRL-V6.3.1-1")["status"] == "passed"
