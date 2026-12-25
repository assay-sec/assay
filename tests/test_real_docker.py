"""The dynamic stage against the real Docker daemon. Opt-in: `uv run pytest -m docker`."""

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

from assay.config import RunRecipe
from assay.dynamic import docker as images
from assay.dynamic.docker import DockerOps
from assay.dynamic.recipe import Compose, isolated
from assay.runner import run_binary

pytestmark = pytest.mark.docker

COMPOSE = {"services": {"web": {"image": "nginx:1.27-alpine", "ports": ["18080:80"]}}}


@pytest.fixture
def tmp_path() -> Iterator[Path]:
    """Colima only mounts paths under $HOME, so not the system temp dir: a git-ignored `.tools/`."""
    base = Path(__file__).resolve().parent.parent / ".tools" / "real-docker" / uuid.uuid4().hex[:8]
    base.mkdir(parents=True)
    try:
        yield base
    finally:
        shutil.rmtree(base, ignore_errors=True)


def curl(ops: DockerOps, network: str, url: str) -> str:
    out = ops.container(
        "run",
        "--rm",
        "--network",
        network,
        images.CURL_IMAGE,
        "-s",
        "-o",
        "/dev/null",
        "-w",
        "%{http_code}",
        "--max-time",
        "5",
        url,
        timeout=60,
    )
    return out.stdout.strip()


def test_internal_network_reaches_base_url_but_not_the_internet(tmp_path: Path):
    ops = DockerOps(run_binary)
    run = uuid.uuid4().hex[:8]
    network, project = f"assay-test-{run}-net", f"assay-test-{run}"
    compose = Compose(tmp_path / "compose.yaml", tmp_path, COMPOSE)
    file = tmp_path / "compose.assay.yaml"
    file.write_text(yaml.safe_dump(isolated(compose, network, project)))
    assert ops.pull(images.CURL_IMAGE).rc == 0
    assert ops.pull("nginx:1.27-alpine").rc == 0
    assert ops.network_create(network).rc == 0
    try:
        assert ops.network_internal(network)
        assert ops.compose(project, file, tmp_path, "up", "-d", "--pull", "never").rc == 0
        status = ""
        for _ in range(15):
            status = curl(ops, network, "http://web:80/")
            if status == "200":
                break
        assert status == "200"
        assert curl(ops, network, "https://example.com/") != "200"
        assert curl(ops, network, "http://1.1.1.1/") != "200"
        ports = run_binary(
            ["docker", "ps", "--filter", f"name={project}", "--format", "{{.Ports}}"]
        ).stdout
        assert "0.0.0.0" not in ports and "18080" not in ports
    finally:
        ops.compose(project, file, tmp_path, "down", "-v", "--remove-orphans")
        ops.network_rm(network)


def test_full_scan_with_recipe_leaves_nothing_behind(tmp_path: Path, new_docker_objects):
    target = tmp_path / "app"
    target.mkdir()
    (target / "compose.yaml").write_text(yaml.safe_dump(COMPOSE))
    recipe = RunRecipe(compose="compose.yaml", base_url="http://web:80")
    (target / "assay.yaml").write_text(yaml.safe_dump({"run": recipe.model_dump()}))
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
            "--tools",
            "trivy,zap,nuclei",
            "--only",
            "dast,image",
            "--trust-repo-recipe",
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=3600,
    )
    doc = json.loads(out.read_text())
    ran = {(c["tool"], c["kind"]) for c in doc["coverage"] if c["status"] == "ran"}
    assert {("zap", "dast"), ("nuclei", "dast"), ("trivy", "image")} <= ran, done.stdout
    assert new_docker_objects() == set()
