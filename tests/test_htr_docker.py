"""hunt-target-reuse criterion 18 against a real daemon. Opt-in: `-m docker`. A one-line busybox
Dockerfile; the stage side (`StageImages` + `TargetStack.pull`) builds and tags, a second
`TargetStack` for the hunt's project reuses the images; the log shows no second build, one
`docker tag` per built service, equal image IDs, and nothing is left. The `HuntSession` around
`TargetStack` (box, network, recorder) is covered by the fake-based tests, not here."""

from __future__ import annotations

import json
import uuid
from pathlib import Path

import pytest
import yaml

from assay import runlog
from assay.config import RunRecipe
from assay.dynamic.docker import DockerOps
from assay.dynamic.images import StageImages, build_digest, project_names, remove_images
from assay.dynamic.recipe import Compose
from assay.dynamic.stage import Clock
from assay.dynamic.target import TargetStack
from assay.runner import run_binary

pytestmark = pytest.mark.docker

COMPOSE = {
    "services": {
        "web": {"build": ".", "command": ["sleep", "120"]},
        "db": {"image": "busybox:latest", "command": ["sleep", "120"]},
    }
}


def test_c18_the_hunt_starts_from_the_image_the_stage_built(tmp_path: Path) -> None:
    ops = DockerOps(runlog.LoggingRunner(run_binary))
    if not ops.daemon_ok() or not ops.image_exists("busybox:latest"):
        pytest.skip("Docker daemon or the busybox:latest image is not available")
    root = tmp_path / "app"
    root.mkdir()
    (root / "Dockerfile").write_text(f"FROM busybox:latest\nRUN echo {uuid.uuid4().hex} > /id\n")
    path = root / "compose.yaml"
    path.write_text(yaml.safe_dump(COMPOSE))
    compose = Compose(path, root, COMPOSE)
    recipe = RunRecipe(compose="compose.yaml", base_url="http://web:80")
    stage = StageImages(ops, compose)
    hunt_project = f"assay-{uuid.uuid4().hex[:10]}"
    stacks: list[TargetStack] = []
    run_dir = tmp_path / "run"
    try:
        with runlog.session(run_dir, "scan"):
            first = TargetStack(ops, compose, recipe, stage.project, "n", path, Clock())
            assert first.pull() is None
            stage.tag_built()
            second = TargetStack(
                ops, compose, recipe, hunt_project, "n", path, Clock(),
                reuse_images=dict(stage.tags), reuse_digest=build_digest(compose),
            )  # fmt: skip
            stacks += [first, second]
            builds_before = _records(run_dir, " build")
            assert second.pull() is None
            assert _records(run_dir, " build") == builds_before  # no second build
            assert len(_records(run_dir, " tag ")) >= 1 + 1  # the stage's tag, the hunt's retag
            assert second.up().rc == 0
            built = ops.container("image", "inspect", "--format", "{{.Id}}", stage.tags["web"])
            assert _image_id(ops, hunt_project) == built.stdout.strip()
    finally:
        for stack in stacks[1:]:
            stack.down()
        remove_images(ops, list(project_names(compose, hunt_project).values()))
        remove_images(ops, stage.names())
    for name in [*stage.names(), *project_names(compose, hunt_project).values()]:
        assert not ops.image_exists(name)


def _records(run_dir: Path, needle: str) -> list[str]:
    path = run_dir / "logs" / "docker.jsonl"
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    return [r["line"] for r in rows if r.get("event") == "start" and needle in r["line"]]


def _image_id(ops: DockerOps, project: str) -> str:
    out = ops.container("ps", "-aq", "--filter", f"label=com.docker.compose.project={project}")
    cid = out.stdout.split()[0] if out.stdout.split() else ""
    return ops.container("inspect", "--format", "{{.Image}}", cid).stdout.strip() if cid else ""
