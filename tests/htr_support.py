"""Shared pieces of the hunt-target-reuse tests: a scan whose target has a built service, a
scripted `docker` binary under the real `DockerOps`, and readers of `docker.jsonl`."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import yaml

from assay import docker_log
from assay.hunt.run import HuntDeps
from assay.output import run_dir_for
from assay.runner import Outcome
from tests.conftest import FakeRunner
from tests.test_h1_hunt_session import ASSAY_YAML, HuntDocker, document
from tests.test_s5_dynamic import FakeClock

BUILD_COMPOSE = """services:
  web:
    build: .
    ports: ["8080:80"]
  api:
    build: ./api
  db:
    image: postgres:16
"""


def make_scan(tmp_path: Path, compose: str = BUILD_COMPOSE) -> Path:
    target = tmp_path / "target"
    (target / "api").mkdir(parents=True)
    (target / "compose.yaml").write_text(compose)
    (target / "Dockerfile").write_text("FROM busybox\n")
    (target / "api" / "Dockerfile").write_text("FROM busybox\n")
    (target / "assay.yaml").write_text(ASSAY_YAML)
    (target / "app.js").write_text("console.log(1)\n")
    out = tmp_path / "out" / ".assay" / "runs" / "r1" / "findings.json"
    out.parent.mkdir(parents=True)
    out.write_text(json.dumps(document(str(target))))
    (run_dir_for(out) / "tools").mkdir(parents=True)
    return out


def docker_handler(
    rules: dict[str, Outcome | Callable[[list[str]], Outcome]] | None = None,
) -> Callable[[list[str]], Outcome]:
    """A `docker` binary: answers by `docker_log.subcommand`, a healthy daemon by default."""
    table = rules or {}

    def handle(argv: list[str]) -> Outcome:
        sub = docker_log.subcommand(argv)
        rule = table.get(sub)
        if rule is not None:
            return rule(argv) if callable(rule) else rule
        if sub == "info":
            return Outcome(0, "27.0.1\n")
        if sub == "image inspect":
            return Outcome(0, "")  # every image is local
        return Outcome(0)

    return handle


def scripted_deps(runner: FakeRunner, **kw: Any) -> HuntDeps:
    """Real `DockerOps` (the default factory) over `runner`; no model."""

    def never(*a: Any, **k: Any) -> Any:
        raise AssertionError("a model driver was built")

    return HuntDeps(
        runner=runner,
        clock=FakeClock(),
        env={},
        which=lambda b: f"/usr/local/bin/{b}",
        driver_factory=never,
        **kw,
    )


def docker_records(run_dir_of: Path) -> list[dict[str, Any]]:
    path = run_dir_for(run_dir_of) / "logs" / "docker.jsonl"
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text().splitlines()]


class ImageDocker(HuntDocker):
    """`HuntDocker` that remembers local images: `compose build` makes `<project>-<service>`,
    `docker tag` copies one, `image rm` drops one."""

    def __init__(
        self, *a: Any, tag_rc: dict[int, int] | None = None, rm_rc: int = 0, **kw: Any
    ) -> None:
        super().__init__(*a, **kw)
        self.images: set[str] = set()
        self.tag_rc = tag_rc or {}  # nth `docker tag` (1-based) -> exit code
        self.rm_rc = rm_rc
        self.tags: list[tuple[str, str]] = []
        self.removed: list[str] = []
        self.builds = 0

    def compose(self, project, file, project_dir, *args, timeout=0.0):  # type: ignore[no-untyped-def]
        out = super().compose(project, file, project_dir, *args, timeout=timeout)
        if args and args[0] == "build":
            self.builds += 1
            services = yaml.safe_load(Path(file).read_text())["services"]
            for name, svc in services.items():
                if svc.get("build") is not None:
                    self.images.add(str(svc.get("image") or f"{project}-{name}"))
        return out

    def image_exists(self, image: str) -> bool:
        self.calls.append(("image-inspect", image))
        return image in self.images or image in self.local_images

    def tag(self, source: str, target: str) -> Outcome:
        self.calls.append(("tag", source, target))
        self.tags.append((source, target))
        rc = self.tag_rc.get(len(self.tags), 0)
        if rc == 0 and source not in self.images:
            return Outcome(1, "", f"Error response from daemon: No such image: {source}")
        if rc == 0:
            self.images.add(target)
            return Outcome(0)
        return Outcome(rc, "", "tag failed")

    def image_rm(self, image: str) -> Outcome:
        self.calls.append(("image-rm", image))
        self.removed.append(image)
        if self.rm_rc == 0:
            self.images.discard(image)
            return Outcome(0, f"Untagged: {image}\n")
        return Outcome(self.rm_rc, "", "image is being used by running container")

    def builds_of(self) -> int:
        return sum(1 for c in self.calls if c[:1] == ("compose",) and "build" in c[1:2])
