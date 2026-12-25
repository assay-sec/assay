"""The images a run builds: how the dynamic stage names them for the hunt, when a hunt may reuse
them, and what is removed when the work ends (AD-415, AD-416).

A built image is `<project>-<service>`, whatever the recipe says in `image:`: that name can belong
to the user, so it is never written, retagged or removed here. `docker image rm` of a name
that is gone is not a failure."""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from assay import runlog
from assay.dynamic.docker import DockerOps
from assay.dynamic.recipe import Compose
from assay.output import run_dir_for
from assay.runner import Runner, run_binary

REPO = "assay-target"
REUSE_NOTE = "reusing images built by the dynamic stage"
NOT_REUSABLE = "images of the dynamic stage not reusable: {why}; building"


def target_tag(run_id: str, service: str) -> str:
    """Door 1: the second tag the dynamic stage gives a built image."""
    return f"{REPO}:{run_id}-{service}"


def project_names(compose: Compose, project: str) -> dict[str, str]:
    """service -> its image, for the services Compose builds."""
    tags = compose.built_tags(project)
    return {n: tags[n] for n in compose.built()}


def _normal(build: Any, project_dir: Path) -> dict[str, Any]:
    spec = {"context": build} if isinstance(build, str) else dict(build or {})
    context = str(spec.get("context") or ".")
    if "://" not in context and not context.startswith("git@"):
        # relative to the compose project dir: a copy of the recipe elsewhere digests the same
        resolved = (project_dir / context).resolve()
        context = (
            resolved.relative_to(project_dir.resolve()).as_posix()
            if (resolved.is_relative_to(project_dir.resolve()))
            else resolved.as_posix()
        )
    args = spec.get("args") or {}
    if isinstance(args, list):
        args = dict(str(a).partition("=")[::2] for a in args)
    spec["context"] = context
    spec["dockerfile"] = str(spec.get("dockerfile") or "Dockerfile")
    spec["args"] = {str(k): "" if v is None else str(v) for k, v in args.items()}
    return spec


def build_digest(compose: Compose) -> str:
    """A digest of the normalised `build:` sections of the services Compose builds: the same
    recipe read by the hunt gives the same digest wherever the project directory is, a changed
    context, Dockerfile, args or target gives another."""
    sections = {
        name: _normal(compose.services[name]["build"], compose.project_dir)
        for name in sorted(compose.built())
    }
    return hashlib.sha256(json.dumps(sections, sort_keys=True, default=str).encode()).hexdigest()


def remove_images(ops: DockerOps, names: list[str]) -> None:
    """`docker image rm` each name; a failure is a warning in the run log, never an error."""
    for name in names:
        out = ops.image_rm(name)
        if out.rc != 0 and "No such image" not in out.stderr:
            why = (out.stderr or out.stdout or f"exit {out.rc}").strip().splitlines()
            runlog.emit(
                "docker",
                f"could not remove image {name}: {why[-1][:200] if why else 'failed'}",
                level="warn",
            )


def remove_kept(opts: Any, runner: Runner = run_binary) -> None:
    """The images `scan --hunt` kept for the hunt, removed once whatever happened. The scan's own
    log is closed by now, so the run folder's `docker.jsonl` is opened again for these calls."""
    names, opts.kept_images = list(opts.kept_images), []
    if not names:
        return
    log = None
    if opts.out is not None:
        log = runlog.RunLog(run_dir_for(opts.out), "scan", live=False).start()
    previous = runlog.current()
    runlog.set_current(log)
    try:
        remove_images(DockerOps(runlog.LoggingRunner(runner, log)), names)
    finally:
        runlog.set_current(previous)
        if log is not None:
            log.close()


@dataclass
class StageImages:
    """The dynamic stage's images: tagged for the hunt after the build, then kept (a scan with
    `--hunt`) or removed when the stage ends."""

    ops: DockerOps
    compose: Compose
    keep: list[str] | None = None  # `scan --hunt`: the names to leave for its `finally`
    run_id: str = field(default_factory=lambda: uuid.uuid4().hex[:10])
    tags: dict[str, str] = field(default_factory=dict)  # service -> assay-target tag
    project: str = ""

    def __post_init__(self) -> None:
        self.project = f"assay-{self.run_id}"

    def names(self) -> list[str]:
        both = [target_tag(self.run_id, n) for n in self.compose.built()]
        return both + list(project_names(self.compose, self.project).values())

    def tag_built(self) -> None:
        """Right after `compose build`: one more tag per image Compose built. A failed tag leaves
        that service out, and the hunt then builds as today."""
        for name, built in project_names(self.compose, self.project).items():
            tag = target_tag(self.run_id, name)
            if self.ops.tag(built, tag).rc == 0:
                self.tags[name] = tag

    def finish(self) -> None:
        names = self.names()
        if self.keep is not None and self.tags:
            self.keep.extend(names)
        else:
            remove_images(self.ops, names)
