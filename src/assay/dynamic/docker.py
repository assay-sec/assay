"""Every Docker call of the dynamic stage, through the host `docker` CLI. Tests replace this class;
the opt-in tests run it for real."""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import tempfile
import uuid
from pathlib import Path

from assay.runner import Outcome, Runner

# pinned by digest (criterion 40 pulls them before the internal network exists)
ZAP_IMAGE = (
    "ghcr.io/zaproxy/zaproxy"
    "@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af"
)
NUCLEI_IMAGE = (
    "projectdiscovery/nuclei"
    "@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb"
)
# the attack box's base image: the sqlmap container runs from the same digest (sqlmap-dast)
SQLMAP_IMAGE = (
    "python:3.12-slim-bookworm"
    "@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df"
)
CURL_IMAGE = (
    "curlimages/curl@sha256:3fb7e13e5d179a845c97d78204f3f1064d1907037f26a3ebf91710571151fd93"
)

PULL_TIMEOUT_S = 1800.0
SCAN_TIMEOUT_S = 3600.0


class DockerOps:
    def __init__(self, runner: Runner) -> None:
        self.run = runner

    def _docker(self, *args: str, timeout: float = 300.0) -> Outcome:
        return self.run(["docker", *args], timeout=timeout)

    def daemon_ok(self) -> bool:
        out = self._docker("info", "--format", "{{.ServerVersion}}", timeout=30)
        return out.rc == 0 and bool(out.stdout.strip())

    def image_exists(self, image: str) -> bool:
        """True when the local daemon already has the image (a local-only tag like `app:local`)."""
        out = self._docker("image", "inspect", "--format", "{{.Id}}", image, timeout=60)
        return out.rc == 0

    def tag(self, source: str, target: str) -> Outcome:
        return self._docker("tag", source, target, timeout=60)

    def image_rm(self, image: str) -> Outcome:
        return self._docker("image", "rm", image, timeout=120)

    def inspect_images(self, refs: list[str], timeout: float = 10.0) -> dict[str, dict] | None:
        """One `docker image inspect` for every ref: `{ref: {id, tags, digests, labels}}` for the
        ones the local daemon has (no pull, no container). None when the daemon cannot be asked
        (no docker, not running, timed out)."""
        fmt = (
            '{"id":{{json .Id}},"tags":{{json .RepoTags}},"digests":{{json .RepoDigests}},'
            '"labels":{{json .Config.Labels}}}'
        )
        out = self._docker("image", "inspect", "--format", fmt, *refs, timeout=timeout)
        found: list[dict] = []
        for line in out.stdout.splitlines():
            with contextlib.suppress(ValueError):
                found.append(json.loads(line))
        if not found and (out.missing or out.timed_out or "No such image" not in out.stderr):
            return None
        return {ref: info for ref in refs if (info := _match_image(ref, found)) is not None}

    def pull(self, image: str) -> Outcome:
        return self._docker("pull", "--quiet", image, timeout=PULL_TIMEOUT_S)

    def build(
        self,
        tag: str,
        dockerfile: Path,
        context: Path,
        build_args: dict[str, str] | None = None,
    ) -> Outcome:
        args: list[str] = []
        for key, value in (build_args or {}).items():
            args += ["--build-arg", f"{key}={value}"]
        return self._docker(
            "build", "-f", str(dockerfile), "-t", tag, *args, str(context), timeout=3600
        )

    def compose(
        self, project: str, file: Path, project_dir: Path, *args: str, timeout: float = 600.0
    ) -> Outcome:
        return self._docker(
            "compose",
            "-p",
            project,
            "-f",
            str(file),
            "--project-directory",
            str(project_dir),
            *args,
            timeout=timeout,
        )

    def network_create(self, name: str) -> Outcome:
        return self._docker("network", "create", "--internal", name)

    def network_rm(self, name: str) -> Outcome:
        return self._docker("network", "rm", name)

    def network_internal(self, name: str) -> bool:
        out = self._docker("network", "inspect", "--format", "{{.Internal}}", name)
        return out.rc == 0 and out.stdout.strip() == "true"

    def container_networks(self, name: str) -> list[str] | None:
        """The names of the networks a container is attached to, or None when unreadable."""
        out = self._docker(
            "inspect", "--format", "{{json .NetworkSettings.Networks}}", name, timeout=60
        )
        try:
            nets = json.loads(out.stdout) if out.rc == 0 else None
        except ValueError:
            return None
        return sorted(nets) if isinstance(nets, dict) else None

    def volume_create(self, name: str) -> Outcome:
        return self._docker("volume", "create", name)

    def volume_rm(self, name: str) -> Outcome:
        return self._docker("volume", "rm", "-f", name)

    def container_logs(self, name: str) -> Outcome:
        """`docker logs`: what a container printed (the canary receiver's hit log, AD-335)."""
        return self._docker("logs", name, timeout=60)

    def network_containers(self, name: str) -> Outcome:
        """`docker network inspect`: the network's containers as JSON, name and addresses (the
        source-address rule of the canary, AD-336)."""
        return self._docker("network", "inspect", "--format", "{{json .Containers}}", name)

    def network_services(self, name: str) -> Outcome:
        """`docker ps`: the id and the Compose service label of every container on the network
        (the target's services, AD-359). `--no-trunc` makes the id match `network inspect`."""
        return self._docker(
            "ps", "--no-trunc", "--filter", f"network={name}",
            "--format", '{{.ID}}\t{{.Label "com.docker.compose.service"}}',
        )  # fmt: skip

    def is_running(self, name: str) -> bool:
        out = self._docker("inspect", "--format", "{{.State.Running}}", name, timeout=60)
        return out.rc == 0 and out.stdout.strip() == "true"

    def container(self, *args: str, timeout: float = SCAN_TIMEOUT_S) -> Outcome:
        """`docker <args>`: run, create, start, cp, rm."""
        return self._docker(*args, timeout=timeout)


HEADER_DIR = "/tmp"  # noqa: S108 (inside the curl and Nuclei containers, not the host)
HEADER_FILE = "assay-header"
HEADER_PATH = f"{HEADER_DIR}/{HEADER_FILE}"


BODY_FILE = "assay-body"
BODY_PATH = f"{HEADER_DIR}/{BODY_FILE}"


def run_with_files(
    ops: DockerOps,
    create_args: list[str],
    files: dict[str, str],
    *,
    timeout: float = SCAN_TIMEOUT_S,
) -> Outcome:
    """Run a container whose command line reads secret-bearing files from `HEADER_DIR`.

    `files` maps a file name to its text: a session header, a login body. They hold the target's
    token or a test account's password, so they never go in a host argv (visible in `ps`): the
    container is created, the files are copied in with `docker cp` and the container is started
    attached. `create_args` is everything after `docker create`; the host files are in a private
    0700 directory outside the run directory and are deleted right after the copy. They are 0644
    because `docker cp` can keep the owner of the host (seen on Docker 28.3): without capabilities,
    even the root of the container cannot read a 0600 file of another user.
    """
    name = f"assay-hdr-{uuid.uuid4().hex[:12]}"
    tmp = Path(tempfile.mkdtemp(prefix="assay-hdr-"))
    try:
        paths = []
        for file_name, text in files.items():
            path = tmp / file_name
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
            with os.fdopen(fd, "w") as fh:
                os.fchmod(fd, 0o644)  # whatever the umask is
                fh.write(text)
            paths.append(path)
        created = ops.container("create", "--name", name, *create_args, timeout=120)
        if created.rc != 0:
            return created
        try:
            copied = ops.container("cp", f"{tmp}/.", f"{name}:{HEADER_DIR}", timeout=120)
            for path in paths:
                path.unlink(missing_ok=True)
            if copied.rc != 0:
                return copied
            return ops.container("start", "-a", name, timeout=timeout)
        finally:
            ops.container("rm", "-f", name, timeout=120)
    finally:
        with contextlib.suppress(OSError):
            shutil.rmtree(tmp)


def run_with_header(
    ops: DockerOps, create_args: list[str], header: str, *, timeout: float = SCAN_TIMEOUT_S
) -> Outcome:
    """`run_with_files` for one session header, read by the command from `HEADER_PATH`."""
    return run_with_files(ops, create_args, {HEADER_FILE: header + "\n"}, timeout=timeout)


def _match_image(ref: str, found: list[dict]) -> dict | None:
    """The inspected image for a pinned ref: by digest when the ref has one (the repository part
    can differ, `python` against `python:3.12-...`), else by tag."""
    if "@" in ref:
        digest = ref.split("@", 1)[1]
        return next((i for i in found if any(d.endswith(digest) for d in i["digests"] or [])), None)
    return next((i for i in found if ref in (i["tags"] or [])), None)
