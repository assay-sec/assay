"""One locked-down container that reads its program and inputs from a read-only volume
(AD-195): `docker cp` cannot write into a `--read-only` container, so the files go into a named
volume through a created, never started loader container, and the real container mounts the
volume `:ro` at `/opt`. Used by hidden-parameter discovery and the dalfox check (param-xss).
The loader, the container and the volume are always removed (an exception included)."""

from __future__ import annotations

import contextlib
import os
import shutil
import tempfile
from collections.abc import Sequence
from pathlib import Path

from assay.dynamic import docker as images
from assay.dynamic.docker import DockerOps
from assay.runner import Outcome
from assay.tools.base import failure_reason

MOUNT = "/opt"
TMPFS = "/tmp"  # noqa: S108 (inside the container)


def lockdown(pids: int, memory: str) -> tuple[str, ...]:
    return (
        "--user", "65534:65534", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--pids-limit", str(pids), "--memory", memory, "--cpus", "1", "--read-only",
        "--tmpfs", f"{TMPFS}:rw,mode=1777,size=256m",
    )  # fmt: skip


def run_in_volume(
    ops: DockerOps,
    name: str,
    network: str,
    *,
    files: dict[str, str],
    copies: Sequence[Path] = (),
    command: Sequence[str],
    limits: Sequence[str],
    timeout: float,
    env: Sequence[str] = (),
) -> tuple[Outcome | None, str]:
    """(the outcome of `docker start -a`, "") or (None, why it could not start). `files` are
    texts written 0644 into a private 0700 directory that is removed right after the copy (they
    may hold a session header); `copies` are host paths copied under the mount."""
    loader = f"{name}-load"
    tmp: Path | None = None
    try:
        made = ops.volume_create(name)
        if made.rc != 0:
            return None, "cannot create the volume: " + failure_reason("docker", made)
        loaded = ops.container(
            "create", "--name", loader, "-v", f"{name}:{MOUNT}", images.SQLMAP_IMAGE, "true",
            timeout=120,
        )  # fmt: skip
        if loaded.rc != 0:
            return None, "cannot create the container: " + failure_reason("docker", loaded)
        for src in copies:
            put = ops.container("cp", str(src), f"{loader}:{MOUNT}/", timeout=300)
            if put.rc != 0:
                return None, "cannot copy a file in: " + failure_reason("docker", put)
        if files:
            tmp = Path(tempfile.mkdtemp(prefix="assay-vol-"))
            os.chmod(tmp, 0o700)
            for file_name, text in files.items():
                fd = os.open(tmp / file_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
                with os.fdopen(fd, "w") as fh:
                    os.fchmod(fd, 0o644)  # whatever the umask is
                    fh.write(text)
            put = ops.container("cp", f"{tmp}/.", f"{loader}:{MOUNT}", timeout=120)
            shutil.rmtree(tmp, ignore_errors=True)
            tmp = None
            if put.rc != 0:
                return None, "cannot copy the inputs in: " + failure_reason("docker", put)
        ops.container("rm", "-f", loader, timeout=120)
        env_args = [a for e in ("HOME=/tmp", "PYTHONDONTWRITEBYTECODE=1", *env) for a in ("-e", e)]
        created = ops.container(
            "create", "--name", name, "--network", network, *limits, "-v", f"{name}:{MOUNT}:ro",
            *env_args, images.SQLMAP_IMAGE, *command, timeout=120,
        )  # fmt: skip
        if created.rc != 0:
            return None, "cannot create the container: " + failure_reason("docker", created)
        return ops.container("start", "-a", name, timeout=timeout), ""
    finally:
        if tmp is not None:
            with contextlib.suppress(OSError):
                shutil.rmtree(tmp)
        ops.container("rm", "-f", name, timeout=120)
        ops.container("rm", "-f", loader, timeout=120)
        ops.volume_rm(name)
