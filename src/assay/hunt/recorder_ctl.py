"""The host side of the recording hop (AD-322): start the recorder container on the per-run
internal network, label the traffic of each replay run, read the exchanges back masked, remove it.
Docker goes through `DockerOps`, so the fake of the tests covers it."""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from assay.dynamic.docker import DockerOps
from assay.hunt import recorder
from assay.hunt.box_image import BOX_IMAGE
from assay.redact import Redactor
from assay.tools.base import failure_reason

BOX_LIMITS_REC = ("--memory", "256m", "--pids-limit", "256")
READY_SECONDS = 20


class RecorderError(Exception):
    """The recorder could not start: the hunt does not open (criterion 32)."""


def recordable(base_url: str) -> bool:
    """Only http targets are recorded in v1 (criterion 31)."""
    return urlsplit(base_url).scheme == "http"


def upstream_of(base_url: str) -> str:
    parts = urlsplit(base_url)
    return f"{parts.hostname}:{parts.port or 80}"


@dataclass
class Recorder:
    ops: DockerOps
    name: str
    network: str
    base_url: str
    redactor: Redactor

    @property
    def url(self) -> str:
        """`TARGET_URL` of the box and of every PoC run: the recorder host and port, and the
        path of `run.base_url` (criterion 27)."""
        path = urlsplit(self.base_url).path
        return f"http://{self.name}:{recorder.PORT}{path}"

    def start(self) -> None:
        source = Path(recorder.__file__).read_text(encoding="utf-8")
        out = self.ops.container(
            "run",
            "-d",
            "--name",
            self.name,
            "--network",
            self.network,
            "--user",
            "65534:65534",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--read-only",
            *BOX_LIMITS_REC,
            "-e",
            f"{recorder.UPSTREAM_ENV}={upstream_of(self.base_url)}",
            BOX_IMAGE,
            "python3",
            "-I",
            "-c",
            source,
            timeout=120,
        )
        if out.rc != 0:
            raise RecorderError("cannot start the recorder: " + failure_reason("docker", out))
        deadline = time.monotonic() + READY_SECONDS
        while True:
            logs = self.ops.container("logs", self.name, timeout=30)
            if recorder.READY_LINE in logs.stdout + logs.stderr:
                return
            if time.monotonic() >= deadline:
                raise RecorderError(f"cannot start the recorder: not ready after {READY_SECONDS}s")
            time.sleep(0.2)

    def mark(self, label: str) -> bool:
        """Label what the recorder sees from now on; False when it could not be done."""
        url = f"http://127.0.0.1:{recorder.ADMIN_PORT}/mark/{recorder.safe_label(label)}"
        out = self.ops.container(
            "exec",
            self.name,
            "python3",
            "-I",
            "-c",
            "import sys,urllib.request;urllib.request.urlopen(sys.argv[1],timeout=10)",
            url,
            timeout=60,
        )
        return out.rc == 0

    def collect(self) -> list[dict[str, object]]:
        """Every recorded exchange, in order, masked with the run `Redactor` (criterion 30)."""
        logs = self.ops.container("logs", self.name, timeout=120)
        items = recorder.parse_log(logs.stdout + "\n" + logs.stderr)
        return [self.redactor.walk(item) for item in items]

    def stop(self) -> None:
        self.ops.container("rm", "-f", "-v", self.name, timeout=120)
