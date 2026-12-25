"""The target's own lifecycle on the run's internal network: pull, start, readiness, logs, stop and
restart. The dynamic stage uses it for one pass; a hunt session keeps the target up and restarts
it. Everything goes through `DockerOps`."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from assay import runlog
from assay.config import RunRecipe
from assay.dynamic import docker as images
from assay.dynamic import images as built
from assay.dynamic.docker import DockerOps
from assay.dynamic.recipe import Compose
from assay.runner import Outcome
from assay.tools.base import failure_reason

if TYPE_CHECKING:
    from assay.dynamic.stage import Clock

READY_INTERVAL_S = 2.0
CONTENT_TYPES = {"json": "application/json", "form": "application/x-www-form-urlencoded"}


@dataclass(frozen=True)
class Reply:
    """One HTTP answer: the status (None when curl got none), header lines and body."""

    status: int | None
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: str = ""


def parse_reply(stdout: str) -> Reply:
    """Output of `curl -i -w "\\n%{http_code}"`: header block, blank line, body, status code."""
    text, _, code = stdout.rpartition("\n")
    status = int(code) if code.strip().isdigit() and int(code) > 0 else None
    text = text.replace("\r\n", "\n")
    while text.startswith("HTTP/"):
        head, sep, rest = text.partition("\n\n")
        lines = head.splitlines()
        parts = lines[0].split()
        if parts[1:2] and parts[1].startswith("1") and rest.startswith("HTTP/"):
            text = rest  # an interim (1xx) answer: the real one follows
            continue
        headers = []
        for line in lines[1:]:
            name, colon, value = line.partition(":")
            if colon:
                headers.append((name.strip(), value.strip()))
        return Reply(status, headers, rest if sep else "")
    return Reply(status, [], text)


UP_TIMEOUT_S = 900


@dataclass
class TargetStack:
    ops: DockerOps
    compose: Compose
    recipe: RunRecipe
    project: str
    network: str
    compose_file: Path
    clock: Clock
    notes: list[str] = field(default_factory=list)
    local_images: dict[str, str] = field(default_factory=dict)
    # the dynamic stage's images (service -> `assay-target` tag) and the digest of the `build:`
    # sections they came from: set by `scan --hunt` only (AD-415)
    reuse_images: dict[str, str] = field(default_factory=dict)
    reuse_digest: str | None = None
    ledger: list[str] = field(default_factory=list)  # a line the hunt's ledger carries

    @property
    def service_images(self) -> dict[str, str]:
        return self.compose.images()

    def pull(self) -> str | None:
        """Pull or build every image the target needs (needs the internet: call it before the
        internal network exists). Returns why it failed, or None."""
        ours = self.compose.built_tags(self.project)
        for name, image in self.service_images.items():
            if name in ours:
                continue
            if self.ops.image_exists(image):
                self.local_images[name] = image
                self.notes.append(f"using local image {image}")
                continue
            out = self.ops.pull(image)
            if out.rc != 0:
                return f"cannot pull {image} (service {name}): " + failure_reason("docker", out)
        if self.compose.built() and not self._reuse_built():
            out = self.ops.compose(
                self.project,
                self.compose_file,
                self.compose.project_dir,
                "build",
                timeout=3600,
            )
            if out.rc != 0:
                return "cannot build the target images: " + failure_reason("docker", out)
        return None

    def _reuse_built(self) -> bool:
        """True when every built service starts from the image the dynamic stage built: retagged
        to the name Compose expects, so `compose build` is skipped. Any doubt builds all."""
        if not self.reuse_images:
            return False
        why = self._not_reusable()
        if why is None:
            names = built.project_names(self.compose, self.project)
            for service, tag in self.reuse_images.items():
                if self.ops.tag(tag, names[service]).rc != 0:
                    why = "docker tag failed"
                    break
        if why is not None:
            self.ledger.append(built.NOT_REUSABLE.format(why=why))
            runlog.emit("docker", self.ledger[-1], level="warn")
            return False
        self.notes.append(built.REUSE_NOTE)
        runlog.emit("docker", built.REUSE_NOTE)
        return True

    def _not_reusable(self) -> str | None:
        own = self.compose.built()
        if self.reuse_digest != built.build_digest(self.compose):
            return "build sections differ"
        if set(own) != set(self.reuse_images) or not all(
            self.ops.image_exists(self.reuse_images[n]) for n in own
        ):
            return "tag missing"
        return None

    def up(self) -> Outcome:
        return self.ops.compose(
            self.project,
            self.compose_file,
            self.compose.project_dir,
            "up",
            "-d",
            "--pull",
            "never",
            "--no-build",
            timeout=UP_TIMEOUT_S,
        )

    def wait_ready(self) -> bool:
        url = self.recipe.base_url + self.recipe.ready.path
        deadline = self.clock.now() + self.recipe.ready.timeout_s
        while True:
            out = self.ops.container(
                "run",
                "--rm",
                "--network",
                self.network,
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
            if out.stdout.strip() == str(self.recipe.ready.status):
                return True
            if self.clock.now() >= deadline:
                return False
            self.clock.sleep(READY_INTERVAL_S)

    def service_log(self, name: str) -> str:
        out = self.ops.compose(
            self.project,
            self.compose_file,
            self.compose.project_dir,
            "logs",
            "--no-color",
            "--timestamps",
            name,
            timeout=120,
        )
        return out.stdout + out.stderr

    def logs(self) -> dict[str, str]:
        return {name: self.service_log(name) for name in self.compose.services}

    def request(self, header: str | None = None, path: str = "/") -> tuple[int | None, str]:
        """One GET to `base_url + path` from inside the network (the pinned curl image), without
        following redirects: (status, body). The status is None when curl got no answer."""
        probe = ["-w", "\n%{http_code}", "--max-time", "10", self.recipe.base_url + path]
        if header is None:
            argv = ["run", "--rm", "--network", self.network, images.CURL_IMAGE, "-s", *probe]
            out = self.ops.container(*argv, timeout=60)
        else:
            # the header carries the token: curl reads it from a file (`-H @file`), never argv
            # root: `docker cp` keeps the host owner and mode 0600, which the image's own
            # non-root user could not read
            argv = ["--network", self.network, "--user", "root", images.CURL_IMAGE, "-s"]
            argv += ["-H", f"@{images.HEADER_PATH}", *probe]
            out = images.run_with_header(self.ops, argv, header, timeout=60)
        body, _, code = out.stdout.rpartition("\n")
        status = int(code) if code.strip().isdigit() and int(code) > 0 else None
        return status, body

    def post(self, path: str, form: str, body: str) -> Reply:
        """POST `body` (`form` is `json` or `form`) to `base_url + path` from inside the network,
        without following redirects. The body holds a test account's password: it is copied into
        the curl container as a file and sent with `--data @file`, never in a host argv."""
        argv = ["--network", self.network, "--user", "root", images.CURL_IMAGE, "-s", "-i"]
        argv += ["-H", f"Content-Type: {CONTENT_TYPES[form]}", "--data", f"@{images.BODY_PATH}"]
        argv += ["-w", "\n%{http_code}", "--max-time", "10", self.recipe.base_url + path]
        out = images.run_with_files(self.ops, argv, {images.BODY_FILE: body}, timeout=60)
        return parse_reply(out.stdout)

    def down(self) -> None:
        self.ops.compose(
            self.project,
            self.compose_file,
            self.compose.project_dir,
            "down",
            "-v",
            "--remove-orphans",
            "--timeout",
            "10",
            timeout=300,
        )

    def stop(self) -> None:
        """Stop the target's containers, keeping them and the network (a PoC replay with the
        target stopped)."""
        self.ops.compose(
            self.project,
            self.compose_file,
            self.compose.project_dir,
            "stop",
            "--timeout",
            "10",
            timeout=300,
        )

    def restart(self) -> str:
        """Recreate the target's containers and volumes: `ready`, `not_ready`, or the reason the
        start failed."""
        self.down()
        up = self.up()
        if up.rc != 0:
            return "target failed to start: " + failure_reason("docker", up)
        return "ready" if self.wait_ready() else "not_ready"
