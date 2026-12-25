"""The hunt session: the target and the attack box on the run's internal network, from the start of
a hunt to its end (door 1, criteria 1, 4, 6, 8, 10, 12). The target's lifecycle is the gate's own
`TargetStack`; the box is a hardened container started from `docker/attack-box/Dockerfile`.

The repository and the run directory reach the box through named volumes filled with `docker cp`
and mounted read-only: the Docker daemon may sit in a VM that cannot see host paths."""

from __future__ import annotations

import contextlib
import sys
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from assay import runlog
from assay.config import RunRecipe
from assay.dynamic import docker as images
from assay.dynamic import login as login_mod
from assay.dynamic.canary_stage import HuntCanary
from assay.dynamic.docker import DockerOps
from assay.dynamic.images import project_names, remove_images
from assay.dynamic.recipe import Compose, isolated
from assay.dynamic.stage import Clock
from assay.dynamic.target import TargetStack
from assay.hunt import auth as auth_mod
from assay.hunt import deny_proxy, egress_check, recorder_ctl, repo_copy
from assay.hunt.box_image import (
    BOX_DOCKERFILE_REL,
    BOX_IMAGE,
    BOX_TOOLS_FILE,
    SOURCE_ROOT,
    box_image,
    parse_box_tools,
)
from assay.hunt.candidate import TIMEOUT_CODES
from assay.hunt.recorder_ctl import Recorder, RecorderError
from assay.redact import Redactor
from assay.runner import Outcome
from assay.scope import Scope
from assay.tools import canary as cy
from assay.tools.base import failure_reason

BOX_CONTEXT = SOURCE_ROOT  # the docker build context of the box is the repository root
BOX_DOCKERFILE = BOX_CONTEXT / BOX_DOCKERFILE_REL
BOX_LIMITS = ("--cpus", "2", "--memory", "2g", "--memory-swap", "2g", "--pids-limit", "512")
EXEC_GRACE_S = 30.0
REPO_TAR = "/tmp/repo.tar"  # noqa: S108  inside the helper container; where the copy lands in the helper before it unpacks it


def _note(line: str) -> None:
    """One setup line in the hunter log (no-op when no run is being logged)."""
    runlog.emit("hunter", line, kind="note")


class SessionError(Exception):
    """The session could not open; the message is the ledger reason."""


def _wordlists_mount() -> Path | None:
    """AD-097: the host directory mounted read-only at /usr/share/wordlists, from the global
    config or `~/.assay/wordlists/` only; never from a scanned repository."""
    from assay.wordlists import mount_dir

    return mount_dir()


@dataclass
class HuntSession:
    ops: DockerOps
    compose: Compose
    recipe: RunRecipe
    repo: Path
    run_dir: Path
    workdir: Path
    clock: Clock = field(default_factory=Clock)
    run_id: str = field(default_factory=lambda: uuid.uuid4().hex[:10])
    stack: TargetStack | None = None
    opened: bool = False
    auth: login_mod.AuthSpec | None = None  # `run.auth`: log in before the box starts
    redactor: Redactor | None = None  # every session value is registered here before use
    login_fn: Callable[..., login_mod.LoginOutcome] = login_mod.log_in
    auth_env: dict[str, str] = field(default_factory=dict)  # what the box gets (hunt/auth.py)
    identities: list[str] = field(default_factory=list)  # who logged in (for the brief)
    wordlists: Path | None = field(default_factory=_wordlists_mount)
    canary: HuntCanary | None = None  # oob-canary S3: the receiver, when `run.canary.hunt`
    canary_notes: list[str] = field(default_factory=list)  # why it is off, what it saw (AD-340)
    box_notes: list[str] = field(default_factory=list)  # image state worth a ledger line (AD-410)
    box_tools: dict | None = None  # the baked manifest; {} unreadable; None not read (AD-412)
    reuse_images: dict[str, str] = field(default_factory=dict)  # scan --hunt only
    reuse_digest: str | None = None
    scope: Scope | None = None  # the scan's scope: what the repo copy leaves out (AD-417)

    def __post_init__(self) -> None:
        self.project = f"assay-{self.run_id}"
        self.network = f"assay-{self.run_id}-net"
        self.box = f"assay-{self.run_id}-box"
        self.repo_volume = f"assay-{self.run_id}-repo"
        self.run_volume = f"assay-{self.run_id}-run"
        self.helper = f"assay-{self.run_id}-copy"
        self._made_network = False
        self._made_volumes = False
        self.recorder: Recorder | None = None  # AD-322: set for an http target
        self._canary_image = False  # the receiver's image is local (pulled before the network)
        self.egress: dict[str, object] | None = None  # the self-test result (hunt/egress.json)
        self.deny: deny_proxy.DenyProxy | None = None  # AD-379: counts refused attempts
        self._deny_up = False

    # -- opening ---------------------------------------------------------------------------

    def open(self) -> None:
        """Raises `SessionError` with the ledger reason; the caller always calls `close()`."""
        compose_file = self.workdir / "compose.assay.yaml"
        self.workdir.mkdir(parents=True, exist_ok=True)
        compose_file.write_text(
            yaml.safe_dump(isolated(self.compose, self.network, self.project), sort_keys=False)
        )
        self.stack = TargetStack(
            self.ops,
            self.compose,
            self.recipe,
            self.project,
            self.network,
            compose_file,
            self.clock,
            reuse_images=self.reuse_images,
            reuse_digest=self.reuse_digest,
        )
        # 1. everything that needs the internet, before the internal network exists
        _note("preparing the attack box image and the target images")
        why = self._ensure_box_image()
        if why is None:
            why = self.stack.pull()
            self.box_notes.extend(self.stack.ledger)
        if why is None and self.ops.pull(images.CURL_IMAGE).rc != 0:
            why = f"cannot pull {images.CURL_IMAGE} (readiness probe)"
        if why is not None:
            raise SessionError(why)
        self._prepare_canary()
        # 2. the internal network, the target on it alone, and the readiness gate
        created = self.ops.network_create(self.network)
        if created.rc != 0:
            raise SessionError(
                "cannot create the internal network: " + failure_reason("docker", created)
            )
        self._made_network = True
        _note("starting the target")
        up = self.stack.up()
        if up.rc != 0:
            raise SessionError("target failed to start: " + failure_reason("docker", up))
        if not self.stack.wait_ready():
            raise SessionError("target not ready")
        _note("target ready")
        self._start_canary()
        # 3. the sessions (criteria 21, 27): before the box exists and before any model call
        _note("logging in to the target" if self.auth else "login: none configured")
        why = self._log_in()
        if why is not None:
            raise SessionError(why)
        # 3b. the recording hop (AD-322): http targets only; https runs say `not_recorded`
        if recorder_ctl.recordable(self.recipe.base_url):
            _note("starting the recorder")
            self.recorder = Recorder(
                self.ops,
                f"assay-{self.run_id}-rec",
                self.network,
                self.recipe.base_url,
                self.redactor or Redactor(),
            )
            try:
                self.recorder.start()
            except RecorderError as exc:
                raise SessionError(str(exc)) from exc
        # 3c. the deny-only proxy the box's proxy variables point at (AD-379); never fatal
        _note("starting the deny proxy")
        self.deny = deny_proxy.DenyProxy(
            self.ops, f"assay-{self.run_id}-deny", self.network, BOX_IMAGE
        )
        self._deny_up = self.deny.start()
        # 4. the attack box on the same network
        self._start_box()
        _note("attack box ready")
        self._egress_self_test()
        self._read_box_tools()
        self.opened = True

    @property
    def canary_on(self) -> bool:
        """The receiver is up: the box and the PoC runs get `CANARY_URL` (criteria 28, 29)."""
        return self.canary is not None

    def _canary_off(self, why: str) -> None:
        """Criterion 30: the session carries on with the receiver off and says why."""
        self.canary = None
        self.canary_notes.append(f"canary: unavailable: {why}")

    def _prepare_canary(self) -> None:
        """`run.canary.hunt` only: the receiver's image is local before the internal network
        exists, and the recipe does not use the receiver's name."""
        if not self.recipe.canary.hunt:
            return
        clash = cy.reserved_name(self.compose.services)
        if clash is not None:
            self._canary_off(f"recipe uses the reserved name {cy.ALIAS} ({clash})")
        elif self.ops.pull(images.SQLMAP_IMAGE).rc != 0:
            self._canary_off(f"cannot pull {images.SQLMAP_IMAGE}")
        else:
            self._canary_image = True

    def _start_canary(self) -> None:
        """Criterion 28: the receiver on the session's network, proven by the self-test. Any
        failure leaves `canary` None (criterion 30)."""
        if not self._canary_image:
            return
        canary = HuntCanary(
            self.ops,
            self.network,
            f"assay-{self.run_id}-canary",
            list(self.compose.services),
            float(self.recipe.canary.wait_seconds),
            self.clock,  # type: ignore[arg-type]
        )
        why = canary.start()
        if why is not None:
            self._canary_off(why)
            return
        self.canary = canary

    def canary_oracle(self, token: str, max_wait: float | None = None) -> str:
        """`hit`, `no_hit` or `unavailable` for one replay run's token (criterion 31); the wait
        stays inside `max_wait` seconds, what is left of `max_minutes`."""
        if self.canary is None:
            return cy.OOB_UNAVAILABLE
        return self.canary.oracle(token, max_wait)

    def canary_stopped_hit(self, token: str) -> str | None:
        """Criterion 33: the note for a hit with the token of a run made while the target was
        stopped (it says who sent it), else None. It is ignored and noted."""
        note = None if self.canary is None else self.canary.stopped_hit(token)
        if note is not None and note not in self.canary_notes:
            self.canary_notes.append(note)
        return note

    @property
    def target_url(self) -> str:
        """`TARGET_URL` of the box and the PoC runs: the recorder when there is one."""
        return self.recorder.url if self.recorder is not None else self.recipe.base_url

    def collect_recording(self) -> list[dict[str, object]] | None:
        """Every exchange the recorder saw, or None when the run is not recorded."""
        if self.recorder is None or not self.opened:
            return None
        return self.recorder.collect()

    def _log_in(self) -> str | None:
        """Log in with the dynamic stage's `log_in`; the variables replace `auth_env`. The reason
        (`login failed: ...`) when it fails."""
        if self.auth is None or self.stack is None:
            return None
        redactor = self.redactor or Redactor()
        outcome = self.login_fn(self.stack, self.auth, redactor)
        if not outcome.ok:
            return f"login failed: {outcome.failure}"
        env = auth_mod.auth_env(self.auth, outcome)
        redactor.add(*auth_mod.secret_values(self.auth, outcome))  # before anything is written
        why = auth_mod.check(env)
        if why is not None:
            return f"login failed: {why}"
        self.auth_env = env
        self.identities = list(outcome.sessions)
        return None

    def _push_auth(self) -> str | None:
        """Copy the variables into the long-lived box (see `hunt/auth.py`); a reason on failure."""
        if not self.auth_env:
            return None
        with auth_mod.private_file(
            auth_mod.BOX_ENV_FILE, auth_mod.box_env_text(self.auth_env), mode=0o644
        ) as path:
            copied = self.ops.container(
                "cp", f"{path.parent}/.", f"{self.box}:{auth_mod.BOX_ENV_DIR}", timeout=120
            )
        if copied.rc != 0:
            return "cannot copy the sessions into the box: " + failure_reason("docker", copied)
        return None

    def _ensure_box_image(self) -> str | None:
        present = self.ops.container("image", "inspect", BOX_IMAGE, timeout=60).rc == 0
        if not present and not BOX_DOCKERFILE.is_file():
            return (
                f"attack box image {BOX_IMAGE} is missing; build it with "
                f"docker build -f {BOX_DOCKERFILE_REL} -t {BOX_IMAGE} ."
            )
        try:
            made = box_image(
                self.ops,
                BOX_CONTEXT,
                present=present,
                say=lambda line: print(line, file=sys.stderr),
            )
        except OSError as exc:
            return f"cannot build the attack box image: {exc}"
        if made.state == "failed" and made.outcome is not None:
            return "cannot build the attack box image: " + failure_reason("docker", made.outcome)
        if made.state == "stale_used" and made.outcome is not None:
            lines = (made.outcome.stderr or made.outcome.stdout or "build failed").splitlines()
            why = (lines[-1].strip() if lines else "build failed")[:200]
            self.box_notes.append(f"stale attack box used: rebuild failed: {why}")
        elif made.state == "unknown":
            self.box_notes.append("attack box recipe unknown: image used as is")
        elif made.state == "uninspected":
            self.box_notes.append(f"attack box not inspected: {made.reason}; image used as is")
        return None

    def _read_box_tools(self) -> None:
        """AD-412: the tool list baked at build, read once from the box; never model text."""
        out = self.ops.container("exec", self.box, "cat", BOX_TOOLS_FILE, timeout=30)
        self.box_tools = parse_box_tools(out.stdout) if out.rc == 0 else {}

    def _start_box(self) -> None:
        for volume in (self.repo_volume, self.run_volume):
            self._must(self.ops.volume_create(volume), "cannot create a volume")
        self._made_volumes = True
        # one root helper fills both volumes and makes them world-readable; the box (uid 1000)
        # then mounts them read-only
        self._must(
            self.ops.container(
                "create",
                "--name",
                self.helper,
                "--user",
                "root",
                "--entrypoint",
                "sh",
                "-v",
                f"{self.repo_volume}:/repo",
                "-v",
                f"{self.run_volume}:/run",
                BOX_IMAGE,
                "-c",
                f"tar -xf {REPO_TAR} -C /repo && rm -f {REPO_TAR} && chmod -R a+rX /repo /run",
                timeout=120,
            ),
            "cannot create the copy container",
        )
        self._copy_repo()
        self._must(
            self.ops.container("cp", f"{self.run_dir}/.", f"{self.helper}:/run", timeout=600),
            "cannot copy the run directory into the box",
        )
        self._must(self.ops.container("start", "-a", self.helper, timeout=300), "cannot chmod")
        self.ops.container("rm", "-f", self.helper, timeout=60)
        self._run_box()

    def _copy_repo(self) -> None:
        """AD-417: the repository minus what the scan's scope left out, as one tar."""
        tar = self.workdir / "repo.tar"
        try:
            stats = repo_copy.build_tar(self.repo, self.scope or repo_copy.scope_of(None), tar)
            _note(repo_copy.describe(stats))
            self._must(
                self.ops.container("cp", str(tar), f"{self.helper}:{REPO_TAR}", timeout=1800),
                "cannot copy the repository into the box",
            )
        except OSError as exc:
            raise SessionError(f"cannot copy the repository into the box: {exc}") from exc
        finally:
            tar.unlink(missing_ok=True)

    def _run_box(self) -> None:
        """Start the attack box from the volumes already filled, then push the sessions in."""
        self._must(
            self.ops.container(
                "run",
                "-d",
                "--name",
                self.box,
                "--network",
                self.network,
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                *BOX_LIMITS,
                "-e",
                f"TARGET_URL={self.target_url}",
                *self._proxy_env(),
                *(("-e", f"CANARY_URL={self.canary.url}") if self.canary is not None else ()),
                "-v",
                f"{self.repo_volume}:/repo:ro",
                "-v",
                f"{self.run_volume}:/run:ro",
                *self._wordlist_mount(),
                BOX_IMAGE,
                timeout=120,
            ),
            "cannot start the attack box",
        )
        why = self._push_auth()
        if why is not None:
            raise SessionError(why)

    def _proxy_env(self) -> tuple[str, ...]:
        """Criterion 27: the box (not the replay boxes) sends proxy-aware traffic to the deny
        proxy, except what it must reach: the recorder, the target's services, the canary."""
        if not self._deny_up:
            return ()
        names = [
            *([self.recorder.name] if self.recorder is not None else []),
            urlsplit(self.recipe.base_url).hostname or "",
            *self.compose.services,
            *deny_proxy.LOCAL_NAMES,
        ]
        env = deny_proxy.proxy_env(list(dict.fromkeys(n for n in names if n)))
        return tuple(x for k, v in env.items() for x in ("-e", f"{k}={v}"))

    def collect_egress_attempts(self) -> None:
        """Criterion 29: read the deny proxy's log before it is removed."""
        if self.egress is None or self.deny is None or not self._deny_up:
            return
        count, hosts = self.deny.read()
        self.egress["attempts_blocked"] = count
        self.egress["hosts"] = hosts

    def _egress_self_test(self) -> None:
        """AD-378, criteria 15-25: prove the box cannot reach outside before any model call.
        Any failure raises, and no way around it exists."""
        host, port = egress_check.control_target(self.target_url)
        internal = self.ops.network_internal(self.network)
        networks = self.ops.container_networks(self.box) if internal else None
        out: Outcome | None = None
        if internal and networks == [self.network]:
            out = self.ops.container(
                "exec",
                self.box,
                "timeout",
                "-k",
                "2",
                str(egress_check.TOTAL_TIMEOUT_S),
                "python3",
                "-c",
                egress_check.PROBE_SCRIPT,
                host,
                str(port),
                timeout=egress_check.TOTAL_TIMEOUT_S + 10.0,
            )
        result = egress_check.verdict(
            internal,
            networks,
            self.network,
            out.rc if out is not None else None,
            out.stdout if out is not None else "",
            out.timed_out if out is not None else False,
        )
        self.egress = {
            "self_test": "passed" if result.passed else "failed",
            "probes": len(result.probes),
            "blocked": result.blocked,
            "attempts_blocked": None,
            "results": result.probes,
            **({"reason": result.message} if not result.passed else {}),
        }
        if not result.passed:
            raise SessionError(result.message)

    def _wordlist_mount(self) -> tuple[str, ...]:
        if self.wordlists is None:
            return ()
        return ("-v", f"{self.wordlists}:/usr/share/wordlists:ro")

    @staticmethod
    def _must(out: Outcome, what: str) -> None:
        if out.rc != 0:
            raise SessionError(f"{what}: " + failure_reason("docker", out))

    # -- the tools' backing ----------------------------------------------------------------

    def box_exec(self, command: str, timeout_s: int) -> tuple[int, str, str]:
        if self.auth_env:
            command = auth_mod.source_prefix() + command
        out = self.ops.container(
            "exec",
            "-w",
            "/work",
            self.box,
            "timeout",
            "-k",
            "5",
            str(timeout_s),
            "sh",
            "-c",
            command,
            timeout=timeout_s + EXEC_GRACE_S,
        )
        return out.rc, out.stdout, out.stderr

    def restart(self) -> str:
        """`ready` or `not_ready` (with the reason after a colon when the start itself failed).
        With `run.auth` the sessions are renewed against the recreated target (criteria 24, 26);
        a failed login is `not_ready: login failed: ...`."""
        if self.stack is None:
            return "not_ready"
        result = self.stack.restart()
        if result != "ready":
            return result if result == "not_ready" else f"not_ready: {result}"
        why = self._log_in()
        if why is None and self.opened:
            why = self._push_auth()
        return "ready" if why is None else f"not_ready: {why}"

    def reset_box(self) -> None:
        """hunt-tasks criterion 11: remove the box and start it again from the same image,
        volumes and network, then run the egress self-test again. Raises `SessionError`."""
        self.ops.container("rm", "-f", self.box, timeout=120)
        self._run_box()
        self._egress_self_test()

    def mark(self, label: str) -> bool:
        """Label what the recorder sees from now on; False when nothing is recorded."""
        return self.recorder is not None and self.recorder.mark(label)

    def stop_target(self) -> None:
        """Stop the target (containers kept): the first half of a PoC replay."""
        if self.stack is not None:
            self.stack.stop()

    def run_poc(
        self,
        script: str,
        timeout_s: int,
        name: str,
        nonce: str | None = None,
        token: str | None = None,
    ) -> tuple[int, str, bool]:
        """Door 3: the PoC `sh` script in a fresh attack box on the internal network, with
        TARGET_URL in its environment and no mounts. Returns exit code, output and whether it
        timed out. `nonce` becomes `ASSAY_NONCE` of this one run; with the receiver on, the box
        also gets `CANARY_URL` and `token` as `CANARY_TOKEN` (criterion 29). The box is removed
        afterwards even when the call is interrupted."""
        box = f"assay-{self.run_id}-poc-{name}"
        common = (
            "--name",
            box,
            "--network",
            self.network,
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            *BOX_LIMITS,
            "-e",
            f"TARGET_URL={self.target_url}",
            *(("-e", f"ASSAY_NONCE={nonce}") if nonce else ()),
            *(
                ("-e", f"CANARY_URL={self.canary.url}", "-e", f"CANARY_TOKEN={token}")
                if self.canary is not None and token
                else ()
            ),
        )
        command = (BOX_IMAGE, "timeout", "-k", "5", str(timeout_s), "sh", "-c", script)
        try:
            if not self.auth_env:
                out = self.ops.container(
                    "run", "--rm", *common, *command, timeout=timeout_s + EXEC_GRACE_S
                )
            else:
                # the sessions go in through a 0600 --env-file deleted right after `create`
                with auth_mod.private_file(
                    "auth.env", auth_mod.docker_env_text(self.auth_env)
                ) as env_file:
                    out = self.ops.container(
                        "create", *common, "--env-file", str(env_file), *command, timeout=120
                    )
                if out.rc == 0:
                    out = self.ops.container("start", "-a", box, timeout=timeout_s + EXEC_GRACE_S)
        finally:
            with contextlib.suppress(Exception):
                self.ops.container("rm", "-f", box, timeout=60)
        timed_out = out.timed_out or out.rc in TIMEOUT_CODES
        text = out.stdout + (("\n" if out.stdout and out.stderr else "") + out.stderr)
        return out.rc, text, timed_out

    def target_logs(self) -> dict[str, str]:
        return self.stack.logs() if self.stack is not None and self.opened else {}

    # -- closing ---------------------------------------------------------------------------

    def close(self) -> None:
        """Remove the box, the target's containers and volumes, the helper, the volumes and the
        network. Safe to call twice and after a partial open."""
        for name in (self.box, self.helper):
            with contextlib.suppress(Exception):
                self.ops.container("rm", "-f", name, timeout=120)
        if self.canary is not None:
            with contextlib.suppress(Exception):
                self.canary.remove()
        if self.deny is not None:
            with contextlib.suppress(Exception):
                self.deny.stop()
        if self.recorder is not None:
            with contextlib.suppress(Exception):
                self.recorder.stop()
        if self.stack is not None:
            with contextlib.suppress(Exception):
                self.stack.down()
            with contextlib.suppress(Exception):
                remove_images(self.ops, list(project_names(self.compose, self.project).values()))
        if self._made_volumes:
            for volume in (self.repo_volume, self.run_volume):
                with contextlib.suppress(Exception):
                    self.ops.volume_rm(volume)
            self._made_volumes = False
        if self._made_network:
            with contextlib.suppress(Exception):
                self.ops.network_rm(self.network)
            self._made_network = False
