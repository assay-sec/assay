"""The runtime box (AD-091): a disposable container in which Codex or Cursor writes text for a
task that gives the model no assay tools (today `--fix-guide`). Both runtimes keep built-in shell
and file tools that cannot be removed (AD-031), so they never run on the host: the box has no bind
mount and no HOME of the host, the runtime's login is copied in with `docker cp`, the masked brief
goes in as a file and the answer comes back as a file. Everything goes through `DockerOps`.

Flags checked without a model call against `codex exec --help` (codex-cli 0.163.0) and
`cursor-agent --help` (2026.07.09-a3815c0).

The box and its egress allow-list are the sandbox (AD-093): neither runtime's own sandbox can start
in the box (no namespaces), so inside the box Codex runs with the flag its help documents for
externally sandboxed environments and Cursor with `--sandbox disabled`; the flags exist only in
`runtime_script`, which only `RuntimeBox.run` calls, never on the host. The box joins one per-run
`--internal` network and nothing else; the only way out is a CONNECT proxy container
(`egress_proxy.py`) that allows an explicit per-runtime host list and answers 403 to the rest. A
runtime that ignores the proxy has no route at all (fail closed). Residual channel: the provider
itself (an allowed host), e.g. provider-side web search.

Pure parts (argv, login discovery, response parsing) are separate from the one class that talks to
Docker."""

from __future__ import annotations

import contextlib
import json
import os
import re
import shlex
import shutil
import stat
import tempfile
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from assay.dynamic.docker import DockerOps
from assay.hunt import egress_proxy
from assay.redact import Redactor

BOX_IMAGE = "assay-runtime-box:0.2.0"
BUILD_COMMAND = f"docker build -f docker/runtime-box/Dockerfile -t {BOX_IMAGE} docker/runtime-box"
HOME_DIR = "/home/box"
WORK_DIR = "/work"
IO_DIR = "/io"
BRIEF_FILE = f"{IO_DIR}/brief.txt"
SCHEMA_FILE = f"{IO_DIR}/schema.json"
KEY_FILE = f"{IO_DIR}/key"
OUT_FILE = f"{IO_DIR}/out.json"
MEMORY = "1g"
PIDS = "256"
LABEL = "assay.runtime-box"
CREATED_LABEL = "assay.created"
EXPIRES_LABEL = "assay.expires"
EXPIRES_FILE = "expires"
LEGACY_TTL_S = 24 * 3600  # objects with only `assay.created` (older releases) live this long
STAGE_PREFIX = "assay-rtbox-stage-"
PROXY_ALIAS = "egress-proxy"
PROXY_PORT = 3128
PROXY_URL = f"http://{PROXY_ALIAS}:{PROXY_PORT}"
REAP_GRACE_MINUTES = 5.0
# `codex exec --help`: "intended solely for running in environments that are externally
# sandboxed". Used only inside the box.
BYPASS_FLAG = "--dangerously-bypass-approvals-and-sandbox"
# Hosts each runtime may reach through the proxy (CONNECT, port 443). Codex: the ChatGPT backend
# (login mode), the API (key mode) and the OAuth host for token refresh, read from the 0.163.0
# binary. Cursor: the API hosts found in the 2026.07.09 bundle (unverified without a real run).
EGRESS_ALLOW: dict[str, tuple[str, ...]] = {
    "codex": ("api.openai.com", "chatgpt.com", "auth.openai.com"),
    "cursor": ("api2.cursor.sh", "api3.cursor.sh", "cursor.com"),
}

# The one answer shape (door 3): only required string fields (strict structured output).
RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "guides": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {"group_id": {"type": "string"}, "guide": {"type": "string"}},
                "required": ["group_id", "guide"],
                "additionalProperties": False,
            },
        }
    },
    "required": ["guides"],
    "additionalProperties": False,
}


@dataclass(frozen=True)
class Runtime:
    name: str
    binary: str
    key_env: str  # the variable the runtime reads its API key from, inside the box
    login_in_box: str  # where the runtime looks for its login under the box HOME


RUNTIMES = {
    "codex": Runtime("codex", "codex", "CODEX_API_KEY", ".codex/auth.json"),
    "cursor": Runtime("cursor", "cursor-agent", "CURSOR_API_KEY", ".config/cursor/auth.json"),
}


def login_candidates(runtime: str, env: Mapping[str, str], home: Path) -> list[Path]:
    """Where the runtime keeps its login file on the host, most specific first. Codex:
    `$CODEX_HOME/auth.json`, default `~/.codex/auth.json`. Cursor Agent (its own code): `auth.json`
    under `$CURSOR_CONFIG_DIR`, else `~/.cursor` on macOS, else `$XDG_CONFIG_HOME/cursor`, else
    `~/.config/cursor`; on a Mac it may live in the Keychain instead, which cannot be copied."""
    if runtime == "codex":
        base = Path(env.get("CODEX_HOME") or home / ".codex")
        return [base / "auth.json"]
    out: list[Path] = []
    if env.get("CURSOR_CONFIG_DIR", "").strip():
        out.append(Path(env["CURSOR_CONFIG_DIR"]) / "auth.json")
    out.append(home / ".cursor" / "auth.json")
    if env.get("XDG_CONFIG_HOME", "").strip():
        out.append(Path(env["XDG_CONFIG_HOME"]) / "cursor" / "auth.json")
    out.append(home / ".config" / "cursor" / "auth.json")
    return out


def login_files(runtime: str, env: Mapping[str, str], home: Path) -> list[Path]:
    """The login file to copy: the first candidate that exists (at most one)."""
    for path in login_candidates(runtime, env, home):
        if path.is_file():
            return [path]
    return []


def string_values(value: Any) -> list[str]:
    """Every string value in a parsed JSON document, nested ones included."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, Mapping):
        return [s for v in value.values() for s in string_values(v)]
    if isinstance(value, list | tuple):
        return [s for v in value for s in string_values(v)]
    return []


def register_login(paths: list[Path], redactor: Redactor) -> None:
    """Criterion 8: before any output of the box is read, every string value of the login files
    (a token, an id, an email) is registered. A file that is not JSON is registered whole."""
    for path in paths:
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        try:
            values = string_values(json.loads(text))
        except ValueError:
            values = [text]
        redactor.add(*values)


def labels(created: int, expires: int) -> list[str]:
    """The labels of every container, network and volume of a run (the reaper's handle):
    `expires` is that run's own deadline, so no other run reaps a live box."""
    return [
        "--label",
        f"{LABEL}=1",
        "--label",
        f"{CREATED_LABEL}={created}",
        "--label",
        f"{EXPIRES_LABEL}={expires}",
    ]


def create_args(
    name: str,
    created: int | None = None,
    network: str | None = None,
    volumes: Mapping[str, str] | None = None,
    expires: int | None = None,
) -> list[str]:
    """`docker create` for the box: no bind mount, no host HOME, nothing writable but fresh
    volumes and a tmpfs /tmp. Root inside (files copied in are root-owned), every capability
    dropped. With `network` the box joins only that internal network and gets the proxy
    variables (the egress allow-list); `volumes` maps each directory to a named, labelled volume
    (default: anonymous volumes, removed by `docker rm -v`)."""
    mounts = volumes or {}

    def mount(path: str) -> str:
        return f"{mounts[path]}:{path}" if mounts else path

    extra: list[str] = []
    if created is not None:
        extra += labels(created, expires if expires is not None else created + LEGACY_TTL_S)
    if network is not None:
        extra += ["--network", network]
        for var in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"):
            extra += ["-e", f"{var}={PROXY_URL}"]
        for var in ("NO_PROXY", "no_proxy"):
            extra += ["-e", f"{var}=localhost,127.0.0.1"]
        extra += ["-e", "NODE_USE_ENV_PROXY=1"]  # Node's documented switch for proxy variables
    return [
        "create",
        "--name",
        name,
        "--user",
        "0:0",
        "--memory",
        MEMORY,
        "--pids-limit",
        PIDS,
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--read-only",
        # `docker cp` into a read-only-root container only works for a volume, never for a tmpfs
        # mount, so HOME, the work dir and the exchange dir are volumes (not bind mounts: no host
        # path), removed with the box.
        "-v",
        mount(HOME_DIR),
        "-v",
        mount(WORK_DIR),
        "-v",
        mount(IO_DIR),
        "--tmpfs",
        "/tmp:rw,size=64m",  # noqa: S108 (inside the box)
        "-e",
        f"HOME={HOME_DIR}",
        *extra,
        BOX_IMAGE,
    ]


def proxy_create_args(name: str, created: int, expires: int, allow: tuple[str, ...]) -> list[str]:
    """`docker create` for the egress proxy: the same image, read-only, no capability, an
    unprivileged user, the allow-list in its environment, the source of `egress_proxy.py` as
    `python3 -I -c` (no file to copy in). Created on the default bridge; the per-run internal
    network is connected before it starts."""
    source = Path(egress_proxy.__file__).read_text(encoding="utf-8")
    return [
        "create",
        "--name",
        name,
        "--user",
        "65534:65534",
        "--memory",
        "128m",
        "--pids-limit",
        "128",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--read-only",
        "-e",
        f"{egress_proxy.ALLOW_ENV}={','.join(allow)}",
        *labels(created, expires),
        BOX_IMAGE,
        "python3",
        "-I",
        "-c",
        source,
    ]


def runtime_script(runtime: str, model: str, has_key: bool) -> str:
    """The shell line run inside the box (the only place that builds a runtime command line). The
    prompt is read from the copied file there, so it is never in a host argv; the key is read from
    a copied file, never from an argument. Codex runs without its own sandbox (`BYPASS_FLAG`,
    documented for externally sandboxed environments): bwrap cannot start in the box, and the box
    plus the egress allow-list is the sandbox. `web_search` is the documented top-level key of
    Codex's config (https://developers.openai.com/codex/config-reference); it only turns off the
    model's own search tool, and provider-side search through the allowed host stays possible.
    Cursor: `--mode ask` (Q&A, no edits) and `--sandbox disabled` (`cursor-agent --help`: enabled
    or disabled), because its sandbox would also need namespaces; unverified without a real run."""
    spec = RUNTIMES[runtime]
    key = f'export {spec.key_env}="$(cat {KEY_FILE})"; ' if has_key else ""
    m = shlex.quote(model)
    if runtime == "codex":
        return (
            f"{key}codex exec {BYPASS_FLAG} --skip-git-repo-check --ephemeral "
            f"--ignore-rules --ignore-user-config -C {WORK_DIR} --output-schema {SCHEMA_FILE} "
            f"-o {OUT_FILE} -m {m} -c 'web_search=\"disabled\"' - < {BRIEF_FILE}"
        )
    return (
        f"{key}cursor-agent -p --mode ask --output-format json --sandbox disabled --trust "
        f'--workspace {WORK_DIR} --model {m} "$(cat {BRIEF_FILE})" > {OUT_FILE}'
    )


class ResponseError(ValueError):
    """The box answered, but not with `{"guides": [{"group_id", "guide"}]}`."""


_FENCE = re.compile(r"^\s*```[a-zA-Z]*\s*\n(.*?)\n\s*```\s*$", re.DOTALL)


def _load(text: str) -> Any:
    text = text.strip()
    fenced = _FENCE.match(text)
    if fenced:
        text = fenced.group(1)
    try:
        return json.loads(text)
    except ValueError:
        start, end = text.find("{"), text.rfind("}")
        if 0 <= start < end:
            try:
                return json.loads(text[start : end + 1])
            except ValueError:
                pass
    raise ResponseError("the answer is not JSON")


def parse_response(text: str) -> list[Any]:
    """The raw `guides` list. Cursor wraps the answer in `{"type": "result", "result": "<text>"}`;
    that wrapper is unwrapped. Item checks (strings, group id, size) are the caller's."""
    data = _load(text)
    for _ in range(2):
        if isinstance(data, dict) and "guides" not in data and isinstance(data.get("result"), str):
            data = _load(data["result"])
    if not isinstance(data, dict) or not isinstance(data.get("guides"), list):
        raise ResponseError('the answer has no "guides" list')
    return data["guides"]


@dataclass
class BoxResult:
    rc: int
    output: str  # the answer file, "" when none came back
    stderr: str
    timed_out: bool = False
    egress_denied: list[str] = field(default_factory=list)  # hosts the proxy refused


class BoxUnavailable(Exception):
    """Docker or the image is missing (exit 2 before any model call)."""


def check_ready(ops: DockerOps) -> None:
    if not ops.daemon_ok():
        raise BoxUnavailable("the runtime box needs a running Docker daemon")
    if not ops.image_exists(BOX_IMAGE):
        raise BoxUnavailable(
            f"the runtime box image {BOX_IMAGE} is not built; build it once with: {BUILD_COMMAND}"
        )


def _write_private(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)


def _open_up(stage: Path) -> None:
    """`docker cp` keeps the host owner, and a root with every capability dropped is not that
    owner: the copies must be world-readable and writable to be used inside. The staging
    directory itself stays 0700 on the host and is deleted right after the copy."""
    for path in stage.rglob("*"):
        path.chmod(0o777 if path.is_dir() else 0o666)


def _deadlines(out_text: str) -> list[tuple[str, float]]:
    """`<id>|<expires>|<created>` lines of a `ps`/`ls --format` listing, as `(id, deadline)`:
    `assay.expires` when set, else `assay.created` + 24 h; a line with neither is skipped."""
    found: list[tuple[str, float]] = []
    for line in out_text.splitlines():
        parts = line.strip().split("|")
        if len(parts) != 3 or not parts[0]:
            continue
        if parts[1].isdigit():
            found.append((parts[0], float(parts[1])))
        elif parts[2].isdigit():
            found.append((parts[0], float(parts[2]) + LEGACY_TTL_S))
    return found


def _stage_deadline(path: Path) -> float:
    """The stage directory's own `expires` file, else its mtime + 24 h."""
    try:
        return float((path / EXPIRES_FILE).read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return path.stat().st_mtime + LEGACY_TTL_S


def reap(ops: DockerOps, now: float, tmp_root: Path | None = None) -> list[str]:
    """P4: remove what an earlier, killed run left behind, by each object's own deadline.
    Containers (with their volumes), networks and volumes labelled `assay.runtime-box=1` whose
    `assay.expires` is in the past (older releases: `assay.created` + 24 h), and stage
    directories under `$TMPDIR` with the fixed prefix past their `expires` file (fallback
    mtime + 24 h). A concurrent run with a larger cap is never touched. Returns what was
    removed, for the tests. Never touches an unlabelled object."""
    removed: list[str] = []
    selector = ["--filter", f"label={LABEL}=1"]
    fmt = '|{{.Label "' + EXPIRES_LABEL + '"}}|{{.Label "' + CREATED_LABEL + '"}}'
    listing = (
        (
            "ps",
            ["ps", "-a", *selector, "--format", "{{.ID}}" + fmt],
            lambda i: ["rm", "-f", "-v", i],
        ),
        (
            "network",
            ["network", "ls", *selector, "--format", "{{.ID}}" + fmt],
            lambda i: ["network", "rm", i],
        ),
        (
            "volume",
            ["volume", "ls", *selector, "--format", "{{.Name}}" + fmt],
            lambda i: ["volume", "rm", "-f", i],
        ),
    )
    for kind, args, remove in listing:
        got = ops.container(*args, timeout=60)
        if got.rc != 0:
            continue
        for ident, deadline in _deadlines(got.stdout):
            if now > deadline:
                ops.container(*remove(ident), timeout=120)
                removed.append(f"{kind}:{ident}")
    root = tmp_root or Path(tempfile.gettempdir())
    for path in root.glob(f"{STAGE_PREFIX}*"):
        try:
            if path.is_dir() and now > _stage_deadline(path):
                shutil.rmtree(path, ignore_errors=True)
                removed.append(f"stage:{path.name}")
        except OSError:
            continue
    return removed


MAX_OUT_BYTES = 4 * 1024 * 1024


def _read_box_output(path: Path) -> str:
    """Read a regular non-symlink file copied out of the runtime box, capped to MAX_OUT_BYTES."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return ""
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return ""
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            return handle.read(MAX_OUT_BYTES).decode("utf-8", errors="replace")
    except OSError:
        return ""
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


class RuntimeBox:
    """One box per call: reap leftovers (once), create the per-run internal network and the
    egress proxy, create, start, copy in, run, copy out, remove everything (always)."""

    def __init__(
        self,
        ops: DockerOps,
        redactor: Redactor,
        max_minutes: float = 15.0,
        now: Callable[[], float] = time.time,
        tmp_root: Path | None = None,
    ) -> None:
        self.ops = ops
        self.redactor = redactor
        self.max_minutes = max_minutes
        self.now = now
        self.tmp_root = tmp_root
        self._reaped = False

    def image_id(self) -> str:
        """The content ID of the box image, for the ledger (the tag is not content-bound)."""
        got = self.ops.container("image", "inspect", "--format", "{{.Id}}", BOX_IMAGE, timeout=60)
        return got.stdout.strip() if got.rc == 0 else ""

    def run(
        self,
        runtime: str,
        model: str,
        brief: str,
        login: list[Path],
        key: str | None,
        timeout_s: float,
        script: str | None = None,
        allow: tuple[str, ...] | None = None,
    ) -> BoxResult:
        """`script` overrides the runtime line and `allow` the egress allow-list (tests run a
        fake runtime in the real box against a local server)."""
        spec = RUNTIMES[runtime]
        epoch = int(self.now())
        expires = epoch + int(self.max_minutes * 60 + REAP_GRACE_MINUTES * 60)
        if not self._reaped:
            self._reaped = True
            reap(self.ops, epoch, self.tmp_root)
        suffix = uuid.uuid4().hex[:12]
        name = f"assay-rtbox-{suffix}"
        net = f"assay-rtnet-{suffix}"
        proxy = f"assay-rtproxy-{suffix}"
        volumes = {
            d: f"{name}-{n}" for d, n in ((HOME_DIR, "home"), (WORK_DIR, "work"), (IO_DIR, "io"))
        }
        stage = Path(tempfile.mkdtemp(prefix=STAGE_PREFIX, dir=self.tmp_root))
        _write_private(stage / EXPIRES_FILE, str(expires))
        denied: list[str] = []

        def fail(out: Any) -> BoxResult:
            return BoxResult(out.rc, "", self._clean(out.stderr), egress_denied=denied)

        try:
            setup = (
                ["network", "create", "--internal", *labels(epoch, expires), net],
                proxy_create_args(proxy, epoch, expires, allow or EGRESS_ALLOW[runtime]),
                ["network", "connect", "--alias", PROXY_ALIAS, net, proxy],
                ["start", proxy],
            )
            for args in setup:
                made = self.ops.container(*args, timeout=120)
                if made.rc != 0:
                    return fail(made)
            for volume in volumes.values():
                made = self.ops.container(
                    "volume", "create", *labels(epoch, expires), volume, timeout=60
                )
                if made.rc != 0:
                    return fail(made)
            self._wait_for_proxy(proxy)
            created = self.ops.container(
                *create_args(name, epoch, net, volumes, expires), timeout=120
            )
            if created.rc != 0:
                return fail(created)
            started = self.ops.container("start", name, timeout=60)
            if started.rc != 0:
                return fail(started)
            for path in login:
                _write_private(stage / "home" / spec.login_in_box, path.read_text("utf-8"))
            (stage / "home").mkdir(exist_ok=True)
            _write_private(stage / "io" / "brief.txt", brief)
            _write_private(stage / "io" / "schema.json", json.dumps(RESPONSE_SCHEMA))
            if key:
                _write_private(stage / "io" / "key", key)
            _open_up(stage)
            for src, dst in (("home", HOME_DIR), ("io", IO_DIR)):
                copied = self.ops.container("cp", f"{stage / src}/.", f"{name}:{dst}", timeout=120)
                if copied.rc != 0:
                    return fail(copied)
            shutil.rmtree(stage / "home", ignore_errors=True)  # the secrets leave the host now
            shutil.rmtree(stage / "io", ignore_errors=True)
            line = script or runtime_script(runtime, model, bool(key))
            ran = self.ops.container(
                "exec", "-w", WORK_DIR, name, "sh", "-c", line, timeout=max(timeout_s, 1.0)
            )
            if ran.timed_out:
                return BoxResult(
                    ran.rc, "", self._clean(ran.stderr), timed_out=True, egress_denied=denied
                )
            output = ""
            got = self.ops.container(
                "cp", f"{name}:{OUT_FILE}", str(stage / "out.json"), timeout=60
            )
            if got.rc == 0:
                output = _read_box_output(stage / "out.json")
            return BoxResult(
                ran.rc, output, self._clean(ran.stderr or ran.stdout), egress_denied=denied
            )
        finally:
            logs = self.ops.container("logs", proxy, timeout=60)
            denied.extend(denied_hosts(logs.stdout + "\n" + logs.stderr))
            self.ops.container("rm", "-f", "-v", name, timeout=120)
            self.ops.container("rm", "-f", "-v", proxy, timeout=120)
            for volume in volumes.values():
                self.ops.container("volume", "rm", "-f", volume, timeout=60)
            self.ops.container("network", "rm", net, timeout=60)
            shutil.rmtree(stage, ignore_errors=True)

    def _wait_for_proxy(self, proxy: str) -> None:
        """Give the proxy a moment to listen; if it never does the box has no route, which fails
        closed (the run reports a driver failure)."""
        for _ in range(50):
            logs = self.ops.container("logs", proxy, timeout=30)
            if egress_proxy.READY_LINE in logs.stdout + logs.stderr:
                return
            time.sleep(0.1)

    def _clean(self, text: str) -> str:
        return self.redactor.text(text).strip()[-400:]


def denied_hosts(log: str) -> list[str]:
    """The hosts the proxy refused (`DENY <host>` lines), in order, without repeats."""
    seen: list[str] = []
    for line in log.splitlines():
        if line.startswith("DENY "):
            host = egress_proxy.safe_host(line[5:])
            if host not in seen:
                seen.append(host)
    return seen


def remaining_seconds(started: float, max_minutes: float, now: float | None = None) -> float:
    return started + max_minutes * 60 - (time.monotonic() if now is None else now)
