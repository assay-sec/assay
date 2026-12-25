"""`assay init [repo]` (global-config door 4): write a repository's `assay.yaml`.

Detection and the file's content are pure functions: the lockfiles (the 11 package ecosystems of
the supply-chain stage), the compose files, the code folders and the proposed `run` recipe. Only
`run_init` talks to the terminal, and only `try_recipe` talks to Docker (through `DockerOps`, the
same objects the scan's dynamic stage uses). The wizard never asks for a secret value: `run.auth`
is offered only for the methods that name an environment variable or a log pattern."""

from __future__ import annotations

import fnmatch
import os
import sys
import tempfile
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import typer
import yaml
from pydantic import ValidationError

from assay.config import (
    CONFIG_NAME,
    FileConfig,
    HeaderAuth,
    RunRecipe,
    UsageError,
    _first_error,
)
from assay.dynamic import docker as images
from assay.dynamic.docker import DockerOps
from assay.dynamic.recipe import (
    isolated,
    load_compose,
    validate_auth,
    validate_base_url,
    validate_compose,
)
from assay.dynamic.stage import Clock
from assay.dynamic.target import TargetStack
from assay.preset_prompt import ask_skip
from assay.runner import Runner, run_binary
from assay.scope import GlobError, check_presets
from assay.supply_chain.inventory import find_files
from assay.tools.base import failure_reason
from assay.wizard import NAME_RE, check_key_env_name, stdin_is_tty

EXIT_RECIPE_FAILED = 3
COMPOSE_NAMES = ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")

# ecosystem -> lockfile name patterns (the 11 ecosystems the supply-chain stage reads)
LOCKFILES: dict[str, tuple[str, ...]] = {
    "npm": (
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lock",
    ),
    "PyPI": ("poetry.lock", "uv.lock", "Pipfile.lock", "requirements*.txt"),
    "Go": ("go.sum",),
    "RubyGems": ("Gemfile.lock",),
    "Maven": ("pom.xml", "gradle.lockfile", "*.lockfile", "libs.versions.toml"),
    "SwiftURL": ("Package.resolved",),
    "CocoaPods": ("Podfile.lock",),
    "Pub": ("pubspec.lock",),
    "crates.io": ("Cargo.lock",),
    "Packagist": ("composer.lock",),
    "NuGet": ("packages.lock.json",),
}
CODE_EXT = frozenset(
    [
        ".py",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".mjs",
        ".cjs",
        ".go",
        ".rb",
        ".java",
        ".kt",
        ".kts",
        ".swift",
        ".rs",
        ".php",
        ".cs",
        ".c",
        ".cc",
        ".cpp",
        ".h",
        ".dart",
        ".scala",
        ".m",
        ".vue",
        ".svelte",
        ".sh",
    ]
)
NOT_CODE_DIRS = frozenset(
    [
        "node_modules",
        "vendor",
        "dist",
        "build",
        "target",
        "out",
        "coverage",
        "docs",
        "doc",
        "test",
        "tests",
        "spec",
        "specs",
        "examples",
        "example",
        "fixtures",
        "scripts",
    ]
)
DATA_IMAGES = ("postgres", "mysql", "mariadb", "redis", "mongo", "memcached", "rabbitmq")


def detect_lockfiles(files: list[str]) -> dict[str, list[str]]:
    """Pure: ecosystem -> the lockfiles among `files` (relative paths). Sorted, no empty entries."""
    found: dict[str, list[str]] = {}
    for rel in sorted(files):
        name = rel.rsplit("/", 1)[-1]
        for ecosystem, patterns in LOCKFILES.items():
            if name == "yarn.lock" and ecosystem != "npm":
                continue
            if any(fnmatch.fnmatch(name, p) for p in patterns):
                found.setdefault(ecosystem, []).append(rel)
                break
    return found


def detect_compose(files: list[str]) -> list[str]:
    """Pure: compose files at the root or one folder down, root first."""
    hits = [f for f in files if f.rsplit("/", 1)[-1] in COMPOSE_NAMES and f.count("/") <= 1]
    return sorted(hits, key=lambda f: (f.count("/"), f))


def detect_code_folders(files: list[str]) -> list[str]:
    """Pure: the top-level folders that hold source code. Empty when code sits at the root too
    (a folder list would hide it) or when none is found."""
    folders: set[str] = set()
    for rel in files:
        ext = "." + rel.rsplit(".", 1)[-1] if "." in rel.rsplit("/", 1)[-1] else ""
        if ext not in CODE_EXT:
            continue
        if "/" not in rel:
            return []
        top = rel.split("/", 1)[0]
        if top.startswith(".") or top in NOT_CODE_DIRS:
            continue
        folders.add(top)
    return sorted(folders)


def container_port(service: dict[str, Any]) -> int | None:
    """The first container port a compose service publishes or exposes."""
    for item in [*(service.get("ports") or []), *(service.get("expose") or [])]:
        if isinstance(item, dict):
            target = item.get("target")
        else:
            target = str(item).split("/")[0].split(":")[-1]
        if str(target).isdigit():
            return int(target)
    return None


def default_service(compose: dict[str, Any]) -> str | None:
    """The service most likely to be the app: one with a port that is not a database image."""
    services = compose.get("services") or {}

    def is_data(svc: dict[str, Any]) -> bool:
        image = str(svc.get("image") or "")
        return any(d in image for d in DATA_IMAGES)

    for name, svc in services.items():
        if container_port(svc) is not None and not is_data(svc):
            return str(name)
    for name, svc in services.items():
        if not is_data(svc):
            return str(name)
    return next(iter(services), None)


@dataclass
class InitFlags:
    """Every answer `assay init` can take from a flag (None: ask)."""

    compose: str | None = None
    service: str | None = None
    port: int | None = None
    ready_path: str | None = None
    ready_status: int | None = None
    include: list[str] | None = None
    exclude: list[str] | None = None
    skip: list[str] | None = None
    no_recipe: bool = False
    auth_header_env: str | None = None
    yes: bool = False
    no_test: bool = False
    force: bool = False


@dataclass
class InitDeps:
    docker: Callable[[Runner], DockerOps] = DockerOps
    runner: Runner = run_binary
    clock: Clock = field(default_factory=Clock)


def default_deps() -> InitDeps:
    return InitDeps()


@dataclass
class Detection:
    files: list[str]
    lockfiles: dict[str, list[str]]
    compose_files: list[str]
    code_folders: list[str]


def detect(repo: Path) -> Detection:
    files = find_files(repo)
    return Detection(
        files, detect_lockfiles(files), detect_compose(files), detect_code_folders(files)
    )


def propose_include(det: Detection) -> list[str]:
    """The code folders as globs, plus any lockfile outside them (a narrower scope must not
    silently drop the dependency scan)."""
    if not det.code_folders:
        return []
    include = [f"{d}/**" for d in det.code_folders]
    for paths in det.lockfiles.values():
        for rel in paths:
            if rel.split("/", 1)[0] not in det.code_folders or "/" not in rel:
                include.append(rel)
    return include


def build_repo_yaml(
    *,
    include: list[str],
    exclude: list[str],
    compose: str | None,
    base_url: str | None,
    ready_path: str,
    ready_status: int,
    auth: dict[str, Any] | None,
    skip: list[str] | None = None,
) -> dict[str, Any]:
    """Pure: the content of `assay.yaml`."""
    data: dict[str, Any] = {}
    paths: dict[str, Any] = {}
    if include:
        paths["include"] = include
    if exclude:
        paths["exclude"] = exclude
    if skip:
        paths["skip"] = skip
    if paths:
        data["paths"] = paths
    if compose and base_url:
        run: dict[str, Any] = {
            "compose": compose,
            "base_url": base_url,
            "ready": {"path": ready_path, "status": ready_status},
        }
        if auth:
            run["auth"] = auth
        data["run"] = run
    return data


def check_recipe(data: dict[str, Any], repo: Path) -> RunRecipe | None:
    """Validate what would be written, as the scan would: schema, then the recipe's safety rules.
    Returns the recipe (None without one). Raises `UsageError` naming what is wrong."""
    try:
        cfg = FileConfig.model_validate(data)
    except ValidationError as exc:
        raise UsageError(f"the generated {CONFIG_NAME} is invalid: {_first_error(exc)}") from exc
    if cfg.run is None:
        return None
    compose = load_compose(cfg.run, repo)
    validate_compose(compose, repo)
    validate_base_url(cfg.run, compose)
    # a header variable is read at scan time, not now: only its shape is checked here
    auth = cfg.run.auth
    if isinstance(auth, HeaderAuth):
        later = {
            spec.header_env: "X-Assay: later"
            for spec in (auth.users.user, auth.users.admin)
            if spec is not None
        }
        for name in later:
            if not os.environ.get(name, "").strip():
                print(
                    f"assay: warning: {name} is not set now; set it before `assay scan`",
                    file=sys.stderr,
                )
        validate_auth(cfg.run, compose, later)
    else:
        validate_auth(cfg.run, compose)
    return cfg.run


def try_recipe(recipe: RunRecipe, repo: Path, deps: InitDeps) -> str | None:
    """Criterion 19: start the target on an internal network and wait for readiness, as the scan
    does. Returns why it failed, or None. Everything it started is removed."""
    ops = deps.docker(deps.runner)
    compose = load_compose(recipe, repo)
    if not ops.daemon_ok():
        return "docker daemon not reachable"
    run_id = uuid.uuid4().hex[:10]
    project, network = f"assay-init-{run_id}", f"assay-init-{run_id}-net"
    with tempfile.TemporaryDirectory(prefix="assay-init-") as work:
        compose_file = Path(work) / "compose.assay.yaml"
        compose_file.write_text(
            yaml.safe_dump(isolated(compose, network, project), sort_keys=False)
        )
        stack = TargetStack(ops, compose, recipe, project, network, compose_file, deps.clock)
        reason = stack.pull()
        if reason is not None:
            return reason
        if ops.pull(images.CURL_IMAGE).rc != 0:
            return f"cannot pull {images.CURL_IMAGE} (readiness probe)"
        made = ops.network_create(network)
        if made.rc != 0:
            return "cannot create the internal network: " + failure_reason("docker", made)
        try:
            up = stack.up()
            if up.rc != 0:
                return "target failed to start: " + failure_reason("docker", up)
            if not stack.wait_ready():
                return (
                    f"target not ready: GET {recipe.ready.path} did not answer "
                    f"{recipe.ready.status} within {recipe.ready.timeout_s} s"
                )
            return None
        finally:
            stack.down()
            ops.network_rm(network)


def _list(raw: str) -> list[str]:
    return [x.strip() for x in raw.split(",") if x.strip()]


def _ask(text: str, default: Any = "", help_: str = "") -> str:
    if help_:
        typer.echo(f"  {help_}")
    return str(typer.prompt(text, default=default, show_default=True)).strip()


def missing_flags(flags: InitFlags, det: Detection) -> list[str]:
    """Without a terminal: what is still needed for the answers to be complete."""
    missing: list[str] = []
    if not flags.yes:
        missing.append("--yes")
    if det.compose_files and not flags.no_recipe and flags.service is None:
        missing.append("--service (or --no-recipe)")
    return missing


def run_init(
    repo: Path, flags: InitFlags, *, deps: InitDeps | None = None, tty: bool | None = None
) -> int:
    """Exit 0 written, 2 usage (file exists, no terminal, invalid answer), 3 the recipe failed."""
    deps = deps or default_deps()
    tty = stdin_is_tty() if tty is None else tty
    try:
        if not repo.is_dir():
            raise UsageError(f"{repo} is not a directory")
        target = repo / CONFIG_NAME
        if target.is_symlink():
            raise UsageError(f"{target} is a symbolic link: init does not write through one")
        if target.exists() and not flags.force:
            raise UsageError(f"{target} already exists (use --force to overwrite it)")
        det = detect(repo)
        if not tty:
            missing = missing_flags(flags, det)
            if missing:
                raise UsageError("no terminal to ask the questions: pass " + ", ".join(missing))
        _report(det)
        data = _answers(repo, flags, det, tty)
        recipe = check_recipe(data, repo)
        text = yaml.safe_dump(data, sort_keys=False) if data else "{}\n"
        typer.echo(f"\n{target} will contain:\n\n{text}")
        if tty and not flags.yes and not typer.confirm("Write it?", default=True):
            typer.echo("nothing written")
            return 0
        if recipe is not None and not flags.no_test:
            typer.echo("testing the recipe: starting the target on an internal network ...")
            reason = try_recipe(recipe, repo, deps)
            if reason is not None:
                print(f"assay: error: the recipe failed its test: {reason}", file=sys.stderr)
                print(
                    "assay: nothing was written (fix the compose file or use --no-test)",
                    file=sys.stderr,
                )
                return EXIT_RECIPE_FAILED
        target.write_text(text, encoding="utf-8")
    except UsageError as exc:
        print(f"assay: error: {exc}", file=sys.stderr)
        return 2
    except typer.Abort:
        print("assay: error: no answer (input ended)", file=sys.stderr)
        return 2
    typer.echo(f"wrote {target}")
    if recipe is not None:
        typer.echo("start the target in a scan with: assay scan . --trust-repo-recipe")
    return 0


def _report(det: Detection) -> None:
    if det.lockfiles:
        typer.echo("lockfiles found:")
        for ecosystem, paths in det.lockfiles.items():
            typer.echo(f"  {ecosystem}: {', '.join(paths)}")
    else:
        typer.echo("lockfiles found: none")
    typer.echo(f"compose files: {', '.join(det.compose_files) or 'none'}")
    typer.echo(f"code folders: {', '.join(det.code_folders) or 'none detected'}")


def _answers(repo: Path, flags: InitFlags, det: Detection, tty: bool) -> dict[str, Any]:
    proposal = propose_include(det)
    if flags.include is not None:
        include = flags.include
    elif tty:
        include = _list(
            _ask(
                "Folders to include (comma separated, blank: the whole repository)",
                ", ".join(proposal),
                "Narrowing the scan skips everything else; the detected lockfiles are kept.",
            )
        )
    else:
        include = proposal
    if flags.exclude is not None:
        exclude = flags.exclude
    elif tty:
        exclude = _list(_ask("Folders to exclude (comma separated, blank: none)", ""))
    else:
        exclude = []
    if flags.skip is not None:
        try:
            skip = check_presets(flags.skip)
        except GlobError as exc:
            raise UsageError(str(exc)) from exc
    elif tty:
        skip = ask_skip([])
    else:
        skip = []
    compose_rel: str | None = None
    base_url: str | None = None
    ready_path, ready_status = flags.ready_path or "/", flags.ready_status or 200
    auth: dict[str, Any] | None = None
    if (
        det.compose_files
        and not flags.no_recipe
        and (
            flags.service is not None
            or not tty
            or typer.confirm(
                "Set up a run recipe (start the app to scan it and hunt it)?", default=True
            )
        )
    ):
        compose_rel = flags.compose or det.compose_files[0]
        if tty and flags.compose is None and len(det.compose_files) > 1:
            compose_rel = _ask("Compose file", compose_rel, ", ".join(det.compose_files))
        recipe_stub = RunRecipe(compose=compose_rel, base_url="http://x")
        compose = load_compose(recipe_stub, repo)
        names = list(compose.services)
        service = flags.service or default_service(compose.data)
        if tty and flags.service is None:
            service = _ask("Service that serves the app", service, ", ".join(names))
        if service not in compose.services:
            raise UsageError(f"service {service!r} is not in {compose_rel} ({', '.join(names)})")
        port = flags.port or container_port(compose.services[service]) or 80
        if tty and flags.port is None:
            port = int(_ask("Port the service listens on", port))
        base_url = f"http://{service}:{port}"
        if tty and flags.ready_path is None:
            ready_path = _ask("Readiness path", ready_path, "GET this path until it answers.")
        if tty and flags.ready_status is None:
            ready_status = int(_ask("Readiness status", ready_status))
        auth = _auth(flags, tty, service)
    return build_repo_yaml(
        include=include,
        exclude=exclude,
        skip=skip,
        compose=compose_rel,
        base_url=base_url,
        ready_path=ready_path,
        ready_status=ready_status,
        auth=auth,
    )


def _auth(flags: InitFlags, tty: bool, service: str) -> dict[str, Any] | None:
    """`run.auth` for the methods that never hold a secret in the file. The `login` method
    (test-account credentials) is written by hand: see the docs."""
    if flags.auth_header_env is not None:
        return _header_auth(flags.auth_header_env)
    if not tty or not typer.confirm("Does the target have a login?", default=False):
        return None
    method = _ask(
        "Login method (header, log_token)",
        "header",
        "header: a session header read from an environment variable. log_token: a token the "
        "service prints in its log. For a form login (method: login) edit assay.yaml by hand.",
    )
    if method == "header":
        name = _ask("Environment variable that holds the header (Name: value)", "ASSAY_USER_AUTH")
        return _header_auth(name)
    if method == "log_token":
        svc = _ask("Service whose log prints the token", service)
        regex = _ask("Regex with one capture group that matches the token in the log")
        return {"method": "log_token", "service": svc, "token_regex": regex}
    raise UsageError(f"unknown login method {method!r}; use header or log_token")


def _header_auth(name: str) -> dict[str, Any]:
    if not NAME_RE.fullmatch(name.strip()):
        raise UsageError("--auth-header-env must be an environment variable name")
    check_key_env_name(name)
    return {"method": "header", "users": {"user": {"header_env": name.strip()}}}
