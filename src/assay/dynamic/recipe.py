"""The run recipe's compose file: refused when unsafe (criterion 33), then rewritten so every
service sits only on the run's internal network with no published port (door 3)."""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from assay.config import HeaderAuth, LogTokenAuth, RunRecipe, UsageError, missing_header_env
from assay.jsonguard import yaml_load

DOCKER_SOCKET_NAMES = ("docker.sock", "docker.socket")
NETWORK_KEY = "assay_internal"


@dataclass(frozen=True)
class Compose:
    path: Path  # the recipe's compose file
    project_dir: Path  # where its relative paths resolve
    data: dict[str, Any]

    @property
    def services(self) -> dict[str, dict[str, Any]]:
        return self.data.get("services") or {}

    def images(self) -> dict[str, str]:
        """service -> image, for services that name one."""
        return {name: svc["image"] for name, svc in self.services.items() if svc.get("image")}

    def built(self) -> list[str]:
        return [name for name, svc in self.services.items() if svc.get("build")]

    def built_tags(self, project: str) -> dict[str, str]:
        """service -> the tag of the image this run builds for it. It is always
        `<project>-<service>`: the name a recipe gives in `image:` could be an image the user
        already has, and the build would replace it. A service without `build:` that names the
        image of a built one uses that build."""
        tags: dict[str, str] = {}
        for name in self.built():
            # an image name allows less than a service name: lower case, no repeated separator
            tag = f"{project}-{_NOT_IMAGE.sub('-', name.lower()).strip('-') or 'service'}"
            while tag in tags.values():
                tag += "-x"
            tags[name] = tag
        by_image = {
            _full_ref(self.services[name]["image"]): tag
            for name, tag in reversed(tags.items())
            if self.services[name].get("image")
        }
        for name, image in self.images().items():
            if name not in tags and _full_ref(image) in by_image:
                tags[name] = by_image[_full_ref(image)]
        return tags

    def image_names(self, project: str) -> dict[str, str]:
        """tag of this run -> the name the recipe gave that image, for the ones it named: findings
        keep that name, so they have the same id in every run."""
        return {
            tag: str(self.services[name]["image"])
            for name, tag in reversed(self.built_tags(project).items())
            if self.services[name].get("image")
        }


_NOT_IMAGE = re.compile(r"[^a-z0-9]+")


def _full_ref(image: Any) -> str:
    text = str(image)
    return text if "@" in text or ":" in text.rsplit("/", 1)[-1] else f"{text}:latest"


def load_compose(recipe: RunRecipe, root: Path) -> Compose:
    path = (root / recipe.compose).resolve()
    if not path.is_relative_to(root.resolve()):
        raise UsageError(f"run.compose {recipe.compose!r} is outside the target")
    try:
        data = yaml_load(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise UsageError(f"run.compose {recipe.compose!r}: {exc.strerror}") from exc
    except yaml.YAMLError as exc:
        raise UsageError(f"run.compose {recipe.compose!r} is not valid YAML") from exc
    if not isinstance(data, dict) or not isinstance(data.get("services"), dict):
        raise UsageError(f"run.compose {recipe.compose!r} has no services")
    return Compose(path, path.parent, data)


FALSY = {"", "false", "no", "n", "off", "0", "none", "null"}
HOST_NAMESPACE_KEYS = ("pid", "ipc", "userns_mode", "cgroup", "uts")
# keys whose value must never carry an interpolation (`.env`, HOME and the like could flip them)
LITERAL_ONLY_KEYS = ("privileged", "security_opt", "volumes", "extra_hosts", *HOST_NAMESPACE_KEYS)
ALLOWED_SECURITY_OPTS = frozenset({"no-new-privileges:true", "no-new-privileges=true"})
# dynamic-trust (AD-269): a service key or a top-level key not named here is refused. The keys the
# checks above refuse by value (`privileged`, `cap_add`, `devices`, ...) stay listed so a harmless
# value (`privileged: false`) still passes and a harmful one gets its own message.
SERVICE_KEYS = frozenset(
    {
        "image", "build", "command", "entrypoint", "environment", "env_file", "ports",
        "depends_on", "healthcheck", "volumes", "networks", "working_dir", "user", "restart",
        "expose", "labels", "tmpfs", "read_only", "stop_signal", "stop_grace_period", "init",
        "platform", "profiles", "container_name", "hostname", "extra_hosts", "secrets",
        "configs", "cap_drop", "ulimits", "mem_limit", "cpus", "pids_limit", "shm_size", "tty",
        "stdin_open", "pull_policy", "security_opt", "privileged", "cap_add", "devices",
        "volumes_from", "extends", "network_mode", *HOST_NAMESPACE_KEYS,
    }
)  # fmt: skip
TOP_LEVEL_KEYS = frozenset(
    {"services", "volumes", "networks", "secrets", "configs", "name", "version"}
)
BUILD_KEYS = frozenset(
    {"context", "dockerfile", "dockerfile_inline", "args", "target", "labels", "platforms",
     "no_cache", "pull", "shm_size"}
)  # fmt: skip
HOST_ADDRESSES = ("host-gateway", "host.docker.internal")


def _has_interpolation(value: Any) -> bool:
    if isinstance(value, str):
        return "$" in value
    if isinstance(value, dict):
        return any(_has_interpolation(k) or _has_interpolation(v) for k, v in value.items())
    if isinstance(value, list | tuple):
        return any(_has_interpolation(v) for v in value)
    return False


def _truthy(value: Any) -> bool:
    """Compose accepts "yes", "true", "1", "on" in any case as true; anything not clearly false
    counts as true here."""
    if value is None:
        return False
    return str(value).strip().lower() not in FALSY


def _inside(compose: Compose, root: Path, raw: Any) -> bool:
    """Does the path `raw` (relative to the compose project directory) resolve inside the target,
    symlinks followed?"""
    return (compose.project_dir / Path(str(raw)).expanduser()).resolve().is_relative_to(root)


# compose-go `isRemoteContext` prefixes, plus the `service:`/`target:` forms, any `scheme://`
# (`docker-image://`), a `.git` suffix and `-` (stdin): none is a local directory.
REMOTE_PREFIXES = ("https://", "http://", "git://", "ssh://", "github.com/", "git@",
                   "service:", "target:", "docker-image:")  # fmt: skip


def _is_non_local_context(text: str) -> bool:
    return (
        "://" in text
        or text.startswith(REMOTE_PREFIXES)
        or text.endswith(".git")
        or text.strip() == "-"
    )


def _validate_build(compose: Compose, root: Path, name: str, build: Any) -> None:
    spec = {"context": build} if isinstance(build, str) else build
    if not isinstance(spec, dict):
        raise _refuse(name, "sets build that is neither a string nor a mapping")
    for key in spec:
        if not (isinstance(key, str) and (key in BUILD_KEYS or key.startswith("x-"))):
            raise _refuse(name, f"sets build.{key}, which a run recipe may not use")
    context = spec.get("context", ".")
    dockerfile = spec.get("dockerfile")
    for what, value in (("build context", context), ("build.dockerfile", dockerfile)):
        if _has_interpolation(value):
            raise _refuse(name, f"uses variable interpolation in {what}")
    text = str(context)
    if _is_non_local_context(text):
        raise _refuse(
            name,
            f"sets a build context that is not a local directory ({text}); "
            "it must be an existing directory inside the target",
        )
    if not _inside(compose, root, context):
        raise _refuse(name, f"sets build with a context outside the target ({text})")
    if not (compose.project_dir / Path(text).expanduser()).resolve().is_dir():
        raise _refuse(name, f"sets build with a context that is not an existing directory ({text})")
    if dockerfile is not None:
        base = compose.project_dir / Path(text).expanduser()
        if not (base / Path(str(dockerfile)).expanduser()).resolve().is_relative_to(root):
            raise _refuse(name, f"sets build.dockerfile outside the target ({dockerfile})")


def _env_file_paths(value: Any) -> list[str]:
    items = value if isinstance(value, list) else [value]
    return [str(i.get("path", "")) if isinstance(i, dict) else str(i) for i in items]


def _validate_service_paths(compose: Compose, root: Path, name: str, svc: dict[str, Any]) -> None:
    if svc.get("build") is not None:
        _validate_build(compose, root, name, svc["build"])
    if svc.get("env_file") is not None:
        paths = _env_file_paths(svc["env_file"])
        if any(_has_interpolation(p) for p in paths):
            raise _refuse(name, "uses variable interpolation in env_file")
        for path in paths:
            if not _inside(compose, root, path):
                raise _refuse(name, f"sets env_file outside the target ({path})")
    hosts = svc.get("extra_hosts") or []
    pairs = [f"{k}:{v}" for k, v in hosts.items()] if isinstance(hosts, dict) else map(str, hosts)
    for pair in pairs:
        if any(h in pair for h in HOST_ADDRESSES):
            raise _refuse(name, f"sets extra_hosts that reaches the host ({pair})")


def _validate_file_sections(compose: Compose, root: Path) -> None:
    """Top-level `secrets` and `configs`: a `file` inside the target, nothing else that reads the
    host (`environment`, `external`)."""
    for section in ("secrets", "configs"):
        entries = compose.data.get(section) or {}
        if not isinstance(entries, dict):
            raise UsageError(f"run recipe refused: top-level {section} is not a mapping")
        for key, spec in entries.items():
            if not isinstance(spec, dict):
                raise UsageError(
                    f"run recipe refused: top-level {section} {key!r} is not a mapping"
                )
            where = f"run recipe refused: top-level {section} {key!r}"
            if _has_interpolation(spec):
                raise UsageError(f"{where} uses variable interpolation")
            for bad in ("environment", "external"):
                if spec.get(bad):
                    raise UsageError(f"{where} sets {bad}")
            if "file" in spec and not _inside(compose, root, spec["file"]):
                raise UsageError(f"{where} names a file outside the target ({spec['file']})")


def _refuse(name: str, text: str) -> UsageError:
    return UsageError(f"run recipe refused: service {name!r} {text}")


def _looks_like_path(source: str) -> bool:
    return source.startswith(("/", ".", "~")) or "/" in source


def _volume_source(volume: Any) -> tuple[str | None, str]:
    """(bind source or None for a named/anonymous volume, the text to name in a refusal)."""
    if isinstance(volume, dict):
        source = volume.get("source")
        kind = volume.get("type")
        text = f"{kind or 'volume'}:{source}"
        if kind in ("bind", "npipe"):
            return str(source or ""), text
        if kind is None and isinstance(source, str) and _looks_like_path(source):
            return source, text  # no type but a path: treat as a bind
        return None, text
    text = str(volume)
    parts = text.split(":")
    source = parts[0] if len(parts) > 1 else None
    if source is None:
        return None, text  # anonymous volume
    if _looks_like_path(source):
        return source, text
    return None, text  # named volume


def _validate_top_level_volumes(compose: Compose) -> None:
    volumes = compose.data.get("volumes") or {}
    if not isinstance(volumes, dict):
        raise UsageError("run recipe refused: top-level volumes is not a mapping")
    for name, spec in volumes.items():
        if _has_interpolation(name) or _has_interpolation(spec):
            raise UsageError(
                f"run recipe refused: top-level volume {name!r} uses variable interpolation"
            )
        if not isinstance(spec, dict):
            continue
        if spec.get("driver_opts"):
            raise UsageError(f"run recipe refused: top-level volume {name!r} sets driver_opts")
        if spec.get("driver") not in (None, "local"):
            raise UsageError(
                f"run recipe refused: top-level volume {name!r} sets driver: {spec['driver']}"
            )
        if _truthy(spec.get("external")):
            raise UsageError(f"run recipe refused: top-level volume {name!r} sets external")


def validate_compose(compose: Compose, target_root: Path, sibling_mode: bool = False) -> None:
    """Refuse privileged services, extra capabilities and devices, unconfined profiles, shared
    or host namespaces, the Docker socket, host paths outside the target, variable interpolation
    where it could change a host path and volume drivers with options, naming the service and the
    key. Pure: no daemon needed. `sibling_mode`: assay runs inside a container whose paths the host
    daemon cannot see, so any relative bind is refused too."""
    root = target_root.resolve()
    if compose.data.get("include"):
        raise UsageError(
            "run recipe refused: top-level include pulls in files assay does not check"
        )
    for key in compose.data:
        if key not in TOP_LEVEL_KEYS and not str(key).startswith("x-"):
            raise UsageError(f"run recipe refused: top-level key {key!r} is not allowed")
    _validate_top_level_volumes(compose)
    _validate_file_sections(compose, root)
    for name, svc in compose.services.items():
        if not isinstance(svc, dict):
            raise UsageError(f"run recipe: service {name!r} is not a mapping")
        for key in LITERAL_ONLY_KEYS:
            if _has_interpolation(svc.get(key)):
                raise _refuse(name, f"uses variable interpolation in {key}")
        if _truthy(svc.get("privileged")):
            raise _refuse(name, "sets privileged: true")
        for key in ("cap_add", "devices", "volumes_from", "extends"):
            if svc.get(key):
                raise _refuse(name, f"sets {key}")
        for option in svc.get("security_opt") or []:
            normalized = str(option).strip().lower()
            if normalized not in ALLOWED_SECURITY_OPTS:
                raise _refuse(name, f"sets security_opt: {option}")
        if svc.get("network_mode") not in (None, ""):
            raise _refuse(name, f"sets network_mode: {svc['network_mode']}")
        for key in HOST_NAMESPACE_KEYS:
            value = str(svc.get(key, "")).strip().lower()
            if value == "host" or value.startswith(("container:", "service:")):
                raise _refuse(name, f"sets {key}: {svc[key]}")
        for key in svc:
            if key not in SERVICE_KEYS and not str(key).startswith("x-"):
                raise _refuse(name, f"sets key {key!r}, which a run recipe may not use")
        _validate_service_paths(compose, root, name, svc)
        for volume in svc.get("volumes") or []:
            source, text = _volume_source(volume)
            if source is None:
                continue
            if any(s in source for s in DOCKER_SOCKET_NAMES):
                raise _refuse(name, f"mounts the Docker socket in volumes ({text})")
            if sibling_mode:
                raise _refuse(
                    name,
                    f"binds a host path in volumes ({text}); "
                    "inside the assay image the host cannot see the target's paths",
                )
            resolved = (compose.project_dir / Path(source).expanduser()).resolve()
            if not resolved.is_relative_to(root):
                raise _refuse(name, f"binds a host path outside the target in volumes ({text})")


def validate_base_url(recipe: RunRecipe, compose: Compose) -> None:
    """The base URL must name a service of the recipe: ZAP and Nuclei never aim elsewhere."""
    host = urlsplit(recipe.base_url).hostname or ""
    names = set(compose.services)
    for svc in compose.services.values():
        if svc.get("container_name"):
            names.add(str(svc["container_name"]))
        if svc.get("hostname"):
            names.add(str(svc["hostname"]))
    if host not in names:
        raise UsageError(
            f"run.base_url host {host!r} is not a service of the recipe "
            f"({', '.join(sorted(compose.services))})"
        )


def isolated(compose: Compose, network: str, project: str) -> dict[str, Any]:
    """The compose file with every service only on `network` (external, internal) and no
    `ports`. Images it builds and volumes it names get names of this run (`project`): the ones the
    recipe chose could belong to the user, and the run replaces images and deletes volumes.
    Everything else is kept as written."""
    data = dict(compose.data)
    tags = compose.built_tags(project)
    services: dict[str, Any] = {}
    for name, svc in compose.services.items():
        svc = dict(svc)
        svc.pop("ports", None)
        svc.pop("network_mode", None)
        svc["networks"] = [NETWORK_KEY]
        if name in tags:
            svc["image"] = tags[name]
            svc.pop("pull_policy", None)  # the image exists only here
        services[name] = svc
    data["services"] = services
    for section in ("volumes", "secrets", "configs"):
        if data.get(section):
            data[section] = {
                key: {k: v for k, v in spec.items() if k != "name"}
                if isinstance(spec, dict)
                else spec
                for key, spec in data[section].items()
            }
    data["networks"] = {NETWORK_KEY: {"external": True, "name": network}}
    return data


def validate_auth(
    recipe: RunRecipe, compose: Compose, env: Mapping[str, str] | None = None
) -> None:
    """`run.auth` must name a service of the recipe (`log_token`) or set every environment
    variable it reads (`header`): exit 2 before any container."""
    auth = recipe.auth
    if auth is None:
        return
    if isinstance(auth, LogTokenAuth) and auth.service not in compose.services:
        raise UsageError(
            f"run.auth.service {auth.service!r} is not a service of the recipe "
            f"({', '.join(sorted(compose.services))})"
        )
    if isinstance(auth, HeaderAuth):
        missing = missing_header_env(auth, os.environ if env is None else env)
        if missing is not None:
            raise UsageError(
                f"run.auth: environment variable {missing} is not set or is not a "
                '"Name: value" header'
            )
