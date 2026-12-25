"""dynamic-trust S1 (criteria 1-11): the compose recipe is checked by an allow-list."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

from assay.config import UsageError
from assay.dynamic.recipe import Compose, validate_compose

REPO = Path(__file__).resolve().parent.parent


def _check(tmp_path: Path, data: dict[str, Any], sibling_mode: bool = False) -> None:
    root = tmp_path / "target"
    root.mkdir(exist_ok=True)
    compose = Compose(root / "compose.yaml", root, data)
    validate_compose(compose, root, sibling_mode)


def _svc(**keys: Any) -> dict[str, Any]:
    return {"services": {"web": {"image": "nginx:1", **keys}}}


@pytest.mark.parametrize(
    "key,value",
    [
        ("sysctls", {"net.ipv4.ip_forward": "1"}),
        ("cgroup_parent", "/docker"),
        ("runtime", "nvidia"),
        ("device_cgroup_rules", ["b 8:* rwm"]),
        ("gpus", "all"),
        ("links", ["db"]),
        ("foo", "bar"),
    ],
)
def test_criterion_1_unknown_service_key_refused(tmp_path: Path, key: str, value: Any) -> None:
    with pytest.raises(UsageError, match=rf"service 'web' sets key '{key}'"):
        _check(tmp_path, _svc(**{key: value}))


def test_criterion_1_listed_keys_and_extensions_pass(tmp_path: Path) -> None:
    _check(
        tmp_path,
        _svc(
            command=["run"],
            environment={"A": "1"},
            ports=["80:80"],
            healthcheck={"test": ["CMD", "true"]},
            restart="no",
            labels={"a": "b"},
            tmpfs=["/tmp"],
            **{"x-note": "anything"},
        ),
    )


def test_criterion_2_unknown_top_level_key_refused(tmp_path: Path) -> None:
    data = _svc()
    data["models"] = {"m": {}}
    with pytest.raises(UsageError, match="top-level key 'models'"):
        _check(tmp_path, data)
    data = _svc()
    data["x-anchor"] = {"a": 1}
    data["name"] = "demo"
    _check(tmp_path, data)


@pytest.mark.parametrize(
    "build",
    ["/", "../../..", "/Users", {"context": "/Users"}, {"context": "../.."}],
)
def test_criterion_3_build_context_outside_refused(tmp_path: Path, build: Any) -> None:
    with pytest.raises(UsageError, match=r"service 'web'.*build"):
        _check(tmp_path, {"services": {"web": {"build": build}}})


def test_criterion_3_inside_and_symlink_and_url(tmp_path: Path) -> None:
    root = tmp_path / "target"
    (root / "app").mkdir(parents=True)
    _check(tmp_path, {"services": {"web": {"build": "."}}})
    _check(tmp_path, {"services": {"web": {"build": {"context": "./app"}}}})
    (root / "link").symlink_to(tmp_path)
    with pytest.raises(UsageError, match="build"):
        _check(tmp_path, {"services": {"web": {"build": "link"}}})
    with pytest.raises(UsageError, match="build"):
        _check(tmp_path, {"services": {"web": {"build": "https://example.com/r.git"}}})


def test_criterion_4_dockerfile(tmp_path: Path) -> None:
    (tmp_path / "target" / "app").mkdir(parents=True)
    _check(
        tmp_path, {"services": {"web": {"build": {"context": "app", "dockerfile": "Dockerfile"}}}}
    )
    for bad in ("../../etc/passwd", "/etc/passwd"):
        with pytest.raises(UsageError, match="dockerfile"):
            _check(
                tmp_path,
                {"services": {"web": {"build": {"context": "app", "dockerfile": bad}}}},
            )


@pytest.mark.parametrize(
    "key,value",
    [
        ("additional_contexts", {"x": "/Users"}),
        ("ssh", ["default"]),
        ("secrets", ["s"]),
        ("network", "host"),
        ("network", "default"),
    ],
)
def test_criterion_5_build_keys_refused(tmp_path: Path, key: str, value: Any) -> None:
    with pytest.raises(UsageError, match=f"build.*{key}|{key}.*build"):
        _check(tmp_path, {"services": {"web": {"build": {"context": ".", key: value}}}})


def test_criterion_5_plain_build_keys_pass(tmp_path: Path) -> None:
    _check(
        tmp_path,
        {
            "services": {
                "web": {
                    "build": {
                        "context": ".",
                        "dockerfile": "Dockerfile",
                        "args": {"A": "1"},
                        "target": "dev",
                    }
                }
            }
        },
    )


@pytest.mark.parametrize(
    "env_file",
    ["/etc/passwd", "../../x", ["/home/me/.aws/credentials"], [{"path": "/etc/passwd"}]],
)
def test_criterion_6_env_file_outside_refused(tmp_path: Path, env_file: Any) -> None:
    with pytest.raises(UsageError, match="env_file"):
        _check(tmp_path, _svc(env_file=env_file))


def test_criterion_6_env_file_inside_passes(tmp_path: Path) -> None:
    _check(tmp_path, _svc(env_file=".env"))
    _check(tmp_path, _svc(env_file=["a.env", {"path": "b.env", "required": False}]))


@pytest.mark.parametrize("section", ["secrets", "configs"])
def test_criterion_7_top_level_file(tmp_path: Path, section: str) -> None:
    for spec in ({"file": "~/.ssh/id_rsa"}, {"file": "/etc/passwd"}, {"file": "../../x"}):
        data = _svc()
        data[section] = {"s": spec}
        with pytest.raises(UsageError, match=section):
            _check(tmp_path, data)
    for spec in ({"environment": "HOME"}, {"external": True}):
        data = _svc()
        data[section] = {"s": spec}
        with pytest.raises(UsageError, match=section):
            _check(tmp_path, data)
    data = _svc()
    data[section] = {"s": {"file": "./secret.txt"}}
    _check(tmp_path, data)


def test_criterion_8_interpolation_refused(tmp_path: Path) -> None:
    cases = [
        {"services": {"web": {"build": "${CTX}"}}},
        {"services": {"web": {"build": {"context": ".", "dockerfile": "$DF"}}}},
        _svc(env_file="${HOME}/x"),
        {**_svc(), "secrets": {"s": {"file": "${HOME}/k"}}},
        {**_svc(), "configs": {"c": {"file": "$HOME/k"}}},
    ]
    for data in cases:
        with pytest.raises(UsageError, match="interpolation"):
            _check(tmp_path, data)


def test_criterion_9_extra_hosts(tmp_path: Path) -> None:
    for bad in (
        ["host.docker.internal:host-gateway"],
        {"h": "host-gateway"},
        ["host.docker.internal:1.2.3.4"],
    ):
        with pytest.raises(UsageError, match="extra_hosts"):
            _check(tmp_path, _svc(extra_hosts=bad))
    _check(tmp_path, _svc(extra_hosts=["db:10.0.0.5"]))


@pytest.mark.parametrize(
    "path",
    [
        "benchmark/crapi/compose.yaml",
        "benchmark/juice-shop/compose.yaml",
        "benchmark/railsgoat/compose.yaml",
        "benchmark/webgoat/compose.yaml",
        "examples/action-full-trial/compose.yaml",
    ],
)
def test_criterion_10_real_recipes_still_validate(path: str) -> None:
    file = REPO / path
    data = yaml.safe_load(file.read_text())
    validate_compose(Compose(file, file.parent, data), file.parent)


def test_criterion_11_sibling_mode_keeps_bind_refusal_and_new_checks(tmp_path: Path) -> None:
    with pytest.raises(UsageError, match="binds a host path"):
        _check(tmp_path, _svc(volumes=["./data:/data"]), sibling_mode=True)
    with pytest.raises(UsageError, match="cgroup_parent"):
        _check(tmp_path, _svc(cgroup_parent="/x"), sibling_mode=True)
    with pytest.raises(UsageError, match="build"):
        _check(tmp_path, {"services": {"web": {"build": "/Users"}}}, sibling_mode=True)


@pytest.mark.parametrize(
    "context",
    [
        "github.com/owner/repo",
        "github.com/owner/repo#main",
        "service:other",
        "target:other",
        "docker-image://alpine",
        "git@host:o/r",
        "git://host/o/r",
        "ssh://host/o/r",
        "http://host/ctx",
        "https://host/ctx.tar",
        "repo.git",
        "-",
    ],
)
@pytest.mark.parametrize("shape", ["string", "mapping"])
def test_criterion_3_non_local_contexts_refused(tmp_path: Path, context: str, shape: str) -> None:
    (tmp_path / "target").mkdir()
    build: Any = context if shape == "string" else {"context": context}
    with pytest.raises(UsageError, match=r"service 'web'.*build"):
        _check(tmp_path, {"services": {"web": {"build": build}}})


def test_criterion_3_missing_directory_refused_naming_it(tmp_path: Path) -> None:
    (tmp_path / "target").mkdir()
    with pytest.raises(UsageError, match=r"service 'web'.*build.*nope"):
        _check(tmp_path, {"services": {"web": {"build": "nope"}}})
