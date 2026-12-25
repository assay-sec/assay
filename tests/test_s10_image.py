"""S10: the Docker image (criteria 65-70). Rule tests need no Docker; the `docker`-marked tests
build the image and run it for real."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

import pytest
import yaml

from assay import __version__
from assay.config import OPT_IN_TOOLS, TOOLS, FileConfig, ScanOptions, UsageError, default_tools
from assay.scan import Deps, Environment, detect_environment, merge_options
from tests.conftest import (
    EMPTY_TRIVY,
    FakeRunner,
    default_handlers,
    gitleaks_handler,
    run_cli,
    trivy_handler,
)
from tests.test_s5_dynamic import (
    ASSAY_YAML,
    COMPOSE,
    FakeClock,
    FakeDocker,
    entry,
    scan,
    trivy_with_image,
)

REPO = Path(__file__).resolve().parent.parent
DOCKERFILE = REPO / "docker" / "assay" / "Dockerfile"
IMAGE_TOOLS = "trivy,gitleaks,trufflehog,semgrep,zap,nuclei"


def in_image(monkeypatch: pytest.MonkeyPatch, socket: bool) -> None:
    monkeypatch.setenv("ASSAY_IN_IMAGE", "1")
    monkeypatch.setenv("ASSAY_DEFAULT_TOOLS", IMAGE_TOOLS)
    from assay import scan as scan_module

    path = Path(tempfile.mkdtemp()) / "docker.sock"
    if socket:
        path.touch()
    monkeypatch.setattr(scan_module, "DOCKER_SOCKET", str(path))


def plain(tmp_path: Path) -> Path:
    target = tmp_path / "t"
    target.mkdir()
    (target / "app.js").write_text("1\n")
    return target


def write_recipe(target: Path, volumes: list[str]) -> None:
    data = yaml.safe_load(COMPOSE)
    data["services"]["db"]["volumes"] = volumes
    (target / "compose.yaml").write_text(yaml.safe_dump(data))
    (target / "assay.yaml").write_text(ASSAY_YAML)


# criterion 65 (the shape of the image; the equivalence run is in the docker tests below)
def test_dockerfile_pins_every_tool_and_has_the_entrypoint():
    text = DOCKERFILE.read_text()
    for pin in (
        "TRIVY_VERSION=0.74.0",
        "GITLEAKS_VERSION=8.30.1",
        "TRUFFLEHOG_VERSION=3.97.5",
        "NUCLEI_VERSION=3.11.1",
        "SEMGREP_VERSION=1.176.0",
        "@sha256:",
        "sha256sum -c",
        "WORKDIR /src",
        "safe.directory /src",
    ):
        assert pin in text
    assert "safe.directory '*'" not in text  # AD-274
    assert 'ENTRYPOINT ["assay"]' in text
    assert f"ASSAY_DEFAULT_TOOLS={IMAGE_TOOLS}" in text


def test_dockerfile_copies_every_file_the_wheel_build_needs():
    project = tomllib.loads((REPO / "pyproject.toml").read_text())
    wheel = project["tool"]["hatch"]["build"]["targets"]["wheel"]
    readme = project["tool"]["hatch"]["metadata"]["hooks"]["fancy-pypi-readme"]["fragments"][0][
        "path"
    ]
    needed = {"pyproject.toml", readme, *project["project"]["license-files"]}
    needed |= {str(Path(p).parts[0]) for p in (*wheel["packages"], *wheel["force-include"])}
    copied: set[str] = set()
    for line in DOCKERFILE.read_text().splitlines():
        words = line.split()
        if words[:1] == ["COPY"] and words[-1].startswith("/build"):
            copied |= set(words[1:-1])
    assert needed <= copied


# criterion 66
def test_tools_subset_runs_only_those_and_skips_the_rest_as_disabled(tmp_path: Path):
    out = tmp_path / "f.json"
    opts = ScanOptions(target=str(plain(tmp_path)), out=out, tools=["trivy", "gitleaks"])
    clean = {
        "trivy": trivy_handler(EMPTY_TRIVY),
        "gitleaks": gitleaks_handler("[]", rc=0),
    }
    result = run_cli(opts, FakeRunner(clean))
    doc = json.loads(out.read_text())
    assert result.code == 0
    for tool in ("semgrep", "trufflehog", "codeql"):
        e = next(c for c in doc["coverage"] if c["tool"] == tool)
        assert (e["status"], e["reason"]) == ("skipped", "disabled")


def test_unknown_tool_name_is_exit_2():
    from typer.testing import CliRunner

    from assay.cli import app

    result = CliRunner().invoke(app, ["scan", ".", "--tools", "trivy,nope"])
    assert result.exit_code == 2


# criterion 67
def test_default_tools_without_the_env_var_is_every_tool_but_the_opt_in_ones(
    monkeypatch: pytest.MonkeyPatch,
):
    # sqlmap-dast (AD-188): the opt-in tools are valid names that no default includes
    monkeypatch.delenv("ASSAY_DEFAULT_TOOLS", raising=False)
    assert default_tools() == [t for t in TOOLS if t not in OPT_IN_TOOLS]


def test_default_tools_in_the_image_leaves_codeql_out(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("ASSAY_DEFAULT_TOOLS", IMAGE_TOOLS)
    assert "codeql" not in default_tools()
    assert "codeql" not in ScanOptions(target=".").tools


def test_invalid_default_tools_env_is_a_usage_error(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("ASSAY_DEFAULT_TOOLS", "trivy,bogus")
    with pytest.raises(UsageError):
        default_tools()


def test_image_ledger_has_codeql_skipped_disabled(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    in_image(monkeypatch, socket=False)
    out = tmp_path / "f.json"
    opts = ScanOptions(target=str(plain(tmp_path)), out=out)
    result = run_cli(opts, FakeRunner(default_handlers()))
    doc = json.loads(out.read_text())
    e = next(c for c in doc["coverage"] if c["tool"] == "codeql")
    assert (e["status"], e["reason"]) == ("skipped", "disabled")
    assert result.code != 2


def test_assay_yaml_tools_wins_over_the_image_default(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("ASSAY_DEFAULT_TOOLS", IMAGE_TOOLS)
    opts = merge_options(ScanOptions(target="."), FileConfig(tools=["codeql", "trivy"]), set())
    assert opts.tools == ["codeql", "trivy"]


# environment detection
def test_environment_on_a_host(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("ASSAY_IN_IMAGE", raising=False)
    assert detect_environment() == Environment(in_container=False, docker_socket=True)


@pytest.mark.parametrize("socket", [True, False])
def test_environment_in_the_image_follows_the_socket(monkeypatch: pytest.MonkeyPatch, socket: bool):
    in_image(monkeypatch, socket)
    assert detect_environment() == Environment(in_container=True, docker_socket=socket)
    assert Deps().environment == Environment(in_container=True, docker_socket=socket)


# criterion 68
def test_no_socket_skips_dynamic_even_with_a_recipe_and_exit_is_unaffected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    in_image(monkeypatch, socket=False)
    target = plain(tmp_path)
    write_recipe(target, ["dbdata:/var/lib/postgresql/data"])
    docker = FakeDocker()
    out = tmp_path / "f.json"
    opts = ScanOptions(
        target=str(target), out=out, tools=["trivy", "zap", "nuclei"], trust_repo_recipe=True
    )
    result = run_cli(opts, trivy_with_image(), docker=docker, clock=FakeClock())
    doc = json.loads(out.read_text())
    for tool, kind in (("zap", "dast"), ("nuclei", "dast"), ("trivy", "image")):
        e = entry(doc, tool, kind)
        assert (e["status"], e["reason"]) == ("skipped", "docker socket not mounted")
    assert result.code == 0
    assert docker.calls == []


# criterion 69 (same guarantees as 33-35)
def test_socket_mounted_runs_the_dynamic_stage_on_an_internal_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    in_image(monkeypatch, socket=True)
    target = plain(tmp_path)
    write_recipe(target, ["dbdata:/var/lib/postgresql/data"])
    clock = FakeClock()
    docker = FakeDocker(clock=clock)
    doc, result = scan(target, tmp_path, docker, clock=clock)
    assert result.code != 2, result.err
    assert entry(doc, "zap", "dast")["status"] == "ran"
    composed = yaml.safe_load(docker.compose_file)
    assert composed["networks"] == {"assay_internal": {"external": True, "name": docker.network}}
    for svc in composed["services"].values():
        assert "ports" not in svc


@pytest.mark.parametrize("volume", ["./init:/x", "../other:/x", "/etc:/x:ro"])
def test_sibling_mode_refuses_host_binds_before_any_container(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, volume: str
):
    in_image(monkeypatch, socket=True)
    target = plain(tmp_path)
    write_recipe(target, [volume])
    docker = FakeDocker()
    doc, result = scan(target, tmp_path, docker)
    assert result.code == 2
    assert doc is None
    assert "inside the assay image" in result.err
    assert docker.calls == []


def test_sibling_mode_still_refuses_privileged_services(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    in_image(monkeypatch, socket=True)
    target = plain(tmp_path)
    write_recipe(target, ["dbdata:/d"])
    data = yaml.safe_load((target / "compose.yaml").read_text())
    data["services"]["bad"] = {"image": "x", "privileged": True}
    (target / "compose.yaml").write_text(yaml.safe_dump(data))
    docker = FakeDocker()
    _doc, result = scan(target, tmp_path, docker)
    assert result.code == 2
    assert docker.calls == []


# criterion 70 (the probes; the real image is checked below)
def test_version_lists_assay_and_each_tool_and_findings_record_versions(tmp_path: Path):
    from typer.testing import CliRunner

    from assay.cli import app

    text = CliRunner().invoke(app, ["--version"]).output
    lines = text.splitlines()
    assert lines[0] == f"assay {__version__}"
    for tool in ("trivy", "gitleaks", "trufflehog", "semgrep", "nuclei", "docker"):
        assert any(line.startswith(f"{tool} ") for line in lines)
    out = tmp_path / "f.json"
    opts = ScanOptions(target=str(plain(tmp_path)), out=out, tools=["trivy"])
    run_cli(opts, FakeRunner(default_handlers()))
    assert {"name": "trivy", "version": "0.74.0"} in json.loads(out.read_text())["tools"]


# ---- real image (opt-in: uv run pytest -m docker tests/test_s10_image.py) ----
TAG = f"assay:{__version__}"
REAL_TOOLS = "trivy,gitleaks,trufflehog,semgrep"


@pytest.fixture(scope="module")
def image() -> str:
    build = subprocess.run(
        ["docker", "build", "-f", str(DOCKERFILE), "-t", TAG, str(REPO)],
        capture_output=True,
        text=True,
    )
    assert build.returncode == 0, build.stderr[-2000:]
    return TAG


@pytest.fixture
def shared_tmp() -> Path:
    """A scratch directory the Docker VM can mount (the system temp dir may not be shared)."""
    base = REPO / ".tools" / "image-tests"
    base.mkdir(parents=True, exist_ok=True)
    path = Path(tempfile.mkdtemp(dir=base))
    yield path
    shutil.rmtree(path, ignore_errors=True)


def ids(path: Path) -> tuple[list[str], int]:
    doc = json.loads(path.read_text())
    return sorted(f["id"] for f in doc["findings"]), doc["run"]["exit_code"]


def docker_run(image: str, target: Path, *args: str) -> subprocess.CompletedProcess[str]:
    argv = ["docker", "run", "--rm", "-v", f"{target}:/src", image, *args]
    return subprocess.run(argv, capture_output=True, text=True)


@pytest.mark.docker
def test_image_and_host_cli_agree_on_ids_and_exit_code(image: str, shared_tmp: Path):
    target = shared_tmp / "target"
    target.mkdir()
    lock = {
        "name": "x",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "x", "version": "1.0.0", "dependencies": {"lodash": "4.17.15"}},
            "node_modules/lodash": {"version": "4.17.15"},
        },
    }
    (target / "package-lock.json").write_text(json.dumps(lock))
    (target / "package.json").write_text(
        json.dumps({"name": "x", "version": "1.0.0", "dependencies": {"lodash": "4.17.15"}})
    )
    (target / "app.py").write_text("import os\nos.system(input())\n")
    host_out = shared_tmp / "host.json"
    host_argv = [sys.executable, "-m", "assay", "scan", str(target), "--out", str(host_out)]
    host_argv += ["--no-verification", "--tools", REAL_TOOLS]
    host = subprocess.run(host_argv, capture_output=True, text=True)
    box = docker_run(
        image,
        target,
        *["scan", "/src", "--out", "/src/out/findings.json", "--no-verification"],
        *["--tools", REAL_TOOLS],
    )
    assert box.returncode == host.returncode, (box.stderr, host.stderr)
    box_ids, box_code = ids(target / "out" / "findings.json")
    host_ids, host_code = ids(host_out)
    assert box_ids == host_ids
    assert box_code == host_code
    assert box_ids  # the comparison is not vacuous


@pytest.mark.docker
def test_image_defaults_skip_codeql_and_no_socket_skips_dynamic(image: str, shared_tmp: Path):
    target = plain(shared_tmp)
    (target / "compose.yaml").write_text("services:\n  web:\n    image: nginx:1.27-alpine\n")
    (target / "assay.yaml").write_text("run:\n  compose: compose.yaml\n  base_url: http://web:80\n")
    docker_run(
        *[image, target, "scan", "/src", "--out", "/src/out/findings.json"],
        *["--no-verification", "--trust-repo-recipe"],
    )
    doc = json.loads((target / "out" / "findings.json").read_text())
    codeql = next(c for c in doc["coverage"] if c["tool"] == "codeql")
    assert (codeql["status"], codeql["reason"]) == ("skipped", "disabled")
    for tool, kind in (("zap", "dast"), ("nuclei", "dast"), ("trivy", "image")):
        e = entry(doc, tool, kind)
        assert (e["status"], e["reason"]) == ("skipped", "docker socket not mounted")


@pytest.mark.docker
def test_image_version_prints_assay_and_each_pinned_tool(image: str):
    out = subprocess.run(
        ["docker", "run", "--rm", image, "--version"], capture_output=True, text=True
    ).stdout
    lines = out.splitlines()
    assert lines[0] == f"assay {__version__}"
    for expected in ("trivy 0.74.0", "gitleaks 8.30.1", "trufflehog 3.97.5"):
        assert expected in lines
    assert "semgrep 1.176.0" in lines
    assert "nuclei 3.11.1" in lines
    assert any(line.startswith("docker 28.") for line in lines)
    assert "codeql not installed" in lines


def assay_docker_names() -> set[str]:
    """Names of the `assay-*` containers, networks and volumes the daemon holds right now."""
    listings = {
        "container": ["docker", "ps", "-a", "--format", "{{.Names}}"],
        "network": ["docker", "network", "ls", "--format", "{{.Name}}"],
        "volume": ["docker", "volume", "ls", "--format", "{{.Name}}"],
    }
    names: set[str] = set()
    for noun, argv in listings.items():
        out = subprocess.run(argv, capture_output=True, text=True).stdout.split()
        names |= {f"{noun}:{n}" for n in out if n.startswith("assay-")}
    return names


def internal_flag(network: str) -> str:
    argv = ["docker", "network", "inspect", network, "--format", "{{.Internal}}"]
    return subprocess.run(argv, capture_output=True, text=True).stdout.strip()


# criterion 69 for real: the dynamic stage inside the image, sibling containers over the socket
@pytest.mark.docker
def test_image_with_socket_runs_the_dynamic_stage_on_an_internal_network_and_cleans_up(
    image: str, shared_tmp: Path
):
    target = plain(shared_tmp)
    (target / "compose.yaml").write_text("services:\n  web:\n    image: nginx:1.27-alpine\n")
    (target / "assay.yaml").write_text(
        "run:\n  compose: compose.yaml\n  base_url: http://web:80\n"
        "  ready: {path: /, status: 200, timeout_s: 60}\n"
    )
    before = assay_docker_names()
    argv = ["docker", "run", "--rm", "-v", "/var/run/docker.sock:/var/run/docker.sock"]
    argv += ["-v", f"{target}:/src", image, "scan", "/src", "--no-verification"]
    argv += ["--trust-repo-recipe"]
    argv += ["--out", "/src/out/findings.json"]
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    internal: dict[str, bool] = {}
    while proc.poll() is None:
        for net in assay_docker_names():
            name = net.removeprefix("network:")
            if net.startswith("network:") and net not in before and name not in internal:
                flag = internal_flag(name)
                if flag:
                    internal[name] = flag == "true"
    _out, err = proc.communicate()
    doc = json.loads((target / "out" / "findings.json").read_text())
    for tool, kind in (("zap", "dast"), ("nuclei", "dast"), ("trivy", "image")):
        e = entry(doc, tool, kind)
        assert e["status"] == "ran", (tool, e, err[-2000:])
    assert internal, "no assay network was seen while the scan ran"
    assert all(internal.values()), internal
    assert assay_docker_names() <= before
