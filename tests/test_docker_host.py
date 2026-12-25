"""AD-100: `DOCKER_HOST` reaches `docker` invocations only, and only when it is valid."""

from __future__ import annotations

import stat
from pathlib import Path

import pytest

from assay.doctor import DoctorDeps, collect
from assay.runner import docker_host_problem, run_binary, tool_env

FAKE = '#!/bin/sh\nenv | grep -E "^(DOCKER_|SECRET)" | sort\n'


@pytest.fixture
def fake_bin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name in ("docker", "othertool"):
        f = bin_dir / name
        f.write_text(FAKE)
        f.chmod(f.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bin_dir}:/usr/bin:/bin")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("SECRET_TOKEN", "s3cret")
    monkeypatch.setenv("DOCKER_CONFIG", "/elsewhere")
    monkeypatch.setenv("DOCKER_CONTEXT", "other")
    return bin_dir


def test_docker_gets_only_docker_host(fake_bin, monkeypatch):
    monkeypatch.setenv("DOCKER_HOST", "unix:///Users/me/.colima/default/docker.sock")
    out = run_binary(["docker", "ps"])
    assert out.stdout.strip() == "DOCKER_HOST=unix:///Users/me/.colima/default/docker.sock"


def test_other_binaries_never_get_it(fake_bin, monkeypatch):
    monkeypatch.setenv("DOCKER_HOST", "unix:///var/run/docker.sock")
    assert run_binary(["othertool"]).stdout.strip() == ""
    assert "DOCKER_HOST" not in tool_env()


def test_streaming_path_also_passes_it(fake_bin, monkeypatch):
    monkeypatch.setenv("DOCKER_HOST", "tcp://10.0.0.5:2375")
    seen: list[str] = []
    run_binary(["docker", "ps"], on_line=lambda _s, line: seen.append(line))
    assert seen == ["DOCKER_HOST=tcp://10.0.0.5:2375"]


def test_unset_means_nothing_passed(fake_bin, monkeypatch):
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    assert run_binary(["docker", "ps"]).stdout.strip() == ""


@pytest.mark.parametrize(
    "value",
    [
        "",
        "unix://relative/path",
        "http://x",
        "tcp://",
        "unix:///a\nb",
        "tcp://h\x01",
        " unix:///a",
        "/var/run/docker.sock",
    ],
    ids=[
        "empty",
        "relative",
        "http",
        "no-host",
        "newline",
        "control",
        "leading-space",
        "bare-path",
    ],
)
def test_invalid_values_are_ignored(fake_bin, monkeypatch, value):
    monkeypatch.setenv("DOCKER_HOST", value)
    assert docker_host_problem(value) is not None
    assert run_binary(["docker", "ps"]).stdout.strip() == ""


@pytest.mark.parametrize("value", ["unix:///a/b.sock", "tcp://h:2375", "ssh://u@h"])
def test_valid_values(value):
    assert docker_host_problem(value) is None


def test_doctor_warns_about_an_invalid_value(monkeypatch, tmp_path):
    monkeypatch.setenv("ASSAY_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("DOCKER_HOST", "http://nope")
    report = collect(DoctorDeps(which=lambda _n: None))
    assert any("DOCKER_HOST is ignored" in w for w in report["warnings"])
