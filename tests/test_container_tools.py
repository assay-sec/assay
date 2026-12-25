"""doctor-container-tools (criteria 1-8): the container tools in `assay doctor`, `assay --version`
and the `assay install --tools` message. Fakes only: no Docker, no network."""

from __future__ import annotations

import json
import os
from pathlib import Path

from typer.testing import CliRunner

from assay import container_tools
from assay.cli import app
from assay.doctor import DoctorDeps, collect, render_text, run_doctor
from assay.dynamic import docker as images
from assay.dynamic.docker import DockerOps
from assay.hunt.box_image import LABEL_RECIPE, SOURCE_ROOT, recipe_digest
from assay.hunt.session import BOX_IMAGE
from assay.installer import Manifest
from assay.runner import Outcome

runner = CliRunner()
ALL_REFS = [t.image for t in container_tools.CONTAINER_TOOLS]


def info(ref: str, label: str | None = None) -> dict:
    labels = {container_tools.LABEL_VERSION: label} if label else None
    if "@" in ref:
        return {"id": "sha256:x", "tags": [], "digests": [ref], "labels": labels}
    return {"id": "sha256:x", "tags": [ref], "digests": [], "labels": labels}


class FakeOps:
    def __init__(self, present: dict[str, dict] | None, daemon: bool = True) -> None:
        self.present = present
        self.daemon = daemon
        self.inspected: list[list[str]] = []

    def daemon_ok(self) -> bool:
        return self.daemon

    def inspect_images(self, refs: list[str]) -> dict[str, dict] | None:
        self.inspected.append(list(refs))
        return self.present


def deps(ops: FakeOps, sqlmap_tree: bool = True, docker: bool = True) -> DoctorDeps:
    tools = {
        "trivy": {"version": "1", "kind": "x"},
        "sqlmap": {"version": "1.10.11", "kind": "x", "optional": True},
    }
    if sqlmap_tree:  # the copy `assay install` makes: ~/.assay/tools/bin/sqlmap
        exe = Path(os.environ["ASSAY_HOME"]) / "tools" / "bin" / "sqlmap"
        exe.parent.mkdir(parents=True, exist_ok=True)
        exe.write_text("#!/bin/sh\n")
        exe.chmod(0o755)
    return DoctorDeps(
        manifest=Manifest({"schema": 1, "tools": tools}, Path("/nonexistent")),
        runner=lambda argv, **kw: Outcome(0, "tool 1.2.3\n"),
        which=lambda n: f"/usr/bin/{n}" if docker or n != "docker" else None,
        docker=lambda r: ops,
    )


def everything() -> dict[str, dict]:
    found = {ref: info(ref) for ref in ALL_REFS}
    found[BOX_IMAGE]["labels"] = {LABEL_RECIPE: recipe_digest(SOURCE_ROOT)}  # current
    return found


def test_pinned_references_and_order() -> None:  # criterion 1
    assert [t.name for t in container_tools.CONTAINER_TOOLS] == [
        "zap",
        "nuclei",
        "curl",
        "sqlmap",
        "attack-box",
        "canary",
    ]
    assert images.ZAP_IMAGE in ALL_REFS and BOX_IMAGE == "assay-attack-box:0.1.0"
    assert images.SQLMAP_IMAGE in ALL_REFS


def test_doctor_rows_all_present_and_one_missing() -> None:  # criterion 1
    ops = FakeOps(everything())
    report = collect(deps(ops))
    rows = {r["name"]: r for r in report["container_tools"]}
    assert [r["status"] for r in rows.values()] == ["ok"] * 6
    assert rows["zap"]["image"] == images.ZAP_IMAGE
    assert ops.inspected == [ALL_REFS]  # criterion 6: one call with every reference

    found = everything()
    del found[images.NUCLEI_IMAGE]
    rows = {r["name"]: r for r in collect(deps(FakeOps(found)))["container_tools"]}
    assert rows["nuclei"]["status"] == "missing"
    assert rows["nuclei"]["hint"] == "assay install --images"
    assert rows["zap"]["hint"] is None


def test_missing_images_never_change_exit_or_ready_line() -> None:  # criterion 2
    code, text = run_doctor(False, deps(FakeOps({})))
    assert code == 0
    assert text.splitlines()[-1] == "ready: every required tool is installed"
    assert "missing" in text and "assay install --images" in text
    code_json, out = run_doctor(True, deps(FakeOps({})))
    assert code_json == 0 and json.loads(out)["ready"] is True


def test_daemon_unreachable_is_said_not_a_failure() -> None:  # criterion 3
    ops = FakeOps(None, daemon=False)
    report = collect(deps(ops))
    assert ops.inspected == []
    assert all(r["status"] == "unknown" and r["present"] is None for r in report["container_tools"])
    assert "Docker daemon not reachable" in render_text(report)
    assert report["ready"] is True
    no_docker = collect(deps(FakeOps(None), docker=False))
    assert {r["status"] for r in no_docker["container_tools"]} == {"unknown"}


def test_inspect_failing_midway_is_unknown() -> None:  # criterion 3
    report = collect(deps(FakeOps(None)))
    assert {r["status"] for r in report["container_tools"]} == {"unknown"}


def test_sqlmap_needs_image_and_tree() -> None:  # criterion 4
    rows = {
        r["name"]: r
        for r in collect(deps(FakeOps(everything()), sqlmap_tree=False))["container_tools"]
    }
    assert rows["sqlmap"]["status"] == "missing" and rows["sqlmap"]["tree"] is False
    assert rows["sqlmap"]["hint"] == "assay install --tools sqlmap"
    found = everything()
    del found[images.SQLMAP_IMAGE]
    rows = {
        r["name"]: r for r in collect(deps(FakeOps(found), sqlmap_tree=False))["container_tools"]
    }
    assert rows["sqlmap"]["hint"] == "assay install --images and assay install --tools sqlmap"
    ok = collect(deps(FakeOps(everything())))["container_tools"]
    assert next(r for r in ok if r["name"] == "sqlmap")["status"] == "ok"


def test_version_values() -> None:  # criterion 5
    found = everything()
    found[images.NUCLEI_IMAGE] = info(images.NUCLEI_IMAGE, "3.11.1")
    v = container_tools.container_versions(FakeOps(found), "1.10.11")
    assert v["zap"] == "9624669db72f"
    assert v["nuclei"] == "3.11.1"
    assert v["sqlmap"] == "1.10.11"
    assert v["attack-box"] == "0.1.0"
    assert container_tools.container_versions(FakeOps(found), None)["sqlmap"] is None
    gone = container_tools.container_versions(FakeOps(None), "1.10.11")
    assert set(gone.values()) == {None}


def _version_output(monkeypatch, versions: dict[str, str | None]) -> list[str]:
    monkeypatch.setattr("assay.versions.tool_versions", lambda: {"trivy": "0.74.0"})
    monkeypatch.setattr("assay.versions.container_tool_versions", lambda **kw: versions)
    monkeypatch.setattr("assay.versions.installed_sqlmap_version", lambda: "1.10.11")
    return runner.invoke(app, ["--version"]).output.splitlines()


def test_version_text_lines(monkeypatch) -> None:  # criterion 5
    lines = _version_output(
        monkeypatch,
        {
            "zap": "9624669db72f",
            "nuclei": None,
            "curl": None,
            "sqlmap": "1.10.11",
            "attack-box": "0.1.0",
        },
    )
    assert lines[1] == "trivy 0.74.0"
    assert lines[2:] == [
        "zap 9624669db72f (container)",
        "nuclei not installed",
        "curl not installed",
        "sqlmap 1.10.11 (container)",
        "attack-box 0.1.0 (container)",
    ]


def test_inspect_images_parses_one_call_and_matches_by_digest() -> None:  # criteria 5, 6
    calls: list[tuple[list[str], float]] = []
    line = json.dumps(
        {
            "id": "sha256:1",
            "tags": ["python:3.12-slim-bookworm"],
            "digests": [images.SQLMAP_IMAGE.replace("python:3.12-slim-bookworm", "python")],
            "labels": None,
        }
    )

    def run(argv, *, timeout=0, **kw):
        calls.append((list(argv), timeout))
        return Outcome(1, line + "\n", "Error response from daemon: No such image: x\n")

    got = DockerOps(run).inspect_images(ALL_REFS)
    assert list(got or {}) == [images.SQLMAP_IMAGE]
    assert len(calls) == 1 and calls[0][1] == 10.0
    assert calls[0][0][:3] == ["docker", "image", "inspect"]
    assert "pull" not in calls[0][0] and "run" not in calls[0][0]


def test_inspect_images_no_docker_or_timeout_is_none() -> None:  # criterion 6
    assert DockerOps(lambda a, **k: Outcome(127, missing=True)).inspect_images(ALL_REFS) is None
    assert DockerOps(lambda a, **k: Outcome(1, timed_out=True)).inspect_images(ALL_REFS) is None
    refused = Outcome(1, "", "Cannot connect to the Docker daemon")
    assert DockerOps(lambda a, **k: refused).inspect_images(ALL_REFS) is None
    none_here = Outcome(1, "", "Error response from daemon: No such image: a")
    assert DockerOps(lambda a, **k: none_here).inspect_images(ALL_REFS) == {}


# -- install --tools (criteria 7, 8) ------------------------------------------------------------


def _install(monkeypatch, name: str) -> tuple[int, str]:
    from assay import installer

    def boom(*a, **k):
        raise AssertionError("nothing may be pulled or installed")

    monkeypatch.setattr(installer, "default_deps", boom)
    monkeypatch.setattr(installer, "install_images", boom)
    manifest = Manifest({"schema": 1, "tools": {"trivy": {"version": "1", "kind": "x"}}}, Path("."))
    code = installer.run_install(
        [name],
        with_images=False,
        force=False,
        deps=type("D", (), {"manifest": manifest})(),
    )
    return code, ""


def test_install_container_tool_names_the_image_route(monkeypatch, capsys) -> None:  # criterion 7
    for name in ("zap", "nuclei", "curl", "attack-box"):
        code, _ = _install(monkeypatch, name)
        err = capsys.readouterr().err
        assert code == 2
        assert err.strip() == (
            f"assay: error: {name} runs as a container image, not a binary: install it with "
            "`assay install --images` (needs 15 GB free)"
        )


def test_install_other_unknown_name_keeps_old_message(monkeypatch, capsys) -> None:  # criterion 7
    code, _ = _install(monkeypatch, "nope")
    assert code == 2
    assert "unknown tool 'nope'; valid tools: trivy" in capsys.readouterr().err


def test_install_help_names_the_container_tools() -> None:  # criterion 8
    out = " ".join(
        runner.invoke(app, ["install", "--help"], terminal_width=200)
        .output.replace("│", " ")
        .split()
    )
    assert "zap, nuclei, curl and attack-box run as container images" in out
