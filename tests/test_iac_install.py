"""Checkov and kube-linter (S2, criterion 17): pinned, hash-verified installs, version and doctor
rows, and neither engine in the image or the default tools."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from assay import installer
from assay.config import default_tools
from assay.installer import InstallDeps, Manifest, load_manifest, run_install
from assay.runner import Outcome
from assay.tools.locate import bin_dir, tools_dir
from tests.conftest import FakeRunner

ROOT = Path(__file__).resolve().parent.parent


def test_checkov_manifest_entry_is_a_hashed_venv() -> None:
    manifest = load_manifest()
    spec = manifest.tools["checkov"]
    assert (spec["version"], spec["kind"], spec["binary"]) == ("3.4.3", "venv", "bin/checkov")
    assert spec["optional"] is True and "checkov" not in manifest.default_names()
    text = (manifest.root / spec["requirements"]).read_text()
    pins = re.findall(r"^([A-Za-z0-9_.\-\[\]]+)==\S+ \\$", text, re.M)
    assert "checkov==3.4.3 \\" in text and len(pins) > 60
    assert text.count("--hash=sha256:") >= len(pins)  # every transitive package carries a hash
    assert "boto3" in pins and not any(
        line.startswith("--index-url") or line.startswith("--extra-index-url")
        for line in text.splitlines()
    )


def test_kube_linter_manifest_entry_has_a_sha256_per_platform() -> None:
    manifest = load_manifest()
    spec = manifest.tools["kube-linter"]
    assert (spec["version"], spec["kind"], spec["binary"]) == ("0.8.3", "binary", "kube-linter")
    assert spec["optional"] is True and "kube-linter" not in manifest.default_names()
    assert set(spec["assets"]) == {"darwin-arm64", "darwin-amd64", "linux-arm64", "linux-amd64"}
    for key, asset in spec["assets"].items():
        base = "https://github.com/stackrox/kube-linter/releases/download/v0.8.3/kube-linter-"
        assert asset["url"].startswith(base), key
        assert re.fullmatch(r"[0-9a-f]{64}", asset["sha256"]), key
    assert spec["assets"]["darwin-arm64"]["sha256"] == (
        "662277a6a267ba2cb1371b56539a371872ef142b196fa0d87195e4213773cdf8"
    )
    assert spec["assets"]["linux-amd64"]["url"].endswith("/kube-linter-linux")


def test_neither_engine_is_a_default_tool_or_in_the_image() -> None:
    assert not {"checkov", "kube-linter"} & set(default_tools())
    dockerfile = (ROOT / "docker/assay/Dockerfile").read_text(encoding="utf-8").lower()
    assert "checkov" not in dockerfile and "kube-linter" not in dockerfile


def kube_deps(bad: bool = False) -> tuple[InstallDeps, list[str]]:
    binary = b"#!/bin/sh\necho 0.8.3\n"
    spec = dict(load_manifest().tools["kube-linter"])
    spec["assets"] = {
        "darwin-arm64": {
            "url": "https://example.test/kube-linter",
            "sha256": hashlib.sha256(b"other" if bad else binary).hexdigest(),
        }
    }
    urls: list[str] = []

    def download(url: str, dest: Path) -> None:
        urls.append(url)
        dest.write_bytes(binary)

    deps = InstallDeps(
        manifest=Manifest(
            {"schema": 1, "tools": {"kube-linter": spec}}, installer.MANIFEST_PATH.parent
        ),
        downloader=download,
        machine=lambda: "darwin-arm64",
    )
    return deps, urls


def test_kube_linter_install_verifies_the_hash() -> None:
    deps, urls = kube_deps()
    lines: list[str] = []
    assert (
        run_install(["kube-linter"], with_images=False, force=False, deps=deps, say=lines.append)
        == 0
    )
    home = tools_dir() / "kube-linter" / "0.8.3"
    assert (home / "kube-linter").stat().st_mode & 0o111
    assert (bin_dir() / "kube-linter").resolve() == (home / "kube-linter").resolve()
    assert urls == ["https://example.test/kube-linter"]
    assert any(line.startswith("notice: kube-linter is Apache-2.0") for line in lines)


def test_a_wrong_kube_linter_hash_installs_nothing() -> None:
    deps, _ = kube_deps(bad=True)
    lines: list[str] = []
    code = run_install(["kube-linter"], with_images=False, force=False, deps=deps, say=lines.append)
    assert code == 3 and any("sha256 mismatch" in line for line in lines)
    assert not (tools_dir() / "kube-linter" / "0.8.3").exists()
    assert not (bin_dir() / "kube-linter").exists()


def test_checkov_install_runs_uv_with_require_hashes(tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def runner(argv, **_kw):
        calls.append(list(argv))
        if list(argv)[1:3] == ["venv", "--no-python-downloads"]:
            target = Path(argv[-1]) / "bin"
            target.mkdir(parents=True)
            (target / "checkov").write_text("#!/bin/sh\necho 3.4.3\n")
            (target / "checkov").chmod(0o755)
            (target / "python").write_text("")
        return Outcome(0, "", "")

    deps = InstallDeps(
        manifest=load_manifest(),
        runner=runner,
        which=lambda name: "/usr/bin/uv" if name == "uv" else None,
        machine=lambda: "darwin-arm64",
    )
    lines: list[str] = []
    assert (
        run_install(["checkov"], with_images=False, force=False, deps=deps, say=lines.append) == 0
    )
    pip = next(c for c in calls if c[1:3] == ["pip", "install"])
    assert "--require-hashes" in pip and pip[-1].endswith("requirements/checkov-3.4.3.txt")
    assert any(line.startswith("notice: Checkov is Apache-2.0") for line in lines)


def test_version_and_doctor_rows() -> None:
    from assay.doctor import VERSION_ARGS, DoctorDeps, collect
    from assay.versions import VERSION_ARGV, tool_versions

    assert VERSION_ARGV["checkov"] == ["checkov", "--version"]
    assert VERSION_ARGV["kube-linter"] == ["kube-linter", "version"]
    assert VERSION_ARGS["checkov"] == ["--version"] and VERSION_ARGS["kube-linter"] == ["version"]
    runner = FakeRunner(
        {
            "checkov": lambda argv: Outcome(0, "3.4.3\n"),
            "kube-linter": lambda argv: Outcome(0, "0.8.3\n"),
        }
    )
    versions = tool_versions(runner)
    assert versions["checkov"] == "3.4.3" and versions["kube-linter"] == "0.8.3"
    report = collect(DoctorDeps(runner=runner, which=lambda n: None))
    for name, pin in (("checkov", "3.4.3"), ("kube-linter", "0.8.3")):
        row = next(t for t in report["tools"] if t["name"] == name)
        assert row["required"] is False and row["status"] == "missing"
        assert row["manifest_version"] == pin and name not in report["missing"]
