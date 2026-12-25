"""Opengrep (criteria 12-14): the pinned, hash-verified install, version and doctor rows."""

from __future__ import annotations

import hashlib
import io
import tarfile
from pathlib import Path

from assay import installer
from assay.installer import InstallDeps, Manifest, load_manifest, run_install
from assay.runner import Outcome
from assay.tools import opengrep
from assay.tools.locate import bin_dir, tools_dir
from tests.conftest import FakeRunner

RULES_DIR = "opengrep-rules-f1d2b562b414783763fd02a6ed2736eaed622efa"


def test_manifest_pin_and_hashes() -> None:
    spec = load_manifest().tools["opengrep"]
    assert (spec["version"], spec["kind"], spec["binary"]) == ("1.33.1", "binary", "opengrep")
    assert spec["optional"] is True
    assert set(spec["assets"]) == {"darwin-arm64", "darwin-amd64", "linux-arm64", "linux-amd64"}
    for asset in spec["assets"].values():
        assert asset["url"].startswith("https://github.com/opengrep/opengrep/releases/download/")
        assert "/v1.33.1/opengrep_" in asset["url"] and len(asset["sha256"]) == 64
    assert spec["assets"]["darwin-arm64"]["sha256"] == (
        "a17c1881bb40e3214266a7a291cf4f2ae3bc56c1715628b5712d2ec816bc3e2d"
    )
    assert spec["rules"]["url"].endswith("f1d2b562b414783763fd02a6ed2736eaed622efa.tar.gz")
    assert spec["rules"]["dir"] == RULES_DIR and len(spec["rules"]["sha256"]) == 64
    assert "opengrep" not in load_manifest().default_names()


def rules_tarball() -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        data = b"rules: []\n"
        info = tarfile.TarInfo(f"{RULES_DIR}/python/x.yaml")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def fake_deps(bad_binary: bool = False, bad_rules: bool = False) -> tuple[InstallDeps, list[str]]:
    binary, rules = b"#!/bin/sh\necho 1.33.1\n", rules_tarball()
    spec = dict(load_manifest().tools["opengrep"])
    spec["assets"] = {
        "darwin-arm64": {
            "url": "https://example.test/opengrep",
            "sha256": hashlib.sha256(b"other" if bad_binary else binary).hexdigest(),
        }
    }
    spec["rules"] = {
        **spec["rules"],
        "url": "https://example.test/rules.tgz",
        "sha256": hashlib.sha256(b"other" if bad_rules else rules).hexdigest(),
    }
    urls: list[str] = []

    def download(url: str, dest: Path) -> None:
        urls.append(url)
        dest.write_bytes(binary if url.endswith("opengrep") else rules)

    deps = InstallDeps(
        manifest=Manifest(
            {"schema": 1, "tools": {"opengrep": spec}}, installer.MANIFEST_PATH.parent
        ),
        downloader=download,
        machine=lambda: "darwin-arm64",
    )
    return deps, urls


def test_install_puts_binary_and_rules_in_place() -> None:
    deps, urls = fake_deps()
    lines: list[str] = []
    assert (
        run_install(["opengrep"], with_images=False, force=False, deps=deps, say=lines.append) == 0
    )
    assert urls == ["https://example.test/opengrep", "https://example.test/rules.tgz"]
    home = tools_dir() / "opengrep" / "1.33.1"
    assert (home / "opengrep").stat().st_mode & 0o111
    assert (home / "rules" / RULES_DIR / "python" / "x.yaml").is_file()
    assert (bin_dir() / "opengrep").resolve() == (home / "opengrep").resolve()
    assert opengrep.rules_root() == home / "rules" / RULES_DIR
    assert any(line.startswith("notice: Opengrep is LGPL-2.1") for line in lines)


def test_a_wrong_hash_installs_nothing() -> None:
    deps, _ = fake_deps(bad_binary=True)
    lines: list[str] = []
    code = run_install(["opengrep"], with_images=False, force=False, deps=deps, say=lines.append)
    assert code == 3 and any("sha256 mismatch" in line for line in lines)
    assert not (tools_dir() / "opengrep" / "1.33.1").exists()
    assert not (bin_dir() / "opengrep").exists()


def test_a_wrong_rules_hash_installs_nothing() -> None:
    deps, _ = fake_deps(bad_rules=True)
    lines: list[str] = []
    code = run_install(["opengrep"], with_images=False, force=False, deps=deps, say=lines.append)
    assert code == 3 and any("sha256 mismatch" in line for line in lines)
    assert not (tools_dir() / "opengrep" / "1.33.1").exists()
    assert not (bin_dir() / "opengrep").exists()
    assert opengrep.rules_root() is None


def test_rules_root_is_none_when_not_installed() -> None:
    assert opengrep.rules_root() is None


def test_version_and_doctor_rows() -> None:
    from assay.doctor import VERSION_ARGS, DoctorDeps, collect
    from assay.versions import VERSION_ARGV, tool_versions

    assert VERSION_ARGV["opengrep"] == ["opengrep", "--version"]
    assert VERSION_ARGS["opengrep"] == ["--version"]
    runner = FakeRunner({"opengrep": lambda argv: Outcome(0, "1.33.1\n")})
    assert tool_versions(runner)["opengrep"] == "1.33.1"
    report = collect(DoctorDeps(runner=runner, which=lambda n: None))
    row = next(t for t in report["tools"] if t["name"] == "opengrep")
    assert row["required"] is False and row["status"] == "missing"
    assert row["manifest_version"] == "1.33.1" and "opengrep" not in report["missing"]
