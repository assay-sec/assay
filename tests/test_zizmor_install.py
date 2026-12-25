"""zizmor install, version and doctor (criteria 15-17)."""

from __future__ import annotations

from assay.installer import load_manifest
from tests.conftest import FakeRunner
from tests.test_zizmor import handler


def test_manifest_pin_and_hashes() -> None:
    manifest = load_manifest()
    spec = manifest.tools["zizmor"]
    assert (spec["version"], spec["kind"], spec["binary"]) == ("1.32.0", "venv", "bin/zizmor")
    text = (manifest.root / spec["requirements"]).read_text(encoding="utf-8")
    assert "zizmor==1.32.0" in text and text.count("--hash=sha256:") == 12
    assert "zizmor" in manifest.default_names()


def test_version_lists_zizmor() -> None:
    from assay.versions import VERSION_ARGV, tool_versions

    assert VERSION_ARGV["zizmor"] == ["zizmor", "--version"]
    runner = FakeRunner({"zizmor": handler("[]", 0)})
    assert tool_versions(runner)["zizmor"] == "1.32.0"


def test_doctor_lists_zizmor() -> None:
    from assay.doctor import VERSION_ARGS

    assert VERSION_ARGS["zizmor"] == ["--version"]
