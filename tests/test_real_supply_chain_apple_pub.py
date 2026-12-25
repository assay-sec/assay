"""Real fetches for the Apple and pub packs. Opt-in: `uv run pytest -m real`."""

from __future__ import annotations

import pytest

from assay.supply_chain.code import stage
from assay.supply_chain.http import urllib_http
from assay.supply_chain.model import COCOAPODS, PUB, SWIFT, Dependency
from tests.conftest import FakeRunner

pytestmark = pytest.mark.real


def one(dep, tmp_path):
    (res,) = stage.analyze([dep], urllib_http, FakeRunner(), tmp_path / "c", tmp_path)
    return res


def test_real_swiftpm_commit_archive(tmp_path):
    """apple/swift-log 1.6.1 is commit 9cb486020ebf03bfa5b5df985387a14a98744537 (GitHub API)."""
    dep = Dependency(
        SWIFT,
        "github.com/apple/swift-log",
        "1.6.1",
        "Package.resolved",
        hash="9cb486020ebf03bfa5b5df985387a14a98744537",
    )
    res = one(dep, tmp_path)
    assert res.status == "analyzed" and res.verification.status == "match", res.reason
    assert "revision-pinned" in res.verification.note


def test_real_cocoapods_cdn_podspec_checksum(tmp_path):
    """Alamofire 5.8.0: the SPEC CHECKSUMS value in a public Podfile.lock (devMEremenko/
    XcodeBenchmark) is the sha1 of the CDN podspec JSON."""
    dep = Dependency(
        COCOAPODS,
        "Alamofire",
        "5.8.0",
        "Podfile.lock",
        hash="0e92e751b3e9e66d7982db43919d01f313b8eb91",
    )
    res = one(dep, tmp_path)
    assert res.status == "analyzed" and res.verification.status == "match", res.reason


def test_real_pub_archive_sha256(tmp_path):
    dep = Dependency(
        PUB,
        "characters",
        "1.4.1",
        "pubspec.lock",
        hash="faf38497bda5ead2a8c7615f4f7939df04333478bf32e4173fcb06d428b5716b",
    )
    res = one(dep, tmp_path)
    assert res.status == "analyzed" and res.verification.status == "match", res.reason
