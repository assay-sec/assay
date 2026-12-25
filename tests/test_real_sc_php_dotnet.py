"""Composer and NuGet against the real registries. Opt-in: `uv run pytest -m real`.

`psr/log` 3.0.2 (a 7 KB GitHub zipball, no `dist.shasum`) and `Newtonsoft.Json` 13.0.1 (nupkg,
`contentHash` recorded 2026-11-19 from the flat container and equal to the catalog `packageHash`,
https://api.nuget.org/v3/catalog0/data/2022.12.08.16.43.03/newtonsoft.json.13.0.1.json)."""

from __future__ import annotations

from pathlib import Path

import pytest

from assay.supply_chain.code import stage
from assay.supply_chain.http import urllib_http
from assay.supply_chain.model import NUGET, PACKAGIST, Dependency
from tests.conftest import FakeRunner

pytestmark = pytest.mark.real

LOG_COMMIT = "f16e1d5863e37f8d8c2a01719f5b34baa2b714d3"
NEWTONSOFT_HASH = (
    "g3MbZi6vBTeaI/hEbvR7vBETSd1DWLe9i1E4P+nPY34v5i94zqUqDXvdWC3G+7tYN9SnsdU9zzegrnRz4h7nsQ=="
)


def test_real_composer_dist_is_downloaded_and_revision_pinned(tmp_path: Path):
    dep = Dependency(PACKAGIST, "psr/log", "3.0.2", "composer.lock", hash=LOG_COMMIT)
    (res,) = stage.analyze([dep], urllib_http, FakeRunner(), tmp_path / "c", tmp_path)
    assert res.status == "analyzed", res.reason
    assert res.verification.status == "unverified"
    assert "revision-pinned" in res.verification.note
    assert res.signals == []


def test_real_composer_a_wrong_commit_is_a_mismatch(tmp_path: Path):
    dep = Dependency(PACKAGIST, "psr/log", "3.0.2", "composer.lock", hash="1" * 40)
    (res,) = stage.analyze([dep], urllib_http, FakeRunner(), tmp_path / "c", tmp_path)
    assert res.verification.status == "mismatch"


def test_real_nuget_nupkg_matches_the_content_hash(tmp_path: Path):
    dep = Dependency(NUGET, "Newtonsoft.Json", "13.0.1", "packages.lock.json", hash=NEWTONSOFT_HASH)
    (res,) = stage.analyze([dep], urllib_http, FakeRunner(), tmp_path / "c", tmp_path)
    assert res.status == "analyzed", res.reason
    assert res.verification.status == "match"
    assert [s.rule for s in res.signals] == []
