"""osv-native S4: the opt-in offline OSV database (criteria 24-28)."""

from __future__ import annotations

import io
import json
import zipfile
from datetime import date
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from assay.cli import app
from assay.config import ScanOptions, load_config
from assay.intel import fetch, update
from assay.intel.store import Store, vulndb_dir
from assay.osvscan import offline
from assay.supply_chain.http import Response
from assay.tools import osv as osv_tool
from tests.conftest import FakeRunner, run_cli
from tests.osv_support import FakeOsv, ctx_with, dep, load_fixture

GHSA = "GHSA-c7j3-jq7p-v3pr"
BUCKET = "osv-vulnerabilities.storage.googleapis.com"


def make_zip(records: dict[str, dict[str, Any]]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for rid, rec in records.items():
            z.writestr(f"{rid}.json", json.dumps(rec))
    return out.getvalue()


class Bucket:
    """Stands in for the OSV public bucket: `dumps` maps an ecosystem to its all.zip bytes."""

    def __init__(self, dumps: dict[str, bytes], fail: set[str] | None = None):
        self.dumps, self.fail, self.urls = dumps, fail or set(), []

    def __call__(self, method: str, url: str, body: bytes | None, headers: Any) -> Response:
        self.urls.append(url)
        eco = url.split("/")[-2]
        if eco in self.fail or eco not in self.dumps:
            return Response(500, b"oops")
        return Response(200, self.dumps[eco])


@pytest.fixture
def dump() -> bytes:
    return make_zip({GHSA: load_fixture(GHSA)})


def update_via(monkeypatch: pytest.MonkeyPatch, bucket: Bucket, *args: str):
    monkeypatch.setattr(update, "default_http", lambda: bucket)
    return CliRunner().invoke(app, ["intel", "update", "--source", "osv-db", *args])


# ---- criterion 24: assay intel update --source osv-db


def test_c24_downloads_each_named_ecosystem_with_date_hash_and_bytes(
    monkeypatch: pytest.MonkeyPatch, dump: bytes
):
    bucket = Bucket({"RubyGems": dump, "npm": make_zip({})})
    res = update_via(monkeypatch, bucket, "--ecosystem", "RubyGems", "--ecosystem", "npm")
    assert res.exit_code == 0, res.output
    assert bucket.urls == [f"https://{BUCKET}/RubyGems/all.zip", f"https://{BUCKET}/npm/all.zip"]
    store = Store()
    assert (vulndb_dir() / "osv-db" / "RubyGems" / "all.zip").read_bytes() == dump
    entry = store.manifest()["aux"]["osv-db:RubyGems"]
    assert entry["bytes"] == len(dump) and len(entry["sha256"]) == 64
    assert date.fromisoformat(entry["fetched"]) and offline.status(store, "RubyGems") is not None


def test_c24_default_ecosystems_come_from_the_registered_projects(
    monkeypatch: pytest.MonkeyPatch, dump: bytes
):
    monkeypatch.setattr("assay.alerts.registry.read_index", lambda: [{"key": "k"}])
    monkeypatch.setattr(
        "assay.alerts.registry.read_snapshot",
        lambda key: {"deps": [["RubyGems", "addressable", "2.9.2"], ["Docker", "x", "1"]]},
    )
    bucket = Bucket({"RubyGems": dump})
    assert update_via(monkeypatch, bucket).exit_code == 0
    assert bucket.urls == [f"https://{BUCKET}/RubyGems/all.zip"]


def test_c24_a_failed_ecosystem_exits_3_after_the_others_finish(
    monkeypatch: pytest.MonkeyPatch, dump: bytes
):
    bucket = Bucket({"RubyGems": dump, "npm": make_zip({})}, fail={"npm"})
    res = update_via(monkeypatch, bucket, "--ecosystem", "npm", "--ecosystem", "RubyGems")
    assert res.exit_code == 3
    assert offline.status(Store(), "RubyGems") is not None  # the other one finished
    assert offline.status(Store(), "npm") is None


def test_c24_the_300_mib_cap_is_the_existing_one(monkeypatch: pytest.MonkeyPatch, dump: bytes):
    assert fetch.CAPS["osv-dump"] == 300 * 1024 * 1024
    monkeypatch.setitem(fetch.CAPS, "osv-dump", 10)
    res = update_via(monkeypatch, Bucket({"RubyGems": dump}), "--ecosystem", "RubyGems")
    assert res.exit_code == 3 and "size cap" in res.output


def test_c24_no_ecosystem_and_no_registered_project_is_exit_2(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("assay.alerts.registry.read_index", lambda: [])
    bucket = Bucket({})
    res = update_via(monkeypatch, bucket)
    assert res.exit_code == 2
    assert (
        "osv-db: no ecosystem to download; pass --ecosystem or scan a project first" in res.output
    )
    assert bucket.urls == []


def test_c24_an_unknown_ecosystem_is_exit_2():
    res = CliRunner().invoke(app, ["intel", "update", "--source", "osv-db", "--ecosystem", "Nope"])
    assert res.exit_code == 2


# ---- criteria 25, 26: offline mode


def put_dump(dump: bytes, eco: str = "RubyGems") -> None:
    offline.put(Store(), eco, dump, date(2026, 12, 9))


def ctx_offline(tmp_path: Path, net: Any, deps=None):
    return ctx_with(deps or [dep("addressable", "2.9.2")], net, tmp_path, osv_mode="offline")


def test_c25_offline_makes_no_request_and_says_the_db_date(tmp_path: Path, dump: bytes):
    put_dump(dump)
    net = FakeOsv(down="refuse")  # any request would fail the tool
    run = osv_tool.run(ctx_offline(tmp_path, net))
    assert run.status == "ran" and net.calls == []
    assert [f.sources[0].rule_id for f in run.findings] == [GHSA]
    assert run.notes[0].startswith("offline, db 2026-12-09, 1 packages, 1 advisories")


def test_c26_a_missing_dump_fails_naming_the_ecosystem(tmp_path: Path):
    run = osv_tool.run(ctx_offline(tmp_path, FakeOsv()))
    assert run.status == "failed"
    assert run.reason == (
        "offline: no local OSV database for RubyGems; run assay intel update --source osv-db"
    )


def test_c26_a_tampered_dump_is_a_missing_one(tmp_path: Path, dump: bytes):
    put_dump(dump)
    (vulndb_dir() / "osv-db" / "RubyGems" / "all.zip").write_bytes(b"changed")
    assert osv_tool.run(ctx_offline(tmp_path, FakeOsv())).status == "failed"


def test_c25_the_global_config_turns_it_on_in_a_scan(tmp_path: Path, dump: bytes):
    put_dump(dump)
    home = vulndb_dir().parent
    (home / "config.yaml").write_text("osv:\n  mode: offline\n")
    target = tmp_path / "proj"
    target.mkdir()
    (target / "Gemfile.lock").write_text(
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    addressable (2.9.2)\n\n"
        "DEPENDENCIES\n  addressable\n"
    )
    net = FakeOsv(down="refuse")
    out = tmp_path / "f.json"
    res = run_cli(ScanOptions(target=str(target), out=out, tools=["osv"]), FakeRunner(), http=net)
    assert res.code == 0 and net.calls == []
    entry = next(c for c in json.loads(out.read_text())["coverage"] if c["tool"] == "osv")
    assert entry["status"] == "ran" and "offline, db 2026-12-09" in entry["notes"][0]


# ---- criterion 27: a repository cannot choose


def test_c27_a_repository_osv_key_is_ignored_with_a_warning(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    path = tmp_path / "assay.yaml"
    path.write_text("osv:\n  mode: offline\ntools: [osv]\n")
    cfg = load_config(path)
    assert cfg.tools == ["osv"] and not hasattr(cfg, "osv")
    assert "ignoring osv" in capsys.readouterr().err


# ---- criterion 28: the same findings both ways


def test_c28_online_and_offline_give_the_same_findings(tmp_path: Path, dump: bytes):
    put_dump(dump)
    deps = [dep("addressable", "2.9.2"), dep("addressable", "2.10.0"), dep("other", "1.0.0")]
    online = FakeOsv(ids={"addressable@2.9.2": [GHSA]}, records={GHSA: load_fixture(GHSA)})
    a = osv_tool.run(ctx_with(deps, online, tmp_path))
    b = osv_tool.run(ctx_offline(tmp_path, FakeOsv(down="refuse"), deps))
    assert [f.to_json() for f in a.findings] == [f.to_json() for f in b.findings]
    assert len(a.findings) == 1
