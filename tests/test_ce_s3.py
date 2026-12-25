"""cve-enrichment S3 (criteria 33-35): the CWE list, and the CWE name on code findings."""

from __future__ import annotations

import io
import json
import socket
import zipfile
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from assay.cli import app
from assay.intel import cwe, fetch
from assay.intel import update as intel_update
from assay.intel.store import Store
from assay.model import Finding, Source
from assay.report.data import build_report_data
from assay.sarif import to_sarif
from tests import intel_support as sup
from tests.intel_support import FakeHttp, cwe_xml, cwe_zip, intel_of, public_routes, scan, seed
from tests.test_s8_sarif import validate_sarif

CLI = CliRunner()
SQLI = "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')"


@pytest.fixture(autouse=True)
def _no_sockets(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("socket used by an offline test")

    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket.socket, "connect", refuse)


def update(monkeypatch: pytest.MonkeyPatch, http: Any, *args: str) -> Any:
    monkeypatch.setattr(intel_update, "default_http", lambda: http)
    return CLI.invoke(app, ["intel", "update", *args])


def semgrep(n: int = 1, cwe_ids: list[str] | None = None) -> Finding:
    return Finding(
        id=f"{n:016x}",
        kind="sast",
        severity="high",
        state="needs_validation",
        title="sql injection",
        rule_id="python.sqli",
        sources=[Source("semgrep", "python.sqli")],
        location={"path": "app.py", "line": 7},
        cwe=["CWE-89"] if cwe_ids is None else cwe_ids,
    )


# criterion 33 --------------------------------------------------------------------------------


def test_cwe_update_writes_the_xml_and_the_manifest_entry(monkeypatch: pytest.MonkeyPatch) -> None:
    http = FakeHttp({fetch.CWE_URL: cwe_zip()})
    result = update(monkeypatch, http, "--source", "cwe")
    assert result.exit_code == 0, result.output
    assert "cwe  fresh  2 weaknesses, CWE list 4.15" in result.output
    store = Store()
    assert store.read_source("cwe") == cwe_xml()
    entry = store.entry("cwe")
    assert entry and entry["url"] == fetch.CWE_URL and entry["file"] == "cwe.xml"
    assert http.urls() == [fetch.CWE_URL]


@pytest.mark.parametrize(
    "xml",
    [
        b'<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x "y">]><Weakness_Catalog Version="4">'
        b'<Weakness ID="1" Name="&x;"/></Weakness_Catalog>',
        b'<?xml version="1.0"?><!DOCTYPE a SYSTEM "http://evil.example/x.dtd">'
        b'<Weakness_Catalog Version="4"><Weakness ID="1" Name="n"/></Weakness_Catalog>',
        b'<Weakness_Catalog Version="4"><Weakness ID="1" Name="&ext;"/></Weakness_Catalog>',
        b"not xml at all",
        b'<Weakness_Catalog Version="4"></Weakness_Catalog>',
    ],
)
def test_cwe_dtd_entity_or_bad_xml_exits_1_and_keeps_the_old_copy(
    monkeypatch: pytest.MonkeyPatch, xml: bytes
) -> None:
    store = seed(cwe=True)
    before = store.read_source("cwe")
    result = update(monkeypatch, FakeHttp({fetch.CWE_URL: cwe_zip(xml)}), "--source", "cwe")
    assert result.exit_code == 1
    assert "intel: cwe:" in result.output
    assert Store().read_source("cwe") == before


def test_cwe_nothing_is_written_on_a_first_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    update(monkeypatch, FakeHttp({fetch.CWE_URL: cwe_zip(b"<!DOCTYPE a><a/>")}), "--source", "cwe")
    assert Store().entry("cwe") is None and not (Store().root / "cwe.xml").exists()


def zip_with(*entries: tuple[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries:
            archive.writestr(name, data)
    return buf.getvalue()


def test_cwe_zip_must_hold_one_plain_xml_file() -> None:
    with pytest.raises(cwe.CweError, match="2 entries"):
        cwe.unzip(zip_with(("a.xml", b"<a/>"), ("b.xml", b"<a/>")))
    with pytest.raises(cwe.CweError, match="plain file name"):
        cwe.unzip(zip_with(("../evil.xml", b"<a/>")))
    with pytest.raises(cwe.CweError, match="plain file name"):
        cwe.unzip(zip_with(("/abs.xml", b"<a/>")))
    with pytest.raises(cwe.CweError, match="not a zip"):
        cwe.unzip(b"nope")
    assert cwe.unzip(zip_with(("cwec_v4.15.xml", b"<a/>"))) == b"<a/>"


def test_cwe_entry_over_64_mib_is_refused_without_expanding_it() -> None:
    big = zip_with(("cwec.xml", b"\0" * (65 * 1024 * 1024)))
    assert len(big) < cwe.ZIP_CAP
    with pytest.raises(cwe.CweError, match="64 MiB"):
        cwe.unzip(big)


def test_cwe_zip_over_its_cap_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    body = b"\0" * (fetch.CAPS["cwe"] + 1)
    result = update(monkeypatch, FakeHttp({fetch.CWE_URL: body}), "--source", "cwe")
    assert result.exit_code == 1 and "size cap" in result.output


def test_cwe_host_is_the_only_allowed_one() -> None:
    assert fetch.HOSTS["cwe"] == frozenset({"cwe.mitre.org"})
    with pytest.raises(fetch.FetchError, match="not an official source"):
        fetch.get(FakeHttp(), "cwe", "https://evil.example/cwec_latest.xml.zip")


def test_cwe_default_update_fetches_all_four_sources(monkeypatch: pytest.MonkeyPatch) -> None:
    http = FakeHttp(public_routes([sup.GHSA]))
    result = update(monkeypatch, http)
    assert result.exit_code == 0
    assert fetch.CWE_URL in http.urls()


# criterion 34 --------------------------------------------------------------------------------


def test_semgrep_cwe_gets_its_name_and_link_with_no_cve_data(tmp_path: Path) -> None:
    seed(cwe=True)
    repo = tmp_path / "r"
    repo.mkdir()
    _, doc = scan(repo, [semgrep()], intel=True)
    block = intel_of(doc, 1)
    assert block["status"] == "found"
    assert block["ids"]["cwe"] == ["CWE-89"] and block["ids"]["cve"] == []
    assert block["cwe_names"] == {"CWE-89": SQLI}
    assert block["links"] == [
        {
            "kind": "cwe",
            "id": "CWE-89",
            "url": "https://cwe.mitre.org/data/definitions/89.html",
        }
    ]
    assert block["kev"] is None and block["epss"] is None and block["cvss"] == []
    assert block["sources"][0]["name"] == "cwe"
    assert doc["run"]["intel"]["found"] == 1


def test_cwe_name_is_cut_at_120(tmp_path: Path) -> None:
    long_xml = (
        b'<Weakness_Catalog Version="4.15"><Weakness ID="89" Name="' + b"N" * 300 + b'"/>'
        b"</Weakness_Catalog>"
    )
    store = seed()
    store.put_source("cwe", long_xml, fetch.CWE_URL, sup.NOW.date())
    repo = tmp_path / "r"
    repo.mkdir()
    _, doc = scan(repo, [semgrep()], intel=True)
    assert intel_of(doc, 1)["cwe_names"]["CWE-89"] == "N" * 120


def test_cwe_without_a_cached_name_is_partial(tmp_path: Path) -> None:
    seed()
    repo = tmp_path / "r"
    repo.mkdir()
    _, doc = scan(repo, [semgrep()], intel=True)
    block = intel_of(doc, 1)
    assert block["status"] == "partial" and block["cwe_names"] == {}
    assert block["links"][0]["url"].endswith("/89.html")
    assert doc["run"]["intel"]["partial"] == 1


def test_a_cwe_missing_from_the_list_is_not_found_and_a_tampered_list_is_partial(
    tmp_path: Path,
) -> None:
    store = seed(cwe=True)
    repo = tmp_path / "r"
    repo.mkdir()
    _, doc = scan(repo, [semgrep(cwe_ids=["CWE-99999"])], intel=True)
    assert intel_of(doc, 1)["status"] == "not_found"
    (store.root / "cwe.xml").write_bytes(b"tampered")
    _, doc = scan(repo, [semgrep()], intel=True)
    assert intel_of(doc, 1)["status"] == "partial"


def test_an_advisory_finding_also_carries_its_cwe_name(tmp_path: Path) -> None:
    seed(cwe=True)
    repo = tmp_path / "r"
    repo.mkdir()
    _, doc = scan(repo, [sup.sca(1)], intel=True)
    block = intel_of(doc, 1)
    assert block["cwe_names"]["CWE-502"] == "Deserialization of Untrusted Data"
    assert block["status"] == "found"


def test_a_secret_finding_without_cwe_gets_nothing(tmp_path: Path) -> None:
    seed(cwe=True)
    repo = tmp_path / "r"
    repo.mkdir()
    _, doc = scan(repo, [semgrep(cwe_ids=[])], intel=True)
    assert intel_of(doc, 1) is None


def test_the_cwe_block_never_changes_a_decision(tmp_path: Path) -> None:
    seed(cwe=True)
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir()
    b.mkdir()
    plain, doc_plain = scan(a, [semgrep()])
    with_intel, doc_intel = scan(b, [semgrep()], intel=True)
    assert plain.code == with_intel.code
    for key in ("severity", "state"):
        assert doc_plain["findings"][0][key] == doc_intel["findings"][0][key]


# criterion 35 --------------------------------------------------------------------------------


def test_sarif_and_report_use_the_cached_name_and_fall_back_to_the_id(tmp_path: Path) -> None:
    seed(cwe=True)
    repo = tmp_path / "r"
    repo.mkdir()
    _, doc = scan(repo, [semgrep()], intel=True)
    sarif = to_sarif(doc)
    validate_sarif(sarif)
    taxon = sarif["runs"][0]["taxonomies"][0]["taxa"][0]
    assert taxon == {
        "id": "CWE-89",
        "name": SQLI,
        "helpUri": "https://cwe.mitre.org/data/definitions/89.html",
    }
    rule = sarif["runs"][0]["tool"]["driver"]["rules"][0]
    assert rule["helpUri"] == "https://cwe.mitre.org/data/definitions/89.html"
    data = build_report_data(doc, repo / "findings.json")
    assert data["groups"][0]["cwe_names"] == {"CWE-89": SQLI}
    # no cache: the id-only link of today
    plain = json.loads(json.dumps(doc))
    plain["findings"][0].pop("intel")
    data = build_report_data(plain, repo / "findings.json")
    assert "cwe_names" not in data["groups"][0] and data["groups"][0]["cwe"] == ["CWE-89"]
    assert data["groups"][0]["fix"]["url"] == "https://semgrep.dev/r/python.sqli"  # as today
    assert "taxonomies" not in to_sarif(plain)["runs"][0]


def test_sarif_taxon_has_no_name_when_the_name_is_not_cached(tmp_path: Path) -> None:
    seed()
    repo = tmp_path / "r"
    repo.mkdir()
    _, doc = scan(repo, [semgrep()], intel=True)
    taxon = to_sarif(doc)["runs"][0]["taxonomies"][0]["taxa"][0]
    assert "name" not in taxon and taxon["id"] == "CWE-89"


def test_web_card_shows_the_name_in_node() -> None:
    from tests.js_support import run_node

    run_node("intel.test.mjs", "finding page model")


# S1 scrutiny: a damaged KEV with no other data for the CVE is partial, not not_found -----------


def test_a_damaged_kev_with_nothing_else_is_partial(tmp_path: Path) -> None:
    store = seed(records={})
    (store.root / "kev.json").write_bytes(b"{}")
    repo = tmp_path / "r"
    repo.mkdir()
    finding = sup.sca(1, cve="CVE-2099-0001")
    _, doc = scan(repo, [finding], intel=True)
    assert intel_of(doc, 1)["status"] == "partial"
    store = seed(records={})  # healthy: the id is simply unknown
    _, doc = scan(repo, [finding], intel=True)
    assert intel_of(doc, 1)["status"] == "not_found"
