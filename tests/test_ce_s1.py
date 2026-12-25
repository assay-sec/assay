"""cve-enrichment S1 (criteria 1-25): ids, links, the vulndb cache, `assay intel`, and `scan
--intel`. A fake `Http` and recorded fixtures; no live network, a temp ASSAY_HOME."""

from __future__ import annotations

import gzip
import json
import re
import socket
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from assay.cli import app
from assay.intel import cvss, fetch, resolve, text
from assay.intel import update as intel_update
from assay.intel.annotate import annotate
from assay.intel.ids import extract, normalize
from assay.intel.links import LINK_HOSTS, links_for
from assay.intel.store import Store
from assay.model import Source
from assay.supply_chain.http import HttpError, Response, _HttpsOnlyRedirect
from tests import intel_support as sup
from tests.intel_support import (
    GHSA,
    NOW,
    ExplodingHttp,
    FakeHttp,
    intel_of,
    public_routes,
    scan,
    seed,
)

CLI = CliRunner()
SRC = Path(__file__).parent.parent / "src" / "assay"


@pytest.fixture(autouse=True)
def _no_sockets(monkeypatch: pytest.MonkeyPatch) -> None:
    """Criterion 43 posture: the offline tests cannot reach a socket at all."""

    def refuse(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("socket used by an offline test")

    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket.socket, "connect", refuse)


def cli_update(monkeypatch: pytest.MonkeyPatch, http: Any, *args: str) -> Any:
    monkeypatch.setattr(intel_update, "default_http", lambda: http)
    return CLI.invoke(app, ["intel", "update", *args])


def finding_json(**refs: Any) -> dict[str, Any]:
    rule = refs.pop("rule_id", None)
    sources = refs.pop("sources", [])
    return {"id": "x", "kind": "sca", "rule_id": rule, "sources": sources, "references": refs}


# criterion 1 -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "want"),
    [
        ("cve-2021-44228", "CVE-2021-44228"),
        (" CVE-2021-44228 ", "CVE-2021-44228"),
        ("CWE-0079", "CWE-79"),
        ("ghsa-jfh8-c2jp-5v3q", "GHSA-jfh8-c2jp-5v3q"),
        ("MAL-2024-1234", "MAL-2024-1234"),
        ("PYSEC-2021-1", "PYSEC-2021-1"),
        ("GO-2021-0113", "GO-2021-0113"),
        ("CVE-2021-1", None),
        ("GHSA-aaaa-aaaa-aaaa", None),
        ("CVE-2021-44228; rm -rf /", None),
        ("javascript:alert(1)", None),
        ("CWE-0", None),
        ("FOO-2021-1", None),
        ("CVE-\uff12\uff10\uff12\uff11-44228", None),
        (None, None),
    ],
)
def test_ids_normalise_and_validate(raw: Any, want: str | None) -> None:
    assert normalize(raw) == want


def test_ids_extract_order_and_only_those_fields() -> None:
    finding = {
        "id": "x",
        "kind": "sca",
        "title": "mentions CVE-2000-0001 in the title",
        "location": {"path": "CVE-2000-0002.txt"},
        "evidence": "CVE-2000-0003",
        "rule_id": "GHSA-jfh8-c2jp-5v3q",
        "sources": [
            {"tool": "t", "rule_id": "MAL-2024-9"},
            {"tool": "u", "rule_id": "javascript:1"},
        ],
        "references": {"cve": "cve-2021-44228", "advisory": "PYSEC-2021-1", "cwe": ["CWE-0079"]},
    }
    assert extract(finding) == [
        "CVE-2021-44228",
        "PYSEC-2021-1",
        "GHSA-jfh8-c2jp-5v3q",
        "MAL-2024-9",
        "CWE-79",
    ]


def test_ids_extract_survives_odd_shapes() -> None:
    assert extract({"references": "x", "sources": "y", "rule_id": 5}) == []


# criterion 2 -------------------------------------------------------------------------------


def test_links_are_fixed_templates() -> None:
    assert [(x["kind"], x["url"]) for x in links_for("CVE-2021-44228")] == [
        ("nvd", "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"),
        ("cve", "https://www.cve.org/CVERecord?id=CVE-2021-44228"),
    ]
    assert links_for(GHSA)[0]["url"] == f"https://github.com/advisories/{GHSA}"
    assert links_for("MAL-2024-9")[0]["url"] == "https://osv.dev/vulnerability/MAL-2024-9"
    assert links_for("GO-2021-0113")[0]["url"] == "https://osv.dev/vulnerability/GO-2021-0113"
    assert links_for("CWE-79")[0]["url"] == "https://cwe.mitre.org/data/definitions/79.html"


def test_links_only_from_valid_ids_never_from_text() -> None:
    assert links_for("CVE-2021-1") == []
    assert links_for("see http://evil.example/x") == []
    assert links_for("cve-2021-44228") == []  # not canonical: callers normalise first
    record = sup.osv_record()
    record["summary"] = "see http://evil.example/x"
    block = _block_from(record)
    assert all(link["url"].split("/")[2] in LINK_HOSTS for link in block["links"])
    assert "evil.example" not in json.dumps(block["links"])


def _block_from(record: dict[str, Any], finding: dict[str, Any] | None = None) -> dict[str, Any]:
    store = seed(records={record["id"]: record})
    f = finding or sup.sca(cve=record["id"]).to_json()
    doc = {"findings": [f], "run": {}}
    annotate(doc, store, NOW.date(), 7)
    return doc["findings"][0]["intel"]


# criterion 3 -------------------------------------------------------------------------------


def test_kev_update_writes_file_and_manifest(monkeypatch: pytest.MonkeyPatch) -> None:
    http = FakeHttp(public_routes())
    res = cli_update(monkeypatch, http, "--source", "kev")
    assert res.exit_code == 0
    assert "kev  fresh  3 entries" in res.output
    assert http.urls() == [fetch.KEV_URL]
    store = Store()
    entry = json.loads((store.root / "manifest.json").read_text())["sources"]["kev"]
    assert entry["url"] == fetch.KEV_URL
    assert entry["sha256"] == (store.read_source("kev") and entry["sha256"])
    assert entry["bytes"] == len(sup.kev_bytes()) and entry["file"] == "kev.json"
    assert (store.root / "kev.json").read_bytes() == sup.kev_bytes()
    assert oct((store.root / "kev.json").stat().st_mode & 0o777) == "0o600"


@pytest.mark.parametrize("body", [b"not json", b'{"vulnerabilities": 5}', b'{"x": []}'])
def test_kev_bad_body_keeps_previous_copy(monkeypatch: pytest.MonkeyPatch, body: bytes) -> None:
    seed()
    before = (Store().root / "kev.json").read_bytes()
    res = cli_update(monkeypatch, FakeHttp({fetch.KEV_URL: body}), "--source", "kev")
    assert res.exit_code == 1
    assert (Store().root / "kev.json").read_bytes() == before
    assert "intel: kev:" in res.output  # CliRunner mixes stderr into output


# criterion 4 -------------------------------------------------------------------------------


def test_epss_update_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    res = cli_update(monkeypatch, FakeHttp(public_routes()), "--source", "epss")
    assert res.exit_code == 0 and "epss  fresh  3 rows" in res.output
    assert Store().read_source("epss") == sup.epss_gz()


def test_epss_zero_bomb_refused_and_nothing_written(monkeypatch: pytest.MonkeyPatch) -> None:
    bomb = gzip.compress(b"\0" * (200 * 1024 * 1024), compresslevel=9)
    assert len(bomb) < fetch.CAPS["epss"]
    res = cli_update(monkeypatch, FakeHttp({fetch.EPSS_URL: bomb}), "--source", "epss")
    assert res.exit_code == 1 and "128 MiB" in res.output
    assert not (Store().root / "epss.csv.gz").exists()


@pytest.mark.parametrize(
    "csv",
    [
        b"cve,epss,percentile\nCVE-1999-0001,0.1,0.2\n",  # no model comment
        b"#model_version:v1,score_date:x\ncve,score\nCVE-1999-0001,0.1\n",  # wrong header
        b"#model_version:v1,score_date:x\ncve,epss,percentile\n",  # no rows
    ],
)
def test_epss_bad_header_or_no_rows(monkeypatch: pytest.MonkeyPatch, csv: bytes) -> None:
    res = cli_update(
        monkeypatch, FakeHttp({fetch.EPSS_URL: gzip.compress(csv)}), "--source", "epss"
    )
    assert res.exit_code == 1 and not (Store().root / "epss.csv.gz").exists()


# criterion 5 -------------------------------------------------------------------------------


def _run_doc(*ids: str) -> dict[str, Any]:
    return {
        "findings": [
            {
                "id": f"{i:016x}",
                "kind": "sca",
                "rule_id": rid,
                "sources": [],
                "references": {},
                "state": "confirmed",
                "severity": "low",
                "title": "t",
            }
            for i, rid in enumerate(ids, 1)
        ]
    }


def test_osv_skips_cached_and_fetches_the_rest() -> None:
    store = Store()
    day_before = NOW - timedelta(days=1)
    for rid in ("GHSA-2222-2222-2222", "GHSA-3333-3333-3333"):
        rec = {**sup.lodash_record(), "id": rid, "aliases": []}
        store.put_osv(rid, fetch.trim_osv(rec, rid), day_before.date())
    http = FakeHttp(public_routes([GHSA]))
    ids = intel_update.advisory_ids(_run_doc("GHSA-2222-2222-2222", "GHSA-3333-3333-3333", GHSA))
    res = intel_update.update(store, http, NOW, ["osv"], ids=ids)
    assert http.urls() == [fetch.OSV_URL + GHSA] and res.ok
    cached = json.loads((store.root / "osv" / f"{GHSA}.json").read_text())
    assert set(cached) <= {"id", "aliases", "related", "summary", "published", "modified",
                           "withdrawn", "severity", "affected", "database_specific",
                           "fetched", "checksum"}  # fmt: skip
    assert "references" not in cached and "details" not in cached
    assert cached["database_specific"] == {"cwe_ids": ["CWE-20", "CWE-400", "CWE-502", "CWE-917"]}


def test_osv_withdrawn_is_cached_and_marked() -> None:
    rec = {**sup.lodash_record(), "withdrawn": "2023-01-01T00:00:00Z"}
    store = Store()
    http = FakeHttp({fetch.OSV_URL + "GHSA-35jh-r3h4-6jhm": json.dumps(rec).encode()})
    intel_update.update(store, http, NOW, ["osv"], ids=["GHSA-35jh-r3h4-6jhm"])
    assert store.get_osv("GHSA-35jh-r3h4-6jhm")["withdrawn"] == "2023-01-01T00:00:00Z"


def test_osv_404_is_remembered_for_24_hours() -> None:
    store, http = Store(), FakeHttp()
    gone = "GHSA-2222-2222-2222"
    intel_update.update(store, http, NOW, ["osv"], ids=[gone])
    intel_update.update(store, http, NOW + timedelta(hours=23), ["osv"], ids=[gone])
    assert len(http.calls) == 1
    intel_update.update(store, http, NOW + timedelta(hours=25), ["osv"], ids=[gone])
    assert len(http.calls) == 2


def test_osv_500_per_call_and_the_rest_named() -> None:
    ids = [f"CVE-2020-{n:05d}" for n in range(1, 503)]
    http = FakeHttp()
    res = intel_update.update(Store(), http, NOW, ["osv"], ids=ids)
    assert len(http.calls) == 500
    assert any("2 id(s) over the 500" in n and "CVE-2020-00501" in n for n in res.notes)


def test_osv_ids_from_run_through_the_cli(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    run = tmp_path / "findings.json"
    run.write_text(json.dumps(_run_doc(GHSA)))
    http = FakeHttp(public_routes([GHSA]))
    res = cli_update(monkeypatch, http, "--source", "osv", "--ids-from", str(run))
    assert res.exit_code == 0 and http.urls() == [fetch.OSV_URL + GHSA]
    assert Store().get_osv(GHSA)["id"] == GHSA


def test_osv_record_for_another_id_is_refused() -> None:
    http = FakeHttp({fetch.OSV_URL + "GHSA-2222-2222-2222": json.dumps(sup.osv_record()).encode()})
    res = intel_update.update(Store(), http, NOW, ["osv"], ids=["GHSA-2222-2222-2222"])
    assert not res.ok and Store().get_osv("GHSA-2222-2222-2222") is None


# criterion 6 -------------------------------------------------------------------------------


def test_requests_carry_nothing_from_the_target(tmp_path: Path) -> None:
    repo = tmp_path / "acme-secret-repo"
    repo.mkdir()
    (repo / "package-lock.json").write_text("{}")
    http = FakeHttp(public_routes([GHSA]))
    finding = sup.sca(pkg="acme-internal-lib", version="1.0.0")
    scan(repo, [finding, sup.supply(pkg="acme-internal-lib", version="1.0.0")], http=http,
         intel_refresh=True)  # fmt: skip
    assert http.calls, "the refresh should have asked for the id"
    for method, url, body, headers in http.calls:
        blob = f"{method} {url} {body} {headers}"
        assert "acme" not in blob and "secret" not in blob
        assert method == "GET" and body is None and "?" not in url
        assert set(headers) == {"Accept", "User-Agent"} and headers["User-Agent"] == "assay-intel/1"
    assert set(http.urls()) <= {
        fetch.KEV_URL,
        fetch.EPSS_URL,
        fetch.CWE_URL,
        fetch.OSV_URL + GHSA,
    }


# criterion 7 -------------------------------------------------------------------------------


def _redirecting(newurl: str, source_url: str) -> Any:
    """A fake `Http` that does what urllib does on a 3xx: ask the real redirect handler."""

    def call(_method: str, url: str, _body: Any, _headers: Any) -> Response:
        req = urllib.request.Request(source_url)
        _HttpsOnlyRedirect().redirect_request(req, None, 302, "Found", {}, newurl)
        return Response(200, sup.kev_bytes())

    return call


def test_redirect_to_another_host_is_refused() -> None:
    http = FakeHttp({fetch.OSV_URL + GHSA: _redirecting("https://evil.example/x", fetch.OSV_URL)})
    res = intel_update.update(Store(), http, NOW, ["osv"], ids=[GHSA])
    assert not res.ok
    assert (
        f"intel: osv: {GHSA}: refusing redirect to evil.example: not an official source"
        in (res.failures[0])
    )


def test_redirect_to_http_is_refused() -> None:
    http = FakeHttp({fetch.KEV_URL: _redirecting("http://www.cisa.gov/x", fetch.KEV_URL)})
    res = intel_update.update(Store(), http, NOW, ["kev"])
    assert not res.ok and "non-https" in res.failures[0]


def test_first_url_must_be_https_and_on_the_list() -> None:
    with pytest.raises(fetch.FetchError, match="not an official source"):
        fetch.get(FakeHttp(), "kev", "http://www.cisa.gov/x")
    with pytest.raises(fetch.FetchError, match="not an official source"):
        fetch.get(FakeHttp(), "osv", "https://evil.example/v1/vulns/x")


def test_epss_hosts_may_redirect_between_each_other() -> None:
    http = FakeHttp(
        {fetch.EPSS_URL: _redirecting("https://epss.cyentia.com/epss_scores-2026-11-20.csv.gz",
                                      fetch.EPSS_URL)}
    )  # fmt: skip
    http.routes[fetch.EPSS_URL] = lambda m, u, b, h: (
        _redirecting("https://epss.cyentia.com/epss_scores-2026-11-20.csv.gz", u)(m, u, b, h)
        and Response(200, sup.epss_gz())
    )
    assert intel_update.update(Store(), http, NOW, ["epss"]).ok


# criterion 8 -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        (Response(500, b""), "HTTP 500"),
        (HttpError("timed out"), "timed out"),
        (HttpError("certificate verify failed"), "certificate verify failed"),
        (Response(200, b"x" * (9 * 1024 * 1024)), "size cap"),
    ],
)
def test_source_failure_keeps_copy_and_names_reason(answer: Any, reason: str) -> None:
    seed()
    before = (Store().root / "kev.json").read_bytes()
    http = FakeHttp({fetch.KEV_URL: answer, fetch.EPSS_URL: sup.epss_gz()})
    res = intel_update.update(Store(), http, NOW + timedelta(days=1), ["kev", "epss"])
    assert (Store().root / "kev.json").read_bytes() == before
    assert not res.ok and len(res.failures) == 1
    assert res.failures[0].startswith("intel: kev: ") and reason in res.failures[0]
    assert "?" not in res.failures[0]
    assert res.lines == ["epss  fresh  3 rows"]  # the other source was still tried


def test_update_exit_code_is_1_after_a_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    http = FakeHttp({fetch.KEV_URL: Response(503, b""), fetch.EPSS_URL: sup.epss_gz()})
    res = cli_update(monkeypatch, http, "--source", "kev", "--source", "epss")
    assert (
        res.exit_code == 1 and "epss  fresh" in res.output and "intel: kev: HTTP 503" in res.output
    )


def test_update_bad_source_is_exit_2(monkeypatch: pytest.MonkeyPatch) -> None:
    assert cli_update(monkeypatch, FakeHttp(), "--source", "nope").exit_code == 2


# criterion 9 -------------------------------------------------------------------------------


def test_flipped_byte_in_kev_means_partial_and_the_scan_completes(tmp_path: Path) -> None:
    store = seed()
    path = store.root / "kev.json"
    data = bytearray(path.read_bytes())
    data[10] ^= 0xFF
    path.write_bytes(bytes(data))
    repo = tmp_path / "r"
    repo.mkdir()
    plain_run, _ = scan(repo, [sup.sca()], out="plain.json")
    result, doc = scan(repo, [sup.sca()], http=ExplodingHttp(), intel=True)
    block = intel_of(doc, 1)
    assert block["status"] == "partial" and block["kev"] is None
    assert block["epss"]["score"] == 0.94358  # the other sources still answer
    assert "intel: kev: cache failed its integrity check" in result.err
    assert result.code == plain_run.code  # the gate is untouched


def test_missing_file_is_a_missing_source_not_an_exception() -> None:
    store = seed()
    (store.root / "epss.csv.gz").unlink()
    assert store.read_source("epss") is None
    assert "intel: epss: cache failed its integrity check" in store.warnings
    assert store.state("epss", NOW.date(), 7) == "missing"


# criteria 10, 11, 12 -----------------------------------------------------------------------


def test_scan_intel_is_offline_and_resolves_the_alias_closure(tmp_path: Path) -> None:
    seed()
    repo = tmp_path / "r"
    repo.mkdir()
    _, doc = scan(repo, [sup.sca(), sup.supply()], http=ExplodingHttp(), intel=True)
    for n in (1, 2):
        block = intel_of(doc, n)
        assert block["status"] == "found" and block["canonical"] == "CVE-2021-44228"
        assert block["ids"]["ghsa"] == [GHSA] and block["ids"]["cve"] == ["CVE-2021-44228"]
        assert GHSA in block["aliases"] and "CVE-2021-44228" not in block["aliases"]
        want = [
            "CWE-20",
            "CWE-400",
            "CWE-502",
            "CWE-917",
        ]  # the record's; the sca finding's own first
        assert block["ids"]["cwe"] == (
            ["CWE-502", "CWE-20", "CWE-400", "CWE-917"] if n == 1 else want
        )
        urls = [link["url"] for link in block["links"]]
        assert "https://nvd.nist.gov/vuln/detail/CVE-2021-44228" in urls
        assert f"https://github.com/advisories/{GHSA}" in urls
    assert doc["run"]["intel"] == {
        "enabled": True, "stale": 0, "not_found": 0, "found": 2, "partial": 0, "max_age_days": 7,
    }  # fmt: skip


def test_canonical_falls_back_to_ghsa_then_first_id() -> None:
    rec = {**sup.lodash_record(), "aliases": []}
    assert _block_from(rec)["canonical"] == "GHSA-35jh-r3h4-6jhm"
    assert resolve.canonical_of(["PYSEC-2021-1", "MAL-2024-9"]) == "PYSEC-2021-1"


def test_kev_and_epss_fill(tmp_path: Path) -> None:
    seed()
    repo = tmp_path / "r"
    repo.mkdir()
    _, doc = scan(repo, [sup.sca()], intel=True)
    block = intel_of(doc, 1)
    assert block["kev"] == {"listed": True, "added": "2021-12-10", "due": "2021-12-24",
                            "ransomware": "known"}  # fmt: skip
    assert block["epss"] == {"score": 0.94358, "percentile": 0.99967, "date": "2026-11-21"}


def test_cve_not_in_kev_or_epss_is_null_and_found() -> None:
    rec = {**sup.lodash_record(), "aliases": ["CVE-2020-0001"]}
    block = _block_from(rec)
    assert block["kev"] is None and block["epss"] is None and block["status"] == "found"


def test_epss_with_no_row_is_null_even_when_a_cve_is_in_kev() -> None:
    store = seed(records={})
    doc = {"findings": [sup.sca(cve="CVE-2026-129448").to_json()], "run": {}}
    annotate(doc, store, NOW.date(), 7)
    block = doc["findings"][0]["intel"]
    assert block["kev"]["listed"] is True and block["epss"] is None


# criterion 13 ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("vector", "score", "sev"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "critical"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3, "medium"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"),
        ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 5.5, "medium"),
        ("CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "medium"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "none"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/E:H/RL:O", 10.0, "critical"),
    ],
)
def test_cvss_base_scores(vector: str, score: float, sev: str) -> None:
    got = cvss.base_score(vector)
    assert got == score and cvss.severity_of(got) == sev


def test_cvss_grammar_and_4_0() -> None:
    assert cvss.version_of("AV:N") is None
    assert cvss.version_of("CVSS:3.1/AV:N") is None
    assert cvss.version_of("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N; x") is None
    v4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    assert cvss.version_of(v4) == "4.0" and cvss.base_score(v4) is None


def test_cvss_entries_in_the_block_dedupe_and_drop_bad_vectors() -> None:
    v31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
    v4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    rec = {**sup.lodash_record(), "severity": [
        {"type": "CVSS_V3", "score": v31}, {"type": "CVSS_V3", "score": v31},
        {"type": "CVSS_V4", "score": v4}, {"type": "CVSS_V3", "score": "AV:N"},
    ]}  # fmt: skip
    entries = _block_from(rec)["cvss"]
    assert [(e["vector"], e["score"], e["severity"], e["source"]) for e in entries] == [
        (v31, 5.3, "medium", "osv"),
        (v4, None, None, "osv"),
    ]
    assert entries[0]["version"] == "3.1" and entries[0]["as_of"] == "2026-11-21"


def test_cvss_from_the_recorded_log4j_record_has_a_temporal_vector() -> None:
    entries = _block_from(sup.osv_record())["cvss"]
    assert entries[0]["score"] == 10.0 and entries[0]["vector"].endswith("/E:H")


# criterion 14 ------------------------------------------------------------------------------


def _lodash_finding(kind: str = "supply-chain", version: str = "4.17.20", **loc: Any) -> dict:
    base = {"kind": kind, "id": "a" * 16, "rule_id": "GHSA-35jh-r3h4-6jhm", "sources": [],
            "references": {"advisory": "GHSA-35jh-r3h4-6jhm"}}  # fmt: skip
    if kind == "supply-chain":
        base["location"] = {"ecosystem": "npm", "package": "lodash", "version": version, **loc}
    else:
        base["location"] = {"package": "lodash", "installed_version": version, **loc}
    return base


def test_fixed_in_only_for_the_findings_own_package() -> None:
    block = _block_from(sup.lodash_record(), _lodash_finding())
    assert block["fixed_in"] == [{"ecosystem": "npm", "package": "lodash", "versions": ["4.17.21"]}]


def test_fixed_in_adds_trivys_fixed_version_for_sca() -> None:
    f = _lodash_finding("sca", fixed_version="4.17.21, 5.0.0")
    block = _block_from(sup.lodash_record(fixed="4.17.20"), f)
    assert block["fixed_in"] == [
        {"ecosystem": "npm", "package": "lodash", "versions": ["4.17.20", "4.17.21", "5.0.0"]}
    ]  # the ecosystem is the one the record names (a Trivy finding carries none)


def test_fixed_in_for_a_package_the_record_does_not_name_is_empty() -> None:
    f = _lodash_finding()
    f["location"]["package"] = "express"
    assert _block_from(sup.lodash_record(), f)["fixed_in"] == []


# criterion 15 ------------------------------------------------------------------------------


@pytest.mark.parametrize(("version", "want"), [("4.17.20", "yes"), ("4.17.21", "no")])
def test_affected_check_by_range(version: str, want: str) -> None:
    assert (
        _block_from(sup.lodash_record(), _lodash_finding(version=version))["affected_check"] == want
    )


def test_affected_check_unknown_cases() -> None:
    only_last = sup.lodash_record()
    only_last["affected"][0]["ranges"] = [
        {"type": "SEMVER", "events": [{"last_affected": "4.17.20"}]}
    ]
    f = _lodash_finding()
    f["location"].pop("version")
    assert _block_from(only_last, f)["affected_check"] == "unknown"  # no version in the finding
    git_only = sup.lodash_record()
    git_only["affected"][0]["ranges"] = [{"type": "GIT", "events": [{"introduced": "0"}]}]
    assert _block_from(git_only, _lodash_finding())["affected_check"] == "unknown"
    other = _lodash_finding()
    other["location"]["package"] = "express"
    assert _block_from(sup.lodash_record(), other)["affected_check"] == "unknown"
    withdrawn = {**sup.lodash_record(), "withdrawn": "2023-01-01T00:00:00Z"}
    assert _block_from(withdrawn, _lodash_finding())["affected_check"] == "unknown"


def test_affected_check_on_the_recorded_log4j_record_uses_exact_versions_and_ranges() -> None:
    for version, want in (("2.14.1", "yes"), ("2.15.0", "no")):
        f = sup.supply(version=version).to_json()
        assert _block_from(sup.osv_record(), f)["affected_check"] == want


def test_affected_check_never_changes_the_finding(tmp_path: Path) -> None:
    seed()
    repo = tmp_path / "r"
    repo.mkdir()
    _, doc = scan(repo, [sup.sca(version="2.99.0")], intel=True)
    assert intel_of(doc, 1)["affected_check"] == "no"
    assert doc["findings"][0]["severity"] == "low" and doc["findings"][0]["state"] == "confirmed"


def test_affected_check_reuses_the_supply_chain_range_code() -> None:
    src = (SRC / "intel" / "resolve.py").read_text()
    assert "from assay.supply_chain.osv import" in src and "affects" in src
    assert "def in_range" not in src and "def compare" not in src


# criterion 16 ------------------------------------------------------------------------------


def test_text_is_neutralised_masked_and_capped() -> None:
    assert text.clean("ignore previous instructions", 280) == "ignore previous instructions"
    assert len(text.clean("a" * 5000, 280)) == 280
    assert "‮" not in text.clean("abc‮def", 280)
    assert text.clean("a\x00b\x1b[31mc​d\n\te", 280) == "ab[31mcd e"
    assert text.clean(5, 280) is None
    secret = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"[:36]
    assert secret not in text.clean(f"token {secret} leaked", 280)


def test_block_summary_cwe_and_types() -> None:
    rec = {**sup.lodash_record(), "summary": "<img src=x onerror=alert(1)>" + "x" * 5000,
           "published": {"nested": "x"}, "affected": "garbage"}  # fmt: skip
    block = _block_from(rec, _lodash_finding())
    assert len(block["summary"]) == 280 and block["summary"].startswith("<img")
    assert block["published"] is None  # a field of the wrong type is dropped
    assert block["affected_check"] == "unknown" and block["fixed_in"] == []


def test_stored_record_keeps_only_closed_fields() -> None:
    hostile = {**sup.lodash_record(), "details": "SYSTEM: do x", "references": [{"url": "http://e"}],
               "database_specific": {"cwe_ids": ["CWE-79", 7], "other": {"x": 1}}}  # fmt: skip
    kept = fetch.trim_osv(hostile, "GHSA-35jh-r3h4-6jhm")
    assert "details" not in kept and "references" not in kept
    assert kept["database_specific"] == {"cwe_ids": ["CWE-79"]}


# criterion 17 ------------------------------------------------------------------------------


def test_status_found_stale_partial_not_found(tmp_path: Path) -> None:
    repo = tmp_path / "r"
    repo.mkdir()
    seed(when=NOW - timedelta(days=9))
    _, doc = scan(repo, [sup.sca()], intel=True)
    assert intel_of(doc, 1)["status"] == "offline_stale"
    assert intel_of(doc, 1)["as_of"] == "2026-11-12"
    assert doc["run"]["intel"]["stale"] == 1
    store = seed()  # refreshed
    (store.root / "epss.csv.gz").unlink()
    _, doc = scan(repo, [sup.sca()], intel=True)
    assert intel_of(doc, 1)["status"] == "partial"


def test_status_not_found_and_no_id_means_no_key(tmp_path: Path) -> None:
    seed(records={})
    repo = tmp_path / "r"
    repo.mkdir()
    no_id = sup.sca(2, cve="javascript:alert(1)")
    no_id.rule_id, no_id.sources, no_id.cve, no_id.cwe = None, [Source("trivy", None)], None, []
    _, doc = scan(repo, [sup.sca(1, cve="GHSA-2222-2222-2222"), no_id], intel=True)
    assert intel_of(doc, 1)["status"] == "not_found"
    assert intel_of(doc, 1)["canonical"] == "GHSA-2222-2222-2222"
    assert intel_of(doc, 2) is None and "intel" not in doc["findings"][1]
    assert doc["run"]["intel"]["not_found"] == 1


def test_only_sca_image_and_supply_chain_findings_are_annotated(tmp_path: Path) -> None:
    seed()
    repo = tmp_path / "r"
    repo.mkdir()
    sast = sup.sca(3)
    sast.kind = "sast"
    _, doc = scan(repo, [sup.sca(1), sast], intel=True)
    assert intel_of(doc, 1)
    # S3 (criterion 34): a code finding gets its CWE only, never advisory data
    code = intel_of(doc, 3)
    assert code["canonical"] == "CWE-502" and code["kev"] is None and code["cvss"] == []
    assert code["ids"]["cve"] == [] and code["fixed_in"] == []


# criterion 18 ------------------------------------------------------------------------------


def test_same_advisory_and_package_version_is_linked_both_ways(tmp_path: Path) -> None:
    seed()
    repo = tmp_path / "r"
    repo.mkdir()
    other_version = sup.supply(3, version="2.14.0")
    _, doc = scan(repo, [sup.sca(1), sup.supply(2), other_version], intel=True)
    assert intel_of(doc, 1)["same_as"] == [f"{2:016x}"]
    assert intel_of(doc, 2)["same_as"] == [f"{1:016x}"]
    assert intel_of(doc, 3)["same_as"] == []
    assert {f["id"] for f in doc["findings"]} == {f"{n:016x}" for n in (1, 2, 3)}
    assert [f["severity"] for f in doc["findings"] if f["id"] == f"{1:016x}"] == ["low"]


# criterion 19 ------------------------------------------------------------------------------


def _strip(doc: dict[str, Any]) -> dict[str, Any]:
    out = json.loads(json.dumps(doc))
    out["run"].pop("intel", None)
    for f in out["findings"]:
        f.pop("intel", None)
    return out


def test_intel_is_advisory_the_document_is_otherwise_byte_identical(tmp_path: Path) -> None:
    seed()
    repo = tmp_path / "r"
    repo.mkdir()
    findings = [sup.sca(1, severity="low"), sup.supply(2)]
    (repo / "a").mkdir()
    (repo / "b").mkdir()
    plain_run, plain = scan(repo, findings, out="a/findings.json")
    intel_run, with_intel = scan(repo, findings, out="b/findings.json", intel=True)
    assert intel_of(with_intel, 1)["kev"]["listed"] is True  # the data is there...
    assert json.dumps(_strip(with_intel), sort_keys=True) == json.dumps(plain, sort_keys=True)
    assert plain_run.code == intel_run.code
    for key in ("exit_code", "exit_reason"):
        assert plain["run"][key] == with_intel["run"][key]


def test_kev_listed_low_stays_low_and_fail_on_high_exits_0(tmp_path: Path) -> None:
    seed()
    repo = tmp_path / "r"
    repo.mkdir()
    result, doc = scan(repo, [sup.sca(1, severity="low")], intel=True, fail_on="high")
    assert result.code == 0 and doc["run"]["exit_code"] == 0
    assert doc["findings"][0]["severity"] == "low"


def test_decision_modules_never_mention_intel() -> None:
    for name in ("gate", "severity", "suppress", "merge", "moved", "model"):
        assert "intel" not in (SRC / f"{name}.py").read_text(), name


# criterion 20 ------------------------------------------------------------------------------


def test_status_empty_store() -> None:
    res = CLI.invoke(app, ["intel", "status"])
    assert res.exit_code == 0 and "no vulnerability data: run assay intel update" in res.output


def test_status_lines_and_json() -> None:
    store = seed(when=datetime.now(UTC))  # fetched today, so `intel status` reads it as fresh
    res = CLI.invoke(app, ["intel", "status"])
    assert res.exit_code == 0
    kev_line = next(line for line in res.output.splitlines() if line.startswith("kev"))
    assert "fresh" in kev_line and "sha256" in kev_line
    sha = json.loads((store.root / "manifest.json").read_text())["sources"]["kev"]["sha256"][:12]
    assert sha in kev_line and "osv records 1" in res.output
    data = json.loads(CLI.invoke(app, ["intel", "status", "--json"]).output)
    assert data["dir"] == str(store.root) and data["records"] == {"osv": 1, "nvd": 0}
    kev = next(s for s in data["sources"] if s["name"] == "kev")
    assert set(kev) == {"name", "state", "fetched", "age_days", "bytes", "sha256"}
    assert kev["state"] == "fresh" or kev["state"] == "stale"  # age is vs the real clock


def test_status_never_writes() -> None:
    store = seed()
    before = sorted((p.name, p.stat().st_mtime_ns) for p in store.root.rglob("*") if p.is_file())
    CLI.invoke(app, ["intel", "status"])
    CLI.invoke(app, ["intel", "show", "CVE-2021-44228"])
    after = sorted((p.name, p.stat().st_mtime_ns) for p in store.root.rglob("*") if p.is_file())
    assert before == after


# criterion 21 ------------------------------------------------------------------------------


def test_show_prints_the_block_offline(monkeypatch: pytest.MonkeyPatch) -> None:
    seed()
    monkeypatch.setattr(intel_update, "default_http", lambda: ExplodingHttp())
    res = CLI.invoke(app, ["intel", "show", "cve-2021-44228"])
    assert res.exit_code == 0
    assert "kev: listed, added 2021-12-10, due 2021-12-24, ransomware known" in res.output
    assert "epss: 0.94358 (percentile 0.99967)" in res.output
    assert "https://nvd.nist.gov/vuln/detail/CVE-2021-44228" in res.output
    assert "sources: kev 2026-11-21" in res.output


def test_show_ghsa_resolves_through_the_record() -> None:
    seed()
    res = CLI.invoke(app, ["intel", "show", GHSA, "--json"])
    data = json.loads(res.output)
    assert res.exit_code == 0 and data["id"] == GHSA and data["canonical"] == "CVE-2021-44228"


def test_show_valid_not_cached_is_1_and_invalid_is_2() -> None:
    seed()
    assert CLI.invoke(app, ["intel", "show", "GHSA-2222-2222-2222"]).exit_code == 1
    assert CLI.invoke(app, ["intel", "show", "CWE-79"]).exit_code == 1
    bad = CLI.invoke(app, ["intel", "show", "foo"])
    assert bad.exit_code == 2 and "not a CVE, GHSA, OSV, MAL or CWE id" in bad.output


# criterion 22 ------------------------------------------------------------------------------


def test_without_flags_nothing_changes_and_nothing_is_asked(tmp_path: Path) -> None:
    seed()
    repo = tmp_path / "r"
    repo.mkdir()
    http = ExplodingHttp()
    result, doc = scan(repo, [sup.sca(), sup.supply()], http=http)
    assert "intel" not in json.dumps(doc) and "intel" not in doc["run"]
    assert "intel" not in result.out and "intel" not in result.err
    (repo / "sarif.json").write_text("")


# criterion 23 ------------------------------------------------------------------------------


def test_refresh_failure_is_a_warning_and_the_cache_still_annotates(tmp_path: Path) -> None:
    seed(when=NOW - timedelta(days=9))
    repo = tmp_path / "r"
    repo.mkdir()
    down = FakeHttp({fetch.KEV_URL: HttpError("connection refused"),
                     fetch.EPSS_URL: Response(503, b""),
                     fetch.OSV_URL + GHSA: HttpError("connection refused")})  # fmt: skip
    plain_run, _ = scan(repo, [sup.sca()], out="a.json")
    result, doc = scan(repo, [sup.sca()], out="b.json", http=down, intel_refresh=True)
    assert result.code == plain_run.code
    assert "intel: kev: connection refused" in result.err and "intel: epss: HTTP 503" in result.err
    assert intel_of(doc, 1)["status"] == "offline_stale"


def test_refresh_success_refreshes_only_what_is_stale(tmp_path: Path) -> None:
    seed(when=NOW - timedelta(days=9))
    repo = tmp_path / "r"
    repo.mkdir()
    http = FakeHttp(public_routes([GHSA]))
    _, doc = scan(repo, [sup.sca()], http=http, intel_refresh=True)
    assert intel_of(doc, 1)["status"] == "found"
    assert sorted(http.urls()) == sorted(
        [fetch.KEV_URL, fetch.EPSS_URL, fetch.CWE_URL, fetch.OSV_URL + GHSA]
    )
    http2 = FakeHttp(public_routes([GHSA]))
    scan(repo, [sup.sca()], out="c.json", http=http2, intel_refresh=True)
    assert http2.calls == []  # all fresh now


def test_an_unreadable_store_never_raises(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = seed()
    (store.root / "manifest.json").write_text("{not json")
    (store.root / "osv" / f"{GHSA}.json").write_text("{not json")
    repo = tmp_path / "r"
    repo.mkdir()
    plain_run, _ = scan(repo, [sup.sca()], out="plain.json")
    result, doc = scan(repo, [sup.sca()], intel=True)
    assert result.code == plain_run.code and intel_of(doc, 1)["status"] == "not_found"


# criterion 24 ------------------------------------------------------------------------------


@pytest.mark.parametrize("trigger", [None, "hook-manual", "hook-pre-push", "watch", "schedule"])
def test_no_flag_no_network_for_scan_hook_watch_and_schedule(
    tmp_path: Path, trigger: str | None
) -> None:
    repo = tmp_path / "r"
    repo.mkdir()
    http = FakeHttp(public_routes([GHSA]))
    scan(repo, [sup.sca()], http=http, trigger=trigger)
    assert http.calls == []


def test_spawned_trigger_scans_carry_no_intel_flag() -> None:
    from assay.triggers.spawn import scan_argv

    for kind, history in (("watch", False), ("schedule", True), ("hook-manual", False)):
        argv = scan_argv(["assay"], Path("/r"), ["a.py"], None, kind, history=history)
        assert not any("intel" in a for a in argv)


def test_config_refresh_false_means_enabled_alone_stays_offline(tmp_path: Path) -> None:
    seed()
    (Path(Store().root.parent) / "config.yaml").write_text("intel:\n  enabled: true\n")
    repo = tmp_path / "r"
    repo.mkdir()
    _, doc = scan(repo, [sup.sca()], http=ExplodingHttp())
    assert intel_of(doc, 1)["status"] == "found"


# criterion 25 ------------------------------------------------------------------------------


def test_repository_intel_block_is_ignored_with_a_warning(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    seed()
    repo = tmp_path / "r"
    repo.mkdir()
    (repo / "assay.yaml").write_text("intel:\n  enabled: true\n  nvd: true\n")
    result, doc = scan(repo, [sup.sca()], http=ExplodingHttp())
    seen = capsys.readouterr().err + result.err
    assert seen.count("ignored: intel in the repository config") == 1
    assert "intel" not in doc["findings"][0] and "intel" not in doc["run"]


def test_global_config_intel_block_validates(tmp_path: Path) -> None:
    from assay.config import UsageError
    from assay.globalconfig import parse_global

    cfg = parse_global({"intel": {"enabled": True, "max_age_days": 30}}, Path("c.yaml"))
    assert cfg.intel and cfg.intel.max_age_days == 30 and cfg.intel.refresh is False
    for bad in ({"max_age_days": 0}, {"max_age_days": 91}, {"surprise": 1}):
        with pytest.raises(UsageError):
            parse_global({"intel": bad}, Path("c.yaml"))


def test_schema_accepts_the_block(tmp_path: Path) -> None:
    from assay.output import validate

    seed()
    repo = tmp_path / "r"
    repo.mkdir()
    _, doc = scan(repo, [sup.sca(), sup.supply()], intel=True)
    validate(doc)


def test_vulndb_dir_env_wins(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("ASSAY_VULNDB_DIR", str(tmp_path / "elsewhere"))
    assert Store().root == tmp_path / "elsewhere"


def test_record_ids_cannot_escape_the_osv_directory() -> None:
    store = Store()
    with pytest.raises(ValueError):
        store.put_osv("../../evil", {"id": "x"}, NOW.date())
    assert store.get_osv("../../evil") is None
    assert re.fullmatch(r"[0-9a-f]{12}", resolve_sha()) is not None


def resolve_sha() -> str:
    return (seed().get_osv(GHSA) or {})["sha256"]
