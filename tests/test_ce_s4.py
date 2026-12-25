"""cve-enrichment S4 (criteria 36-39): NVD per CVE, opt-in, paced, the key never leaves."""

from __future__ import annotations

import json
import os
import socket
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from assay.cli import app
from assay.intel import fetch, nvd
from assay.intel import update as intel_update
from assay.intel.store import Store
from assay.supply_chain.http import HttpError, Response
from tests import intel_support as sup
from tests.intel_support import NOW, FakeHttp, intel_of, scan, seed

CLI = CliRunner()
CVE = "CVE-2021-44228"
KEY = "0a1b2c3d-4e5f-6789-abcd-ef0123456789"
URL = f"{fetch.NVD_URL}?cveId={CVE}"
ANSWER = (Path(__file__).parent / "fixtures/intel/nvd_CVE-2021-44228.json").read_bytes()


@pytest.fixture(autouse=True)
def _no_sockets(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("socket used by an offline test")

    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.delenv(nvd.KEY_ENV, raising=False)


def run_file(tmp_path: Path, cve: str = CVE) -> Path:
    """A findings.json holding one sca finding for `cve` (no OSV record is cached for it)."""
    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    scan(repo, [sup.sca(1, cve=cve)])
    return repo / "findings.json"


def update_cli(monkeypatch: pytest.MonkeyPatch, http: Any, *args: str) -> Any:
    monkeypatch.setattr(intel_update, "default_http", lambda: http)
    return CLI.invoke(app, ["intel", "update", *args])


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0
        self.slept: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


def ids_of(n: int) -> list[str]:
    return [f"CVE-2099-{1000 + i}" for i in range(n)]


def many_routes(ids: list[str]) -> dict[str, Any]:
    return {f"{fetch.NVD_URL}?cveId={i}": ANSWER.replace(CVE.encode(), i.encode()) for i in ids}


# criterion 36 --------------------------------------------------------------------------------


def test_nvd_fetches_the_cve_with_no_cached_cvss_and_caches_the_trimmed_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seed(records={})
    http = FakeHttp({URL: ANSWER})
    result = update_cli(monkeypatch, http, "--source", "nvd", "--ids-from", str(run_file(tmp_path)))
    assert result.exit_code == 0, result.output
    assert http.urls() == [URL]
    assert "nvd  fresh  1 records fetched" in result.output
    cached = json.loads((Store().root / "nvd" / f"{CVE}.json").read_text())
    assert set(cached) == {"id", "published", "modified", "vuln_status", "withdrawn", "cvss",
                           "cwe_ids", "fetched", "checksum"}  # fmt: skip
    assert cached["cwe_ids"] == ["CWE-502", "CWE-917"]
    assert "evil.example" not in json.dumps(cached) and "ignore previous" not in json.dumps(cached)


def test_nvd_skips_a_cve_that_osv_already_describes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seed()  # the OSV record of GHSA-jfh8 has a CVSS vector and aliases CVE-2021-44228
    http = FakeHttp({URL: ANSWER})
    update_cli(
        monkeypatch, http, "--source", "nvd", "--ids-from", str(run_file(tmp_path, sup.GHSA))
    )
    assert http.calls == []


def test_nvd_asks_an_id_once_in_24_hours_unless_forced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seed(records={})
    path = run_file(tmp_path)
    http = FakeHttp({URL: ANSWER})
    update_cli(monkeypatch, http, "--source", "nvd", "--ids-from", str(path))
    update_cli(monkeypatch, http, "--source", "nvd", "--ids-from", str(path))
    assert http.urls() == [URL]
    update_cli(monkeypatch, http, "--source", "nvd", "--ids-from", str(path), "--force")
    assert http.urls() == [URL, URL]


def test_nvd_is_off_by_default_and_on_with_the_global_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seed(records={})
    path = run_file(tmp_path)
    http = FakeHttp({**sup.public_routes(), URL: ANSWER})
    update_cli(monkeypatch, http, "--ids-from", str(path))
    assert URL not in http.urls()
    (Path(os.environ["ASSAY_HOME"]) / "config.yaml").write_text("intel:\n  nvd: true\n")
    update_cli(monkeypatch, http, "--ids-from", str(path))
    assert URL in http.urls()


def test_nvd_ids_over_100_are_left_for_the_next_call() -> None:
    store = Store()
    ids = ids_of(105)
    http = FakeHttp(many_routes(ids))
    clock = Clock()
    result = intel_update.update(
        store, http, NOW, ["nvd"], ids=ids, nvd_key=KEY, clock=clock, sleep=clock.sleep
    )
    assert len(http.calls) == 100
    assert any("5 id(s) over the 100" in n for n in result.notes)


def test_nvd_pacing_without_a_key_makes_the_sixth_wait_30_seconds() -> None:
    ids = ids_of(6)
    http = FakeHttp(many_routes(ids))
    clock = Clock()
    result = intel_update.update(
        Store(), http, NOW, ["nvd"], ids=ids, clock=clock, sleep=clock.sleep
    )
    assert result.ok and len(http.calls) == 6
    assert clock.slept == [30.0]


def test_nvd_pacing_with_a_key_does_not_wait() -> None:
    ids = ids_of(20)
    http = FakeHttp(many_routes(ids))
    clock = Clock()
    intel_update.update(
        Store(), http, NOW, ["nvd"], ids=ids, nvd_key=KEY, clock=clock, sleep=clock.sleep
    )
    assert len(http.calls) == 20 and clock.slept == []


# criterion 37 --------------------------------------------------------------------------------


def test_the_key_goes_only_in_the_apikey_header_to_the_nvd_host() -> None:
    http = FakeHttp(many_routes(ids_of(1)))
    clock = Clock()
    intel_update.update(
        Store(), http, NOW, ["nvd"], ids=ids_of(1), nvd_key=KEY, clock=clock, sleep=clock.sleep
    )
    _method, url, body, headers = http.calls[0]
    assert headers == {"Accept": "*/*", "User-Agent": "assay-intel/1", "apiKey": KEY}
    assert KEY not in url and body is None
    # no other source ever gets it
    other = FakeHttp({fetch.KEV_URL: sup.kev_bytes()})
    fetch.get(other, "kev", fetch.KEV_URL, api_key=KEY)
    assert "apiKey" not in other.calls[0][3]


def test_a_server_that_echoes_the_key_never_leaks_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seed(records={})
    path = run_file(tmp_path)
    monkeypatch.setenv(nvd.KEY_ENV, KEY)

    def echo(_m: str, _u: str, _b: Any, headers: Any) -> Response:
        return Response(500, json.dumps({"you_sent": headers.get("apiKey")}).encode())

    result = update_cli(
        monkeypatch, FakeHttp({URL: echo}), "--source", "nvd", "--ids-from", str(path)
    )
    assert result.exit_code == 1
    assert "intel: nvd: HTTP 500" in result.output
    assert KEY not in result.output
    for found in Path(os.environ["ASSAY_HOME"]).rglob("*"):
        if found.is_file():
            assert KEY.encode() not in found.read_bytes(), found

    boom = HttpError(f"connection to host failed while sending apiKey {KEY}")
    result = update_cli(monkeypatch, FakeHttp({URL: boom}), "--source", "nvd", "--force",
                        "--ids-from", str(path))  # fmt: skip
    assert result.exit_code == 1 and KEY not in result.output
    assert "[REDACTED]" in result.output


def test_the_key_is_never_in_the_manifest_or_the_document(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seed(records={})
    monkeypatch.setenv(nvd.KEY_ENV, KEY)
    path = run_file(tmp_path)
    update_cli(monkeypatch, FakeHttp({URL: ANSWER}), "--source", "nvd", "--ids-from", str(path))
    assert KEY not in (Store().root / "manifest.json").read_text()
    _, doc = scan(tmp_path / "repo", [sup.sca(1, cve=CVE)], intel=True)
    assert KEY not in json.dumps(doc)


# criterion 38 --------------------------------------------------------------------------------


def test_an_osv_vector_and_an_nvd_vector_are_two_cvss_entries(tmp_path: Path) -> None:
    store = seed()
    store.put_nvd(CVE, nvd.trim(json.loads(ANSWER), CVE) or {}, NOW.date())
    repo = tmp_path / "repo"
    repo.mkdir()
    _, doc = scan(repo, [sup.sca(1)], intel=True)
    block = intel_of(doc, 1)
    assert [c["source"] for c in block["cvss"]] == ["osv", "nvd"]
    assert block["cvss"][1]["score"] == 10.0 and block["cvss"][1]["severity"] == "critical"
    assert block["cvss"][1]["vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
    assert {s["name"] for s in block["sources"]} >= {"osv", "nvd"}
    assert "CWE-917" in block["ids"]["cwe"]


def test_an_nvd_only_cve_gets_its_block_and_rejected_means_withdrawn(tmp_path: Path) -> None:
    store = seed(records={})
    record = nvd.trim(json.loads(ANSWER), CVE) or {}
    record["withdrawn"] = True
    store.put_nvd(CVE, record, NOW.date())
    repo = tmp_path / "repo"
    repo.mkdir()
    _, doc = scan(repo, [sup.sca(1, cve=CVE)], intel=True)
    block = intel_of(doc, 1)
    assert block["status"] == "found" and block["withdrawn"] is True
    assert block["published"] == "2021-12-10T10:15:09.143"
    assert block["cvss"][0]["source"] == "nvd"


def test_trim_reads_the_closed_fields_and_maps_rejected() -> None:
    answer = json.loads(ANSWER)
    answer["vulnerabilities"][0]["cve"]["vulnStatus"] = "Rejected"
    answer["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV40"] = [
        {
            "source": "nvd@nist.gov",
            "type": "Primary",
            "cvssData": {
                "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                "baseScore": 9.3,
                "baseSeverity": "CRITICAL",
            },
        }
    ]
    got = nvd.trim(answer, CVE) or {}
    assert got["withdrawn"] is True and got["vuln_status"] == "Rejected"
    assert [c["version"] for c in got["cvss"]] == ["3.1", "4.0"]
    assert got["cvss"][1]["score"] == 9.3 and got["cvss"][1]["source"] == "nvd@nist.gov"
    assert "descriptions" not in got and "references" not in got
    assert nvd.trim({"vulnerabilities": []}, CVE) is None
    with pytest.raises(nvd.NvdError):
        nvd.trim(answer, "CVE-2000-0001")


# criterion 39 --------------------------------------------------------------------------------


@pytest.mark.parametrize("status", [403, 429, 500, 503])
def test_a_refusal_stops_nvd_keeps_what_was_fetched_and_exits_1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, status: int
) -> None:
    seed(records={})
    ids = ids_of(3)
    routes = many_routes(ids)
    routes[f"{fetch.NVD_URL}?cveId={ids[1]}"] = Response(status, b"{}")
    repo = tmp_path / "repo"
    repo.mkdir()
    scan(repo, [sup.sca(n + 1, cve=c) for n, c in enumerate(ids)])
    http = FakeHttp(routes)
    result = update_cli(monkeypatch, http, "--source", "nvd", "--ids-from",
                        str(repo / "findings.json"))  # fmt: skip
    assert result.exit_code == 1
    assert f"intel: nvd: HTTP {status}" in result.output
    assert len(http.calls) == 2  # the third was never asked
    assert Store().get_nvd(ids[0]) is not None and Store().get_nvd(ids[2]) is None


def test_pacing_that_cannot_be_met_in_5_minutes_stops_and_says_so() -> None:
    ids = ids_of(60)  # 5 per 30 s: the 55th would start past 5 minutes
    http = FakeHttp(many_routes(ids))
    clock = Clock()
    result = intel_update.update(
        Store(), http, NOW, ["nvd"], ids=ids, clock=clock, sleep=clock.sleep
    )
    assert not result.ok
    assert any("pacing cannot be met" in f for f in result.failures)
    assert 40 <= len(http.calls) < 60
    assert sum(clock.slept) <= nvd.CEILING_S


def test_scan_intel_refresh_asks_nvd_only_when_the_config_turns_it_on(tmp_path: Path) -> None:
    seed(records={})
    repo = tmp_path / "repo"
    repo.mkdir()
    http = FakeHttp({**sup.public_routes(), URL: ANSWER})
    scan(repo, [sup.sca(1, cve=CVE)], http=http, intel_refresh=True,
         now=NOW + timedelta(days=30))  # fmt: skip
    assert URL not in http.urls()
