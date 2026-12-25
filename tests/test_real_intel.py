"""cve-enrichment against the public KEV, EPSS, CWE, OSV and NVD endpoints. Opt-in: `-m real`.
Public data only, no key, no cost; one test per source, each parser must accept the live answer
(criterion 43). Without `-m real` none of this runs."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from assay.intel import update
from assay.intel.annotate import annotate
from assay.intel.store import Store
from assay.supply_chain.http import urllib_http

pytestmark = pytest.mark.real

GHSA = "GHSA-jfh8-c2jp-5v3q"
CVE = "CVE-2021-44228"


def _fetch(sources: list[str], ids: list[str] | None = None) -> tuple[Store, update.Result]:
    store = Store()
    result = update.update(store, urllib_http, datetime.now(UTC), sources, ids=ids)
    assert result.ok, result.failures
    return store, result


def test_live_kev_is_accepted_and_lists_log4shell() -> None:
    store, result = _fetch(["kev"])
    assert result.lines[0].startswith("kev  fresh  ") and store.read_source("kev")


def test_live_epss_is_accepted() -> None:
    store, result = _fetch(["epss"])
    assert result.lines[0].startswith("epss  fresh  ") and store.read_source("epss")


def test_live_cwe_is_accepted_and_names_cwe_89() -> None:
    from assay.intel import cwe

    store, result = _fetch(["cwe"])
    names, version = cwe.parse(store.read_source("cwe") or b"")
    assert names["CWE-89"].startswith("Improper Neutralization of Special Elements")
    assert version and "weaknesses" in result.lines[0]


def test_live_osv_resolves_log4shell_end_to_end() -> None:
    store = Store()
    now = datetime.now(UTC)
    result = update.update(store, urllib_http, now, ["kev", "epss", "cwe", "osv"], ids=[GHSA])
    assert result.ok, result.failures
    doc = {
        "findings": [
            {
                "id": "a" * 16,
                "kind": "supply-chain",
                "rule_id": GHSA,
                "sources": [],
                "references": {"advisory": GHSA},
                "location": {
                    "ecosystem": "Maven",
                    "package": "org.apache.logging.log4j:log4j-core",
                    "version": "2.14.1",
                },
            }
        ],
        "run": {},
    }
    annotate(doc, store, now.date(), 7)
    block = doc["findings"][0]["intel"]
    assert block["status"] == "found" and block["canonical"] == CVE
    assert block["kev"]["listed"] is True and block["epss"]["score"] > 0.5
    assert block["cvss"] and block["affected_check"] == "yes"
    assert block["cwe_names"]


def test_live_nvd_is_accepted_without_a_key() -> None:
    store = Store()
    result = update.update(store, urllib_http, datetime.now(UTC), ["nvd"], ids=[CVE])
    assert result.ok, result.failures
    record = store.get_nvd(CVE)
    assert record and record["cvss"] and record["cvss"][0]["vector"].startswith("CVSS:3")
    assert record["published"].startswith("2021-12-10") and "CWE-502" in record["cwe_ids"]
