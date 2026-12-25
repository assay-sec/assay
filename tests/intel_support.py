"""Helpers for the cve-enrichment tests: a recording fake `Http`, a seeded vulndb, fixtures and
a scan whose tools are fake. No network, and every test runs under a temp ASSAY_HOME."""

from __future__ import annotations

import gzip
import json
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from assay.config import ScanOptions
from assay.intel import fetch
from assay.intel.store import Store
from assay.model import Finding, Source
from assay.supply_chain.http import Response
from assay.tools.base import ToolRun
from tests.conftest import CliRun, FakeRunner, run_cli

FIX = Path(__file__).parent / "fixtures" / "intel"
NOW = datetime(2026, 11, 21, 12, 0, tzinfo=UTC)
GHSA = "GHSA-jfh8-c2jp-5v3q"
LOG4J = "org.apache.logging.log4j:log4j-core"


def kev_bytes() -> bytes:
    return (FIX / "kev.json").read_bytes()


def epss_gz() -> bytes:
    return gzip.compress((FIX / "epss.csv").read_bytes(), mtime=0)  # the same bytes each time


def cwe_xml() -> bytes:
    return (FIX / "cwe.xml").read_bytes()


def cwe_zip(xml: bytes | None = None, name: str = "cwec_v4.15.xml") -> bytes:
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(name, cwe_xml() if xml is None else xml)
    return buf.getvalue()


def osv_record(advisory_id: str = GHSA) -> dict[str, Any]:
    return json.loads((FIX / f"osv_{advisory_id}.json").read_text(encoding="utf-8"))


def lodash_record(fixed: str = "4.17.21", other: bool = True) -> dict[str, Any]:
    """Hand-made record: lodash fixed in 4.17.21 and, optionally, another package."""
    affected = [
        {
            "package": {"name": "lodash", "ecosystem": "npm"},
            "ranges": [
                {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": fixed}]},
            ],
        }
    ]
    if other:
        affected.append(
            {
                "package": {"name": "other-pkg", "ecosystem": "npm"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "9.9.9"}]}],
            }
        )
    return {
        "id": "GHSA-35jh-r3h4-6jhm",
        "aliases": ["CVE-2021-23337"],
        "summary": "Command injection in lodash",
        "published": "2021-05-06T16:05:51Z",
        "modified": "2024-01-01T00:00:00Z",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}],
        "affected": affected,
    }


class FakeHttp:
    """Answers by URL from `routes` (a Response, bytes for a 200, or a callable) and records every
    call. An unknown URL answers 404."""

    def __init__(self, routes: Mapping[str, Any] | None = None) -> None:
        self.routes = dict(routes or {})
        self.calls: list[tuple[str, str, bytes | None, dict[str, str]]] = []

    def __call__(
        self, method: str, url: str, body: bytes | None, headers: Mapping[str, str]
    ) -> Response:
        self.calls.append((method, url, body, dict(headers)))
        route = self.routes.get(url)
        if callable(route):
            return route(method, url, body, headers)
        if isinstance(route, Response):
            return route
        if isinstance(route, bytes):
            return Response(200, route)
        if isinstance(route, Exception):
            raise route
        return Response(404, b"{}")

    def urls(self) -> list[str]:
        return [c[1] for c in self.calls]


class ExplodingHttp:
    """The offline guarantee: any use fails the test."""

    def __call__(self, *args: Any) -> Response:
        raise AssertionError(f"network used: {args[:2]}")


def public_routes(osv_ids: list[str] | None = None) -> dict[str, Any]:
    routes: dict[str, Any] = {
        fetch.KEV_URL: kev_bytes(),
        fetch.EPSS_URL: epss_gz(),
        fetch.CWE_URL: cwe_zip(),
    }
    for advisory_id in osv_ids or []:
        routes[fetch.OSV_URL + advisory_id] = json.dumps(osv_record(advisory_id)).encode()
    return routes


def seed(
    store: Store | None = None,
    kev: bool = True,
    epss: bool = True,
    cwe: bool = False,
    records: Mapping[str, dict[str, Any]] | None = None,
    when: datetime = NOW,
) -> Store:
    """A store holding the fixtures, fetched on `when`."""
    store = store or Store()
    today = when.date()
    if kev:
        store.put_source("kev", kev_bytes(), fetch.KEV_URL, today)
    if epss:
        store.put_source("epss", epss_gz(), fetch.EPSS_URL, today)
    if cwe:
        store.put_source("cwe", cwe_xml(), fetch.CWE_URL, today)
    recs = {GHSA: osv_record()} if records is None else dict(records)
    for advisory_id, record in recs.items():
        store.put_osv(advisory_id, fetch.trim_osv(record, advisory_id), today)
    return store


def sca(n: int = 1, cve: str = GHSA, pkg: str = LOG4J, version: str = "2.14.1",
        severity: str = "low", fixed: str | None = "2.15.0") -> Finding:  # fmt: skip
    return Finding(
        id=f"{n:016x}",
        kind="sca",
        severity=severity,
        state="confirmed",
        title=f"{pkg} {version}: {cve}",
        rule_id=cve,
        sources=[Source("trivy", cve)],
        location={
            "path": "pom.xml",
            "package": pkg,
            "installed_version": version,
            "fixed_version": fixed,
        },
        cve=cve,
        cwe=["CWE-502"],
    )


def supply(n: int = 2, advisory: str = GHSA, pkg: str = LOG4J, version: str = "2.14.1",
           eco: str = "Maven") -> Finding:  # fmt: skip
    return Finding(
        id=f"{n:016x}",
        kind="supply-chain",
        severity="critical",
        state="confirmed",
        title=f"{pkg} {version} is in {advisory}",
        rule_id=advisory,
        sources=[Source("supply-chain", advisory)],
        location={"ecosystem": eco, "package": pkg, "version": version, "path": "pom.xml"},
        references={"advisory": advisory, "advisory_published": "2021-12-10T00:00:00Z"},
    )


KINDS = ["sca", "image", "supply-chain", "sast", "secret"]


def static(findings: list[Finding]) -> list:
    def run(_ctx: Any) -> ToolRun:
        return ToolRun("trivy", list(KINDS), findings=list(findings))

    return [("trivy", list(KINDS), run)]


def scan(
    repo: Path,
    findings: list[Finding],
    out: str = "findings.json",
    now: datetime = NOW,
    http: Any = None,
    **opts: Any,
) -> tuple[CliRun, dict[str, Any]]:
    """Scan `repo` with fake tools; returns the CLI result and the findings.json document."""
    options = ScanOptions(target=str(repo), tools=["trivy"], out=repo / out, **opts)
    deps: dict[str, Any] = {"static_tools": static(findings), "now": lambda: now}
    if http is not None:
        deps["intel_http"] = http
    result = run_cli(options, FakeRunner({}), **deps)
    path = repo / out
    return result, json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def intel_of(doc: dict[str, Any], n: int) -> dict[str, Any] | None:
    for f in doc["findings"]:
        if f["id"] == f"{n:016x}":
            return f.get("intel")
    raise AssertionError(f"no finding {n}")
