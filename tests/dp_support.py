"""Shared helpers for the dependency-policy tests: a fake `Http` that serves recorded registry
documents (tests/fixtures/policy, recorded 2026-11-22 from the public registries) beside the OSV
fake, a fixed run clock, and a scan with the policy on."""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from assay.config import ScanOptions
from assay.supply_chain.http import HttpError, Response
from tests.conftest import FIXTURES, FakeRunner, run_cli
from tests.test_sc_s1 import FakeNet, lock, target_with

NOW = datetime(2026, 11, 22, 12, 0, tzinfo=UTC)
HOSTS = ("registry.npmjs.org", "pypi.org", "rubygems.org", "proxy.golang.org")


def recorded(name: str) -> Any:
    return json.loads((FIXTURES / "policy" / name).read_text(encoding="utf-8"))


def stamp(ago: timedelta, now: datetime = NOW) -> str:
    return (now - ago).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def npm_doc(version_times: dict[str, str], deprecated: dict[str, str] | None = None) -> dict:
    """The recorded `left-pad` document with the publish times (and deprecations) the test
    chooses; its shape (`time`, `versions[v].deprecated`, `dist-tags`) is the registry's."""
    doc = recorded("npm_left-pad.json")
    sample = doc["versions"]["1.3.0"]
    doc["versions"] = {}
    doc["time"] = {"created": "2014-03-14T22:25:27.000Z", "modified": "2026-11-18T13:37:02.787Z"}
    for version, when in version_times.items():
        obj = {k: v for k, v in sample.items() if k != "deprecated"}
        obj["version"] = version
        if deprecated and version in deprecated:
            obj["deprecated"] = deprecated[version]
        doc["versions"][version] = obj
        doc["time"][version] = when
    doc["dist-tags"] = {"latest": list(version_times)[-1]}
    return doc


def pypi_doc(upload: str, yanked: bool = False, reason: str | None = None) -> dict:
    """The recorded `idna 3.7` release document with the upload time and yank state set."""
    doc = recorded("pypi_idna_3.7.json")
    for entry in doc["urls"]:
        entry["upload_time_iso_8601"] = upload
        entry["yanked"] = yanked
        entry["yanked_reason"] = reason
    doc["info"]["yanked"] = yanked
    doc["info"]["yanked_reason"] = reason
    return doc


class Registry(FakeNet):
    """OSV (inherited) and the four registries. `routes` maps a URL to a document (served as
    200), a `(status, body)` pair, or an exception (raised: a connection failure)."""

    def __init__(self, *args: Any, **kw: Any) -> None:
        super().__init__(*args, **kw)
        self.routes: dict[str, Any] = {}
        self.registry_calls: list[str] = []

    def npm(self, name: str, doc: Any) -> None:
        self.routes[f"https://registry.npmjs.org/{name.replace('/', '%2F')}"] = doc

    def pypi(self, name: str, version: str, doc: Any) -> None:
        self.routes[f"https://pypi.org/pypi/{name}/{version}/json"] = doc

    def __call__(
        self, method: str, url: str, body: bytes | None, headers: Mapping[str, str]
    ) -> Response:
        host = url.split("/")[2]
        if host not in HOSTS:
            return super().__call__(method, url, body, headers)
        self.calls.append((method, url, headers))
        self.registry_calls.append(url)
        got = self.routes.get(url, (404, "not found"))
        if isinstance(got, Exception):
            raise got
        if isinstance(got, tuple):
            status, text = got
            return Response(status, text if isinstance(text, bytes) else str(text).encode())
        return Response(200, json.dumps(got).encode())


def scan(
    tmp_path: Path,
    net: Registry,
    text: str | None = None,
    *,
    lock_name: str = "package-lock.json",
    now: datetime = NOW,
    extra_opts: dict[str, Any] | None = None,
    home: Path | None = None,
    **deps: Any,
):
    """Scan a one-lockfile project with the policy on; returns (CliRun, document)."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    target = tmp_path / "proj"
    if not target.exists():
        target = target_with(tmp_path, text or lock({"left-pad": "1.3.0"}), lock_name)
    out = tmp_path / f"f{len(list(tmp_path.glob('f*.json')))}.json"
    opts = ScanOptions(target=str(target), out=out, tools=["supply-chain"], **(extra_opts or {}))
    res = run_cli(
        opts,
        FakeRunner(),
        http=net,
        dependency_policy=True,
        cache_dir=tmp_path / "cache",
        now=lambda: now,
        **deps,
    )
    doc = json.loads(out.read_text()) if out.exists() else {}
    return res, doc


def policy_findings(doc: dict) -> list[dict]:
    return [f for f in doc["findings"] if f["rule_id"].startswith("dependency-")]


def sc_entry(doc: dict) -> dict:
    return next(c for c in doc["coverage"] if c["tool"] == "supply-chain")


__all__ = ["NOW", "HttpError", "Registry", "lock", "scan", "target_with"]
