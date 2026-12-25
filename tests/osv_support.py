"""Fakes and builders shared by the osv-native tests: a fake api.osv.dev that evaluates nothing
itself (it returns the ids it was told to) and small OSV records."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from assay.supply_chain.http import HttpError, Response
from assay.supply_chain.model import RUBYGEMS, Dependency
from assay.tools.base import ToolContext, ToolRun
from tests.conftest import FIXTURES, FakeRunner

OSV_FIX = FIXTURES / "osv"


def load_fixture(name: str) -> dict[str, Any]:
    return json.loads((OSV_FIX / f"{name}.json").read_text())


@dataclass
class FakeOsv:
    """`ids` maps `name@version` to the ids querybatch returns; `records` maps an id to its
    record. `pages` maps `name@version` to extra id pages served behind a page token."""

    ids: dict[str, list[str]] = field(default_factory=dict)
    records: dict[str, dict[str, Any]] = field(default_factory=dict)
    pages: dict[str, list[list[str]]] = field(default_factory=dict)
    down: str | None = None
    calls: list[tuple[str, str, Mapping[str, str]]] = field(default_factory=list)
    bodies: list[dict[str, Any]] = field(default_factory=list)

    def __call__(
        self, method: str, url: str, body: bytes | None, headers: Mapping[str, str]
    ) -> Response:
        self.calls.append((method, url, headers))
        if self.down == "refuse":
            raise HttpError("connection refused")
        if self.down == "500":
            return Response(500, b"oops")
        if self.down == "garbage":
            return Response(200, b"<html>")
        if url.endswith("/querybatch"):
            payload = json.loads(body or b"{}")
            self.bodies.append(payload)
            results = []
            for q in payload["queries"]:
                key = f"{q['package']['name']}@{q.get('version')}"
                token = q.get("page_token")
                if token:
                    page = int(token)
                    ids = self.pages[key][page - 1]
                    more = page < len(self.pages[key])
                else:
                    ids = self.ids.get(key, [])
                    more = key in self.pages
                result: dict[str, Any] = {"vulns": [{"id": i} for i in ids]} if ids else {}
                if more:
                    result["next_page_token"] = str(int(token or 0) + 1)
                results.append(result)
            return Response(200, json.dumps({"results": results}).encode())
        if "/v1/vulns/" in url:
            rec = self.records.get(url.rsplit("/", 1)[1])
            return Response(200, json.dumps(rec).encode()) if rec else Response(404, b"{}")
        return Response(404, b"{}")

    def count(self, suffix: str) -> int:
        return len([1 for _, u, _ in self.calls if u.endswith(suffix) or suffix in u])

    def vuln_gets(self) -> list[str]:
        return [u.rsplit("/", 1)[1] for _, u, _ in self.calls if "/v1/vulns/" in u]


def dep(
    name: str, version: str, path: str = "Gemfile.lock", eco: str = RUBYGEMS, **kw
) -> Dependency:
    return Dependency(eco, name, version, path, **kw)


def ctx_with(deps: list[Dependency], http: Any, tmp_path: Path, **kw: Any) -> ToolContext:
    """A context whose prior supply-chain run already holds this inventory."""
    from assay.redact import Redactor
    from assay.supply_chain.inventory import Inventory

    prior = ToolRun("supply-chain", ["supply-chain"])
    prior.inventory = Inventory(dependencies=list(deps))
    return ToolContext(
        target=tmp_path,
        is_git=False,
        history=False,
        verification=False,
        active=False,
        runner=FakeRunner(),
        redactor=Redactor(),
        workdir=tmp_path,
        http=http,
        prior_runs=[prior],
        **kw,
    )


def rec(
    vid: str,
    name: str = "addressable",
    *,
    aliases: list[str] | None = None,
    events: list[dict[str, str]] | None = None,
    eco: str = "RubyGems",
    withdrawn: str | None = None,
    severity: list[dict[str, str]] | None = None,
    db_severity: str | None = None,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "id": vid,
        "summary": f"summary of {vid}",
        "aliases": aliases or [],
        "published": "2026-01-01T00:00:00Z",
        "affected": [
            {
                "package": {"name": name, "ecosystem": eco},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": events or [{"introduced": "0"}, {"fixed": "2.10.0"}],
                    }
                ],
            }
        ],
    }
    if withdrawn:
        out["withdrawn"] = withdrawn
    if severity:
        out["severity"] = severity
    if db_severity:
        out["database_specific"] = {"severity": db_severity}
    return out
