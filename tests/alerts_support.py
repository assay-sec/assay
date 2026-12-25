"""Shared by the alert-panel S2 and S3 tests: recorded OSV records, a fake of the OSV bucket that
records every request, and snapshots written through the real registry."""

from __future__ import annotations

import io
import json
import zipfile
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from assay.alerts import registry
from assay.supply_chain.http import Response

FIX = Path(__file__).parent / "fixtures" / "alerts"
NOW = datetime(2026, 11, 23, 12, 0, tzinfo=UTC)
BUCKET = "https://osv-vulnerabilities.storage.googleapis.com"
REQ_OLD = "GHSA-x84v-xcm2-53pg"  # CVE-2018-18074, requests < 2.20.0, modified 2026-11-20
REQ_NEW = "GHSA-9hjg-9r4m-mvj7"  # CVE-2024-47081, requests < 2.32.4, modified 2026-11-20
MAL = "MAL-2026-20331"
LAST_SCAN = "2026-11-01T10:00:00Z"
OSV_NAMES = [REQ_OLD, REQ_NEW, MAL, "other-record"]


def record(name: str) -> dict[str, Any]:
    return json.loads((FIX / f"{name}.json").read_text())


def zip_of(records: Mapping[str, Any]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, rec in records.items():
            archive.writestr(f"{name}.json", json.dumps(rec))
    return buf.getvalue()


def all_records() -> dict[str, Any]:
    out = {}
    for name in OSV_NAMES:
        rec = record(name)
        out[rec["id"]] = rec
    return out


class Bucket:
    """A fake `Http`: serves the PyPI dump, `modified_id.csv` (honouring `Range`) and single
    records from `records`; records every call. Anything else is a 404."""

    def __init__(self, records: Mapping[str, Any] | None = None, csv: str | None = None) -> None:
        self.records = dict(records if records is not None else all_records())
        self.csv = csv if csv is not None else (FIX / "modified_id.csv").read_text()
        self.calls: list[tuple[str, str, bytes | None, dict[str, str]]] = []
        self.other: dict[str, Response] = {}

    def __call__(
        self, method: str, url: str, body: bytes | None, headers: Mapping[str, str]
    ) -> Response:
        self.calls.append((method, url, body, dict(headers)))
        if url in self.other:
            return self.other[url]
        prefix = f"{BUCKET}/PyPI/"
        if not url.startswith(prefix):
            return Response(404, b"{}")
        tail = url[len(prefix) :]
        if tail == "all.zip":
            return Response(200, zip_of(self.records))
        if tail == "modified_id.csv":
            data = self.csv.encode()
            rng = headers.get("Range")
            if rng:
                first, last = (int(x) for x in rng.removeprefix("bytes=").split("-"))
                if first >= len(data):
                    return Response(416, b"")
                return Response(206, data[first : last + 1])
            return Response(200, data)
        ident = tail.removesuffix(".json")
        if ident in self.records:
            return Response(200, json.dumps(self.records[ident]).encode())
        return Response(404, b"{}")

    def urls(self) -> list[str]:
        return [c[1] for c in self.calls]


def snapshot(
    key: str,
    deps: list[list[str]],
    *,
    last_scan: str = LAST_SCAN,
    known_ids: list[str] | None = None,
    actions: list[list[Any]] | None = None,
    path: str | None = None,
) -> dict[str, Any]:
    label = key.rsplit("-", 1)[0]
    return {
        "schema": 1,
        "project": {
            "key": key,
            "label": label,
            "path": path or f"/work/{label}",
            "last_scan": last_scan,
            "run_id": None,
            "commit": None,
            "assay_version": "0",
        },
        "deps": deps,
        "private_count": 0,
        "actions": actions or [],
        "images": [],
        "known_ids": known_ids or [],
    }


def register(snap: dict[str, Any]) -> dict[str, Any]:
    registry.write_snapshot(snap)
    return snap


REQ = ["PyPI", "requests", "2.19.1", "p", "d"]
KEY_A = "shop-0123456789ab"
KEY_B = "blog-ba9876543210"
