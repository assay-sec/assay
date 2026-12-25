"""Where OSV records come from: the online API (`querybatch` with the exact version, then one
`GET /v1/vulns/<id>` per id, cached in the intel store) or, offline, the local dumps. The only
module of `osvscan` that touches `Http` or the disk."""

from __future__ import annotations

import contextlib
from datetime import date
from typing import Any

from assay.intel import fetch
from assay.intel.store import Store
from assay.speed.osvbatch import ordered_map, run_batches
from assay.supply_chain import osv
from assay.supply_chain.http import Http

Key = tuple[str, str, str]  # (OSV ecosystem, OSV package name, exact version)


def query_ids(keys: list[Key], http: Http) -> dict[Key, list[str]]:
    """The advisory ids OSV lists for each (ecosystem, name, version): at most `osv.BATCH`
    queries per request, a page token followed with one more query. No credential is sent."""
    found: dict[Key, list[str]] = {}

    def build(chunk: list[tuple[Key, str | None]]) -> dict[str, Any]:
        queries = []
        for (eco, name, version), token in chunk:
            q: dict[str, Any] = {
                "package": {"name": name, "ecosystem": eco},
                "version": version,
            }
            if token:
                q["page_token"] = token
            queries.append(q)
        return {"queries": queries}

    def absorb(chunk: list[tuple[Key, str | None]], data: dict[str, Any]) -> list[tuple[Key, str]]:
        results = data.get("results")
        if not isinstance(results, list) or len(results) != len(chunk):
            raise osv.AdvisoryError("OSV querybatch answered the wrong number of results")
        more: list[tuple[Key, str]] = []
        for (key, _), result in zip(chunk, results, strict=True):
            result = result if isinstance(result, dict) else {}
            ids = found.setdefault(key, [])
            for vuln in result.get("vulns") or []:
                vid = vuln.get("id") if isinstance(vuln, dict) else None
                if isinstance(vid, str) and vid not in ids:
                    ids.append(vid)
            if result.get("next_page_token"):
                more.append((key, str(result["next_page_token"])))
        return more

    run_batches(
        keys, osv.BATCH, build, lambda p: osv._post(http, f"{osv.API}/querybatch", p), absorb
    )
    return found


def get_records(
    ids: list[str], http: Http, store: Store, today: date
) -> tuple[dict[str, dict[str, Any]], int]:
    """The records for `ids`, matching-trimmed, and how many were fetched (not cached). A cached
    record is never fetched again; one the cache refuses to hold stays in memory for this run."""
    out: dict[str, dict[str, Any]] = {}
    fetched = 0
    missing: list[str] = []
    for advisory_id in ids:
        cached = store.get_osv(advisory_id, matching=True)
        if cached is not None:
            out[advisory_id] = cached
        else:
            missing.append(advisory_id)
    # criterion 25: at most 4 requests in flight; the store is written from this thread only
    for advisory_id, raw in zip(
        missing, ordered_map(lambda i: osv.fetch_record(i, http), missing), strict=True
    ):
        try:
            record = fetch.keep_osv_for_matching(raw, advisory_id)
        except fetch.FetchError as exc:
            raise osv.AdvisoryError(f"OSV record {advisory_id} is not usable: {exc}") from exc
        fetched += 1
        out[advisory_id] = record
        # an id the store does not cache, or a cache that cannot be written, stays in memory
        with contextlib.suppress(ValueError, OSError):
            store.put_osv(advisory_id, {**record, "full": True}, today)
    return out, fetched
