"""Shared by the alert-panel S4 tests and the visual check: alerts written by hand in the stored
shape (the real id formula) and a seeded panel (two projects, one stale, five alerts)."""

from __future__ import annotations

from typing import Any

from assay.alerts import match, store
from tests.alerts_support import KEY_A, KEY_B, REQ, register, snapshot


def make_alert(
    key: str,
    advisory: str,
    kind: str = "advisory",
    *,
    name: str = "requests",
    version: str = "2.19.1",
    state: str = "new",
    scope: str = "p",
    direct: str = "d",
    summary: str = "A recorded advisory",
    severity: str = "high",
    fixed: str | None = "2.32.4",
    created: str = "2026-11-22T09:00:00+00:00",
) -> dict[str, Any]:
    return {
        "id": match.alert_id(key, "PyPI", name, version, advisory, kind),
        "type": kind,
        "state": state,
        "project": key,
        "ecosystem": "PyPI",
        "name": name,
        "version": version,
        "scope": scope,
        "direct": direct,
        "advisory": advisory,
        "ids": [advisory],
        "summary": summary,
        "severity": severity,
        "modified": created,
        "fixed": fixed,
        "floating": False,
        "kev_added": None,
        "epss": None,
        "created": created,
    }


def seed_panel() -> list[dict[str, Any]]:
    """KEY_A (shop) scanned 2026-11-20, KEY_B (blog) scanned 2026-09-01 (stale); five alerts."""
    register(snapshot(KEY_A, [REQ], last_scan="2026-11-20T10:00:00Z"))
    register(snapshot(KEY_B, [REQ], last_scan="2026-09-01T10:00:00Z"))
    alerts = [
        make_alert(
            KEY_A,
            "MAL-2026-20331",
            "malware",
            name="left-pad-x",
            version="1.4.2",
            severity="critical",
            fixed=None,
            summary="Malicious code in left-pad-x",
        ),
        make_alert(
            KEY_A,
            "CVE-2026-1111",
            "kev",
            name="django",
            version="4.2.1",
            fixed="4.2.17",
            summary="Django SQL injection",
        ),
        make_alert(KEY_A, "GHSA-x84v-xcm2-53pg", "advisory", summary="requests leaks a header"),
        make_alert(
            KEY_B,
            "CVE-2025-9999",
            "epss",
            name="lodash",
            version="4.17.20",
            scope="d",
            state="seen",
            severity="medium",
            fixed=None,
            summary="lodash prototype pollution",
        ),
        make_alert(
            KEY_B,
            "GHSA-9hjg-9r4m-mvj7",
            "advisory",
            state="dismissed",
            name="flask",
            version="3.0.0",
            summary="flask thing",
        ),
    ]
    store.write_all({KEY_A: alerts[:3], KEY_B: alerts[3:]})
    return alerts
