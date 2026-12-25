"""PR 99 F4: the trimmed record the alerts store keeps must answer `match_kind` exactly as the raw
OSV record does, for the fields `osv.match_kind` and `_bounded` read (`database_specific.
last_known_affected_version_range` on the entry and on the range, ranges, versions)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from assay.intel.fetch import trim_osv
from assay.supply_chain import osv

FIX = Path(__file__).parent / "fixtures"
PROBES = ["0", "0.0.1", "1.0.0", "1.2.3", "1.2.4", "2.0.0", "2.19.1", "3.0.0", "5.0.0", "12.0.0"]


def synthetic(known_on: str) -> dict[str, Any]:
    """npm `x` with only `introduced`; the bound lives in `last_known_affected_version_range`."""
    rng: dict[str, Any] = {"type": "SEMVER", "events": [{"introduced": "0"}]}
    entry: dict[str, Any] = {"package": {"ecosystem": "npm", "name": "x"}, "ranges": [rng]}
    holder = rng if known_on == "range" else entry
    holder["database_specific"] = {"last_known_affected_version_range": "<= 1.2.3"}
    return {"id": "GHSA-aaaa-bbbb-cccc", "affected": [entry]}


def corpus() -> list[tuple[str, dict[str, Any]]]:
    out = []
    for folder in ("alerts", "supply_chain", "intel"):
        for path in sorted((FIX / folder).glob("*.json")):
            data = json.loads(path.read_text())
            if isinstance(data, dict) and "affected" in data and "id" in data:
                out.append((path.name, data))
    return out


def test_reviewer_repro_the_bound_survives_trimming() -> None:
    for where in ("entry", "range"):
        raw = synthetic(where)
        assert osv.match_kind(raw, "npm", "x", "5.0.0") is None
        trimmed = trim_osv(raw, raw["id"])
        assert osv.match_kind(trimmed, "npm", "x", "5.0.0") is None, where
        assert osv.match_kind(trimmed, "npm", "x", "1.2.3") == "exact"


@pytest.mark.parametrize("name,raw", corpus(), ids=[n for n, _ in corpus()])
def test_trimmed_record_matches_like_the_raw_one(name: str, raw: dict[str, Any]) -> None:
    trimmed = trim_osv(raw, raw["id"])
    probes = list(PROBES)
    for entry in raw["affected"]:
        for rng in entry.get("ranges") or []:
            for event in rng.get("events") or []:
                probes += [str(v) for v in event.values()]
        probes += [v for v in entry.get("versions") or [] if isinstance(v, str)]
    for entry in raw["affected"]:
        pkg = entry.get("package") or {}
        eco, pkg_name = pkg.get("ecosystem"), pkg.get("name")
        if not eco or not pkg_name:
            continue
        for version in probes:
            assert osv.match_kind(raw, eco, pkg_name, version) == osv.match_kind(
                trimmed, eco, pkg_name, version
            ), (name, eco, pkg_name, version)


# ---- PR 99 round 2, F10: the alert path keeps every affected item -----------------------------
from assay.intel.fetch import MATCH_SAFETY_LIMIT, keep_osv_for_matching  # noqa: E402


def big_record() -> dict[str, Any]:
    """2500 versions, 25 ranges of 300 events, 250 entries (the last one is the probed one)."""
    versions = [f"1.0.{i}" for i in range(2500)]
    events = [
        {"introduced": f"{i + 10}.0.0"} if i % 2 == 0 else {"fixed": f"{i + 10}.5.0"}
        for i in range(300)
    ]
    ranges = [{"type": "SEMVER", "events": list(events)} for _ in range(25)]
    entries: list[dict[str, Any]] = [
        {"package": {"ecosystem": "npm", "name": f"other{i}"}, "versions": ["9.9.9"]}
        for i in range(249)
    ]
    entries.append(
        {"package": {"ecosystem": "npm", "name": "x"}, "versions": versions, "ranges": ranges}
    )
    return {"id": "GHSA-bigg-bigg-bigg", "affected": entries}


def test_f10_long_lists_match_like_the_raw_record() -> None:
    raw = big_record()
    stored = keep_osv_for_matching(raw, raw["id"])
    assert "truncated" not in stored
    probes = [f"1.0.{i}" for i in (0, 1999, 2000, 2400, 2499, 2500)]
    probes += [f"{i + 10}.{m}.0" for i in (0, 199, 200, 298, 299) for m in (0, 3, 6)]
    for name in ("x", "other0", "other248"):
        for version in [*probes, "9.9.9", "0.0.1"]:
            assert osv.match_kind(raw, "npm", name, version) == osv.match_kind(
                stored, "npm", name, version
            ), (name, version)
    assert osv.match_kind(raw, "npm", "x", "1.0.2400") == "exact"
    assert osv.match_kind(stored, "npm", "x", "1.0.2400") == "exact"
    assert len(stored["affected"]) == 250
    assert len(stored["affected"][-1]["versions"]) == 2500
    assert len(stored["affected"][-1]["ranges"]) == 25
    assert len(stored["affected"][-1]["ranges"][0]["events"]) == 300


def test_f10_display_path_keeps_its_caps() -> None:
    raw = big_record()
    shown = trim_osv(raw, raw["id"])
    assert len(shown["affected"][-1]["versions"]) <= 2000
    assert "truncated" not in shown


def test_f10_safety_bound_marks_the_record_and_it_is_counted_unmatched(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from assay.alerts import match
    from tests.alerts_support import KEY_A, snapshot

    monkeypatch.setattr("assay.intel.fetch.MATCH_SAFETY_LIMIT", 50)
    assert MATCH_SAFETY_LIMIT == 200_000
    raw = {
        "id": "GHSA-bigg-bigg-bigg",
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": "x"},
                "versions": [f"1.0.{i}" for i in range(100)],
            }
        ],
    }
    stored = keep_osv_for_matching(raw, raw["id"])
    assert stored["truncated"] is True
    assert len(stored["affected"][0]["versions"]) < 100
    # the cut tail is never "not affected": counted and named
    snap = snapshot(KEY_A, [["npm", "x", "1.0.99", "p", "d"]])
    hits, _, unmatched = match.hits(snap, [stored])
    assert hits == [] and unmatched == [("npm", "x", "1.0.99", "GHSA-bigg-bigg-bigg")]
    # an affected version inside the kept part still alerts
    snap2 = snapshot(KEY_A, [["npm", "x", "1.0.0", "p", "d"]])
    assert len(match.hits(snap2, [stored])[0]) == 1


def test_f10_malformed_event_is_kept_for_the_matcher() -> None:
    raw = {
        "id": "GHSA-bigg-bigg-bigg",
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": "x"},
                "ranges": [
                    {"type": "SEMVER", "events": [{"introduced": "1.0.0", "fixed": "2.0.0"}]}
                ],
            }
        ],
    }
    stored = keep_osv_for_matching(raw, raw["id"])
    assert stored["affected"][0]["ranges"][0]["events"] == [
        {"introduced": "1.0.0", "fixed": "2.0.0"}
    ]
