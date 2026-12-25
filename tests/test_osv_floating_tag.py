"""AD-161: a floating GitHub Actions tag (`v3`) is not an exact-version match, an open-ended range
honours `database_specific.last_known_affected_version_range`, and a floating-tag match is still
reported (advisory-level, never critical or confirmed, no malware floor). The OSV record is a
minimal copy of GHSA-vqf5-2xx6-9wfm as OSV served it; no network."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from assay.noise import classify_document
from assay.noise.supply_chain import is_exact_match
from assay.supply_chain import osv
from assay.supply_chain.http import Response
from assay.supply_chain.model import GH_ACTIONS, Dependency
from assay.tools.supply_chain import finding_for

RECORD = json.loads(
    (Path(__file__).parent / "fixtures" / "supply_chain" / "GHSA-vqf5-2xx6-9wfm.json").read_text()
)
ACTION = "github/codeql-action"


@pytest.mark.parametrize(
    ("ref", "kind"),
    [
        ("v3", "floating"),  # the reviewer's false positive: matched as critical before
        ("v3.26", "floating"),
        ("v3.1", None),  # series 3.1.x ends before the first affected release
        ("v1", None),  # series 1.x is below every affected range
        ("v2", "floating"),  # 2.x holds 2.26.11 and later, below the known bound 3.0.0
        ("v3.27.0", "exact"),  # a pinned version inside 3.26.11 - 3.28.3 stays an exact match
        ("v3.28.3", None),  # the fixed release
        ("v3.0.5", None),  # not in 3.26.11 - 3.28.3, and the open entry stops below 3.0.0
        ("v2.30.0", "exact"),  # inside the open entry's last-known bound
        ("v4", None),
    ],
)
def test_match_kind(ref: str, kind: str | None):
    assert osv.match_kind(RECORD, GH_ACTIONS, ACTION, ref) == kind


def test_a_floating_tag_inside_a_fully_affected_series_is_still_an_exact_match():
    # tj-actions/changed-files: every tag was retargeted, range introduced 0, fixed 46.0.1
    whole = {
        "id": "GHSA-x",
        "affected": [
            {
                "package": {"ecosystem": GH_ACTIONS, "name": "tj-actions/changed-files"},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "46.0.1"}]}
                ],
            }
        ],
    }
    assert osv.match_kind(whole, GH_ACTIONS, "tj-actions/changed-files", "v35") == "exact"
    assert osv.match_kind(whole, GH_ACTIONS, "tj-actions/changed-files", "v46") == "floating"
    assert osv.match_kind(whole, GH_ACTIONS, "tj-actions/changed-files", "v47") is None


def test_a_floating_tag_is_never_an_exact_version():
    assert osv.affects(RECORD, GH_ACTIONS, ACTION, "v3") is False
    assert osv.is_floating_ref(GH_ACTIONS, "v3") and osv.is_floating_ref(GH_ACTIONS, "3.1")
    assert not osv.is_floating_ref(GH_ACTIONS, "v3.27.0")
    assert not osv.is_floating_ref("npm", "3")


def test_a_range_without_fixed_honours_the_last_known_bound():
    assert osv.match_kind(RECORD, GH_ACTIONS, ACTION, "v3.0.5") is None
    open_ended = json.loads(json.dumps(RECORD))
    del open_ended["affected"][1]["database_specific"]
    # with no bound at all the upper end is unknown and the range stays open: never a miss
    assert osv.match_kind(open_ended, GH_ACTIONS, ACTION, "v3.0.5") == "exact"


class _Http:
    def __call__(self, method, url, body, headers):
        if url.endswith("/querybatch"):
            data = {"results": [{"vulns": [{"id": RECORD["id"]}]}]}
        else:
            data = RECORD
        return Response(200, json.dumps(data).encode())


def _scan(version: str):
    dep = Dependency(
        GH_ACTIONS,
        f"{ACTION}/init",
        version,
        ".github/workflows/a.yml",
        uses=f"{ACTION}/init@{version}",
    )
    return dep, osv.scan([dep], _Http()).matches


def test_the_floating_tag_is_still_reported_but_only_as_an_advisory():
    dep, matches = _scan("v3")
    assert len(matches) == 1 and matches[0].floating  # never silently dropped
    f = finding_for(matches[0], [dep])
    assert f.severity != "critical" and f.state != "confirmed"
    assert "floating tag" in f.title and "unknown" in (f.evidence or "")
    doc = {"findings": [json.loads(json.dumps(f.to_json()))]}
    assert not is_exact_match(doc["findings"][0])
    classify_document(doc)
    block = doc["findings"][0]["noise"]
    assert block["floor"] != "malicious_match"
    assert all(s["code"] != "exact_advisory_match" for s in block["signals"])


def test_a_pinned_exact_version_in_the_affected_range_is_still_critical_and_confirmed():
    dep, matches = _scan("v3.27.0")
    assert len(matches) == 1 and not matches[0].floating
    f = finding_for(matches[0], [dep])
    assert (f.severity, f.state) == ("critical", "confirmed")
    assert is_exact_match(f.to_json())
