"""supply-chain S4: recent advisories and malicious versions that exist (criteria 19-20).

OSV is the fake HTTP seam of S1; the records are built from the criteria's own values, with
publication dates relative to today so the 90-day window is exercised for real."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from assay.config import ScanOptions
from assay.model import finding_id
from assay.output import validate
from assay.supply_chain.process import is_recent
from assay.tools import supply_chain
from tests.conftest import FakeRunner, run_cli
from tests.test_sc_s1 import FakeNet, ctx, lock, record, target_with


def days_ago(n: int) -> str:
    return (datetime.now(UTC) - timedelta(days=n)).strftime("%Y-%m-%dT%H:%M:%SZ")


def rec(advisory: str, name: str, published: str, **kw):
    out = record(advisory, name, **kw)
    out["published"] = published
    return out


# ---- criterion 19: published in the last 90 days -> recent: true, listed first


def test_c19_window_is_90_days():
    now = datetime(2026, 11, 19, tzinfo=UTC)
    assert is_recent("2026-11-09T00:00:00Z", now)  # 10 days
    assert is_recent("2026-08-21T00:00:00Z", now)  # 90 days
    assert not is_recent("2026-08-20T00:00:00Z", now)  # 91 days
    assert not is_recent("2027-01-01T00:00:00Z", now)  # in the future
    assert not is_recent(None, now) and not is_recent("not a date", now)


def test_c19_a_recent_match_carries_recent_true(tmp_path: Path):
    net = FakeNet(
        {"evil": ["MAL-1"]}, {"MAL-1": rec("MAL-1", "evil", days_ago(10), versions=["1.0.0"])}
    )
    run = supply_chain.run(ctx(target_with(tmp_path, lock({"evil": "1.0.0"})), net, tmp_path))
    (f,) = run.findings
    assert f.recent is True and f.to_json()["recent"] is True
    assert f.state == "confirmed" and f.severity == "critical"


def test_c19_an_old_match_has_no_recent_flag(tmp_path: Path):
    net = FakeNet(
        {"evil": ["MAL-1"]}, {"MAL-1": rec("MAL-1", "evil", days_ago(120), versions=["1.0.0"])}
    )
    run = supply_chain.run(ctx(target_with(tmp_path, lock({"evil": "1.0.0"})), net, tmp_path))
    (f,) = run.findings
    assert f.recent is False and "recent" not in f.to_json()


def test_c19_summary_lists_recent_first_and_the_document_validates(tmp_path: Path):
    net = FakeNet(
        {"evil": ["MAL-1"], "older": ["MAL-2"]},
        {
            "MAL-1": rec("MAL-1", "evil", days_ago(5), versions=["1.0.0"]),
            "MAL-2": rec("MAL-2", "older", days_ago(200), versions=["2.0.0"]),
        },
    )
    target = target_with(tmp_path, lock({"evil": "1.0.0", "older": "2.0.0"}))
    out = tmp_path / "f.json"
    res = run_cli(
        ScanOptions(target=str(target), out=out, tools=["supply-chain"]), FakeRunner(), http=net
    )
    doc = json.loads(out.read_text())
    validate(doc)
    assert [f["references"]["advisory"] for f in doc["findings"] if f.get("recent")] == ["MAL-1"]
    lines = res.out.splitlines()
    assert lines[0].startswith("recent advisories (last 90 days): 1")
    assert "evil" in lines[1] and "MAL-1" in lines[1] and "older" not in lines[1]
    assert lines[2].startswith("findings: 2")


def test_c19_no_recent_block_when_nothing_is_recent(tmp_path: Path):
    target = target_with(tmp_path, lock({"lodash": "4.17.21"}))
    out = tmp_path / "f.json"
    res = run_cli(
        ScanOptions(target=str(target), out=out, tools=["supply-chain"]),
        FakeRunner(),
        http=FakeNet(),
    )
    assert res.out.splitlines()[0].startswith("findings: 0")


# ---- criterion 20: other versions of an inventoried package are malicious


def test_c20_other_versions_malicious_is_a_low_warning(tmp_path: Path):
    net = FakeNet(
        {"lodash": ["MAL-9"]},
        {"MAL-9": rec("MAL-9", "lodash", days_ago(400), versions=["4.17.20", "4.17.19"])},
    )
    run = supply_chain.run(ctx(target_with(tmp_path, lock({"lodash": "4.17.21"})), net, tmp_path))
    (f,) = run.findings
    assert (f.kind, f.state, f.severity) == ("supply-chain", "needs_validation", "low")
    assert f.rule_id == "malicious-version-exists"
    assert f.location["affected_versions"] == ["4.17.20", "4.17.19"]
    assert f.location["version"] == "4.17.21" and f.location["package"] == "lodash"
    assert f.references["advisory"] == "MAL-9" and f.recent is False
    assert "4.17.20" in (f.evidence or "")
    assert f.id == finding_id(
        "supply-chain", ["npm", "lodash", "4.17.21", "malicious-version-exists", "MAL-9"]
    )


def test_c20_a_range_is_listed_as_a_range(tmp_path: Path):
    events = [{"introduced": "0"}, {"fixed": "2.0.0"}]
    net = FakeNet({"lib": ["MAL-3"]}, {"MAL-3": rec("MAL-3", "lib", days_ago(400), events=events)})
    run = supply_chain.run(ctx(target_with(tmp_path, lock({"lib": "3.0.0"})), net, tmp_path))
    (f,) = run.findings
    assert f.location["affected_versions"] == [">=0,<2.0.0"]


def test_c20_one_finding_per_package_and_advisory(tmp_path: Path):
    net = FakeNet(
        {"lodash": ["MAL-1", "MAL-2"]},
        {
            "MAL-1": rec("MAL-1", "lodash", days_ago(400), versions=["4.0.0"]),
            "MAL-2": rec("MAL-2", "lodash", days_ago(400), versions=["4.1.0"]),
        },
    )
    target = target_with(tmp_path, lock({"lodash": "4.17.21"}))
    (target / "sub").mkdir()
    (target / "sub" / "package-lock.json").write_text(lock({"lodash": "4.17.21"}))
    run = supply_chain.run(ctx(target, net, tmp_path))
    assert sorted(f.references["advisory"] for f in run.findings) == ["MAL-1", "MAL-2"]


def test_c20_the_locked_version_in_the_record_is_a_match_not_a_warning(tmp_path: Path):
    net = FakeNet(
        {"evil": ["MAL-1"]},
        {"MAL-1": rec("MAL-1", "evil", days_ago(400), versions=["1.0.0", "1.0.1"])},
    )
    run = supply_chain.run(ctx(target_with(tmp_path, lock({"evil": "1.0.0"})), net, tmp_path))
    assert [(f.state, f.rule_id) for f in run.findings] == [("confirmed", "MAL-1")]


def test_c20_withdrawn_record_gives_no_warning(tmp_path: Path):
    net = FakeNet(
        {"lodash": ["MAL-9"]},
        {
            "MAL-9": rec(
                "MAL-9",
                "lodash",
                days_ago(400),
                versions=["4.17.20"],
                withdrawn="2026-01-01T00:00:00Z",
            )
        },
    )
    run = supply_chain.run(ctx(target_with(tmp_path, lock({"lodash": "4.17.21"})), net, tmp_path))
    assert run.findings == []


def test_c20_two_locked_versions_one_malicious_gives_only_the_match(tmp_path: Path):
    net = FakeNet(
        {"evil": ["MAL-1"]}, {"MAL-1": rec("MAL-1", "evil", days_ago(400), versions=["1.0.0"])}
    )
    target = target_with(tmp_path, lock({"evil": "1.0.0"}))
    (target / "sub").mkdir()
    (target / "sub" / "package-lock.json").write_text(lock({"evil": "2.0.0"}))
    run = supply_chain.run(ctx(target, net, tmp_path))
    assert [f.state for f in run.findings] == ["confirmed"]


def test_c20_the_package_query_stays_one_request_per_1000_packages(tmp_path: Path):
    deps = {f"pkg-{i}": "1.0.0" for i in range(1000)}
    net = FakeNet()
    supply_chain.run(ctx(target_with(tmp_path, lock(deps)), net, tmp_path))
    assert net.batch_sizes == [1000]
