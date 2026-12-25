"""alert-panel S2 and S3 through the CLI: update, list, show, dismiss, affected (criteria 24-31),
the stored file, and that no alert touches a scan (criterion 28)."""

from __future__ import annotations

import json
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from assay.alerts import feeds, registry
from assay.cli import app
from assay.config import ScanOptions
from assay.home import assay_home
from assay.intel import fetch
from assay.supply_chain.http import Response
from tests.alerts_support import (
    KEY_A,
    KEY_B,
    MAL,
    NOW,
    REQ,
    REQ_NEW,
    REQ_OLD,
    Bucket,
    record,
    register,
    snapshot,
)
from tests.conftest import FakeRunner, run_cli
from tests.test_alerts_registry import osv_none, project

CLI = CliRunner()
# S6 added news and eol to the default sources; these tests pin the S2 sources only
S2_SOURCES = ("--source", "osv", "--source", "kev", "--source", "epss")


def serve(monkeypatch: pytest.MonkeyPatch, http: Any) -> None:
    monkeypatch.setattr(feeds, "default_http", lambda: http)


def update(monkeypatch: pytest.MonkeyPatch, bucket: Bucket | None = None) -> Bucket:
    bucket = bucket or Bucket()
    serve(monkeypatch, bucket)
    result = CLI.invoke(app, ["alerts", "update", "--source", "osv"])
    assert result.exit_code == 0, result.output
    return bucket


def listing(*args: str) -> dict[str, Any]:
    result = CLI.invoke(app, ["alerts", "list", "--json", *args])
    assert result.exit_code == 0, result.output
    return json.loads(result.output)


def two_projects() -> None:
    register(snapshot(KEY_A, [REQ]))
    register(snapshot(KEY_B, [REQ, ["PyPI", "flask", "3.0.0", "d", "d"]]))


def test_update_then_list_shows_the_alerts_ranked(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("assay.cli_alerts._now", lambda: NOW)
    two_projects()
    update(monkeypatch)
    data = listing()
    assert data["v"] == 1
    adv = {(a["project"], a["advisory"]) for a in data["alerts"]}
    assert adv == {(k, c) for k in (KEY_A, KEY_B) for c in ("CVE-2018-18074", "CVE-2024-47081")}
    first = data["alerts"][0]
    assert first["type"] == "advisory" and first["state"] == "new"
    assert first["links"] and all(u["url"].startswith("https://") for u in first["links"])
    assert data["counters"]["new"] == 4 and data["stale"] == []


def test_a_second_update_with_no_new_data_creates_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    """Criterion 24."""
    two_projects()
    bucket = update(monkeypatch)
    before = listing()["alerts"]
    result = CLI.invoke(app, ["alerts", "update", "--source", "osv", "--json"])
    assert json.loads(result.stdout)["created"] == 0
    assert listing()["alerts"] == before
    assert (
        bucket.urls().count("https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip") == 1
    )


def test_the_alerts_file_is_private_and_nothing_outside_the_project_folder(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    two_projects()
    update(monkeypatch)
    path = registry.project_dir(KEY_A) / "alerts.json"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert json.loads(path.read_text())["v"] == 1
    registry.forget(KEY_A)
    assert not path.exists()


def test_filters_and_the_default_state(monkeypatch: pytest.MonkeyPatch) -> None:
    two_projects()
    update(monkeypatch)
    assert len(listing("--project", KEY_A)["alerts"]) == 2
    assert len(listing("--project", "blog")["alerts"]) == 2
    assert listing("--type", "malware")["alerts"] == []
    # the alerts are created now, so "today" keeps them and "tomorrow" leaves them older
    today = datetime.now(UTC).date()
    tomorrow = (today + timedelta(days=1)).isoformat()
    assert len(listing("--since", today.isoformat())["alerts"]) == 4
    assert listing("--since", tomorrow)["alerts"] == []
    assert listing("--since", tomorrow)["older_open_omitted"] == 4
    assert listing()["older_open_omitted"] == 0
    assert listing("--state", "dismissed")["alerts"] == []
    assert CLI.invoke(app, ["alerts", "list", "--state", "x"]).exit_code == 2
    assert CLI.invoke(app, ["alerts", "list", "--type", "x"]).exit_code == 2
    assert CLI.invoke(app, ["alerts", "list", "--since", "yesterday"]).exit_code == 2
    text = CLI.invoke(app, ["alerts", "list", "--since", tomorrow]).output
    assert "4 open alert(s) older than --since not shown" in text
    assert "older than --since" not in CLI.invoke(app, ["alerts", "list"]).output


def test_show_marks_seen_and_dismiss_hides_with_reason_and_until(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    register(snapshot(KEY_A, [REQ]))
    update(monkeypatch)
    one = listing()["alerts"][0]["id"]
    shown = CLI.invoke(app, ["alerts", "show", one])
    assert shown.exit_code == 0 and "https://" in shown.output
    assert listing("--state", "seen")["alerts"][0]["id"] == one
    result = CLI.invoke(
        app, ["alerts", "dismiss", one, "--reason", "not reachable", "--until", "2099-01-01"]
    )
    assert result.exit_code == 0
    assert all(a["id"] != one for a in listing()["alerts"])
    [gone] = listing("--state", "dismissed")["alerts"]
    assert gone["dismissed"]["reason"] == "not reachable"
    assert CLI.invoke(app, ["alerts", "show", "zzzzzzzzzzzz"]).exit_code == 2
    assert CLI.invoke(app, ["alerts", "dismiss", "000000000000"]).exit_code == 2
    assert CLI.invoke(app, ["alerts", "dismiss", one, "--until", "soon"]).exit_code == 2


def test_an_expired_dismissal_is_new_again(monkeypatch: pytest.MonkeyPatch) -> None:
    register(snapshot(KEY_A, [REQ]))
    update(monkeypatch)
    one = listing()["alerts"][0]["id"]
    CLI.invoke(app, ["alerts", "dismiss", one, "--until", "2020-01-01"])
    assert listing("--state", "new")["alerts"][0]["id"] == one


def test_projects_list_counts_the_new_alerts(monkeypatch: pytest.MonkeyPatch) -> None:
    two_projects()
    update(monkeypatch)
    rows = json.loads(CLI.invoke(app, ["projects", "list", "--json"]).output)["projects"]
    assert {r["key"]: r["alerts_new"] for r in rows} == {KEY_A: 2, KEY_B: 2}


def test_outside_text_is_neutralised_in_every_output(monkeypatch: pytest.MonkeyPatch) -> None:
    register(snapshot(KEY_A, [REQ]))
    evil = record(REQ_NEW)
    evil["summary"] = "<img src=x onerror=alert(1)>\x1b[31m‮evil\nline"
    update(monkeypatch, Bucket({REQ_NEW: evil}))
    out = CLI.invoke(app, ["alerts", "list"]).output
    for bad in ("\x1b", "‮"):
        assert bad not in out
    one = listing()["alerts"][0]
    assert "\n" not in one["summary"] and "‮" not in one["summary"]
    shown = CLI.invoke(app, ["alerts", "show", one["id"]]).output
    assert "\x1b" not in shown and "‮" not in shown


def test_a_stale_project_is_listed_with_the_rescan_command() -> None:
    register(snapshot(KEY_A, [REQ], last_scan="2026-01-01T00:00:00Z", path="/work/shop"))
    out = CLI.invoke(app, ["alerts", "list"]).output
    assert "stale: shop" in out and "assay scan /work/shop" in out
    assert listing()["stale"][0]["command"] == "assay scan /work/shop"


def test_update_with_no_projects_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    serve(monkeypatch, Bucket())
    result = CLI.invoke(app, ["alerts", "update", *S2_SOURCES])
    assert result.exit_code == 0 and "no projects" in result.output


def test_kev_and_epss_flow_into_alerts(monkeypatch: pytest.MonkeyPatch) -> None:
    register(snapshot(KEY_A, [REQ], known_ids=[REQ_NEW, "GHSA-x84v-xcm2-53pg"]))
    kev = json.dumps(
        {"vulnerabilities": [{"cveID": "CVE-2024-47081", "dateAdded": "2026-11-15"}]}
    ).encode()
    scores = b"#model_version:v2026.06.15,score_date:2026-11-20T12:03:05Z\ncve,epss,percentile\n"
    import gzip

    def epss(value: str) -> Response:
        return Response(200, gzip.compress(scores + f"CVE-2024-47081,{value},0.5\n".encode()))

    bucket = Bucket()
    bucket.other[fetch.KEV_URL] = Response(200, kev)
    bucket.other[fetch.EPSS_URL] = epss("0.10")
    serve(monkeypatch, bucket)
    assert CLI.invoke(app, ["alerts", "update", *S2_SOURCES]).exit_code == 0
    assert [a["type"] for a in listing()["alerts"]] == ["kev"]
    bucket.other[fetch.EPSS_URL] = epss("0.45")
    assert CLI.invoke(app, ["alerts", "update", *S2_SOURCES]).exit_code == 0
    assert {a["type"] for a in listing()["alerts"]} == {"kev", "epss"}
    epss_alert = next(a for a in listing()["alerts"] if a["type"] == "epss")
    assert epss_alert["epss"] == {"prev": 0.10, "now": 0.45}
    assert epss_alert["advisory"] == "CVE-2024-47081"


def test_a_malware_advisory_is_listed_first(monkeypatch: pytest.MonkeyPatch) -> None:
    register(snapshot(KEY_A, [REQ, ["PyPI", "requests-toolbelt-x", "1.0.0", "p", "t"]]))
    update(monkeypatch)
    assert listing()["alerts"][0]["type"] == "malware"
    assert listing()["alerts"][0]["advisory"] == MAL


# ---- criterion 28: an alert never touches a scan -------------------------------------------


def test_alerts_update_leaves_findings_and_the_next_scan_verdict_identical(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = project(tmp_path, {"requirements.txt": "requests==2.19.1\n"})
    options = ScanOptions(target=str(repo), tools=["supply-chain"])

    def scan() -> tuple[int, Path]:
        result = run_cli(options, FakeRunner({}), http=osv_none)
        return result.code, repo / ".assay" / "latest" / "findings.json"

    code_before, path = scan()
    before = path.read_bytes()
    (row,) = registry.read_index()
    snap = registry.read_snapshot(row["key"])
    assert snap is not None
    snap["project"]["last_scan"] = "2026-11-01T10:00:00Z"  # the scan ran "before" the advisories
    registry.write_snapshot(snap)
    update(monkeypatch)
    assert listing()["alerts"], "the update must have raised an alert for this project"
    assert path.read_bytes() == before
    code_after, path = scan()
    assert code_after == code_before

    def verdict(blob: bytes) -> Any:
        doc = json.loads(blob)
        return [(f["id"], f["severity"], f.get("state"), f["kind"]) for f in doc["findings"]], doc[
            "coverage"
        ]

    assert verdict(path.read_bytes()) == verdict(before)
    assert not any(p.name == "findings.json" for p in (assay_home() / "projects").rglob("*"))


# ---- S3: am I affected? (criteria 29-31) -----------------------------------------------------


def test_affected_lists_both_projects_with_fix_and_uses_no_network(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Criterion 29: requests 2.19.1 in two snapshots."""
    two_projects()
    update(monkeypatch)

    def no_network() -> Any:
        raise AssertionError("the network was used")

    monkeypatch.setattr(feeds, "default_http", no_network)
    result = CLI.invoke(app, ["alerts", "affected", "CVE-2018-18074"])
    assert result.exit_code == 0, result.output
    assert "2 of 2 projects affected" in result.output
    assert result.output.count("requests 2.19.1") == 2
    assert "production, direct" in result.output and "fix 2.20.0" in result.output
    data = json.loads(CLI.invoke(app, ["alerts", "affected", "cve-2018-18074", "--json"]).output)
    assert data["advisory"] == "CVE-2018-18074" and data["cached"] is True
    assert [(r["project"], r["name"], r["version"], r["fixed"]) for r in data["affected"]] == [
        (KEY_B, "requests", "2.19.1", "2.20.0"),
        (KEY_A, "requests", "2.19.1", "2.20.0"),
    ]
    assert {r["project"] for r in data["affected"]} == {KEY_A, KEY_B}
    assert all(r["scope"] == "p" and r["direct"] == "d" for r in data["affected"])
    assert CLI.invoke(app, ["alerts", "affected", REQ_OLD]).exit_code == 0


def test_affected_works_for_an_advisory_the_scan_already_reported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    register(snapshot(KEY_A, [REQ], known_ids=[REQ_OLD]))
    update(monkeypatch)
    assert (
        "1 of 1 projects affected"
        in CLI.invoke(app, ["alerts", "affected", "CVE-2018-18074"]).output
    )


def test_affected_rejects_an_invalid_id_with_exit_2() -> None:
    """Criterion 30."""
    for bad in ("nonsense", "CWE-79", "CVE-18-1", "../../etc/passwd", "GHSA-AAAA-BBBB-CCCC"):
        result = CLI.invoke(app, ["alerts", "affected", bad])
        assert result.exit_code == 2, bad
        assert "not a CVE, GHSA, MAL or OSV advisory id" in result.output


def test_affected_not_cached_is_exit_3_and_never_says_zero_of_n() -> None:
    """Criterion 30 (F1): the cache cannot answer, so the command says so with exit 3."""
    register(snapshot(KEY_A, [REQ]))
    result = CLI.invoke(app, ["alerts", "affected", "CVE-2018-18074"])
    assert result.exit_code == 3
    assert "assay alerts update" in result.output
    assert "only holds advisories" in result.output and "none of your packages" in result.output
    assert "0 of" not in result.output
    as_json = CLI.invoke(app, ["alerts", "affected", "CVE-2018-18074", "--json"])
    assert as_json.exit_code == 3
    payload = json.loads(as_json.stdout)
    assert payload["answered"] is False and payload["cached"] is False
    assert "projects_affected" not in payload or payload["affected"] == []


def test_affected_with_no_project_in_range_prints_zero_of_n(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Criterion 31."""
    register(
        snapshot(
            KEY_A, [["PyPI", "requests", "2.32.4", "p", "d"], ["PyPI", "flask", "1", "p", "d"]]
        )
    )
    register(snapshot(KEY_B, [REQ]))
    update(monkeypatch)
    result = CLI.invoke(app, ["alerts", "affected", "CVE-2024-47081"])
    assert result.exit_code == 0
    assert "1 of 2 projects affected" in result.output
    answered = CLI.invoke(app, ["alerts", "affected", "CVE-2024-47081", "--json"])
    assert json.loads(answered.stdout)["answered"] is True
    register(snapshot(KEY_B, [["PyPI", "requests", "2.32.4", "p", "d"]]))
    result = CLI.invoke(app, ["alerts", "affected", "CVE-2024-47081"])
    assert result.output.strip() == "0 of 2 projects affected"
    assert result.exit_code == 0
