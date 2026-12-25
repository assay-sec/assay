"""alert-panel S2, criteria 13-16 and 26: what `assay alerts update` requests, the guards on the
OSV bucket, the delta read and API mode. OSV is a recorded fake bucket; nothing touches the
network and every test runs under a temporary ASSAY_HOME (conftest)."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from assay.alerts import feeds, refresh, store
from assay.cli import app
from assay.intel import fetch
from assay.intel.store import Store
from assay.supply_chain.http import Response
from tests.alerts_support import (
    BUCKET,
    KEY_A,
    KEY_B,
    NOW,
    REQ,
    REQ_NEW,
    REQ_OLD,
    Bucket,
    register,
    snapshot,
    zip_of,
)
from tests.intel_support import epss_gz, kev_bytes

CLI = CliRunner()
# S6 added news and eol to the default sources; these tests pin the S2 sources only
S2_SOURCES = ("--source", "osv", "--source", "kev", "--source", "epss")


def two_projects() -> None:
    register(snapshot(KEY_A, [REQ]))
    register(snapshot(KEY_B, [REQ, ["PyPI", "flask", "3.0.0", "d", "d"]]))


def serve(monkeypatch: pytest.MonkeyPatch, http: Any) -> None:
    monkeypatch.setattr(feeds, "default_http", lambda: http)


def test_caps_and_host_are_the_plan_values() -> None:
    host = frozenset({"osv-vulnerabilities.storage.googleapis.com"})
    assert fetch.HOSTS["osv-dump"] == host
    assert fetch.HOSTS["osv-csv"] == host
    assert fetch.CAPS["osv-dump"] == 300 * 1024 * 1024
    assert fetch.CAPS["osv-csv"] == 8 * 1024 * 1024


def test_local_mode_requests_only_dump_files_and_no_project_data(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Criterion 13: the requests name an ecosystem and nothing about a project."""
    two_projects()
    bucket = Bucket()
    bucket.other[fetch.KEV_URL] = Response(200, kev_bytes())
    bucket.other[fetch.EPSS_URL] = Response(200, epss_gz())
    serve(monkeypatch, bucket)
    result = CLI.invoke(app, ["alerts", "update", *S2_SOURCES])
    assert result.exit_code == 0, result.output
    assert all(c[0] == "GET" and c[2] is None for c in bucket.calls)
    seen = [u for u in bucket.urls() if u.startswith(BUCKET)]
    assert f"{BUCKET}/PyPI/all.zip" in seen
    assert {u.rsplit("/", 1)[1] for u in seen} == {"all.zip", "modified_id.csv"}
    blob = json.dumps(bucket.calls).lower()
    for secret in ("requests", "flask", "shop", "blog", "/work", KEY_A, KEY_B):
        assert secret.lower() not in blob
    other = [u for u in bucket.urls() if not u.startswith(BUCKET)]
    assert other == [fetch.KEV_URL, fetch.EPSS_URL]


def test_only_the_ecosystems_in_some_snapshot_are_fetched(monkeypatch: pytest.MonkeyPatch) -> None:
    register(snapshot(KEY_A, [REQ, ["npm", "left-pad", "1.3.0", "p", "d"]]))
    bucket = Bucket()
    serve(monkeypatch, bucket)
    CLI.invoke(app, ["alerts", "update", "--source", "osv"])
    prefixes = {u.split("/")[3] for u in bucket.urls()}
    assert prefixes == {"PyPI", "npm"}


def test_source_selection(monkeypatch: pytest.MonkeyPatch) -> None:
    two_projects()
    bucket = Bucket()
    serve(monkeypatch, bucket)
    assert CLI.invoke(app, ["alerts", "update", "--source", "osv"]).exit_code == 0
    assert all(u.startswith(BUCKET) for u in bucket.urls())
    assert CLI.invoke(app, ["alerts", "update", "--source", "nope"]).exit_code == 2


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.example/PyPI/all.zip",
        "http://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip",
    ],
)
def test_a_url_off_the_allow_list_or_not_https_is_refused(url: str) -> None:
    bucket = Bucket()
    with pytest.raises(fetch.FetchError):
        fetch.get(bucket, "osv-dump", url)
    assert bucket.calls == []


def test_a_redirect_to_another_host_is_refused() -> None:
    """The redirect handler of `supply_chain.http` checks every hop against the host list."""
    import urllib.request

    from assay.supply_chain import http as http_mod

    token = http_mod.ALLOWED_HOSTS.set(fetch.HOSTS["osv-dump"])
    try:
        handler = http_mod._HttpsOnlyRedirect()
        req = urllib.request.Request(f"{BUCKET}/PyPI/all.zip")
        with pytest.raises(http_mod.HttpError):
            handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example/a.zip")
    finally:
        http_mod.ALLOWED_HOSTS.reset(token)


def test_an_answer_over_the_cap_fails_that_source_and_exit_is_3(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Criterion 14: osv fails, kev still runs, exit 3."""
    two_projects()
    bucket = Bucket()
    bucket.other[fetch.KEV_URL] = Response(200, kev_bytes())
    monkeypatch.setitem(fetch.CAPS, "osv-dump", 50)
    serve(monkeypatch, bucket)
    result = CliRunner().invoke(app, ["alerts", "update", "--source", "osv", "--source", "kev"])
    assert result.exit_code == 3
    assert "size cap" in result.output
    assert fetch.KEV_URL in bucket.urls()
    assert Store().read_source("kev") is not None


def test_zip_entry_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    from tests.alerts_support import all_records

    wanted = {"requests"}
    body = zip_of(all_records())
    scan = feeds.scan_zip(body, "PyPI", wanted)
    assert sorted(scan.records) == sorted([REQ_NEW, REQ_OLD])
    monkeypatch.setattr(feeds, "MAX_ENTRIES", 2)
    with pytest.raises(fetch.FetchError, match="entries"):
        feeds.scan_zip(body, "PyPI", wanted)
    monkeypatch.setattr(feeds, "MAX_ENTRIES", 100)
    monkeypatch.setattr(feeds, "ENTRY_CAP", 100)
    assert feeds.scan_zip(body, "PyPI", wanted).skipped >= 2
    monkeypatch.setattr(feeds, "ENTRY_CAP", 1 << 20)
    monkeypatch.setattr(feeds, "TOTAL_CAP", 300)
    with pytest.raises(fetch.FetchError, match="size cap"):
        feeds.scan_zip(body, "PyPI", wanted)


def test_zip_slip_and_not_a_zip(tmp_path: Path) -> None:
    import io

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("../../evil.json", json.dumps({"id": "GHSA-x84v-xcm2-53pg"}))
        archive.writestr("/abs/GHSA-x84v-xcm2-53pg.json", "{}")
        archive.writestr("sub/GHSA-x84v-xcm2-53pg.json", "{}")
    scan = feeds.scan_zip(buf.getvalue(), "PyPI", {"requests"})
    assert scan.records == {} and scan.skipped == 3
    assert not (tmp_path.parent / "evil.json").exists()
    with pytest.raises(fetch.FetchError):
        feeds.scan_zip(b"not a zip", "PyPI", {"requests"})


def test_chainguard_and_wolfi_are_skipped_and_said(monkeypatch: pytest.MonkeyPatch) -> None:
    """Criterion 16."""
    register(snapshot(KEY_A, [REQ]))
    bucket = Bucket()
    serve(monkeypatch, bucket)
    result = CLI.invoke(app, ["alerts", "update", "--source", "osv"])
    assert "skipped Chainguard" in result.output and "skipped Wolfi" in result.output
    assert not any("Chainguard" in u or "Wolfi" in u for u in bucket.urls())
    out = feeds.osv_local(bucket, Store(), {"Wolfi": {"x"}, "Chainguard": {"y"}}, NOW.date())
    assert not any("Wolfi" in u or "Chainguard" in u for u in bucket.urls())
    assert out.failures == []


def test_a_second_update_reads_only_the_csv_head_and_the_changed_records(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Criterion 15: a ranged read down to the first timestamp already processed."""
    two_projects()
    old_rows = "".join(f"2026-09-{1 + n % 28:02d}T00:00:00Z,PYSEC-2000-{n}\n" for n in range(60000))
    bucket = Bucket()
    bucket.csv = bucket.csv + old_rows  # about 2 MB of rows older than the watermark
    serve(monkeypatch, bucket)
    assert CLI.invoke(app, ["alerts", "update", "--source", "osv"]).exit_code == 0
    assert bucket.urls().count(f"{BUCKET}/PyPI/all.zip") == 1
    bucket.calls.clear()
    newer = "2026-11-23T09:00:00Z,GHSA-9hjg-9r4m-mvj7\n"
    bucket.csv = newer + bucket.csv
    assert CLI.invoke(app, ["alerts", "update", "--source", "osv"]).exit_code == 0
    assert f"{BUCKET}/PyPI/all.zip" not in bucket.urls()
    csv_calls = [c for c in bucket.calls if c[1].endswith("modified_id.csv")]
    assert csv_calls and all("Range" in c[3] for c in csv_calls)
    assert len(csv_calls) == 1  # stopped at the first known timestamp, not at the end
    assert f"{BUCKET}/PyPI/{REQ_NEW}.json" in bucket.urls()
    assert f"{BUCKET}/PyPI/{REQ_OLD}.json" not in bucket.urls()


def test_a_deleted_record_leaves_the_index(monkeypatch: pytest.MonkeyPatch) -> None:
    two_projects()
    bucket = Bucket()
    serve(monkeypatch, bucket)
    CLI.invoke(app, ["alerts", "update", "--source", "osv"])
    del bucket.records[REQ_NEW]
    bucket.csv = f"2026-11-23T09:00:00Z,{REQ_NEW}\n" + bucket.csv
    CLI.invoke(app, ["alerts", "update", "--source", "osv"])
    index = feeds.read_index(Store(), "PyPI")
    assert index is not None and REQ_NEW not in index["records"]


def test_a_new_package_in_a_snapshot_rereads_the_dump(monkeypatch: pytest.MonkeyPatch) -> None:
    register(snapshot(KEY_A, [REQ]))
    bucket = Bucket()
    serve(monkeypatch, bucket)
    CLI.invoke(app, ["alerts", "update", "--source", "osv"])
    register(snapshot(KEY_B, [["PyPI", "flask", "3.0.0", "p", "d"]]))
    CLI.invoke(app, ["alerts", "update", "--source", "osv"])
    assert bucket.urls().count(f"{BUCKET}/PyPI/all.zip") == 2


# ---- API mode (criterion 26) ------------------------------------------------------------------


class Api:
    """api.osv.dev: querybatch answers the requests advisories for requests, by record id."""

    def __init__(self, order: list[str]) -> None:
        self.calls: list[tuple[str, str, bytes | None]] = []
        self.order = order

    def __call__(self, method: str, url: str, body: bytes | None, headers: Any) -> Response:
        self.calls.append((method, url, body))
        self.order.append("request")
        if url.endswith("/querybatch"):
            queries = json.loads(body or b"{}")["queries"]
            results = []
            for q in queries:
                hit = q["package"]["name"] == "requests"
                results.append({"vulns": [{"id": REQ_OLD}, {"id": REQ_NEW}] if hit else []})
            return Response(200, json.dumps({"results": results}).encode())
        ident = url.rsplit("/", 1)[1]
        from tests.alerts_support import all_records

        rec = all_records().get(ident)
        return Response(200, json.dumps(rec).encode()) if rec else Response(404, b"{}")


def test_api_mode_announces_then_sends_only_ecosystem_name_version(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    two_projects()
    order: list[str] = []
    api = Api(order)

    def announce(message: str) -> None:
        order.append("announce")
        print(message)

    summary = refresh.run(api, NOW, ["osv"], "api", announce)
    assert summary.ok, summary.failures
    assert order[0] == "announce" and order.count("announce") == 1
    assert "2 packages" in capsys.readouterr().out
    first = json.loads(api.calls[0][2] or b"{}")
    assert sorted(first["queries"], key=lambda q: q["package"]["name"]) == [
        {"package": {"name": "flask", "ecosystem": "PyPI"}, "version": "3.0.0"},
        {"package": {"name": "requests", "ecosystem": "PyPI"}, "version": "2.19.1"},
    ]
    blob = json.dumps([c[2].decode() if c[2] else c[1] for c in api.calls]).lower()
    for secret in ("shop", "blog", "/work", KEY_A):
        assert secret not in blob


def alert_ids() -> list[str]:
    return sorted(a["id"] for alerts in store.read_all().values() for a in alerts)


def test_api_and_local_mode_give_the_same_alerts() -> None:
    two_projects()
    refresh.run(Bucket(), NOW, ["osv"], "local", lambda _m: None)
    local = alert_ids()
    assert local
    for key in (KEY_A, KEY_B):  # start again from no alerts
        store.write_all({key: []})
    refresh.run(Api([]), NOW, ["osv"], "api", lambda _m: None)
    assert alert_ids() == local


def test_the_global_config_chooses_api_mode_and_the_flag_overrides_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """AD-262: the mode is set in `~/.assay/config.yaml` or by flag, never by a repository."""
    from assay.home import assay_home

    two_projects()
    (assay_home()).mkdir(parents=True, exist_ok=True)
    (assay_home() / "config.yaml").write_text("alerts:\n  mode: api\n")
    api = Api([])
    serve(monkeypatch, api)
    result = CLI.invoke(app, ["alerts", "update", "--source", "osv"])
    assert result.exit_code == 0 and "api mode will send 2 packages" in result.output
    assert any(c[1].endswith("/querybatch") for c in api.calls)
    bucket = Bucket()
    serve(monkeypatch, bucket)
    assert (
        CLI.invoke(app, ["alerts", "update", "--mode", "local", "--source", "osv"]).exit_code == 0
    )
    assert any(u.endswith("all.zip") for u in bucket.urls())
    assert CLI.invoke(app, ["alerts", "update", "--mode", "cloud"]).exit_code == 2
    (assay_home() / "config.yaml").write_text("alerts:\n  mode: cloud\n")
    assert CLI.invoke(app, ["alerts", "update"]).exit_code == 2


def test_get_accepts_only_a_registered_frozenset_of_hosts() -> None:
    from assay.alerts import sources  # noqa: F401  (registers the catalogue hosts at import)

    class Never:
        calls = 0

        def __call__(self, *a: object) -> Response:
            Never.calls += 1
            return Response(200, b"{}")

    http = Never()
    url = "https://evil.example/x"
    for bad in (
        frozenset({"evil.example"}),
        {"nodejs.org"},  # a set, not a frozenset
        ["nodejs.org"],
        frozenset(),
        frozenset({"nodejs.org", "evil.example"}),
    ):
        with pytest.raises(fetch.FetchError, match="registered"):
            fetch.get(http, "kev", url, hosts=bad)  # type: ignore[arg-type]
    assert Never.calls == 0
    ok = fetch.get(
        http, "kev", "https://nodejs.org/en/feed/vulnerability.xml", hosts=frozenset({"nodejs.org"})
    )
    assert ok.status == 200 and Never.calls == 1
    assert fetch.allowed_hosts() >= fetch.HOSTS["kev"] | {"endoflife.date", "nodejs.org"}
