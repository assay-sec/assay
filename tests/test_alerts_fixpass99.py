"""PR 99 fix pass, nits F6-F9: a damaged dismissal, the dump notices and size message, the delta
at the watermark instant, the repository config and the real redirect path."""

from __future__ import annotations

import email.message
import io
import json
import urllib.request
import urllib.response
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from assay.alerts import feeds, registry
from assay.cli import app
from assay.intel import fetch
from assay.intel.store import Store
from assay.supply_chain import http as http_mod
from tests.alerts_support import BUCKET, KEY_A, KEY_B, REQ, Bucket, register, snapshot
from tests.test_alerts_cli import listing, serve, update

CLI = CliRunner()


def test_f6_a_non_object_dismissed_does_not_crash_list(monkeypatch: pytest.MonkeyPatch) -> None:
    register(snapshot(KEY_A, [REQ]))
    update(monkeypatch)
    alert_id = listing()["alerts"][0]["id"]
    assert CLI.invoke(app, ["alerts", "dismiss", alert_id]).exit_code == 0
    path = registry.project_dir(KEY_A) / "alerts.json"
    body = json.loads(path.read_text())
    for a in body["alerts"]:
        if a["id"] == alert_id:
            a["dismissed"] = "oops"
    path.write_text(json.dumps(body))
    result = CLI.invoke(app, ["alerts", "list", "--json"])
    assert result.exit_code == 0, result.output
    row = next(a for a in json.loads(result.stdout)["alerts"] if a["id"] == alert_id)
    assert row["state"] == "new" and row["dismissed"] is None
    text = CLI.invoke(app, ["alerts", "list"])
    assert text.exit_code == 0 and "unreadable dismissal" in text.output


def test_f7_a_full_dump_read_is_announced_with_the_reason(monkeypatch: pytest.MonkeyPatch) -> None:
    register(snapshot(KEY_A, [REQ]))
    serve(monkeypatch, Bucket())
    first = CLI.invoke(app, ["alerts", "update", "--source", "osv"])
    assert "PyPI: downloading the full dump" in first.output
    register(snapshot(KEY_B, [["PyPI", "flask", "3.0.0", "p", "d"]]))
    again = CLI.invoke(app, ["alerts", "update", "--source", "osv"])
    assert "PyPI: re-reading the full dump" in again.output
    assert "1 package(s) are new to your projects" in again.output
    assert "MiB" in again.output.split("re-reading the full dump", 1)[1].split("\n", 1)[0]


def test_f7_a_dump_over_the_cap_names_the_size_and_api_mode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    register(snapshot(KEY_A, [REQ]))
    bucket = Bucket()
    monkeypatch.setitem(fetch.CAPS, "osv-dump", 50)
    serve(monkeypatch, bucket)
    result = CLI.invoke(app, ["alerts", "update", "--source", "osv"])
    assert result.exit_code == 3
    assert "--mode api" in result.output and "cap" in result.output
    assert "MiB" in result.output or "bytes" in result.output


def csv_with(rows: list[tuple[str, str]]) -> str:
    return "".join(f"{stamp},{ident}\n" for stamp, ident in rows)


def test_f8_a_record_sharing_the_watermark_instant_is_not_skipped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    register(snapshot(KEY_A, [REQ]))
    bucket = Bucket()
    serve(monkeypatch, bucket)
    CLI.invoke(app, ["alerts", "update", "--source", "osv"])
    index = feeds.read_index(Store(), "PyPI")
    assert index is not None
    watermark = index["watermark"]
    # a second record modified at the very instant of the watermark, published after the read
    late = json.loads(json.dumps(bucket.records["GHSA-x84v-xcm2-53pg"]))
    late["id"] = "GHSA-2222-3333-4444"
    late["aliases"] = ["CVE-2030-0001"]
    bucket.records[late["id"]] = late
    bucket.csv = csv_with([(watermark, "GHSA-2222-3333-4444")]) + bucket.csv
    result = CLI.invoke(app, ["alerts", "update", "--source", "osv"])
    assert result.exit_code == 0, result.output
    after = feeds.read_index(Store(), "PyPI")
    assert after is not None and "GHSA-2222-3333-4444" in after["records"]
    assert after["watermark"] == watermark


def test_f9_a_repository_config_cannot_enable_api_mode(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "assay.yaml").write_text("alerts:\n  mode: api\n", encoding="utf-8")
    monkeypatch.chdir(repo)
    register(snapshot(KEY_A, [REQ]))
    bucket = Bucket()
    serve(monkeypatch, bucket)
    result = CLI.invoke(app, ["alerts", "update", "--source", "osv"])
    assert result.exit_code == 0, result.output
    assert not any("api.osv.dev" in u for u in bucket.urls())
    assert f"{BUCKET}/PyPI/all.zip" in bucket.urls()


class _RedirectingHttps(urllib.request.HTTPSHandler):
    """The transport of the real opener, replaced by one that always answers 302 to `target`."""

    target = "https://evil.example/PyPI/all.zip"

    def https_open(self, req: Any) -> Any:
        headers = email.message.Message()
        headers["Location"] = self.target
        resp = urllib.response.addinfourl(io.BytesIO(b""), headers, req.full_url, 302)
        resp.msg = "Found"  # type: ignore[attr-defined]
        return resp


def test_f9_a_redirect_to_another_host_is_refused_on_the_real_http_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    opener = urllib.request.build_opener(http_mod._HttpsOnlyRedirect, _RedirectingHttps)
    monkeypatch.setattr(http_mod, "_OPENER", opener)
    with pytest.raises(fetch.Unreachable) as caught:
        fetch.get(http_mod.urllib_http, "osv-dump", f"{BUCKET}/PyPI/all.zip")
    assert "evil.example" in str(caught.value) and "not an official source" in str(caught.value)
