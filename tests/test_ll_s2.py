"""live-logs S2: the Logs view (criteria 20-32): the log routes over HTTP, the static files and the
Node proofs of `logs-model.js`. The tests come from the plan's criteria and their values."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from assay import runlog
from assay.web.app import STATIC, STATIC_FILES
from assay.web.i18n import UI
from tests.js_support import run_node
from tests.test_ll_s1 import PASSWORD, RUN_ID, Tick, build_run
from tests.web_support import make_client


def logs_of(folder: Path) -> Path:
    return runlog.logs_dir_of(folder)


def client_for(tmp_path: Path):
    build_run(tmp_path)
    client, _ = make_client(tmp_path)
    return client


def test_sources_list_has_state_lines_bytes_and_duration_inputs(tmp_path: Path) -> None:
    client = client_for(tmp_path)
    body = client.get(f"/api/runs/{RUN_ID}/logs").json()
    assert body["run"] == RUN_ID
    assert body["live"]["state"] == "done" and body["live"]["kind"] == "scan"
    assert "pid" not in body["live"] and "host" not in body["live"]
    by = {s["source"]: s for s in body["sources"]}
    assert list(by) == ["gitleaks", "semgrep"]  # only the sources that have a file
    assert by["semgrep"]["status"] == "failed" and by["semgrep"]["rc"] == 2
    assert by["gitleaks"]["status"] == "done" and by["gitleaks"]["lines"] == 2
    for row in body["sources"]:
        assert {"lines", "bytes", "started", "ended", "truncated"} <= set(row)


def test_run_without_logs_is_an_empty_list_and_unknown_run_is_404(tmp_path: Path) -> None:
    build_run(tmp_path, "2026-11-01T10-00-00Z", with_findings=True)
    old = tmp_path / ".assay" / "runs" / "2026-11-02T10-00-00Z"
    old.mkdir(parents=True)
    (old / "findings.json").write_text("{}")
    client, _ = make_client(tmp_path)
    body = client.get("/api/runs/2026-11-02T10-00-00Z/logs").json()
    assert body["sources"] == [] and body["live"] is None
    assert client.get("/api/runs/2026-11-03T10-00-00Z/logs").status_code == 404


def test_pages_by_offset_cover_the_file_once(tmp_path: Path) -> None:
    client = client_for(tmp_path)
    first = client.get(f"/api/runs/{RUN_ID}/logs/semgrep?limit=2").json()
    assert first["from"] == 0 and len(first["lines"]) == 2 and not first["eof"]
    second = client.get(f"/api/runs/{RUN_ID}/logs/semgrep?from={first['next']}&limit=2").json()
    third = client.get(f"/api/runs/{RUN_ID}/logs/semgrep?from={second['next']}&limit=2").json()
    got = first["lines"] + second["lines"] + third["lines"]
    assert [r["seq"] for r in got] == [1, 2, 3, 4, 5]
    assert not second["eof"] and third["eof"] is True
    tail = client.get(f"/api/runs/{RUN_ID}/logs/semgrep?tail=2").json()
    assert [r["seq"] for r in tail["lines"]] == [4, 5]


def test_range_errors_are_422_and_unknown_things_404(tmp_path: Path) -> None:
    client = client_for(tmp_path)
    base = f"/api/runs/{RUN_ID}/logs"
    assert client.get(f"{base}/semgrep?from=7").status_code == 422  # in the middle of a line
    assert client.get(f"{base}/semgrep?limit=5001").status_code == 422
    assert client.get(f"{base}/semgrep?from=abc").status_code == 422
    assert client.get(f"{base}/semgrep?from=1&tail=3").status_code == 422
    assert client.get(f"{base}/..%2ffindings").status_code == 404
    assert client.get(f"{base}/semgrep.jsonl").status_code == 404
    assert client.get(f"{base}/nope").status_code == 404
    assert client.get(f"{base}/trivy").status_code == 404  # on the list, but no file
    assert client.get(f"{base}/%2e%2e").status_code == 404


def test_pages_mask_again_what_they_serve(tmp_path: Path) -> None:
    folder = build_run(tmp_path)
    path = logs_of(folder) / "semgrep.jsonl"
    record = {
        "ts": "2026-11-18T14:03:23.000Z",
        "seq": 99,
        "source": "semgrep",
        "stream": "stdout",
        "level": "info",
        "line": f"password={PASSWORD}",
    }
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record) + "\n")
    client, _ = make_client(tmp_path)
    page = client.get(f"/api/runs/{RUN_ID}/logs/semgrep?tail=1").json()
    assert page["lines"][0]["line"] == "password=[REDACTED]"
    download = client.get(f"/api/runs/{RUN_ID}/logs/semgrep/download")
    assert PASSWORD not in download.text and "password=[REDACTED]" in download.text


def test_download_is_the_masked_file_with_an_attachment_header(tmp_path: Path) -> None:
    client = client_for(tmp_path)
    res = client.get(f"/api/runs/{RUN_ID}/logs/gitleaks/download")
    assert res.status_code == 200
    assert res.headers["content-type"].startswith("application/x-ndjson")
    assert res.headers["content-disposition"] == 'attachment; filename="gitleaks.jsonl"'
    records = [json.loads(line) for line in res.text.splitlines()]
    assert [r["seq"] for r in records] == [1, 2] and records[0]["line"] == "no leaks"
    assert client.get(f"/api/runs/{RUN_ID}/logs/trivy/download").status_code == 404
    assert client.get(f"/api/runs/{RUN_ID}/logs/..%2fx/download").status_code == 404


def test_a_run_in_progress_without_findings_has_logs(tmp_path: Path) -> None:
    folder = tmp_path / ".assay" / "runs" / "2026-11-20T10-00-00Z"
    folder.mkdir(parents=True)
    log = runlog.RunLog(folder / "findings.run", "scan", heartbeat=None, now=Tick()).start()
    log.event("semgrep", "$ semgrep", event="start")
    client, _ = make_client(tmp_path)
    body = client.get("/api/runs/2026-11-20T10-00-00Z/logs").json()
    assert body["live"]["state"] == "running"
    assert body["sources"][0]["status"] == "running"
    log.close("done")


def test_symlinked_run_is_404(tmp_path: Path) -> None:
    folder = build_run(tmp_path)
    link = tmp_path / ".assay" / "runs" / "2026-11-30T10-00-00Z"
    link.symlink_to(folder)
    client, _ = make_client(tmp_path)
    assert client.get("/api/runs/2026-11-30T10-00-00Z/logs").status_code == 404


def test_static_files_are_served_and_only_those(tmp_path: Path) -> None:
    client = client_for(tmp_path)
    for name in ("logs-model.js", "log-viewer.js", "logs-view.js"):
        res = client.get(f"/static/{name}")
        assert res.status_code == 200 and res.headers["content-type"].startswith("text/javascript")
        assert name in STATIC_FILES
    assert client.get("/static/logs.css").headers["content-type"].startswith("text/css")
    assert client.get("/static/outro.js").status_code == 404
    index = client.get("/").text
    assert "/static/logs.css" in index


def test_log_texts_exist_in_both_languages_with_the_same_fields() -> None:
    for key in ("nav_logs", "logs_title", "logs_none", "logs_run_missing", "status_running"):
        assert UI["en"][key] and UI["pt-BR"][key]
    assert UI["pt-BR"]["logs_none"].startswith("Esta execução rodou antes")
    for key in UI["en"]:
        assert re.findall(r"\{(\w+)\}", UI["en"][key]) == re.findall(r"\{(\w+)\}", UI["pt-BR"][key])


def test_the_viewer_never_builds_html_and_has_the_hooks_of_the_criteria() -> None:
    viewer = (STATIC / "log-viewer.js").read_text(encoding="utf-8")
    view = (STATIC / "logs-view.js").read_text(encoding="utf-8")
    for source in (viewer, view):
        for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"):
            assert forbidden not in source
    assert "navigator.clipboard.writeText" in viewer and "assay.ui.logwrap" in viewer
    assert "'/download'" in view and 'role", "listbox"' not in view
    assert "setAttribute('role', 'listbox')" in view and "ArrowDown" in view
    assert "createElementNS" in viewer and "aria-pressed" in viewer


NODE_LOG_CASES = {
    "filter": "filter",
    "window": "window",
    "merge": "merge",
    "error": "error",
    "highlight": "highlight",
    "source_pick": "source pick",
    "format": "format",
    "copy": "copy",
    "page": "page",
    "json": "json",
}


@pytest.mark.parametrize("case", sorted(NODE_LOG_CASES))
def test_node_log_rules(case: str) -> None:
    run_node("logs.test.mjs", NODE_LOG_CASES[case])
