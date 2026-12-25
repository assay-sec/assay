"""web-mode S1 (checks C1-C8): the dashboard opens only on this machine and shows the runs.
Written from the checks. No browser, no model, no Docker."""

from __future__ import annotations

import http.client
import io
import re
import socket
import time
from pathlib import Path

import pytest

import assay.web.app as web_app
from assay.report.render import JS, JS_MODULE, render_html
from assay.runs import diff_documents
from assay.web.server import WebServer, run_web
from tests.web_support import (
    ORIGIN,
    PORT,
    RUN_A,
    RUN_B,
    document,
    finding,
    make_client,
    make_repo,
    write_run,
)


def test_web_binds_loopback_prints_url_and_opens(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    server = WebServer(repo)
    server.start()
    try:
        assert server.socket is not None
        assert server.socket.getsockname()[0] == "127.0.0.1"
        assert server.port != 0
    finally:
        server.stop()
    out, err, opened = io.StringIO(), io.StringIO(), []
    seen: dict[str, int] = {}

    def wait() -> None:
        url = re.search(r"http://127\.0\.0\.1:(\d+)/\?token=\S+", out.getvalue())
        assert url
        port = int(url.group(1))
        conn = http.client.HTTPConnection("127.0.0.1", port)
        conn.request("GET", "/api/runs")
        seen["status"] = conn.getresponse().status

    code = run_web(str(repo), 0, True, out, err, opener=opened.append, wait=wait)
    assert code == 0
    printed = re.search(r"(http://127\.0\.0\.1:\d+/\?token=\S+)", out.getvalue())
    assert printed and opened == [printed.group(1)]
    assert seen["status"] == 401  # the real server answers, and wants a cookie


def test_web_no_open_only_prints(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    out, opened = io.StringIO(), []
    code = run_web(str(repo), 0, False, out, io.StringIO(), opener=opened.append, wait=lambda: None)
    assert code == 0 and opened == []
    assert re.search(r"http://127\.0\.0\.1:\d+/\?token=\S+", out.getvalue())


def test_web_target_without_runs_exits_2(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    for target in (str(empty), str(tmp_path / "missing")):
        err = io.StringIO()
        code = run_web(
            target, 0, False, io.StringIO(), err, opener=lambda u: None, wait=lambda: None
        )
        assert code == 2
        assert "assay scan" in err.getvalue()


def test_no_cookie_401_bad_host_421_bad_origin_403(tmp_path: Path) -> None:
    client, _ = make_client(make_repo(tmp_path), authed=False)
    assert client.get("/api/runs").status_code == 401
    assert client.get("/api/runs", headers={"Host": "evil.example"}).status_code == 421
    bad = client.post("/api/scans", json={}, headers={"Origin": "http://evil.example"})
    assert bad.status_code == 403


def test_token_exchange_cookie_flags_and_single_use(tmp_path: Path) -> None:
    client, auth = make_client(make_repo(tmp_path), authed=False)
    first = client.get("/", params={"token": auth.token}, follow_redirects=False)
    assert first.status_code == 303 and first.headers["location"] == "/"
    cookie = first.headers["set-cookie"]
    assert cookie.startswith(f"assay_{PORT}=")
    assert "httponly" in cookie.lower() and "samesite=strict" in cookie.lower()
    again = client.get("/", params={"token": auth.token}, follow_redirects=False)
    assert again.status_code == 200  # this client now holds the cookie
    fresh = http_client_without_cookie(client)
    assert fresh.get("/", params={"token": auth.token}, follow_redirects=False).status_code == 401


def http_client_without_cookie(client):
    from starlette.testclient import TestClient

    return TestClient(client.app, base_url=ORIGIN)


def test_runs_list_and_run_view_data(tmp_path: Path) -> None:
    client, _ = make_client(make_repo(tmp_path))
    listing = client.get("/api/runs").json()
    assert [r["id"] for r in listing["runs"]] == [RUN_B, RUN_A]  # newest first
    newest = listing["runs"][0]
    assert newest["exit_code"] == 0
    assert newest["counts"] == {"critical": 1, "high": 0, "medium": 1, "low": 0, "info": 0}
    assert newest["date"] == "2026-11-19T10:05:00+00:00"
    view = client.get(f"/api/runs/{RUN_B}").json()
    data = view["data"]
    assert {"header", "counts", "coverage", "groups", "ui"} <= set(data)
    assert data["header"]["exit_code"] == 0
    assert sum(g["count"] for g in data["groups"]) == 2
    page = client.get("/")
    assert page.status_code == 200 and "/static/dashboard.js" in page.text
    assert client.get("/static/dashboard.js").status_code == 200
    assert client.get("/static/secret.py").status_code == 404


def test_dashboard_shares_the_report_view_module(tmp_path: Path) -> None:
    client, _ = make_client(make_repo(tmp_path))
    module = client.get("/static/report-view.js")
    assert module.headers["content-type"].startswith("text/javascript")
    assert module.text == JS_MODULE and module.text.startswith(JS)
    data = client.get(f"/api/runs/{RUN_B}").json()["data"]
    assert JS in render_html(data)  # the report embeds the very same text


def test_diff_entered_left_changed_table() -> None:
    base = document([finding(1, "high"), finding(2, "low"), finding(4, "info")])
    cur = document([finding(1, "critical"), finding(3, "medium"), finding(4, "info")])
    d = diff_documents(base, cur)
    assert [f["id"] for f in d["entered"]] == ["0000000000000003"]
    assert [f["id"] for f in d["left"]] == ["0000000000000002"]
    assert [(f["id"], f["from"], f["to"]) for f in d["changed"]] == [
        ("0000000000000001", "high", "critical")
    ]
    same = diff_documents(base, base)
    assert same == {"entered": [], "left": [], "changed": []}


def test_diff_route_and_missing_run_404(tmp_path: Path) -> None:
    client, _ = make_client(make_repo(tmp_path))
    ok = client.get(f"/api/runs/{RUN_B}/diff/{RUN_A}")
    assert ok.status_code == 200
    body = ok.json()
    assert body["base"] == RUN_A and body["current"] == RUN_B
    assert [f["id"] for f in body["entered"]] == ["0000000000000003"]
    assert [f["id"] for f in body["left"]] == ["0000000000000002"]
    assert body["changed"][0]["to"] == "critical"
    assert client.get(f"/api/runs/{RUN_B}/diff/2020-01-01T00-00-00Z").status_code == 404


def test_run_view_masks_env_secret(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    secret = "sk-ant-test-0123456789abcdef"
    monkeypatch.setenv("ANTHROPIC_API_KEY", secret)
    repo = make_repo(tmp_path)
    write_run(
        repo,
        "2026-11-20T10-00-00Z",
        document([finding(9, title=f"leaked {secret}", evidence=f"key={secret}")]),
    )
    client, _ = make_client(repo)
    response = client.get("/api/runs/2026-11-20T10-00-00Z")
    assert response.status_code == 200 and secret not in response.text
    assert secret not in client.get("/api/runs").text


def test_dashboard_scripts_use_textcontent_only() -> None:
    forbidden = ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(")
    root = Path(web_app.__file__).parent / "static"
    sources = {p.name: p.read_text(encoding="utf-8") for p in root.glob("*.js")}
    sources["report.js"] = JS
    assert sources.get("dashboard.js")
    for name, text in sources.items():
        for word in forbidden:
            assert word not in text, f"{name} uses {word}"
    # a script that builds elements names textContent (the safe sink); a pure model file that never
    # touches the DOM has nothing to prove, so only the forbidden words are checked for it
    for name, text in sources.items():
        if name.endswith(("-view.js", "-page.js")) or name in {"dom.js", "dashboard.js"}:
            assert "textContent" in text, f"{name} builds the DOM without textContent"


def test_shutdown_cancels_task_and_closes_socket(tmp_path: Path) -> None:
    server = WebServer(make_repo(tmp_path))
    server.start()
    assert server.context is not None
    port = server.port

    def long_task(task) -> int:
        while not task.cancelled.is_set():
            time.sleep(0.02)
        raise KeyboardInterrupt

    task = server.context.tasks.start("scan", long_task)
    time.sleep(0.1)
    assert not task.done
    server.stop()
    assert task.done and task.exit_code == 130
    with pytest.raises(OSError), socket.create_connection(("127.0.0.1", port), timeout=1):
        pass
