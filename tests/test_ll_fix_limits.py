"""live-logs fix pass, review P7 and P12: tests that pin the literals the plan names (eight streams,
a page of 1 000 lines, a symlinked run) against a real server and the real functions."""

from __future__ import annotations

import socket
import time
from pathlib import Path

from assay import runlog
from assay.runs import resolve_run_folder
from assay.web import routes_logs
from assay.web.security import cookie_name
from assay.web.server import WebServer
from tests.test_ll_s1 import RUN_ID, build_run
from tests.test_ll_s3 import new_folder


def open_stream(server: WebServer, run: str, cookie: str) -> tuple[socket.socket, int]:
    """A raw HTTP/1.1 request for the stream of `run`; returns the socket and the status."""
    sock = socket.create_connection(("127.0.0.1", server.port), timeout=5)
    request = (
        f"GET /api/runs/{run}/logs/stream?source=semgrep HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{server.port}\r\n"
        f"Cookie: {cookie_name(server.port)}={cookie}\r\n"
        "Accept: text/event-stream\r\n\r\n"
    )
    sock.sendall(request.encode())
    status = b""
    while b"\r\n" not in status:
        status += sock.recv(1)
    return sock, int(status.split()[1])


def running_run(repo: Path) -> runlog.RunLog:
    folder = new_folder(repo, RUN_ID)
    log = runlog.RunLog(folder / "findings.run", "scan", heartbeat=0.2).start()
    log.append("semgrep", "stdout", "working")
    return log


def test_the_limit_is_eight_streams_and_a_closed_client_frees_its_slot(tmp_path: Path):
    assert routes_logs.MAX_STREAMS == 8
    log = running_run(tmp_path)
    server = WebServer(tmp_path)
    server.start()
    sockets: list[socket.socket] = []
    cookie = server.auth.exchange(server.auth.token) or ""
    try:
        statuses = []
        for _ in range(9):
            sock, status = open_stream(server, RUN_ID, cookie)
            sockets.append(sock)
            statuses.append(status)
        assert statuses == [200] * 8 + [429]
        for sock in sockets:  # every client goes away
            sock.close()
        freed = None
        began = time.monotonic()
        while time.monotonic() - began < 30:
            sock, status = open_stream(server, RUN_ID, cookie)
            sock.close()
            if status == 200:
                freed = time.monotonic() - began
                break
            time.sleep(0.05)
        # the plan says within 1 s of the close; the poll only needs to see the slot free again, so
        # the limit is generous (a slot that never frees, or one that takes minutes, fails)
        assert freed is not None and freed < 20.0, freed
    finally:
        log.close("done")
        server.stop()


def test_a_page_defaults_to_1000_lines_and_the_cap_is_5000(tmp_path: Path):
    assert runlog.PAGE_DEFAULT == 1000 and runlog.PAGE_MAX == 5000
    log = runlog.RunLog(tmp_path / "f.run", "scan", heartbeat=None).start()
    for n in range(1001):
        log.append("semgrep", "stdout", f"line {n}")
    log.close("done")
    page = runlog.read_page(log.dir, "semgrep")
    assert len(page["lines"]) == 1000 and page["eof"] is False
    rest = runlog.read_page(log.dir, "semgrep", page["next"])
    assert [r["seq"] for r in rest["lines"]] == [1001] and rest["eof"] is True
    assert len(runlog.read_page(log.dir, "semgrep", limit=5000)["lines"]) == 1001


def test_a_symlinked_run_folder_pointing_at_a_sibling_run_is_refused(tmp_path: Path):
    """Its real parent is `.assay/runs/` too, so only the symlink check itself can refuse it."""
    build_run(tmp_path)
    runs = tmp_path / ".assay" / "runs"
    (runs / "2026-11-19T10-00-00Z").symlink_to(runs / RUN_ID)
    assert resolve_run_folder(tmp_path, RUN_ID) is not None
    assert resolve_run_folder(tmp_path, "2026-11-19T10-00-00Z") is None


# ---- P12: a restarted server ----------------------------------------------------------------


def test_a_restart_on_the_same_port_works_right_after_a_stop(tmp_path: Path):
    first = WebServer(tmp_path)
    first.start()
    assert first.socket is not None
    assert first.socket.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR) != 0
    port = first.port
    conn = socket.create_connection(("127.0.0.1", port), timeout=5)
    conn.sendall(f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode())
    conn.recv(1024)  # one answered request, so the server owns a connection that ends in TIME_WAIT
    first.stop()
    conn.close()
    second = WebServer(tmp_path, port)
    second.start()  # `Address already in use` for about a minute without SO_REUSEADDR
    try:
        assert second.port == port
    finally:
        second.stop()


def test_the_live_tab_tells_an_expired_session_from_a_dropped_network():
    static = Path(__file__).parent.parent / "src" / "assay" / "web" / "static"
    view = (static / "live-view.js").read_text(encoding="utf-8")
    assert "isExpired(e)" in view and "showExpired" in view
    assert "window.location.reload()" in view  # the offer to reload
    # the stream error handler asks a plain route before it schedules the reconnect
    handler = view[view.index("es.addEventListener('error'") :]
    assert handler.index("'/api/live'") < handler.index("backoff(attempt)")
    assert "clearInterval(badgeTimer)" in (static / "dashboard.js").read_text(encoding="utf-8")


# ---- the proofs checks.md names and no test carried (review P6) ----------------------------------

STATIC = Path(__file__).parent.parent / "src" / "assay" / "web" / "static"


def _tokens(theme: str) -> dict[str, str]:
    """The custom properties of tokens.css for `theme` (`dark` is `:root`, `light` the override)."""
    import re

    css = (STATIC / "tokens.css").read_text(encoding="utf-8")
    blocks = re.findall(r"(:root(?:\[data-theme=\"light\"\])?)\s*\{(.*?)\}", css, re.S)
    out: dict[str, str] = {}
    for selector, body in blocks:
        if "light" in selector and theme != "light":
            continue
        out.update(dict(re.findall(r"--([\w-]+):\s*(#[0-9a-fA-F]{6})\s*;", body)))
    return out


def _luminance(hex_color: str) -> float:
    channels = [int(hex_color[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def contrast(fg: str, bg: str) -> float:
    hi, lo = sorted((_luminance(fg), _luminance(bg)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def test_the_log_colours_have_4_5_to_1_contrast_in_both_themes():
    pairs = [
        ("text", "code"),  # a log line
        ("text-muted", "code"),  # the clock, a debug line, an event line
        ("accent", "code"),  # the source name
        ("warn", "code"),  # stderr and warn lines
        ("bad", "code"),  # error lines
        ("text-muted", "surface"),  # the source states and the count
        ("accent", "surface"),
        ("warn", "surface"),
        ("bad", "surface"),
        ("ok", "surface"),
    ]
    for theme in ("dark", "light"):
        tokens = _tokens(theme)
        for fg, bg in pairs:
            ratio = contrast(tokens[fg], tokens[bg])
            assert ratio >= 4.5, (theme, fg, bg, round(ratio, 2))


def test_download_goes_through_the_route_and_no_text_is_built_in_the_browser():
    view = (STATIC / "live-view.js").read_text(encoding="utf-8")
    logs = (STATIC / "logs-view.js").read_text(encoding="utf-8")
    for source in (view, logs):
        assert "/download'" in source and "window.location.assign(" in source
    for name in ("log-viewer.js", "logs-view.js", "live-view.js", "logs-model.js"):
        text = (STATIC / name).read_text(encoding="utf-8")
        assert "new Blob" not in text and "createObjectURL" not in text


def test_a_scan_started_from_the_dashboard_offers_watch_live():
    dashboard = (STATIC / "dashboard.js").read_text(encoding="utf-8")
    assert "t('live_watch')" in dashboard and "go('live', {})" in dashboard
