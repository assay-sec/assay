"""live-logs S4: the hunter lane, the security tests of the log routes, the end-to-end planted
secret, the pattern scan of the scripts and the docs (criteria 49-60)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

from assay import runlog
from assay.redact import Redactor
from assay.runner import Outcome
from assay.web.app import STATIC, STATIC_FILES
from assay.web.i18n import UI
from assay.web.security import CSP
from tests.js_support import run_node, scannable
from tests.test_ll_s1 import (
    AWS_ID,
    PASSWORD,
    PLANTED,
    RUN_ID,
    all_text,
    build_run,
    plant,
    scan,
    static_handlers,
)
from tests.test_ll_s1 import (
    invoke as invoke_logs,
)
from tests.test_ll_s3 import sse
from tests.web_support import ORIGIN, PORT, make_client

SOURCES_DIR = STATIC
ROOT = Path(__file__).parent.parent


# ---- criterion 54: the scan of the scripts ----

FORBIDDEN = [
    r"\binnerHTML\b",
    r"\bouterHTML\b",
    r"\binsertAdjacentHTML\b",
    r"\bdocument\.write\b",
    r"\beval\(",
    r"\bnew Function\b",
    r"\.(?:href|src|srcdoc)\s*=(?!=)",
    r"\.on[a-z]+\s*=(?!=)",
    r"setAttribute\(\s*['\"](?:href|src|srcdoc|style|on[a-z]+)['\"]",
]


def test_no_script_uses_a_forbidden_sink() -> None:
    names = sorted(p.name for p in SOURCES_DIR.glob("*.js"))
    for expected in ("logs-model.js", "logs-view.js", "live-view.js", "log-viewer.js"):
        assert expected in names
    for path in SOURCES_DIR.glob("*.js"):
        text = scannable(path.name, path.read_text(encoding="utf-8"))
        for pattern in FORBIDDEN:
            assert not re.search(pattern, text), f"{path.name} matches {pattern}"


def test_the_scan_catches_what_it_should() -> None:
    bad = "el.innerHTML = x; a.href = u; b.setAttribute('src', u); c.onclick = f; eval(x)"
    hits = [p for p in FORBIDDEN if re.search(p, bad)]
    assert len(hits) == 5
    assert not any(re.search(p, "if (a.href === b) { el.textContent = 'ok'; }") for p in FORBIDDEN)


# ---- criterion 57: no external request ----


def test_the_page_loads_nothing_from_outside() -> None:
    index = (STATIC / "index.html").read_text(encoding="utf-8")
    refs = re.findall(r"""(?:src|href)=["']([^"']+)["']""", index)
    assert refs and all(r.startswith("/static/") for r in refs)
    css = (STATIC / "logs.css").read_text(encoding="utf-8")
    assert "url(" not in css and "@import" not in css
    for name in ("log-viewer.js", "logs-view.js", "live-view.js", "hunter-lane.js"):
        text = (STATIC / name).read_text(encoding="utf-8")
        urls = re.findall(r"https?://[^'\"\s]+", text)
        assert set(urls) <= {"http://www.w3.org/2000/svg"}, name  # an XML namespace, no request
        assert "fetch(" not in text  # the views use the shared `api` helper
    for name in ("logs.css", "logs-model.js", "logs-view.js", "live-view.js", "hunter-model.js"):
        assert name in STATIC_FILES


# ---- criterion 55: HTTP security of the new routes ----

ROUTES = [
    "/api/live",
    f"/api/runs/{RUN_ID}/logs",
    f"/api/runs/{RUN_ID}/logs/semgrep",
    f"/api/runs/{RUN_ID}/logs/semgrep/download",
    f"/api/runs/{RUN_ID}/logs/stream?source=semgrep",
]


def test_every_log_route_requires_the_cookie_the_host_and_the_origin(tmp_path: Path) -> None:
    build_run(tmp_path)
    client, _ = make_client(tmp_path, authed=False)
    for path in ROUTES:
        res = client.get(path)
        assert res.status_code == 401, path
        assert res.headers["content-security-policy"] == CSP
    authed, _ = make_client(tmp_path)
    for path in ROUTES:
        bad_host = authed.get(path, headers={"Host": "evil.example"})
        assert bad_host.status_code == 421, path
        bad_origin = authed.get(path, headers={"Origin": "http://evil.example"})
        assert bad_origin.status_code == 403, path
        good = authed.get(
            path.replace("/stream?source=semgrep", "/semgrep"), headers={"Origin": ORIGIN}
        )
        assert good.status_code in (200, 404), path


def test_run_and_source_confinement_on_every_route(tmp_path: Path) -> None:
    folder = build_run(tmp_path)
    link = tmp_path / ".assay" / "runs" / "2026-11-30T10-00-00Z"
    link.symlink_to(folder)
    client, _ = make_client(tmp_path)
    for run in ("..%2f..%2fetc", "..", "latest", "%2Fetc", "2026-11-30T10-00-00Z"):
        for suffix in ("", "/semgrep", "/semgrep/download", "/stream"):
            res = client.get(f"/api/runs/{run}/logs{suffix}")
            assert res.status_code == 404, (run, suffix, res.status_code)
    for source in (
        "..%2ffindings",
        "semgrep.jsonl",
        "nope",
        "SEMGREP",
        "semgrep%00",
        "semgrep%2f..",
    ):
        for suffix in ("", "/download"):
            res = client.get(f"/api/runs/{RUN_ID}/logs/{source}{suffix}")
            assert res.status_code == 404, (source, suffix)


def test_csp_is_exactly_the_one_of_the_web_mode_and_nosniff_everywhere(tmp_path: Path) -> None:
    assert CSP == (
        "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; "
        "img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'"
    )
    build_run(tmp_path)
    client, _ = make_client(tmp_path)
    for path in [*ROUTES[:-1], "/static/logs-view.js", "/static/logs.css"]:
        res = client.get(path)
        assert res.headers["content-security-policy"] == CSP, path
        assert res.headers["x-content-type-options"] == "nosniff", path
    with client.stream("GET", ROUTES[-1]) as res:
        assert res.headers["content-security-policy"] == CSP
        assert res.headers["x-content-type-options"] == "nosniff"


def test_the_log_routes_only_read(tmp_path: Path) -> None:
    build_run(tmp_path)
    client, _ = make_client(tmp_path)
    for path in ROUTES[:4]:
        for method in ("post", "put", "delete", "patch"):
            res = getattr(client, method)(path, headers={"Origin": ORIGIN})
            assert res.status_code in (404, 405), (method, path)
    assert PORT  # the port the test client speaks to


# ---- criterion 56: a planted secret never leaves, by any road ----


def hunter_box_run(run_dir: Path) -> None:
    """The hunter writes its box commands and outputs into the same run folder."""
    from assay.hunt.tools import HuntLog, HuntTools

    class Session:
        def box_exec(self, command: str, timeout_s: int) -> tuple[int, str, str]:
            return 0, f'{{"token": "{PLANTED}", "ok": true}}\n', f"password={PASSWORD}\n"

        def restart(self) -> str:
            return "ready"

    redactor = Redactor([PLANTED])
    with runlog.session(run_dir, "hunt", redactor):
        log = HuntLog(run_dir / "hunt", redactor)
        HuntTools(Session(), log, 10).box_exec(f"curl -s -H 'X-Key: {PLANTED}' http://t/")


def test_planted_secret_reaches_no_route_no_ui_text_and_no_cli_output(
    plain_dir: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    plant(plain_dir)

    def trufflehog(argv: list[str]) -> Outcome:
        if argv[1] == "--version":
            return Outcome(0, "trufflehog 3.90.0\n")
        item = {"SourceMetadata": {"Data": {"Filesystem": {"file": "config.py", "line": 1}}}}
        item |= {"DetectorName": "Generic", "Raw": PLANTED, "Verified": False}
        return Outcome(0, json.dumps(item) + "\n", f"found {PLANTED}\n")

    handlers = static_handlers(trufflehog=trufflehog)
    _result, run = scan(plain_dir, handlers, ["trufflehog", "semgrep"])
    run_dir = run / "findings.run"
    hunter_box_run(run_dir)
    logs = run_dir / "logs"
    secrets = (PLANTED, PASSWORD, AWS_ID)
    assert not [s for s in secrets if s in all_text(logs)]  # on disk

    client, _ = make_client(plain_dir)
    bodies: list[str] = []
    for name in sorted(p.stem for p in logs.glob("*.jsonl")):
        base = f"/api/runs/{run.name}/logs"
        bodies.append(client.get(f"{base}/{name}").text)  # the page
        bodies.append(client.get(f"{base}/{name}/download").text)  # the download
        bodies.append(client.get(f"{base}/{name}?tail=50").text)
    bodies.append(client.get(f"/api/runs/{run.name}/logs").text)  # the list
    events = sse(client, f"/api/runs/{run.name}/logs/stream?source=all")  # the stream
    bodies.append(json.dumps(events))
    assert any("[REDACTED]" in b for b in bodies)
    for body in bodies:
        for value in secrets:
            assert value not in body, value

    for args in ([], ["--json"], ["--follow"], ["--follow", "--json"]):
        result = invoke_logs(run.name, "--repo", str(plain_dir), *args)
        for value in secrets:
            assert value not in result.output, (args, value)
    assert "hunter" in invoke_logs(run.name, "--repo", str(plain_dir)).output
    del capsys


# ---- criterion 52: the chat's test session shows in Live while it is open ----


def test_the_chat_test_session_writes_live_json_with_kind_hunt(tmp_path: Path) -> None:
    from tests.chat_support import Scripts, events_of, wait_for
    from tests.test_web_s4 import (
        REPORT_SQLI,
        findings,
        open_session,
        request_it,
        setup,
    )
    from tests.web_support import RUN_B, post_headers

    def tester(tools: Any, sink: Any) -> None:
        tools.box_exec("id")
        tools.report_finding(**REPORT_SQLI)

    scripts = Scripts([request_it, tester])
    client, hub, _docker = setup(tmp_path, scripts)
    chat = open_session(client, hub, scripts)
    repo = tmp_path / "repo"
    logs = repo / ".assay" / "runs" / RUN_B / "findings.run" / "logs"  # as `assay logs` reads
    assert findings(repo)  # the run is the one the chat is about
    live = json.loads((logs / "live.json").read_text())
    assert live["kind"] == "hunt" and live["state"] == "running"
    api = client.get("/api/live").json()
    assert api is not None and api["run"] == RUN_B and api["kind"] == "hunt"
    kinds = {r["kind"] for r in runlog_records(logs, "hunter")}
    assert {"tool_call", "box_cmd", "box_out", "candidate"} <= kinds
    res = client.delete(f"/api/chats/{chat.id}/session", headers=post_headers())
    assert res.status_code == 202
    wait_for(lambda: events_of(chat, "session_closed"))
    assert json.loads((logs / "live.json").read_text())["state"] == "done"
    assert client.get("/api/live").json() is None


def runlog_records(logs: Path, source: str) -> list[dict[str, Any]]:
    text = (logs / f"{source}.jsonl").read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines()]


# ---- criteria 49-51, 53: the lane ----


NODE_HUNTER_CASES = {
    "commands": "commands",
    "tool_calls": "tool calls",
    "candidates": "candidates",
    "progress": "progress",
    "unknown_kinds": "unknown kinds",
}


@pytest.mark.parametrize("case", sorted(NODE_HUNTER_CASES))
def test_node_hunter_rules(case: str) -> None:
    run_node("hunter.test.mjs", NODE_HUNTER_CASES[case])


def test_the_lane_has_its_four_blocks_and_the_texts_exist_in_both_languages() -> None:
    lane = (STATIC / "hunter-lane.js").read_text(encoding="utf-8")
    for key in ("hunter_box", "hunter_tools", "hunter_candidates", "hunter_replays", "hunter_caps"):
        assert f"t('{key}'" in lane
        assert UI["en"][key] and UI["pt-BR"][key]
    assert "hl-cmd" in lane and "hl-out" in lane
    css = (STATIC / "logs.css").read_text(encoding="utf-8")
    for cls in (".hl-cmd", ".hl-out", ".hl-card", ".hl-badge.confirmed", ".hl-call"):
        assert cls in css
    assert UI["en"]["nav_live"] == "Live" and UI["pt-BR"]["nav_live"] == "Ao vivo"


def test_the_ui_strings_follow_lang(tmp_path: Path) -> None:
    build_run(tmp_path)
    client: TestClient
    client, _ = make_client(tmp_path)
    strings = client.get("/api/ui").json()["strings"]
    assert strings["nav_logs"] == "Logs" and strings["live_idle"] == "Nothing is running right now"


# ---- criterion 60: the docs ----


def test_docs_describe_the_logs_the_formats_and_the_marker() -> None:
    readme = (ROOT / "docs" / "commands.md").read_text(encoding="utf-8")
    assert "assay logs" in readme and "--follow" in readme
    start = (ROOT / "docs" / "getting-started.md").read_text(encoding="utf-8")
    for needle in ("--follow", "live.json", "#/logs", "#/live", "box_cmd", "interrupted", "50 MB"):
        assert needle in start, needle
    arch = (ROOT / "docs" / "architecture.md").read_text(encoding="utf-8")
    assert "findings.run/logs/" in arch and "/api/live" in arch


def test_a_session_that_ends_normally_leaves_done_not_running(tmp_path: Path) -> None:
    """`assay hunt` and the chat write live.json through `runlog.session`; the end of the block
    must read `done` (a `running` left behind would turn into `interrupted` after 10 s)."""
    run_dir = tmp_path / "f.run"
    with runlog.session(run_dir, "hunt"):
        runlog.emit("hunter", "hunt started", kind="driver")
    assert json.loads((run_dir / "logs" / "live.json").read_text())["state"] == "done"
    with pytest.raises(RuntimeError), runlog.session(run_dir, "hunt"):
        raise RuntimeError("boom")
    assert json.loads((run_dir / "logs" / "live.json").read_text())["state"] == "failed"
