"""hunt-proof S4 (criteria 27-38): the recording hop and the coverage matrix. The recorder
container is proven with the DockerOps fake (no Docker here); its pure functions run for real."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from assay.hunt import coverage, recorder
from assay.hunt.candidate import Candidate, canonical_url, identity
from assay.hunt.recorder_ctl import Recorder, recordable
from assay.hunt.tools import HuntLog, HuntTools
from assay.output import run_dir_for
from assay.redact import Redactor
from assay.report.data import build_report_data
from tests.test_h1_hunt_session import deps_for, hunt, ledger
from tests.test_h2_hunt_replay import BASE, LOC, PocDocker, args, doc, poc_when_up, report_all
from tests.test_h2_hunt_replay import scan as scan
from tests.test_s5_dynamic import FakeDocker

# -- criterion 27 ----------------------------------------------------------------------------


def test_c27_target_url_is_the_recorder_host_port_and_the_base_path() -> None:
    rec = Recorder(FakeDocker(), "assay-r1-rec", "net", "http://app:3000/shop", Redactor())
    assert rec.url == "http://assay-r1-rec:18080/shop"
    assert recordable("http://app:3000/shop") and not recordable("https://app:3000/shop")


def test_c27_the_recorder_container_is_hardened_and_upstream_is_the_target() -> None:
    docker = FakeDocker()
    rec = Recorder(docker, "assay-r1-rec", "net", "http://app:3000/shop", Redactor())
    rec.start()
    run = next(c for c in docker.calls if c[:2] == ("container", "run"))
    flat = " ".join(run[:-1])  # not the proxy source
    assert "--network net" in flat and "--read-only" in run and "--cap-drop" in run
    assert "ASSAY_REC_UPSTREAM=app:3000" in run
    for banned in ("--privileged", "docker.sock", "--publish", " -p ", "-v "):
        assert banned not in flat
    assert run[-3:-1] == ("-I", "-c") and "def serve" in run[-1]


def test_c27_a_hunt_points_box_and_poc_runs_at_the_recorder(scan: Path) -> None:
    docker = PocDocker(poc_when_up)
    deps, _ = deps_for(docker, report_all(args()))
    hunt(scan, deps)
    box = docker.box_run()
    envs = [box[i + 1] for i, a in enumerate(box) if a == "-e"]
    assert envs[0] == f"TARGET_URL=http://{docker.calls_rec_name()}:18080"
    # hunt-hardening S3: only the six proxy variables follow; the PoC runs get none of them
    assert {e.split("=")[0] for e in envs[1:]} == {
        "HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy", "NO_PROXY", "no_proxy",
    }  # fmt: skip
    for _script, _stopped, argv in docker.poc_runs:
        assert f"TARGET_URL=http://{docker.calls_rec_name()}:18080" in argv


# -- criterion 28 ----------------------------------------------------------------------------


def test_c28_a_recorder_url_is_accepted_and_stored_with_the_base_host(tmp_path: Path) -> None:
    rec = "http://assay-r1-rec:18080"
    tools = HuntTools(
        object(),  # type: ignore[arg-type]
        HuntLog(tmp_path / "hunt", Redactor()),
        99,
        base_url=BASE,
        recorder_url=rec,
    )
    via_hop = dict(LOC, url=f"{rec}/rest/products/search")
    assert "accepted" in tools.report_finding(**args(location=via_hop))
    [c] = tools.candidates
    assert c.location["url"] == "http://web:80/rest/products/search"
    assert c.id == identity("dast", "CWE-89", dict(LOC))  # same id as on the base host
    again = tools.report_finding(**args(location=dict(LOC)))
    assert again["rejected"] == "duplicate"


def test_c28_canonical_url_only_rewrites_the_recorder_host() -> None:
    rec = "http://assay-r1-rec:18080/shop"
    assert (
        canonical_url(f"{rec}/x?q=1", "http://app:3000/shop", rec) == "http://app:3000/shop/x?q=1"
    )
    assert canonical_url("http://evil:80/x", "http://app:3000/shop", rec) == "http://evil:80/x"
    assert canonical_url("http://app:3000/shop/x", "http://app:3000/shop", None) == (
        "http://app:3000/shop/x"
    )


# -- criteria 29 and 30 ----------------------------------------------------------------------


def test_c29_an_exchange_keeps_the_listed_facts_and_the_bounds() -> None:
    big = b"A" * 70_000
    ex = recorder.build_exchange(
        "c1:1",
        "post",
        "/search?q=%27&x=1",
        500,
        [("Content-Type", "text/html"), ("Set-Cookie", "sid=SECRETVALUE")],
        big,
        [("Authorization", "Bearer abc"), ("Host", "x")],
        b"B" * 9000,
    )
    assert (ex["method"], ex["path"], ex["query"], ex["status"]) == (
        "POST",
        "/search",
        "q=%27&x=1",
        500,
    )
    assert len(ex["resp_body_head"]) == 65536 and len(ex["req_body_head"]) == 8192
    assert ex["req_has_credentials"] is True and ex["label"] == "c1:1"
    plain = recorder.build_exchange("live", "GET", "/", 200, [], b"x", [("Host", "x")], b"")
    assert plain["req_has_credentials"] is False and plain["path"] == "/"


def test_c30_no_credential_header_value_is_ever_written() -> None:
    ex = recorder.build_exchange(
        "live",
        "GET",
        "/",
        200,
        [("Set-Cookie", "sid=SECRETVALUE"), ("X-Api-Key", "KEYVALUE"), ("X-Other", "fine")],
        b"",
        [("Cookie", "sid=REQSECRET")],
        b"",
    )
    text = json.dumps(ex)
    assert "SECRETVALUE" not in text and "KEYVALUE" not in text and "REQSECRET" not in text
    assert ex["resp_headers"]["x-other"] == "fine"  # type: ignore[index]
    line = recorder.record_line(ex)
    assert recorder.parse_log("noise\n" + line + "\nREC not-json\n") == [ex]


def test_c30_collect_masks_every_value_with_the_run_redactor() -> None:
    docker = FakeDocker()
    secret = "tok-abcdef123456"
    docker.rec_log.append(
        recorder.build_exchange("live", "GET", "/", 200, [], f"echo {secret}".encode(), [], b"")
    )
    rec = Recorder(docker, "assay-r1-rec", "net", "http://app:3000", Redactor([secret]))
    [ex] = rec.collect()
    assert secret not in json.dumps(ex)


def test_the_recorder_labels_traffic_through_the_admin_exec() -> None:
    docker = FakeDocker()
    rec = Recorder(docker, "assay-r1-rec", "net", "http://app:3000", Redactor())
    assert rec.mark("c1:2") is True
    exec_call = next(c for c in docker.calls if c[:2] == ("container", "exec"))
    assert exec_call[-1] == "http://127.0.0.1:18081/mark/c1:2"
    assert recorder.safe_label("../../etc/passwd\n") == "....etcpasswd"


# -- criteria 31 and 32 ----------------------------------------------------------------------


def https_scan(scan_path: Path) -> None:
    src = Path(doc(scan_path)["target"]["source"])
    yaml_path = src / "assay.yaml"
    yaml_path.write_text(yaml_path.read_text().replace("http://web:80", "https://web:80"))


def test_c31_an_https_target_has_no_recorder_and_keeps_target_url(scan: Path) -> None:
    https_scan(scan)
    docker = PocDocker(poc_when_up)
    deps, _ = deps_for(docker)
    _, out, _ = hunt(scan, deps)
    assert not [c for c in docker.calls if c[:2] == ("container", "run") and "-rec" in " ".join(c)]
    box = docker.box_run()
    assert "TARGET_URL=https://web:80" in box  # TARGET_URL is left as it is
    matrix = json.loads((run_dir_for(scan) / "hunt" / "coverage.json").read_text())
    assert matrix["recorded"] is False
    assert "coverage: not recorded" in out


def test_c32_a_recorder_that_cannot_start_fails_the_hunt_open(scan: Path) -> None:
    class NoRecorder(PocDocker):
        def container(self, *a: str, timeout: float = 0.0):  # type: ignore[no-untyped-def]
            if a[0] == "run" and "--name" in a and a[a.index("--name") + 1].endswith("-rec"):
                self.calls.append(("container", *a))
                from assay.runner import Outcome

                return Outcome(125, "", "docker: error")
            return super().container(*a, timeout=timeout)

    docker = NoRecorder(poc_when_up)
    deps, made = deps_for(docker, report_all(args()))
    code, out, _ = hunt(scan, deps)
    assert ledger(scan)["status"] == "failed"
    assert ledger(scan)["reason"] == "cannot start the recorder: docker exited 125: docker: error"
    assert not made or not made[0].started  # no unrecorded hunt ran
    assert docker.poc_runs == []
    assert ("failed" in out and code != 0) or code in (2, 3)


# -- criteria 33-36 --------------------------------------------------------------------------

URLS = "http://web:80/\nhttp://web:80/login?next=1\nhttp://web:80/admin\nhttp://web:80/login\n"


def cand(url: str, cwe: str = "CWE-89") -> Candidate:
    loc = {"method": "GET", "url": url, "param": "q"}
    return Candidate("i", "t", "dast", "high", cwe, loc, "d", "p")


def test_c33_rows_known_requests_classes_and_status() -> None:
    m = coverage.build(URLS, ["/", "/", "/login", "/secret"], [cand("http://web:80/login")])
    rows = {r["path"]: r for r in m["rows"]}
    assert rows["/admin"] == {
        "path": "/admin",
        "known": True,
        "requests": 0,
        "classes": [],
        "status": "not_attempted",
    }
    assert rows["/"]["requests"] == 2 and rows["/"]["status"] == "attempted"
    assert rows["/login"]["classes"] == ["CWE-89"]
    assert rows["/secret"] == {
        "path": "/secret",
        "known": False,
        "requests": 1,
        "classes": [],
        "status": "attempted",
    }
    assert (m["known"], m["attempted"], m["not_attempted"]) == (3, 2, 1)  # /login deduplicated
    assert m["not_attempted_paths"] == ["/admin"]


def test_c34_the_matrix_takes_only_paths_never_model_text() -> None:
    import inspect

    src = inspect.getsource(coverage)
    assert "commands.log" not in src and "transcript" not in src


def test_c35_no_url_list_says_so_and_lists_the_recorded_paths() -> None:
    m = coverage.build(None, ["/a", "/b", "/a"], [])
    assert m["note"] == "no scan url list" and m["url_list"] is False
    assert [r["path"] for r in m["rows"]] == ["/a", "/b"]
    assert all(r["known"] is False for r in m["rows"])
    assert coverage.summary(m) == "  coverage: no scan url list, 2 paths recorded"


def test_c36_summary_line_and_the_first_50_not_attempted_paths_in_json() -> None:
    urls = "".join(f"http://web:80/p{n}\n" for n in range(60))
    m = coverage.build(urls, ["/p0"], [])
    assert coverage.summary(m) == "  coverage: 60 endpoints known, 1 attempted, 59 not attempted"
    counted = coverage.counts(m)
    assert counted["known"] == 60 and len(counted["not_attempted_paths"]) == 50
    assert counted["not_attempted_paths"][0] == "/p1"


def test_c33_a_run_that_was_not_recorded_never_says_not_attempted() -> None:
    m = coverage.build(URLS, None, [])
    assert {r["status"] for r in m["rows"]} == {"not_recorded"}
    assert m["not_attempted"] == 0


def run_with_exchanges(scan: Path, paths: list[str], urls: str | None = URLS, **flags: Any):  # type: ignore[no-untyped-def]
    docker = PocDocker(poc_when_up)
    docker.rec_log.extend(
        recorder.build_exchange("live", "GET", p, 200, [], b"ok", [], b"") for p in paths
    )
    if urls is not None:
        (run_dir_for(scan) / "dast").mkdir(parents=True, exist_ok=True)
        (run_dir_for(scan) / "dast" / "urls.txt").write_text(urls)
    deps, _ = deps_for(docker, report_all(args()))
    return hunt(scan, deps, **flags)


def test_c33_c36_end_to_end_files_summary_json_and_ledger(scan: Path) -> None:
    _, out, _ = run_with_exchanges(scan, ["/", "/login"])
    assert "  coverage: 3 endpoints known, 2 attempted, 1 not attempted" in out.splitlines()
    hunt_dir = run_dir_for(scan) / "hunt"
    matrix = json.loads((hunt_dir / "coverage.json").read_text())
    assert matrix["not_attempted_paths"] == ["/admin"]
    assert (hunt_dir / "recordings" / "live.jsonl").is_file()
    assert ledger(scan)["coverage"] == {"known": 3, "attempted": 2, "not_attempted": 1}


def test_c36_json_carries_the_same_numbers(scan: Path) -> None:
    _, out, _ = run_with_exchanges(scan, ["/"], json_out=True)
    data = json.loads(out)
    assert data["coverage"]["known"] == 3 and data["coverage"]["attempted"] == 1
    assert data["coverage"]["not_attempted_paths"] == ["/login", "/admin"]


def test_c38_the_matrix_is_advisory_findings_do_not_change(scan: Path) -> None:
    run_with_exchanges(scan, [])
    with_matrix = json.dumps(doc(scan)["findings"], sort_keys=True)
    assert doc(scan)["run"]["exit_code"] == 1  # the reproduced high decides, not the matrix
    assert "coverage" not in with_matrix
    assert coverage.build(URLS, [], [])["not_attempted"] == 3


# -- criterion 37 ----------------------------------------------------------------------------


def test_c37_the_report_shows_the_counts_and_caps_the_rows_at_200(scan: Path) -> None:
    urls = "".join(f"http://web:80/p{n}\n" for n in range(230))
    run_with_exchanges(scan, ["/p0"], urls=urls)
    data = build_report_data(doc(scan), scan)
    hc = data["hunt_coverage"]
    assert (hc["known"], hc["attempted"], hc["not_attempted"]) == (230, 1, 229)
    assert len(hc["rows"]) == 200 and hc["cut"] == 29
    assert data["ui"]["hcov_title"] == "Hunter coverage"
    js = (Path(__file__).parents[1] / "src/assay/report/assets/report.js").read_text()
    assert "D.hunt_coverage" in js and "U.hcov_title" in js


def test_c37_a_run_without_a_hunt_has_no_section(scan: Path) -> None:
    assert "hunt_coverage" not in build_report_data(doc(scan), scan)


# -- the real proxy over loopback sockets (skipped where binding is refused) -------------------


def test_the_real_recorder_forwards_and_records_over_loopback(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import http.client
    import http.server
    import threading

    class Upstream(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a: object) -> None:
            return

        def do_GET(self) -> None:
            body = f"host={self.headers.get('Host')} enc={self.headers.get('Accept-Encoding')}"
            self.send_response(302 if self.path.startswith("/go") else 200)
            self.send_header("Location", "http://evil.example/x")
            self.send_header("Set-Cookie", "sid=SECRETVALUE")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body.encode())

    try:
        upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
        monkeypatch.setattr(recorder, "PORT", 0)
        state = recorder._State()
        proxy = recorder.Server(
            ("127.0.0.1", 0), recorder.make_handler(("127.0.0.1", upstream.server_port), state)
        )
        admin = recorder.Server(("127.0.0.1", 0), recorder.make_admin(state))
    except PermissionError:
        pytest.skip("binding a loopback port is refused here")
    for server in (upstream, proxy, admin):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        mark = http.client.HTTPConnection("127.0.0.1", admin.server_port)
        mark.request("GET", "/mark/c1:1")
        mark.getresponse().read()  # the label is set before the next request leaves
        conn = http.client.HTTPConnection("127.0.0.1", proxy.server_port)
        conn.request("GET", "/go?next=1", headers={"Cookie": "sid=REQSECRET"})
        resp = conn.getresponse()
        data = resp.read().decode()
    finally:
        for server in (upstream, proxy, admin):
            server.shutdown()
    assert resp.status == 302 and resp.getheader("Location") == "http://evil.example/x"
    assert data == f"host=127.0.0.1:{upstream.server_port} enc=identity"
    [ex] = recorder.parse_log(capsys.readouterr().out)
    assert (ex["label"], ex["path"], ex["query"], ex["status"]) == ("c1:1", "/go", "next=1", 302)
    assert ex["req_has_credentials"] is True
    text = json.dumps(ex)
    assert "SECRETVALUE" not in text and "REQSECRET" not in text


def test_control_run_traffic_never_reaches_coverage_as_live(scan: Path) -> None:
    """The control PoC (target stopped) touches /admin; the live session never does. The replay
    order is real: the fake recorder labels each exchange with the label current when the PoC
    ran."""
    docker = PocDocker(poc_when_up)
    docker.exchanges_for = lambda stopped, nonce: [
        recorder.build_exchange("x", "GET", "/admin", 502 if stopped else 200, [], b"", [], b"")
    ]
    (run_dir_for(scan) / "dast").mkdir(parents=True, exist_ok=True)
    (run_dir_for(scan) / "dast" / "urls.txt").write_text(URLS)
    deps, _ = deps_for(docker, report_all(args()))
    hunt(scan, deps)
    labels = [e["label"] for e in docker.rec_log]
    assert labels[0].startswith("control:") and any(
        not x.startswith("control:") for x in labels[1:]
    )
    matrix = json.loads((run_dir_for(scan) / "hunt" / "coverage.json").read_text())
    assert "/admin" in matrix["not_attempted_paths"]
    assert all(e["label"] != "live" for e in docker.rec_log)


def test_c32_with_json_a_recorder_that_cannot_start_exits_3_with_status_failed(
    scan: Path,
) -> None:
    # Owner decision 2026-11-30 (AD-366): a session error after the hunt starts keeps exit 3 and
    # prints the JSON object with `status: failed`; exit 2 with no JSON is only for a failure
    # before the session opens (criterion 7).
    class NoRecorder(PocDocker):
        def container(self, *a: str, timeout: float = 0.0):  # type: ignore[no-untyped-def]
            if a[0] == "run" and "--name" in a and a[a.index("--name") + 1].endswith("-rec"):
                self.calls.append(("container", *a))
                from assay.runner import Outcome

                return Outcome(125, "", "docker: error")
            return super().container(*a, timeout=timeout)

    deps, _ = deps_for(NoRecorder(poc_when_up), report_all(args()))
    code, out, _ = hunt(scan, deps, json_out=True)
    body = json.loads(out)
    assert code == 3 and body["exit"] == 3
    assert (
        body["status"] == "failed"
        and body["reason"] == "cannot start the recorder: docker exited 125: docker: error"
    )


def test_the_recorder_runs_on_the_attack_box_image_the_hunt_builds() -> None:
    from assay.hunt import box_image, recorder_ctl

    assert recorder_ctl.BOX_IMAGE == box_image.BOX_IMAGE


def test_a_recorder_that_never_says_ready_names_the_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    from assay.hunt import recorder_ctl
    from assay.redact import Redactor
    from assay.runner import Outcome

    class Silent:
        def container(self, *a: str, timeout: float = 0.0) -> Outcome:
            return Outcome(0, "", "")

    clock = iter(range(0, 1000, 10))
    monkeypatch.setattr(recorder_ctl.time, "monotonic", lambda: float(next(clock)))
    monkeypatch.setattr(recorder_ctl.time, "sleep", lambda _s: None)
    rec = recorder_ctl.Recorder(Silent(), "assay-x-rec", "net", "http://web:80", Redactor())  # type: ignore[arg-type]
    with pytest.raises(recorder_ctl.RecorderError, match="not ready after 20s"):
        rec.start()
