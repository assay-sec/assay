"""scan-speed S3: skipped tools are recorded, Trivy offline is opt-in, OSV in-flight cap
(criteria 21-25)."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any

from assay.osvscan import source
from assay.runner import Outcome
from assay.speed.osvbatch import IN_FLIGHT, ordered_map
from assay.speed.skips import skipped_tools
from assay.supply_chain.http import Response
from assay.supply_chain.osv import query_candidates
from assay.tools import trivy
from assay.tools.base import ToolRun
from tests.conftest import FakeRunner


def _run(tool: str, status: str, reason: str = "") -> ToolRun:
    run = ToolRun(tool, [tool])
    run.status, run.reason = status, reason
    return run


def test_c22_skipped_tools_are_listed_with_their_reason_and_user_choices_are_not():
    runs = [
        _run("zizmor", "skipped", "no GitHub Actions workflow, action or Dependabot file"),
        _run("checkov", "skipped", "no Kubernetes, Terraform, CloudFormation file"),
        _run("semgrep", "skipped", "disabled"),
        _run("trivy", "skipped", "disabled by --only"),
        _run("gitleaks", "ran"),
    ]
    got = skipped_tools(runs)
    assert sorted(got) == ["checkov", "zizmor"]
    assert got["zizmor"].startswith("no GitHub Actions")


# -- criterion 23 and 24: Trivy offline ----------------------------------------------------------


def test_c23_offline_scan_flag_only_when_asked():
    assert "--offline-scan" not in trivy.fs_argv("/t")
    assert "--offline-scan" not in trivy.fs_argv("/t", None, None, False)
    argv = trivy.fs_argv("/t", None, None, True)
    assert argv.count("--offline-scan") == 1


def _ctx(tmp_path: Path, runner: Any, offline: bool):
    from tests.test_osv_s1 import ctx_with

    ctx = ctx_with([], None, tmp_path, trivy_offline=offline)
    ctx.runner = runner
    return ctx


def test_c23_offline_run_notes_the_limit(tmp_path: Path):
    seen: list[list[str]] = []

    def handler(argv):
        seen.append(argv)
        return Outcome(0, '{"Results": []}', "")

    runner = FakeRunner({"trivy": handler})
    run = trivy.run(_ctx(tmp_path, runner, True))
    assert any("--offline-scan" in a for a in seen)
    assert (
        "offline: Trivy issues no API requests to identify dependencies (--offline-scan)"
        in run.notes
    )
    seen.clear()
    run = trivy.run(_ctx(tmp_path, FakeRunner({"trivy": handler}), False))
    assert not any("--offline-scan" in a for a in seen) and run.notes == []


def test_c24_maven_429_names_the_flag_and_stays_failed(tmp_path: Path):
    err = "FATAL maven: 429 Too Many Requests for https://repo.maven.apache.org/x.pom"
    runner = FakeRunner({"trivy": lambda argv: Outcome(1, "", err)})
    run = trivy.run(_ctx(tmp_path, runner, False))
    assert run.status == "failed"
    assert "429" in run.reason and "--trivy-offline" in run.reason
    other = FakeRunner({"trivy": lambda argv: Outcome(1, "", "db download failed")})
    run = trivy.run(_ctx(tmp_path, other, False))
    assert run.status == "failed" and "--trivy-offline" not in run.reason
    assert trivy.rate_limited(err) and not trivy.rate_limited("exit 429 lines")


# -- criterion 25: OSV batching ------------------------------------------------------------------


class SlowOsv:
    """Counts the requests in flight; one extra page for the first package."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.now = 0
        self.peak = 0
        self.bodies: list[dict[str, Any]] = []

    def __call__(self, method, url, body, headers):
        payload = json.loads(body)
        with self.lock:
            self.now += 1
            self.peak = max(self.peak, self.now)
            self.bodies.append(payload)
        time.sleep(0.05)
        with self.lock:
            self.now -= 1
        results = []
        for q in payload["queries"]:
            r: dict[str, Any] = {}
            if q["package"]["name"] == "pkg-0" and "page_token" not in q:
                r["next_page_token"] = "T1"
            results.append(r)
        return Response(200, json.dumps({"results": results}).encode())


def test_c25_at_most_four_in_flight_and_page_token_for_that_query_only():
    net = SlowOsv()
    pkgs = [("npm", f"pkg-{i}") for i in range(10_000)]  # ten batches of 1000
    query_candidates(pkgs, net)
    assert 2 <= net.peak <= IN_FLIGHT == 4
    paged = [q for b in net.bodies for q in b["queries"] if "page_token" in q]
    assert paged == [{"package": {"name": "pkg-0", "ecosystem": "npm"}, "page_token": "T1"}]
    assert sum(len(b["queries"]) for b in net.bodies) == 10_001


def test_c25_version_queries_use_the_same_cap():
    net = SlowOsv()
    keys = [("npm", f"pkg-{i}", "1.0.0") for i in range(6000)]
    got = source.query_ids(keys, net)
    assert len(got) == 6000 and net.peak <= 4 and net.peak >= 2


def test_c25_ordered_map_keeps_input_order_and_caps_workers():
    live, peak, lock = 0, 0, threading.Lock()

    def fn(i: int) -> int:
        nonlocal live, peak
        with lock:
            live += 1
            peak = max(peak, live)
        time.sleep(0.02 * (5 - i % 5))
        with lock:
            live -= 1
        return i * 2

    assert ordered_map(fn, list(range(12))) == [i * 2 for i in range(12)]
    assert peak <= 4
