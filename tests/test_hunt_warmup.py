"""hunt-box-reset, bug 2: a managed llama-server answers `/models` before its weights are loaded, so
the first model step of the first task paid for the load out of that task's own slice. The model
is now warmed by one tiny request before any slice is computed, and the wait is on the hunt's own
clock. No real model: the warm request is a fake that moves a fake clock."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from assay.hunt import modelserver
from tests.test_h1_hunt_session import HuntDocker, deps_for, hunt
from tests.test_h1_hunt_session import scan as scan
from tests.test_ht_s1 import Traffic, seed, tasks_json
from tests.test_hunt_model_server import Fake, configure, notes
from tests.test_hunt_model_server import fake as fake


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def _run(scan: Path, fake: Fake, warm_s: float, order: list[str]) -> tuple[Any, list[Any]]:
    seed(scan)
    configure(scan, fake, None)
    clock = Clock()
    calls: list[Any] = []

    def warm_fn(url: str, model: str, timeout: float) -> str | None:
        order.append("warm")
        calls.append((url, model, timeout))
        clock.now += warm_s  # the model loads
        return None

    srv = modelserver.ModelServer(
        fake.url, None, probe_fn=lambda *a, **k: None, warm_fn=warm_fn, monotonic=clock
    )
    docker = HuntDocker()

    deps, _ = deps_for(docker, Traffic(docker, [[("GET", "/search?q=1")]]))
    deps.monotonic = clock
    deps.model_server_factory = lambda settings, env: srv
    real = deps.driver_factory

    def factory(settings: Any, sink: Any) -> Any:
        order.append("task")
        return real(settings, sink)

    deps.driver_factory = factory
    hunt(scan, deps, focus=["GET /search"])
    return tasks_json(scan), calls


def test_the_model_is_warmed_before_the_first_task_and_its_slice_is_computed_after(
    scan: Path, fake: Fake
) -> None:
    order: list[str] = []
    cold, _ = _run(scan, fake, 0.0, order)
    slice_cold = cold["tasks"][0]["budget"]["minutes"]
    order.clear()
    warmed, calls = _run(scan, fake, 120.0, order)
    assert order[0] == "warm" and "task" in order
    assert calls[0][0] == fake.url and calls[0][1] == "m"
    # the 2 minutes of loading come off the pool before the slice, not out of the task
    assert warmed["tasks"][0]["budget"]["minutes"] < slice_cold
    assert any(n.startswith("model warm-up took 120 s") for n in notes(scan))


def test_the_warm_up_wait_is_bounded_by_what_is_left_of_the_hunt(scan: Path, fake: Fake) -> None:
    order: list[str] = []
    _doc, calls = _run(scan, fake, 0.0, order)
    assert calls[0][2] <= 5 * 60  # max_minutes of the repository's hunt block


def test_a_failed_warm_up_is_a_note_not_a_failure(scan: Path, fake: Fake) -> None:
    seed(scan)
    configure(scan, fake, None)
    srv = modelserver.ModelServer(
        fake.url, None, probe_fn=lambda *a, **k: None, warm_fn=lambda *a: "HTTP 503"
    )
    docker = HuntDocker()
    deps, made = deps_for(docker, Traffic(docker, [[("GET", "/search?q=1")]]))
    deps.model_server_factory = lambda settings, env: srv
    hunt(scan, deps, focus=["GET /search"])
    assert len(made) >= 1
    assert any("warm-up took" in n and "failed: HTTP 503" in n for n in notes(scan))


def test_warm_request_sends_one_token_and_no_credential() -> None:
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    seen: dict[str, Any] = {}

    class H(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            seen["path"] = self.path
            seen["auth"] = self.headers.get("Authorization")
            seen["body"] = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *a: Any) -> None:
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{srv.server_address[1]}/v1"
        assert modelserver.warm_request(url, "m", 5.0) is None
    finally:
        srv.shutdown()
        srv.server_close()
    assert seen["path"] == "/v1/chat/completions" and seen["auth"] is None
    assert seen["body"]["max_tokens"] == 1 and seen["body"]["model"] == "m"
