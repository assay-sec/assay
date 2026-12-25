"""bench-tasks-warm (AD-459, AD-460): `assay bench --hunt --tasks` runs the queue and records the
mode; the open hunt warms a managed model server like the queue does. No Docker, no model."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from assay.bench import HuntJob, bench_document, run_bench
from assay.cli import app, bench_hunt_flags
from assay.config import HuntConfig, HuntServerConfig
from assay.hunt import modelserver
from assay.hunt.run import HuntFlags
from tests.test_h1_hunt_session import HuntDocker, deps_for, hunt
from tests.test_h1_hunt_session import scan as scan
from tests.test_ht_s1 import Traffic, seed
from tests.test_hunt_model_server import Fake, configure, notes
from tests.test_hunt_model_server import fake as fake
from tests.test_hunt_warmup import Clock
from tests.test_s6_bench import FakeScan, make_cases
from tests.test_s6_bench_hunt import CFG, FOUND_H1, H1, SCA, FakeHunt

# -- AD-459: the flag ----------------------------------------------------------------------------


def test_flags_builder_is_open_by_default_and_queue_with_tasks() -> None:
    job = type("J", (), {"out": Path("o"), "config": Path("c")})()
    assert bench_hunt_flags(job).open is True  # type: ignore[arg-type]
    job.tasks = True  # type: ignore[attr-defined]
    assert bench_hunt_flags(job).open is False  # type: ignore[arg-type]


def test_tasks_without_hunt_is_a_usage_error(tmp_path: Path) -> None:
    make_cases(tmp_path / "cases", ["a"], [SCA, H1])
    args = ["bench", "--cases-dir", str(tmp_path / "cases"), "--out", str(tmp_path / "o")]
    result = CliRunner().invoke(app, [*args, "--tasks"])
    assert result.exit_code == 2 and "--tasks" in result.output
    assert not (tmp_path / "o").exists()


def test_cli_tasks_reaches_the_hunt_call(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[HuntFlags] = []

    def fake_run_hunt(findings: Path, flags: HuntFlags, **kw: Any) -> int:
        seen.append(flags)
        return 0

    def fake_bench(*a: Any) -> int:
        hunt_runner, tasks = a[6], a[-1]
        assert tasks is True
        hunt_runner(HuntJob(tmp_path / "f.json", tmp_path / "o.json", tmp_path / "a.yaml", True))
        return 0

    import assay.bench
    import assay.hunt.run

    monkeypatch.setattr(assay.hunt.run, "run_hunt", fake_run_hunt)
    monkeypatch.setattr(assay.bench, "run_bench", fake_bench)
    monkeypatch.setattr(assay.bench, "load_hunt_config", lambda path: HuntConfig())
    monkeypatch.setattr("assay.hunt.settings.resolve_hunt", lambda *a, **k: None)
    cfg = tmp_path / "a.yaml"
    cfg.write_text("hunt:\n  mode: open\n")
    result = CliRunner().invoke(app, ["bench", "--hunt", "--tasks", "--config", str(cfg)])
    assert result.exit_code == 0, result.output
    assert len(seen) == 1 and seen[0].open is False and seen[0].max_tasks is None


@pytest.mark.parametrize("tasks", [False, True])
def test_the_mode_is_recorded_in_jobs_bench_json_and_the_summary(
    tmp_path: Path, tasks: bool
) -> None:
    make_cases(tmp_path / "cases", ["a"], [SCA, H1])
    fh = FakeHunt([FOUND_H1])
    out = tmp_path / "out"
    buf = io.StringIO()
    run_bench(tmp_path / "cases", out, FakeScan(), None, False, buf, fh, CFG, 1, False, tasks)
    want = "tasks" if tasks else "open"
    assert [j.tasks for j in fh.jobs] == [tasks]
    doc = json.loads((out / "bench.json").read_text())
    assert doc["hunt"]["mode"] == want
    assert doc["cases"]["a"]["hunter"]["mode"] == want
    assert f"mode {want}" in buf.getvalue()


def test_bench_document_without_hunt_has_no_hunt_block() -> None:
    assert "hunt" not in bench_document([], None, 1, True)


# -- AD-460: the open hunt warms the model -------------------------------------------------------


SRV = HuntServerConfig(command=["true"])  # a managed server: `hunt.server` is configured


def _open_run(scan: Path, fake: Fake, warm_fn: Any, clock: Clock, order: list[str]) -> None:
    seed(scan)
    configure(scan, fake, None)
    srv = modelserver.ModelServer(
        fake.url, SRV, probe_fn=lambda *a, **k: None, warm_fn=warm_fn, monotonic=clock
    )
    docker = HuntDocker()
    deps, _ = deps_for(docker, Traffic(docker, [[("GET", "/search?q=1")]]))
    deps.monotonic = clock
    deps.model_server_factory = lambda settings, env: srv
    real = deps.driver_factory

    def factory(settings: Any, sink: Any) -> Any:
        order.append("driver")
        return real(settings, sink)

    deps.driver_factory = factory
    hunt(scan, deps)  # the helper pins the open hunt


def test_open_hunt_warms_before_the_driver_and_notes_it(scan: Path, fake: Fake) -> None:
    order: list[str] = []
    clock = Clock()
    calls: list[Any] = []

    def warm_fn(url: str, model: str, timeout: float) -> str | None:
        order.append("warm")
        calls.append((url, model, timeout))
        clock.now += 90.0
        return None

    _open_run(scan, fake, warm_fn, clock, order)
    assert order[:2] == ["warm", "driver"]
    assert calls[0][0] == fake.url and calls[0][1] == "m"
    assert calls[0][2] <= 5 * 60  # max_minutes of the repository's hunt block
    assert any(n.startswith("model warm-up took 90 s") for n in notes(scan))
    assert not (scan.parent / "tasks.json").exists()  # still the open hunt


def test_open_hunt_failed_warm_up_is_a_note_and_the_hunt_goes_on(scan: Path, fake: Fake) -> None:
    order: list[str] = []
    _open_run(scan, fake, lambda *a: "HTTP 503", Clock(), order)
    assert "driver" in order
    assert any("warm-up took" in n and "failed: HTTP 503" in n for n in notes(scan))


def test_open_hunt_does_not_warm_an_endpoint_assay_does_not_manage(scan: Path, fake: Fake) -> None:
    seed(scan)
    configure(scan, fake, None)
    calls: list[Any] = []
    srv = modelserver.ModelServer(
        fake.url, None, probe_fn=lambda *a, **k: None, warm_fn=lambda *a: calls.append(a)
    )
    docker = HuntDocker()
    deps, _ = deps_for(docker, Traffic(docker, [[("GET", "/search?q=1")]]))
    deps.model_server_factory = lambda settings, env: srv
    hunt(scan, deps)
    assert calls == []
