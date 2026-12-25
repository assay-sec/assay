"""scan-speed S1: the static stage overlaps independent tools under a CPU budget (criteria 1-9)."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

import pytest

from assay.config import ScanOptions
from assay.model import Finding, Source, finding_id
from assay.redact import Redactor
from assay.speed.budget import default_jobs, shares
from assay.speed.health import rule_timeouts
from assay.speed.plan import phases
from assay.speed.sched import run_phases
from assay.tools.base import ToolContext, ToolRun
from tests.conftest import FakeRunner, run_cli

# -- plan and budget: pure rules -----------------------------------------------------------------

STATIC = [
    "trivy",
    "gitleaks",
    "trufflehog",
    "semgrep",
    "opengrep",
    "codeql",
    "zizmor",
    "checkov",
    "kube-linter",
    "licenses",
    "supply-chain",
    "osv",
    "agent-config",
    "controls",
]


def test_phases_put_secret_tools_first_and_readers_last():  # criterion 2
    a, b, c = phases(STATIC)
    assert [STATIC[i] for i in a] == ["gitleaks", "trufflehog"]
    assert [STATIC[i] for i in c] == ["osv", "controls"]
    assert [STATIC[i] for i in b] == [
        "trivy",
        "semgrep",
        "opengrep",
        "codeql",
        "zizmor",
        "checkov",
        "kube-linter",
        "licenses",
        "supply-chain",
        "agent-config",
    ]


def test_an_empty_phase_is_dropped_and_an_unknown_tool_is_independent():
    assert phases(["semgrep", "my-tool"]) == [[0, 1]]
    assert phases([]) == []


def test_default_jobs_leaves_one_core():  # criterion 1
    assert default_jobs(10) == 9
    assert default_jobs(2) == 1
    assert default_jobs(1) == 1


def test_shares_split_the_jobs_by_weight_and_add_up():  # criterion 4
    got = shares(9, ["trivy", "semgrep", "codeql", "zizmor"])
    assert got == {"semgrep": 4, "codeql": 5}
    assert sum(got.values()) <= 9 and min(got.values()) >= 1


def test_a_lone_heavy_tool_gets_every_job():
    assert shares(9, ["semgrep"]) == {"semgrep": 9}
    assert shares(9, ["trivy", "zizmor"]) == {}


def test_shares_are_never_below_one_even_with_fewer_jobs_than_heavy_tools():
    got = shares(2, ["semgrep", "opengrep", "codeql", "checkov"])
    assert got == {"semgrep": 1, "opengrep": 1, "codeql": 1, "checkov": 1}
    assert shares(3, ["semgrep", "codeql"]) == {"semgrep": 1, "codeql": 2}


# -- the scheduler -------------------------------------------------------------------------------


class Clock:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.start: dict[str, float] = {}
        self.end: dict[str, float] = {}
        self.live = 0
        self.peak = 0

    def work(self, names: list[str], delays: dict[str, float]):
        def run(index: int) -> str:
            name = names[index]
            with self.lock:
                self.start[name] = time.monotonic()
                self.live += 1
                self.peak = max(self.peak, self.live)
            time.sleep(delays.get(name, 0.05))
            with self.lock:
                self.end[name] = time.monotonic()
                self.live -= 1
            return name

        return run


def test_phase_a_finishes_before_phase_b_and_c_starts_after_b():  # criterion 2
    clock = Clock()
    names = ["trivy", "gitleaks", "trufflehog", "semgrep", "osv", "controls"]
    run_phases(names, 8, clock.work(names, {"trufflehog": 0.15, "semgrep": 0.15}))
    assert clock.end["gitleaks"] <= clock.start["trivy"]
    assert clock.end["trufflehog"] <= clock.start["trivy"]
    assert clock.end["gitleaks"] <= clock.start["trufflehog"]  # the secret tools never overlap
    assert clock.end["semgrep"] <= clock.start["osv"]
    assert clock.end["trivy"] <= clock.start["controls"]


def test_results_come_back_in_input_order_whatever_finishes_first():  # criterion 3
    clock = Clock()
    names = ["semgrep", "codeql"]
    order: list[str] = []
    out = run_phases(
        names,
        4,
        clock.work(names, {"semgrep": 0.3, "codeql": 0.01}),
        on_done=lambda _i, name: order.append(name),
    )
    assert out == ["semgrep", "codeql"]
    assert order == ["codeql", "semgrep"]  # codeql finished first, semgrep is still listed first


def test_jobs_caps_how_many_tools_run_at_once():  # criterion 1
    names = [f"t{i}" for i in range(12)]
    for jobs, peak in ((1, 1), (3, 3), (64, 12)):
        clock = Clock()
        run_phases(names, jobs, clock.work(names, {}))
        assert clock.peak == peak, jobs


# -- thread-safe Redactor -------------------------------------------------------------------------


def test_redactor_masks_a_value_another_thread_registered():  # criterion 6
    red = Redactor()
    values = [f"value-{i:04d}-ABCDEFGH" for i in range(200)]
    seen_after: list[str] = []

    def register(chunk: list[str]) -> None:
        for v in chunk:
            red.add(v)
            seen_after.append(red.text(f"x {v} y"))  # the same thread: masked at once

    threads = [threading.Thread(target=register, args=(values[i::4],)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert all(v not in line for v, line in zip(values, [red.text(v) for v in values], strict=True))
    assert not any(any(v in line for v in values) for line in seen_after)


# -- rule timeouts ---------------------------------------------------------------------------------


def test_rule_timeouts_counted_from_the_json_errors():  # criterion 8
    doc = {
        "results": [],
        "errors": [{"type": "Timeout"}] * 7 + [{"type": "Syntax error"}, {"type": ["Timeout", {}]}],
    }
    assert rule_timeouts(json.dumps(doc)) == 8
    assert rule_timeouts(json.dumps({"results": [], "errors": []})) == 0
    assert rule_timeouts("not json") == 0


# -- the scan: fake tools -------------------------------------------------------------------------

SECRET = "AKIAZ3MSJV4WWMEXEUFW"


def finding(tool: str, rule: str, kind: str = "sast") -> Finding:
    return Finding(
        id=finding_id(kind, [f"{tool}.js", rule, 1]),
        kind=kind,
        severity="medium",
        state="needs_validation",
        title=rule,
        rule_id=rule,
        sources=[Source(tool, rule)],
        location={"path": f"{tool}.js", "line": 1},
    )


def fake_tool(
    name: str, kinds: list[str], delay: float = 0.0, log: dict[str, ToolContext] | None = None
):
    def run(ctx: ToolContext) -> ToolRun:
        if log is not None:
            log[name] = ctx
        time.sleep(delay)
        result = ToolRun(name, list(kinds))
        result.findings = [finding(name, f"{name}-rule", kinds[0])]
        return result

    return run


def boom(ctx: ToolContext) -> ToolRun:
    raise RuntimeError("kaboom")


def ledger(doc: dict) -> list[tuple[str, str, str]]:
    return [(c["tool"], c["kind"], c["status"]) for c in doc["coverage"]]


def scan_doc(target: Path, out: Path, tools, jobs: int | None, **kw):
    opts = ScanOptions(target=str(target), out=out, tools=[n for n, _k, _f in tools], jobs=jobs)
    run_cli(opts, FakeRunner(), static_tools=tools, **kw)
    return json.loads(out.read_text())


def test_runs_stay_in_static_order_and_findings_equal_for_jobs_1_and_many(
    plain_dir: Path, tmp_path: Path
):  # criteria 3, 9
    tools = [
        ("semgrep", ["sast"], fake_tool("semgrep", ["sast"], 0.2)),
        ("codeql", ["sast"], fake_tool("codeql", ["sast"], 0.0)),
        ("zizmor", ["iac"], fake_tool("zizmor", ["iac"], 0.1)),
    ]
    one = scan_doc(plain_dir, tmp_path / "one.json", tools, 1)
    many = scan_doc(plain_dir, tmp_path / "many.json", tools, 9)
    assert [t["name"] for t in many["tools"]] == ["semgrep", "codeql", "zizmor"]

    def triples(doc: dict) -> list[tuple[str, str, str]]:
        return sorted((f["id"], f["severity"], f["state"]) for f in doc["findings"])

    assert triples(one) == triples(many) and len(triples(many)) == 3
    assert ledger(one) == ledger(many)
    assert one["run"]["speed"]["concurrent"] is False
    assert many["run"]["speed"]["jobs"] == 9 and many["run"]["speed"]["concurrent"] is True


def test_each_concurrent_tool_has_its_own_workdir_and_env_is_untouched(
    plain_dir: Path, tmp_path: Path
):  # criterion 5
    seen: dict[str, ToolContext] = {}
    tools = [
        ("semgrep", ["sast"], fake_tool("semgrep", ["sast"], 0.05, seen)),
        ("zizmor", ["iac"], fake_tool("zizmor", ["iac"], 0.05, seen)),
    ]
    scan_doc(plain_dir, tmp_path / "f.json", tools, 4)
    dirs = {name: ctx.workdir for name, ctx in seen.items()}
    assert dirs["semgrep"] != dirs["zizmor"]
    assert dirs["semgrep"].name == "semgrep" and dirs["zizmor"].name == "zizmor"
    assert all(plain_dir not in d.parents and d != plain_dir for d in dirs.values())


def test_a_crashing_adapter_fails_alone_and_the_others_finish(plain_dir: Path, tmp_path: Path):
    tools = [
        ("semgrep", ["sast"], boom),
        ("zizmor", ["iac"], fake_tool("zizmor", ["iac"], 0.05)),
    ]
    doc = scan_doc(plain_dir, tmp_path / "f.json", tools, 4)  # criterion 7
    status = {c["tool"]: c for c in doc["coverage"]}
    assert status["semgrep"]["status"] == "failed"
    assert "semgrep adapter error: kaboom" in status["semgrep"]["reason"]
    assert status["zizmor"]["status"] == "ran"


def test_threads_are_handed_to_the_heavy_tools_only_when_concurrent(
    plain_dir: Path, tmp_path: Path
):
    seen: dict[str, ToolContext] = {}
    tools = [
        ("semgrep", ["sast"], fake_tool("semgrep", ["sast"], 0, seen)),
        ("codeql", ["sast"], fake_tool("codeql", ["sast"], 0, seen)),
        ("zizmor", ["iac"], fake_tool("zizmor", ["iac"], 0, seen)),
    ]
    scan_doc(plain_dir, tmp_path / "a.json", tools, 9)
    assert (seen["semgrep"].threads, seen["codeql"].threads, seen["zizmor"].threads) == (4, 5, None)
    seen.clear()
    scan_doc(plain_dir, tmp_path / "b.json", tools, 1)
    assert (seen["semgrep"].threads, seen["codeql"].threads, seen["zizmor"].threads) == (1, 1, None)


def test_a_value_the_secret_tool_reveals_is_masked_in_every_later_tool_and_log(
    git_repo: Path, tmp_path: Path
):  # criterion 6
    def secret_tool(ctx: ToolContext) -> ToolRun:
        ctx.redactor.add(SECRET)
        return ToolRun("gitleaks", ["secret"])

    def echo_tool(ctx: ToolContext) -> ToolRun:
        out = ctx.runner(["semgrep", "scan"], cwd=ctx.target)
        result = ToolRun("semgrep", ["sast"])
        result.raw_err = out.stderr
        return result

    from assay.runner import Outcome

    runner = FakeRunner({"semgrep": lambda argv: Outcome(0, "", f"saw {SECRET} here\n")})
    out = tmp_path / "findings.json"
    opts = ScanOptions(target=str(git_repo), out=out, tools=["gitleaks", "semgrep"], jobs=4)
    run_cli(
        opts,
        runner,
        static_tools=[
            ("gitleaks", ["secret"], secret_tool),
            ("semgrep", ["sast"], echo_tool),
        ],
    )
    for path in tmp_path.rglob("*"):
        if path.is_file() and path.suffix in {".json", ".jsonl", ".out", ".log", ".err"}:
            assert SECRET not in path.read_text(errors="replace"), path


@pytest.mark.parametrize("bad", ["0", "65", "-3"])
def test_cli_rejects_jobs_out_of_range_with_exit_2(bad: str, plain_dir: Path):  # criterion 1
    from typer.testing import CliRunner

    from assay.cli import app

    res = CliRunner().invoke(app, ["scan", str(plain_dir), "--jobs", bad])
    assert res.exit_code == 2


def test_stop_signal_cancels_the_pool_and_ends_every_child(monkeypatch):
    """A stop signal during a concurrent phase cancels queued tools and kills live children."""
    from assay.speed import sched

    killed: list[bool] = []
    monkeypatch.setattr(sched, "terminate_children", lambda: killed.append(True))

    def stop(_index: int, _result: object) -> None:
        raise KeyboardInterrupt

    names = ["trivy", "semgrep", "codeql", "zizmor"]
    try:
        sched.run_phases(names, 2, lambda i: i, stop)
    except KeyboardInterrupt:
        pass
    else:
        raise AssertionError("the interrupt must propagate")
    assert killed == [True]


def test_no_process_is_spawned_after_terminate_children(monkeypatch, tmp_path):
    """Once the stop flag is set, a run attempt returns an interrupted outcome and starts nothing;
    `resume_children` (a new run) lifts it."""
    from assay import runner

    spawned: list[object] = []
    monkeypatch.setattr(runner.subprocess, "Popen", lambda *a, **k: spawned.append(a))
    monkeypatch.setattr(runner.subprocess, "run", lambda *a, **k: spawned.append(a))
    runner.terminate_children()
    try:
        for on_line in (None, lambda stream, line: None):
            outcome = runner.run_binary(["trivy", "fs", str(tmp_path)], on_line=on_line)
            assert outcome.rc == 130
            assert "interrupted" in outcome.stderr
        assert spawned == []
    finally:
        runner.resume_children()


def test_terminate_children_kills_a_non_streaming_child(tmp_path):
    import sys
    import threading
    import time

    from assay import runner

    result: list[object] = []
    argv = [sys.executable, "-c", "import time; time.sleep(60)"]
    worker = threading.Thread(target=lambda: result.append(runner.run_binary(argv, timeout=60)))
    started = time.monotonic()
    worker.start()
    try:
        while not runner._LIVE and time.monotonic() - started < 10:
            time.sleep(0.05)
        assert runner._LIVE  # the captured path is registered too
        runner.terminate_children()
        worker.join(timeout=10)
        assert not worker.is_alive() and time.monotonic() - started < 30
    finally:
        runner.terminate_children()
        worker.join(timeout=10)
        runner.resume_children()
