"""scan-speed-2 S1: supply-chain starts beside phase A and its policy beside the code analysis
(criteria 1 to 4; AD-539, AD-540)."""

from __future__ import annotations

import threading

from assay.speed.sched import run_phases

NAMES = ["semgrep", "gitleaks", "trufflehog", "supply-chain", "osv", "controls"]


WAIT = 10.0  # an upper bound for a hang, never a pause: every wait below ends on an event


def _marked(order: list[str], gates: dict[str, tuple[threading.Event, ...]] | None = None):
    """`work` that records `start:<name>` / `end:<name>` in `order` (list.append is atomic) and
    waits for the events listed for the name before it ends."""
    gates = gates or {}

    def work(i: int) -> str:
        name = NAMES[i]
        order.append(f"start:{name}")
        for event in gates.get(name, ()):
            assert event.wait(WAIT), f"{name} was never released"
        order.append(f"end:{name}")
        return name

    return work


def test_supply_chain_starts_before_phase_a_ends_and_osv_waits_for_it() -> None:
    order: list[str] = []
    started = threading.Event()
    # criteria 1 and 2: gitleaks cannot end until supply-chain has started
    base = _marked(order, {"gitleaks": (started,)})

    def work(i: int) -> str:
        if NAMES[i] == "supply-chain":
            started.set()
        return base(i)

    out = run_phases(NAMES, 8, work)
    assert out == NAMES  # criterion 3: results in the given order
    assert order.index("start:supply-chain") < order.index("end:gitleaks")
    assert order.index("start:semgrep") > order.index("end:trufflehog")  # phase B waits for A
    assert order.index("start:osv") > order.index("end:supply-chain")  # the reader waits


def test_jobs_one_keeps_the_sequential_order() -> None:
    order: list[str] = []

    def work(i: int) -> str:
        order.append(NAMES[i])
        return NAMES[i]

    run_phases(NAMES, 1, work)
    assert order == ["gitleaks", "trufflehog", "semgrep", "supply-chain", "osv", "controls"]


def test_after_phase_sees_supply_chain_before_osv_starts() -> None:
    seen: list[set[int]] = []
    started: dict[str, set[int]] = {}
    snapshot: dict[int, str] = {}

    def work(i: int) -> str:
        if NAMES[i] == "osv":
            started["osv"] = set(snapshot)
        return NAMES[i]

    def after(results: dict[int, str]) -> None:
        snapshot.clear()
        snapshot.update(results)
        seen.append(set(results))

    run_phases(NAMES, 8, work, None, after)
    assert 3 in started["osv"]  # supply-chain (index 3) was in the results osv could read


def test_early_tool_runs_on_its_own_thread() -> None:
    main = threading.get_ident()
    where: dict[str, int] = {}

    def work(i: int) -> str:
        where[NAMES[i]] = threading.get_ident()
        return NAMES[i]

    run_phases(NAMES, 8, work)
    assert where["supply-chain"] != main


def test_policy_error_becomes_a_note(monkeypatch) -> None:  # criterion 5
    from types import SimpleNamespace

    from assay.tools import supply_chain

    def boom(*_a, **_k):
        raise ValueError("x")

    monkeypatch.setattr(supply_chain.policy_stage, "run", boom)
    ctx = SimpleNamespace(cache_dir=None, clock=None, dependency_policy=object(), target=None)
    inv = SimpleNamespace(dependencies=[])
    found, notes = supply_chain._dependency_policy(ctx, inv, None, set())
    assert found == []
    assert notes == ["dependency policy not checked: internal error (ValueError)"]


def test_early_tool_is_reported_when_it_ends_not_at_the_end_of_phase_b() -> None:  # criterion 7
    done: list[str] = []
    ended = threading.Event()
    release = threading.Event()

    def work(i: int) -> str:
        name = NAMES[i]
        if name == "supply-chain":
            ended.set()
        if name == "semgrep":
            assert ended.wait(WAIT)
            # supply-chain returned; wait until the calling thread reported another tool
            assert release.wait(WAIT)
        return name

    def on_done(i: int, _r: str) -> None:
        done.append(NAMES[i])
        if NAMES[i] == "supply-chain":
            release.set()

    run_phases(NAMES, 8, work, on_done)
    assert done.index("supply-chain") < done.index("semgrep")


def test_early_tool_exception_is_a_failed_tool_not_a_hang() -> None:
    """Concrete values: supply-chain raises ValueError('x'); the scan goes on."""
    done: list[tuple[str, str]] = []
    ran: list[str] = []

    def work(i: int) -> str:
        ran.append(NAMES[i])
        if NAMES[i] == "supply-chain":
            raise ValueError("x")
        return NAMES[i]

    out = run_phases(
        NAMES,
        8,
        work,
        lambda i, r: done.append((NAMES[i], r)),
        None,
        lambda i, exc: f"failed:{NAMES[i]}:{exc}",
    )
    assert out[3] == "failed:supply-chain:x"
    assert ("supply-chain", "failed:supply-chain:x") in done
    assert "osv" in ran and "controls" in ran  # phases B and C still ran
    assert [n for n, _ in done].count("supply-chain") == 1


def test_early_tool_exception_without_a_hook_propagates_and_no_phase_b_tool_runs() -> None:
    import pytest

    ran: list[str] = []

    def work(i: int) -> str:
        ran.append(NAMES[i])
        if NAMES[i] == "supply-chain":
            raise ValueError("x")
        return NAMES[i]

    with pytest.raises(ValueError, match="x"):
        run_phases(NAMES, 8, work)
    assert "osv" not in ran and "controls" not in ran


def test_stop_signal_in_phase_a_ends_the_early_tool_too(monkeypatch) -> None:  # criterion 6
    import pytest

    from assay.speed import sched

    killed: list[bool] = []
    monkeypatch.setattr(sched, "terminate_children", lambda: killed.append(True))
    release = threading.Event()
    early_started = threading.Event()
    early_ended = threading.Event()

    def work(i: int) -> str:
        name = NAMES[i]
        if name == "supply-chain":
            early_started.set()
            release.wait(WAIT)
            early_ended.set()
        if name == "gitleaks":
            assert early_started.wait(WAIT)
            raise KeyboardInterrupt
        return name

    try:
        with pytest.raises(KeyboardInterrupt):
            run_phases(NAMES, 8, work)
        assert killed == [True]  # the children are ended
    finally:
        release.set()  # let the early thread end so the test leaves no thread behind
    assert early_ended.wait(WAIT)


def test_results_and_order_are_deterministic_whatever_finishes_first() -> None:
    """Two runs, the first with phase B ending in reverse of the second: same results, same
    `settle` snapshots, same list."""

    def run(first: str, second: str) -> tuple[list[str], list[list[int]]]:
        gate = threading.Event()
        snapshots: list[list[int]] = []

        def work(i: int) -> str:
            name = NAMES[i]
            if name == first:
                assert gate.wait(WAIT)  # `first` ends only after `second`
            if name == second:
                gate.set()
            return name

        out = run_phases(NAMES, 8, work, None, lambda r: snapshots.append(sorted(r)))
        return out, snapshots[-1:]

    one = run("semgrep", "supply-chain")
    two = run("supply-chain", "semgrep")
    assert one == two == (NAMES, [[0, 1, 2, 3, 4, 5]])


def test_scan_findings_and_notes_order_do_not_depend_on_who_finishes_first(
    plain_dir, tmp_path
) -> None:
    import json

    from assay.config import ScanOptions
    from tests.conftest import FakeRunner, run_cli
    from tests.test_speed_s1 import fake_tool

    def scan(first: str, second: str, out_name: str) -> dict:
        gate = threading.Event()

        def gated(name: str, kinds: list[str]):
            inner = fake_tool(name, kinds)

            def run(ctx):
                if name == first:
                    assert gate.wait(WAIT)
                if name == second:
                    gate.set()
                return inner(ctx)

            return run

        tools = [
            ("gitleaks", ["secret"], gated("gitleaks", ["secret"])),
            ("semgrep", ["sast"], gated("semgrep", ["sast"])),
            ("supply-chain", ["supply-chain"], gated("supply-chain", ["supply-chain"])),
            ("zizmor", ["iac"], gated("zizmor", ["iac"])),
        ]
        out = tmp_path / out_name
        names = [n for n, _k, _f in tools]
        opts = ScanOptions(target=str(plain_dir), out=out, tools=names, jobs=8)
        run_cli(opts, FakeRunner(), static_tools=tools)
        return json.loads(out.read_text())

    a = scan("semgrep", "supply-chain", "a.json")
    b = scan("supply-chain", "semgrep", "b.json")
    assert [t["name"] for t in a["tools"]] == ["gitleaks", "semgrep", "supply-chain", "zizmor"]
    assert [f["id"] for f in a["findings"]] == [f["id"] for f in b["findings"]]
    assert [(c["tool"], c["status"]) for c in a["coverage"]] == [
        (c["tool"], c["status"]) for c in b["coverage"]
    ]
