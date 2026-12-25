"""hunt-hardening S2 (criteria 15-25): the egress self-test before the first model call."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

from typer.testing import CliRunner

from assay.cli import app
from assay.hunt import egress_check as ec
from assay.output import run_dir_for
from assay.runner import Outcome
from tests.test_h1_hunt_session import (
    HuntDocker,
    deps_for,
    hunt,
    ledger,
    probe_json,
    scan,  # noqa: F401  (fixture)
    torn_down,
)

NET = "assay-x-net"


def check(
    internal: bool = True,
    nets: list[str] | None = None,
    rc: int | None = 0,
    out: str | None = None,
    timed_out: bool = False,
) -> ec.Verdict:
    return ec.verdict(
        internal, [NET] if nets is None else nets, NET, rc, probe_json() if out is None else out,
        timed_out,
    )  # fmt: skip


def failing(reached: dict[str, bool]) -> Callable[[list[str]], Outcome]:
    return lambda argv: Outcome(0, probe_json(reached))


# -- the pure verdict (criteria 17-21) --------------------------------------------------------


def test_c17_any_outside_probe_reached_fails_with_its_id() -> None:
    for probe in ec.OUTSIDE:
        v = check(out=probe_json({probe: True}))
        assert (v.reason, v.probe) == ("external_reachable", probe)
    assert "example.com" in check(out=probe_json({"example.com": True})).message
    ok = check()
    assert ok.passed and ok.blocked == 4 and len(ok.probes) == 5


def test_c18_control_not_reached_is_control_failed_not_a_pass() -> None:
    v = check(out=probe_json({"control": False}))
    assert v.reason == "control_failed" and not v.passed


def test_c19_anything_unreadable_fails_closed() -> None:
    assert check(out="").reason == "self_test_unreadable"
    assert check(out="not json\n").reason == "self_test_unreadable"
    assert check(out=probe_json() + probe_json()).reason == "self_test_unreadable"
    four = json.loads(probe_json())
    four["probes"].pop()
    assert check(out=json.dumps(four)).reason == "self_test_unreadable"
    assert check(rc=1).reason == "self_test_unreadable"
    assert check(timed_out=True).reason == "self_test_unreadable"
    odd = json.loads(probe_json())
    odd["probes"][0]["reached"] = "no"
    assert check(out=json.dumps(odd)).reason == "self_test_unreadable"


def test_c20_c21_network_facts_come_before_any_probe() -> None:
    v = check(internal=False, rc=None)
    assert v.reason == "network_not_internal"
    assert check(nets=[NET, "bridge"], rc=None).reason == "box_on_other_network"
    assert check(nets=["bridge"], rc=None).reason == "box_on_other_network"


# -- through the session and `run_hunt` (criteria 15, 16, 20-23) -------------------------------


def test_c15_c23_a_reachable_outside_stops_the_hunt_before_any_driver(scan: Path) -> None:  # noqa: F811
    docker = HuntDocker()
    docker.probe_handler = failing({"1.1.1.1:443": True})
    deps, made = deps_for(docker)
    code, out, _ = hunt(scan, deps)
    assert code == 3 and made == []  # no driver, so no model call and no cost
    entry = ledger(scan)
    assert entry["status"] == "failed"
    assert entry["reason"] == "egress self-test failed: external_reachable 1.1.1.1:443"
    assert entry["egress"]["self_test"] == "failed"
    assert "egress: self-test failed (external_reachable 1.1.1.1:443)" in out
    assert "self-test failed (egress self-test failed" not in out  # the phrase is said once
    torn_down(docker)  # session.close() ran


def test_c16_one_exec_of_a_stdlib_script_with_the_control_target(scan: Path) -> None:  # noqa: F811
    docker = HuntDocker()
    deps, _ = deps_for(docker)
    hunt(scan, deps)
    assert len(docker.probes_run) == 1
    argv = docker.probes_run[0]
    assert argv[0] == "exec" and argv[1].endswith("-box")
    assert "python3" in argv and ec.PROBE_SCRIPT in argv
    assert str(ec.TOTAL_TIMEOUT_S) in argv
    assert argv[-2].startswith("assay-") and argv[-2].endswith("-rec") and argv[-1] == "18080"
    for probe in ec.PROBE_IDS:
        assert probe in ec.PROBE_SCRIPT


def test_c19_exec_failure_through_the_session(scan: Path) -> None:  # noqa: F811
    docker = HuntDocker()
    docker.probe_handler = lambda argv: Outcome(1, "", "boom")
    code, _, _ = hunt(scan, deps_for(docker)[0])
    assert code == 3
    assert ledger(scan)["reason"] == "egress self-test failed: self_test_unreadable"


def test_c20_network_not_internal_runs_no_probe(scan: Path) -> None:  # noqa: F811
    docker = HuntDocker()
    docker.network_internal = lambda name: False  # type: ignore[method-assign]
    code, _, _ = hunt(scan, deps_for(docker)[0])
    assert code == 3 and docker.probes_run == []
    assert ledger(scan)["reason"] == "egress self-test failed: network_not_internal"


def test_c21_box_on_another_network(scan: Path) -> None:  # noqa: F811
    docker = HuntDocker()
    docker.container_networks = lambda name: [docker.network, "bridge"]  # type: ignore[method-assign]
    code, _, _ = hunt(scan, deps_for(docker)[0])
    assert code == 3 and docker.probes_run == []
    assert ledger(scan)["reason"] == "egress self-test failed: box_on_other_network"


def test_c22_a_pass_writes_egress_json_and_the_ledger_block(scan: Path) -> None:  # noqa: F811
    docker = HuntDocker()
    code, out, _ = hunt(scan, deps_for(docker)[0])
    assert code in (0, 1)
    path = run_dir_for(scan) / "hunt" / "egress.json"
    egress = json.loads(path.read_text())
    assert egress["self_test"] == "passed" and egress["probes"] == 5 and egress["blocked"] == 4
    assert [p["id"] for p in egress["results"]] == list(ec.PROBE_IDS)
    assert ledger(scan)["egress"] == {
        "self_test": "passed",
        "probes": 5,
        "blocked": 4,
        "attempts_blocked": 0,
    }
    assert "egress: self-test passed (4 probes blocked)" in out


def test_c24_every_path_opens_the_session_through_open() -> None:
    src = Path("src/assay/hunt")
    holders = [p.name for p in src.glob("*.py") if "opened = True" in p.read_text()]
    assert holders == ["session.py"]
    assert "self._egress_self_test()" in (src / "session.py").read_text()


def test_c25_no_flag_skips_the_self_test() -> None:
    helped = CliRunner().invoke(app, ["hunt", "--help"])
    assert helped.exit_code == 0
    for word in ("skip", "egress", "self-test"):
        assert word not in helped.output.lower()
    bad = CliRunner().invoke(app, ["hunt", "--skip"])
    assert bad.exit_code == 2
