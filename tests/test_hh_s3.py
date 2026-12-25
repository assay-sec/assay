"""hunt-hardening S3 (criteria 26-33): blocked egress attempts counted at a deny-only proxy."""

from __future__ import annotations

import itertools
import json
from pathlib import Path

from assay.hunt import deny_proxy
from assay.output import run_dir_for
from assay.report.data import build_report_data
from tests.js_support import run_node
from tests.test_h1_hunt_session import (
    HuntDocker,
    deps_for,
    hunt,
    ledger,
    probe_json,
    scan,  # noqa: F401  (fixture)
)
from tests.test_h1_hunt_session import torn_down as torn_down


def run_args(docker: HuntDocker, suffix: str) -> list[str]:
    return next(
        list(c[1:])
        for c in docker.calls
        if c[:3] == ("container", "run", "-d") and c[4].endswith(suffix)
    )


def opt(args: list[str], flag: str) -> str:
    return args[args.index(flag) + 1]


def test_c26_the_deny_container_is_hardened_and_on_the_internal_network_only(
    scan: Path,  # noqa: F811
) -> None:
    docker = HuntDocker()
    hunt(scan, deps_for(docker)[0])
    args = run_args(docker, "-deny")
    assert opt(args, "--network") == docker.network and "bridge" not in args
    assert opt(args, "--network-alias") == "egress-deny"
    assert "--read-only" in args and opt(args, "--cap-drop") == "ALL"
    assert opt(args, "--security-opt") == "no-new-privileges"
    assert opt(args, "--user") == "65534:65534"
    assert opt(args, "--memory") == "128m" and opt(args, "--pids-limit") == "128"
    assert opt(args, "--log-opt") == "max-size=2m"
    assert "ASSAY_EGRESS_ALLOW=" in args  # the empty allow-list
    assert args[args.index("-c") + 1].startswith('"""The egress proxy')
    assert any(c[:3] == ("container", "rm", "-f") and c[-1].endswith("-deny") for c in docker.calls)


def test_c27_the_box_gets_the_proxy_variables_and_the_replay_boxes_do_not(
    scan: Path,  # noqa: F811
) -> None:
    docker = HuntDocker()
    hunt(scan, deps_for(docker, lambda t: t.report_finding(**POC))[0])
    box = run_args(docker, "-box")
    envs = {e.split("=", 1)[0]: e.split("=", 1)[1] for a, e in itertools.pairwise(box) if a == "-e"}
    for key in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"):
        assert envs[key] == "http://egress-deny:3128"
    skip = envs["NO_PROXY"].split(",")
    assert envs["no_proxy"] == envs["NO_PROXY"]
    assert envs["TARGET_URL"].split("//")[1].split(":")[0] in skip  # the recorder alias
    assert {"web", "assay-canary", "localhost", "127.0.0.1"} <= set(skip)
    others = [
        c for c in docker.calls if c[:2] == ("container", "run") and c is not None and "--rm" in c
    ]
    assert others, "the finding must have been replayed"
    for c in others:
        assert not any("PROXY" in x.upper() for x in c)


POC = {
    "title": "t",
    "kind": "dast",
    "severity": "low",
    "cwe": "CWE-200",
    "location": {"method": "GET", "url": "http://web:80/", "param": ""},
    "description": "d",
    "poc": "curl -s $TARGET_URL",
}


def test_c28_control_needs_an_http_answer_from_the_box_own_environment(
    scan: Path,  # noqa: F811
) -> None:
    docker = HuntDocker()
    docker.probe_handler = lambda argv: __import__("assay.runner").runner.Outcome(
        0, probe_json(http=False)
    )
    code, _, _ = hunt(scan, deps_for(docker)[0])
    assert code == 3
    assert ledger(scan)["reason"] == "egress self-test failed: control_failed"
    assert "curl" in docker.probes_run[0][docker.probes_run[0].index("-c") + 1]


def test_c29_denied_attempts_are_counted_and_the_first_hosts_written(
    scan: Path,  # noqa: F811
) -> None:
    docker = HuntDocker()
    docker.deny_hosts = ["example.com"] * 3 + ["evil.test"]
    hunt(scan, deps_for(docker)[0])
    saved = json.loads((run_dir_for(scan) / "hunt" / "egress.json").read_text())
    assert saved["attempts_blocked"] == 4 and saved["hosts"] == ["example.com", "evil.test"]
    assert ledger(scan)["egress"]["attempts_blocked"] == 4
    total, hosts = deny_proxy.count_denied("DENY a\nnoise\nDENY b\nDENY a\n")
    assert (total, hosts) == (3, ["a", "b"])
    many = "".join(f"DENY h{i}\n" for i in range(30))
    assert deny_proxy.count_denied(many) == (30, [f"h{i}" for i in range(20)])


def test_c30_without_the_deny_container_the_hunt_runs_and_the_count_is_null(
    scan: Path,  # noqa: F811
) -> None:
    docker = HuntDocker()
    plain = docker.container

    def refuse(*args: str, timeout: float = 0.0):  # type: ignore[no-untyped-def]
        if args[0] == "run" and len(args) > 3 and args[3].endswith("-deny"):
            docker.calls.append(("container", *args))
            from assay.runner import Outcome

            return Outcome(125, "", "no")
        return plain(*args, timeout=timeout)

    docker.container = refuse  # type: ignore[method-assign]
    code, out, _ = hunt(scan, deps_for(docker)[0])
    assert code in (0, 1) and ledger(scan)["status"] == "ran"
    assert ledger(scan)["egress"]["attempts_blocked"] is None
    assert "attempts not counted: deny proxy unavailable" in out
    assert not any("HTTPS_PROXY" in x for x in run_args(docker, "-box"))


def test_c31_the_summary_words_the_count_as_what_it_is(scan: Path) -> None:  # noqa: F811
    docker = HuntDocker()
    docker.deny_hosts = ["example.com"] * 4
    _, out, _ = hunt(scan, deps_for(docker)[0])
    assert (
        "  egress: self-test passed (4 probes blocked), 4 attempts blocked at the box proxy "
        "(direct socket attempts are not counted)"
    ) in out


def test_c32_the_html_report_data_carries_the_block_only_when_the_ledger_has_it(
    scan: Path,  # noqa: F811
) -> None:
    docker = HuntDocker()
    docker.deny_hosts = ["example.com"]
    hunt(scan, deps_for(docker)[0])
    data = build_report_data(json.loads(scan.read_text()), scan)
    assert data["hunt_egress"] == {
        "self_test": "passed",
        "probes": 5,
        "blocked": 4,
        "attempts_blocked": 1,
        "hosts": ["example.com"],
    }
    assert "hegr_title" in data["ui"]
    js = (Path(__file__).parents[1] / "src/assay/report/assets/report.js").read_text()
    assert "D.hunt_egress" in js and "U.hegr_attempts" in js
    run_node("noise.test.mjs", "hunt egress block")  # rendered in Node, not only string-checked
    doc = json.loads(scan.read_text())
    for c in doc["coverage"]:
        c.pop("egress", None)
    assert "hunt_egress" not in build_report_data(doc, scan)


def test_c33_blocked_attempts_change_nothing_else(scan: Path) -> None:  # noqa: F811
    results = []
    for hosts in ([], ["evil.test"] * 50):
        docker = HuntDocker()
        docker.deny_hosts = hosts
        deps, _ = deps_for(docker, lambda t: t.report_finding(**POC))
        code, _, _ = hunt(scan, deps)
        entry = {k: v for k, v in ledger(scan).items() if k not in ("egress", "log")}
        results.append((code, entry, json.loads(scan.read_text())["findings"]))
    assert results[0] == results[1]
