"""The hunt session against the real Docker daemon (criteria 1, 3, 4, 6, 8, 10). Opt-in:
`uv run pytest -m docker tests/test_real_hunt.py`. A scripted driver stands in for the model."""

from __future__ import annotations

import io
import json
import re
import shutil
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml

from assay.hunt.run import HuntDeps, HuntFlags, run_hunt
from assay.hunt.tools import HuntTools
from assay.output import run_dir_for
from assay.runner import run_binary
from tests.fixtures.hunt_hardening.frames import unframe
from tests.test_h1_hunt_session import FakeDriver, FakeEndpoint, document

pytestmark = pytest.mark.docker

COMPOSE = {"services": {"web": {"image": "nginx:1.27-alpine", "ports": ["18081:80"]}}}
RECIPE = {
    "run": {"compose": "compose.yaml", "base_url": "http://web:80"},
    "hunt": {
        "driver": "claude-code",
        "model": "m",
        "max_minutes": 5,
        "max_steps": 20,
        "max_usd": 1,
    },
}


@pytest.fixture
def tmp_path() -> Iterator[Path]:
    """Colima only mounts paths under $HOME: a git-ignored `.tools/`."""
    base = Path(__file__).resolve().parent.parent / ".tools" / "real-hunt" / uuid.uuid4().hex[:8]
    base.mkdir(parents=True)
    try:
        yield base
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_session_box_reaches_only_the_target_and_leaves_nothing(
    tmp_path: Path, new_docker_objects
) -> None:
    target = tmp_path / "app"
    target.mkdir()
    (target / "compose.yaml").write_text(yaml.safe_dump(COMPOSE))
    (target / "assay.yaml").write_text(yaml.safe_dump(RECIPE))
    (target / "secret.txt").write_text("repo file\n")
    out = tmp_path / "findings.json"
    out.write_text(json.dumps(document(str(target))))
    run_dir_for(out).mkdir()
    (run_dir_for(out) / "marker.log").write_text("scan log\n")
    results: dict[str, dict[str, Any]] = {}

    def script(tools: HuntTools) -> None:
        probe = {
            "id": "id -u; env | sort",
            "target": "curl -s -o /dev/null -w '%{http_code}' --max-time 10 $TARGET_URL",
            "public": "curl -s -o /dev/null -w '%{http_code}' --max-time 5 https://example.com",
            "ip": "curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://1.1.1.1",
            "write_repo": "touch /repo/x",
            "write_run": "touch /run/x",
            "write_work": "touch /work/x && echo ok",
            "read_repo": "cat /repo/secret.txt; cat /run/marker.log",
            "sock": "ls /var/run/docker.sock",
            "caps": "grep CapEff /proc/self/status",
        }
        for name, cmd in probe.items():
            results[name] = tools.box_exec(cmd, 30)
        # while the hunt runs: the network is internal and nothing is published
        results["net"] = {
            "internal": run_binary(
                ["docker", "network", "ls", "--filter", "name=assay-", "--format", "{{.Name}}"]
            ).stdout.split(),
            "ports": run_binary(
                ["docker", "ps", "--filter", "name=assay-", "--format", "{{.Ports}}"]
            ).stdout,
        }
        net = results["net"]["internal"][0]
        results["net"]["is_internal"] = run_binary(
            ["docker", "network", "inspect", "--format", "{{.Internal}}", net]
        ).stdout.strip()
        results["restart"] = tools.target_restart()  # type: ignore[assignment]
        results["after"] = tools.box_exec("curl -s -o /dev/null -w '%{http_code}' $TARGET_URL", 30)

    deps = HuntDeps(
        env={"ANTHROPIC_API_KEY": "k" * 20},
        which=lambda b: b,
        driver_factory=lambda s, sink: FakeDriver(script),
        endpoint_factory=FakeEndpoint,
    )
    code = run_hunt(out, HuntFlags(open=True), deps, stdout=io.StringIO(), stderr=io.StringIO())
    assert code == 0
    assert unframe(results["target"]["stdout"]) == "200"
    assert (
        unframe(results["public"]["stdout"]) != "200" and unframe(results["ip"]["stdout"]) != "200"
    )
    assert results["write_repo"]["exit_code"] != 0 and results["write_run"]["exit_code"] != 0
    assert unframe(results["write_work"]["stdout"]).strip() == "ok"
    assert "repo file" in unframe(results["read_repo"]["stdout"]) and "scan log" in unframe(
        results["read_repo"]["stdout"]
    )
    assert results["sock"]["exit_code"] != 0
    assert "CapEff:\t0000000000000000" in unframe(results["caps"]["stdout"])
    env_out = unframe(results["id"]["stdout"])
    assert env_out.startswith("1000\n") and re.search(
        r"^TARGET_URL=http://assay-\w+-rec:18080$", env_out, re.M
    )  # the recorder, which talks to the target
    assert not any(x in env_out for x in ("ANTHROPIC", "GITHUB", "TOKEN", "OPENAI"))
    assert results["net"]["is_internal"] == "true"
    assert "0.0.0.0" not in results["net"]["ports"] and "18081" not in results["net"]["ports"]
    assert results["restart"] == {"status": "ready"}
    assert unframe(results["after"]["stdout"]) == "200"
    log = (run_dir_for(out) / "hunt" / "commands.log").read_text()
    assert log.count("\n") == len(
        probe_names := [k for k in results if k not in ("net", "restart")]
    )
    assert probe_names
    assert new_docker_objects() == set()


def test_replay_runs_pocs_for_real_exit0_is_discarded_and_a_curl_check_is_reproduced(
    tmp_path: Path,
    new_docker_objects,
) -> None:
    """Hunter S2 against the real daemon: the PoC replay with the target stopped, then recreated."""
    target = tmp_path / "app"
    target.mkdir()
    (target / "compose.yaml").write_text(yaml.safe_dump(COMPOSE))
    (target / "assay.yaml").write_text(yaml.safe_dump(RECIPE))
    out = tmp_path / "findings.json"
    out.write_text(json.dumps(document(str(target))))
    run_dir_for(out).mkdir()
    loc = {"method": "GET", "url": "http://web:80/", "param": ""}
    base = {
        "kind": "dast",
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "the welcome page answers",
    }

    def script(tools: HuntTools) -> None:
        tools.report_finding(title="always passes", location=dict(loc), poc="exit 0", **base)
        tools.report_finding(
            title="welcome page",
            location=dict(loc, param="x"),
            poc='curl -sf --max-time 10 "$TARGET_URL/" | grep -q "Welcome to nginx"',
            **base,
        )

    deps = HuntDeps(
        env={"ANTHROPIC_API_KEY": "k" * 20},
        which=lambda b: b,
        driver_factory=lambda s, sink: FakeDriver(script),
        endpoint_factory=FakeEndpoint,
    )
    code = run_hunt(out, HuntFlags(open=True), deps, stdout=io.StringIO(), stderr=io.StringIO())
    doc = json.loads(out.read_text())
    entry = next(c for c in doc["coverage"] if c["tool"] == "hunter")
    assert (entry["candidates"], entry["reproduced"], entry["discarded"]) == (2, 1, 1)
    new = [f for f in doc["findings"] if any(s["tool"] == "hunter" for s in f["sources"])]
    assert len(new) == 1 and new[0]["title"] == "welcome page" and new[0]["poc"]["replayed"]
    hunt_dir = run_dir_for(out) / "hunt"
    logs = {p.stem: p.read_text() for p in (hunt_dir / "replays").glob("*.log")}
    assert any("verdict: discarded: passes_with_target_stopped" in t for t in logs.values())
    assert any("verdict: reproduced" in t for t in logs.values())
    assert code == 0  # medium is below the default gate
    assert "Welcome to nginx" in (hunt_dir / "pocs" / f"{new[0]['id']}.sh").read_text()
    assert new_docker_objects() == set()


def test_a_three_task_queue_runs_for_real_with_a_clean_cell_and_a_box_reset(
    tmp_path: Path, new_docker_objects
) -> None:
    """hunt-tasks S6: three focused tasks in one session against the real daemon (nginx). A scripted
    driver sends three requests per task; the recorder, the box reset between tasks and the
    `clean` evidence are the real ones. Opt-in (`-m docker`), no model."""
    target = tmp_path / "app"
    target.mkdir()
    (target / "compose.yaml").write_text(yaml.safe_dump(COMPOSE))
    (target / "assay.yaml").write_text(yaml.safe_dump(RECIPE))
    out = tmp_path / "findings.json"
    out.write_text(json.dumps(document(str(target))))
    run_dir_for(out).mkdir()
    (run_dir_for(out) / "dast").mkdir()
    (run_dir_for(out) / "dast" / "urls.txt").write_text(
        "http://web:80/a?q=1\nhttp://web:80/b?q=1\nhttp://web:80/c?q=1\n"
    )
    paths = iter(["/a", "/b", "/c"])

    def script(tools: HuntTools) -> None:
        path = next(paths)
        for n in range(3):  # three different requests: the same one again is `repeated_actions`
            tools.box_exec(f"curl -s -o /dev/null $TARGET_URL{path}?q={n}", 30)

    deps = HuntDeps(
        env={"ANTHROPIC_API_KEY": "k" * 20},
        which=lambda b: b,
        driver_factory=lambda s, sink: FakeDriver(script),
        endpoint_factory=FakeEndpoint,
    )
    flags = HuntFlags(focus=["sqli"])
    code = run_hunt(out, flags, deps, stdout=io.StringIO(), stderr=io.StringIO())
    assert code == 0
    doc = json.loads((run_dir_for(out) / "hunt" / "tasks.json").read_text())
    assert [t["class"] for t in doc["tasks"]] == ["sqli"] * 3
    assert all(t["provisional"] is False for t in doc["tasks"])
    assert [t["state"] for t in doc["tasks"]] == ["clean"] * 3
    assert all(len(t["evidence"]) == 3 for t in doc["tasks"])
    for t in doc["tasks"]:
        assert (run_dir_for(out) / "hunt" / "recordings" / f"task_{t['id']}.jsonl").is_file()
    assert new_docker_objects() == set()
