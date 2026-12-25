"""hunt-target-reuse S1: every docker call of a hunt is in the run log, without target data
(criteria 1-7). The real `DockerOps` and `LoggingRunner` over a scripted `docker`; no Docker."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from assay import runlog
from assay.chat.sessions import SessionManager
from assay.dynamic.docker import DockerOps
from assay.hunt.external import HuntManager
from assay.hunt.run import HuntFlags, run_hunt
from assay.output import run_dir_for
from assay.redact import Redactor
from assay.runner import Outcome
from tests.conftest import FakeRunner
from tests.htr_support import docker_handler, docker_records, make_scan, scripted_deps
from tests.test_rt_s1 import deps as rt_deps
from tests.test_rt_s1 import plan as plan
from tests.test_rt_s1 import repo as repo
from tests.test_rt_s1 import retest
from tests.test_s5_dynamic import FakeDocker


def hunt_once(scan: Path, runner: FakeRunner) -> int:
    flags = HuntFlags(open=True)
    return run_hunt(scan, flags, scripted_deps(runner), stdout=io.StringIO(), stderr=io.StringIO())


def lines(records: list[dict[str, Any]], source: str = "docker") -> list[str]:
    return [r["line"] for r in records if r["source"] == source]


def test_c1_a_build_killed_for_memory_is_in_docker_jsonl(tmp_path: Path) -> None:
    scan = make_scan(tmp_path)
    killed = Outcome(137, "", "Killed\n")
    runner = FakeRunner({"docker": docker_handler({"compose build": killed})})
    hunt_once(scan, runner)
    records = docker_records(scan)
    start = next(
        i for i, r in enumerate(records) if "compose" in r["line"] and "build" in r["line"]
    )
    assert records[start]["line"].startswith("$ docker compose ")
    assert records[start]["event"] == "start"
    after = records[start + 1 :]
    err = next(r for r in after if r["stream"] == "stderr")
    assert "Killed" in err["line"] and err["level"] == "error"
    end = next(r for r in after if r.get("event") == "end")
    assert end["line"] == "exit 137" and end["level"] == "warn"


def test_c1_a_hunt_that_never_reaches_docker_logs_the_info_call_only(tmp_path: Path) -> None:
    scan = make_scan(tmp_path)
    runner = FakeRunner({"docker": docker_handler({"info": Outcome(1, "", "no daemon")})})
    hunt_once(scan, runner)
    texts = lines(docker_records(scan))
    starts = [t for t in texts if t.startswith("$ docker")]
    assert len(starts) == 1 and " info " in starts[0] + " "


def test_c1_the_hunts_calls_after_the_scans_are_appended_to_the_same_file(tmp_path: Path) -> None:
    # criterion 7: the scan wrote 120 lines, the hunt adds its own after them
    scan = make_scan(tmp_path)
    path = run_dir_for(scan) / "logs" / "docker.jsonl"
    path.parent.mkdir(parents=True)
    old = [
        json.dumps({"ts": "t", "seq": n, "source": "docker", "stream": "event", "line": f"l{n}"})
        for n in range(1, 121)
    ]
    path.write_text("\n".join(old) + "\n")
    hunt_once(scan, FakeRunner({"docker": docker_handler()}))
    new = path.read_text().splitlines()
    assert new[:120] == old and len(new) > 120
    seqs = [json.loads(line)["seq"] for line in new]
    assert seqs == sorted(seqs) and seqs[120] == 121


def seeing(seen: list[Any]) -> Any:
    def factory(runner: Any) -> FakeDocker:
        seen.append(runner)
        return FakeDocker(daemon=False)

    return factory


def test_c2_retest_builds_its_ops_on_the_logging_runner(repo: Path, plan: dict[str, Any]) -> None:
    seen: list[Any] = []
    code, _out, _err = retest(repo, d=rt_deps(seeing(seen)))
    assert code == 3 and seen and isinstance(seen[-1], runlog.LoggingRunner)


def test_c2_a_chat_replay_builds_its_ops_on_the_logging_runner(tmp_path: Path) -> None:
    seen: list[Any] = []
    make_scan(tmp_path)
    chat_deps = SimpleNamespace(
        docker=seeing(seen), runner=FakeRunner(), clock=None, login=None, env={}
    )
    mgr = SessionManager(tmp_path / "target", chat_deps)  # type: ignore[arg-type]
    chat = SimpleNamespace(id="c1", session=None)
    assert mgr.open(chat) == "docker daemon not reachable"  # type: ignore[arg-type]
    assert seen and isinstance(seen[-1], runlog.LoggingRunner)


def test_c2_an_external_hunt_builds_its_ops_on_the_logging_runner(tmp_path: Path) -> None:
    seen: list[Any] = []
    scan = make_scan(tmp_path)
    deps = scripted_deps(FakeRunner())
    deps.docker = seeing(seen)  # type: ignore[assignment]
    manager = HuntManager(deps, trust_repo_recipe=True, clock=lambda: 0.0, watch_s=None)
    with contextlib.suppress(Exception):  # the daemon is down: the open fails
        manager.start(str(scan))
    assert seen and isinstance(seen[-1], runlog.LoggingRunner)


def test_c2_with_no_run_log_open_the_calls_run_and_nothing_is_written(tmp_path: Path) -> None:
    assert runlog.current() is None
    runner = FakeRunner({"docker": docker_handler()})
    ops = DockerOps(runlog.LoggingRunner(runner))
    assert ops.daemon_ok() is True
    assert runner.calls[0][:2] == ["docker", "info"]


def test_c3_a_value_the_redactor_knows_is_masked_in_the_start_record(tmp_path: Path) -> None:
    redactor = Redactor()
    redactor.add("s3cr3t")
    log = runlog.RunLog(tmp_path / "run", "hunt", redactor).start()
    runner = FakeRunner({"docker": docker_handler()})
    ops = DockerOps(runlog.LoggingRunner(runner, log))
    ops.build("t", tmp_path / "Dockerfile", tmp_path, {"TOKEN": "s3cr3t"})
    log.close()
    text = (tmp_path / "run" / "logs" / "docker.jsonl").read_text()
    assert "--build-arg" in text and "s3cr3t" not in text and "[REDACTED]" in text


def logged(tmp_path: Path, argv: list[str], out: Outcome) -> list[dict[str, Any]]:
    log = runlog.RunLog(tmp_path / "run", "hunt").start()
    runner = FakeRunner({"docker": lambda a: out})
    runlog.LoggingRunner(runner, log)(argv)
    log.close()
    path = tmp_path / "run" / "logs" / "docker.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_c4_a_poc_run_logs_no_output_line(tmp_path: Path) -> None:
    argv = ["docker", "run", "--rm", "img", "sh", "-c", "id; echo $TOKEN"]
    records = logged(tmp_path, argv, Outcome(0, "uid=0 token=abc123\n"))
    assert "abc123" not in json.dumps(records)
    assert [r.get("event") for r in records] == ["start", "end"]
    assert records[1]["line"] == "exit 0"
    assert "id; echo" not in records[0]["line"] and "<15 bytes>" in records[0]["line"]


@pytest.mark.parametrize(
    "argv",
    [
        ["docker", "start", "-a", "c"],
        ["docker", "image", "inspect", "--format", "{{.Id}}", "t"],
        ["docker", "cp", "a", "b:/x"],
        ["docker", "compose", "-p", "p", "-f", "f.yaml", "logs", "web"],
        ["docker", "logs", "c"],
    ],
)
def test_c4_other_calls_write_the_start_and_the_end_only(tmp_path: Path, argv: list[str]) -> None:
    records = logged(tmp_path, argv, Outcome(0, '{"Config":{"Env":["K=v"]}}\n', "err line\n"))
    assert [r["event"] for r in records if r.get("event")] == ["start", "end"]
    assert not any("Env" in r["line"] or "err line" in r["line"] for r in records)


def test_c4_compose_build_writes_its_three_lines(tmp_path: Path) -> None:
    argv = ["docker", "compose", "-p", "p", "-f", "f.yaml", "--project-directory", "d", "build"]
    records = logged(tmp_path, argv, Outcome(0, "step 1\nstep 2\nstep 3\n"))
    assert [r["line"] for r in records if r["stream"] == "stdout"] == ["step 1", "step 2", "step 3"]


@pytest.mark.parametrize(
    "argv",
    [
        ["docker", "build", "-t", "x", "."],
        ["docker", "pull", "i"],
        ["docker", "info"],
        ["docker", "network", "create", "n"],
        ["docker", "volume", "create", "v"],
        ["docker", "tag", "a", "b"],
        ["docker", "rmi", "a"],
        ["docker", "image", "rm", "a"],
        ["docker", "compose", "-p", "p", "up", "-d"],
        ["docker", "compose", "-p", "p", "down", "-v"],
        ["docker", "compose", "-p", "p", "ps"],
    ],
)
def test_c4_the_allow_listed_calls_write_their_output(tmp_path: Path, argv: list[str]) -> None:
    records = logged(tmp_path, argv, Outcome(0, "visible line\n"))
    assert any(r["line"] == "visible line" for r in records)


def test_c5_an_exec_logs_its_size_and_never_the_command(tmp_path: Path) -> None:
    command = "cat /app/.env; echo ghp_x"
    argv = ["docker", "exec", "-w", "/work", "assay-1-box", "sh", "-c", command]
    records = logged(tmp_path, argv, Outcome(0, "ghp_x\n"))
    assert records[0]["line"] == f"exec in attack box ({len(command)} bytes)"
    assert records[1]["line"] == "exit 0"
    assert "ghp_x" not in json.dumps(records) and "/app/.env" not in json.dumps(records)


def test_c6_image_exists_asks_for_the_id_only() -> None:
    runner = FakeRunner({"docker": docker_handler()})
    assert DockerOps(runner).image_exists("app:local") is True
    argv = runner.calls[0]
    assert argv[:4] == ["docker", "image", "inspect", "--format"] and "{{.Id}}" in argv
    assert argv[-1] == "app:local"


def test_c6_the_json_a_fake_prints_leaves_nothing_in_the_log(tmp_path: Path) -> None:
    env = '[{"Config":{"Env":["DB_PASSWORD=hunter2"]}}]\n'
    log = runlog.RunLog(tmp_path / "run", "hunt").start()
    runner = FakeRunner({"docker": docker_handler({"image inspect": Outcome(0, env)})})
    assert DockerOps(runlog.LoggingRunner(runner, log)).image_exists("x") is True
    log.close()
    assert "hunter2" not in (tmp_path / "run" / "logs" / "docker.jsonl").read_text()


def test_f2_an_external_hunt_writes_its_docker_calls_to_the_run_log(tmp_path: Path) -> None:
    scan = make_scan(tmp_path)
    down = Outcome(1, "", "Cannot connect to the Docker daemon")
    deps = scripted_deps(FakeRunner({"docker": docker_handler({"info": down})}))
    manager = HuntManager(deps, trust_repo_recipe=True, clock=lambda: 0.0, watch_s=None)
    with contextlib.suppress(Exception):  # the daemon is down: the open fails
        manager.start(str(scan))
    assert any(line.startswith("$ docker info") for line in lines(docker_records(scan)))


def test_f5_a_killed_line_is_an_error_for_docker_only() -> None:
    assert runlog.guess_level("Killed", "docker") == "error"
    assert runlog.guess_level("Killed", "semgrep") == "info"
    assert runlog.guess_level("Error: x", "semgrep") == "error"
    assert runlog.guess_level("container oomkilled") == "info"
