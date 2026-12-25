"""hunt-tasks S5 (criteria 62-66): `focus` on the MCP `hunt_start`, `tasks.json` of a focus session
and the memories in a task brief. Fake Docker, the real MCP client in-process; no model."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from assay.hunt import tasks
from assay.hunt.external import HuntManager
from assay.hunt.run import HuntDeps
from assay.mcp_server import build_server
from assay.memory import rules
from assay.memory.service import MemoryUse, task_block
from assay.memory.store import MemoryStore
from assay.output import run_dir_for
from tests.conftest import FakeRunner
from tests.test_h1_hunt_session import HuntDocker, deps_for, hunt
from tests.test_h1_hunt_session import scan as scan
from tests.test_h5_hunt_external import Ticks, call
from tests.test_ht_s1 import Traffic, seed, tasks_json
from tests.test_s5_dynamic import FakeClock


def manager(docker: HuntDocker, home: Path | None = None) -> HuntManager:
    deps = HuntDeps(runner=FakeRunner(), docker=docker, clock=FakeClock(), env={})
    return HuntManager(deps, trust_repo_recipe=True, clock=Ticks(), watch_s=None)


def start(scan: Path, focus: str | None, docker: HuntDocker | None = None):
    docker = docker or HuntDocker()
    server = build_server(hunts=manager(docker))
    args = {"findings_path": str(scan), **({"focus": focus} if focus is not None else {})}
    return server, docker, *call(server, "hunt_start", args)


def test_c62_focus_matching_many_tasks_is_invalid_with_the_count(scan: Path) -> None:
    seed(scan)
    _, docker, err, text = start(scan, "sqli")
    assert err and text.startswith("invalid:") and "3 tasks" in text and "narrower" in text
    assert not any(c[0] == "compose" and "up" in c for c in docker.calls)  # before any container


def test_c62_focus_matching_none_is_invalid_with_the_valid_classes(scan: Path) -> None:
    seed(scan)
    err, text = start(scan, "sqli_typo")[2:]
    assert err and text.startswith("invalid:") and "valid classes: sqli" in text


def test_c62_c63_one_task_returns_its_brief_and_finish_writes_tasks_json(scan: Path) -> None:
    seed(scan, "http://web:80/search?q=a\n")
    docker = HuntDocker()
    server = build_server(hunts=manager(docker))
    err, started = call(server, "hunt_start", {"findings_path": str(scan), "focus": "sqli"})
    assert not err, started
    assert "T-" in started["brief"] and "hypothesis" in started["brief"]
    assert docker.rec_label.startswith("task:T-")
    for _ in range(3):
        Traffic(docker, []).hit("GET", "/search?q=1")
    err, done = call(server, "hunt_finish", {"session_id": started["session_id"]})
    assert not err, done
    doc = tasks_json(scan)
    assert doc["mode"] == "focus" and len(doc["tasks"]) == 1
    row = doc["tasks"][0]
    assert row["id"] == docker.rec_label.removeprefix("task:") and row["provisional"] is False
    assert row["state"] == "clean" and len(row["evidence"]) == 3


def test_c63_without_focus_the_session_is_as_before(scan: Path) -> None:
    seed(scan)
    server, _, err, started = start(scan, None)
    assert not err and "hypothesis" not in started["brief"]
    call(server, "hunt_finish", {"session_id": started["session_id"]})
    assert not (run_dir_for(scan) / "hunt" / "tasks.json").exists()


# -- criterion 65 and 66: memories in a task brief --------------------------------------------


def technique(cwe: str, mid: str) -> rules.Memory:
    return rules.Memory(
        mid,
        "technique",
        {"stack": "other"},
        None,
        {"flaw_class": rules.flaw_class(cwe), "cwe": cwe},
        False,
        {"repo": "r"},
        "2026-12-01T00:00:00+00:00",
    )


def use(tmp_path: Path, enabled: bool = True, max_chars: int = 4000) -> MemoryUse:
    store = MemoryStore(tmp_path)
    store.add(technique("CWE-89", "m-sqli"))
    store.add(technique("CWE-79", "m-xss"))
    return MemoryUse(enabled, max_chars, store, "r", None)


DOC: dict[str, Any] = {"target": {"source": "/x"}, "findings": []}


def test_c65_a_task_brief_carries_only_the_memories_of_its_cwe(tmp_path: Path) -> None:
    block = task_block(use(tmp_path), DOC, tasks.cwe_of_class("sqli"))
    assert "cwe=CWE-89" in block and "CWE-79" not in block
    assert task_block(use(tmp_path), DOC, tasks.cwe_of_class("open_redirect")) == ""
    assert task_block(use(tmp_path), DOC, tasks.cwe_of_class("other")) == ""


def test_c65_the_block_is_at_most_1500_characters(tmp_path: Path) -> None:
    store = MemoryStore(tmp_path)
    for i in range(60):
        store.add(technique("CWE-89", f"m{i:03d}"))
    block = task_block(MemoryUse(True, 4000, store, "r", None), DOC, "CWE-89")
    assert 0 < len(block) <= 1500


def test_c66_no_memory_means_no_block(tmp_path: Path) -> None:
    assert task_block(use(tmp_path, enabled=False), DOC, "CWE-89") == ""
    assert task_block(None, DOC, "CWE-89") == ""


def test_c65_c66_the_queue_gives_each_task_its_cwe_memories_and_the_free_task_the_block(
    scan: Path, tmp_path: Path
) -> None:
    seed(scan, "http://web:80/search?q=a\n")
    docker = HuntDocker()
    deps, made = deps_for(docker, Traffic(docker, [[("GET", "/search?q=1")]]))
    code, out, _ = hunt(scan, deps, open=None, memory=use(tmp_path / "m1"))
    assert code == 0, out
    by_task = {d.brief: d for d in made}
    sqli = [b for b in by_task if "SQL query" in b]
    assert sqli and all("m-sqli" not in b and "cwe=CWE-89" in b for b in sqli)
    assert all("cwe=CWE-79" not in b for b in sqli)
    xss = [b for b in by_task if "reflected" in b.lower() and "T-" in b]
    assert all("cwe=CWE-89" not in b for b in xss)
    docker2 = HuntDocker()
    deps2, made2 = deps_for(docker2, Traffic(docker2, [[("GET", "/search?q=1")]]))
    hunt(scan, deps2, open=None, memory=use(tmp_path / "m2", enabled=False))
    assert made2 and all("cwe=CWE-" not in d.brief for d in made2)
