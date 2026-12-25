"""findings-writer-lock (AD-210 to AD-214): the one write path of `findings.json`. A concurrent
change made between a writer's load and its write survives for every writer; two real processes
lose no update; a crash before the rename keeps the original; nothing else writes the file."""

from __future__ import annotations

import ast
import errno
import json
import multiprocessing
import os
import subprocess
import sys
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from assay import findings_io
from assay.config import UsageError
from assay.findings_io import WriterOverreach, locked_update, write_document
from assay.hunt.run import HuntFlags, prepare, write_result
from assay.redact import Redactor
from tests.attack_support import Env as AttackEnv
from tests.attack_support import attack_deps, fid, finding, narrate_all
from tests.test_h1_hunt_session import HuntDocker, deps_for
from tests.test_h7_hunt_drivers import scan  # noqa: F401  (fixture)
from tests.test_sc_s5 import Env as TriageEnv
from tests.test_sc_s5 import deps_with, verdict_script


def valid_doc(tmp_path: Path) -> Path:
    env = AttackEnv(tmp_path, [finding(1), finding(2)])
    return env.out


def reject_on_disk(path: Path, finding_id: str | None = None) -> str:
    """What a person's decision looks like to the file: one finding becomes `rejected`."""
    doc = json.loads(path.read_text())
    target = (
        doc["findings"][0]
        if finding_id is None
        else next(f for f in doc["findings"] if f["id"] == finding_id)
    )
    target["state"] = "rejected"
    path.write_text(json.dumps(doc))
    return target["id"]


# ------------------------------------------------------------------ criteria 7: per writer


def test_c7_explain_attack_keeps_a_state_change_made_during_the_turn(tmp_path, capsys):
    from assay.cli_attack import execute

    env = AttackEnv(tmp_path, [finding(1), finding(2)])
    base = narrate_all()

    def script(tools: Any, drv: Any) -> None:
        reject_on_disk(env.out, fid(2))
        base(tools, drv)

    assert execute(str(env.out), env.target, attack_deps(script)) == 0
    after = {f["id"]: f for f in env.doc()["findings"]}
    assert after[fid(2)]["state"] == "rejected" and "attack" not in after[fid(2)]
    assert "attack" in after[fid(1)]


def test_c7_the_triage_keeps_a_state_change_made_during_the_turn(tmp_path):
    env = TriageEnv(tmp_path)
    env.scan(None)

    def script(tools: Any, drv: Any) -> None:
        reject_on_disk(env.out)
        verdict_script(tools, drv)

    env.scan(deps_with(script), driver=None)
    doc = json.loads(env.out.read_text())
    finding_ = doc["findings"][0]
    assert finding_["state"] == "rejected" and finding_["triage"]["verdict"] == "likely_malicious"
    assert any(c["tool"] == "triage" for c in doc["coverage"])


def test_c7_the_hunter_keeps_a_state_change_made_after_it_loaded(scan: Path):  # noqa: F811
    deps, _ = deps_for(HuntDocker())
    target = Path(json.loads(scan.read_text())["target"]["source"])
    prepared = prepare(scan, HuntFlags(), deps, target)  # the stale copy
    stale_state = prepared.document["findings"][0]["state"]
    finding_id = reject_on_disk(scan)
    entry = {"tool": "hunter", "kind": "hunt", "status": "ran", "reason": None}
    write_result(prepared, entry, None, Redactor(), datetime(2026, 11, 22, tzinfo=UTC))
    after = json.loads(scan.read_text())
    got = next(f for f in after["findings"] if f["id"] == finding_id)
    assert stale_state != "rejected" and got["state"] == "rejected"
    assert [c for c in after["coverage"] if c["tool"] == "hunter"] == [entry]


def test_c7_a_hunt_copy_to_another_out_starts_from_the_source(scan: Path, tmp_path: Path):  # noqa: F811
    deps, _ = deps_for(HuntDocker())
    target = Path(json.loads(scan.read_text())["target"]["source"])
    out = tmp_path / "copy" / "findings.json"
    prepared = prepare(scan, HuntFlags(out=out), deps, target)
    entry = {"tool": "hunter", "kind": "hunt", "status": "ran", "reason": None}
    write_result(prepared, entry, None, Redactor(), datetime(2026, 11, 22, tzinfo=UTC))
    assert json.loads(out.read_text())["findings"] == json.loads(scan.read_text())["findings"]


# ------------------------------------------------------------------ the helper


def test_c4_a_change_outside_the_owned_keys_is_refused_and_nothing_is_written(tmp_path):
    path = valid_doc(tmp_path)
    before = path.read_bytes()
    finding_id = json.loads(before)["findings"][0]["id"]

    def greedy(doc: dict[str, Any]) -> dict[str, Any]:
        doc["run"]["attack"] = {"x": 1}
        doc["findings"][0]["state"] = "rejected"
        return doc

    with pytest.raises(WriterOverreach, match=rf"findings\[{finding_id}\]\.state"):
        locked_update(path, greedy, owns=("run.attack", "findings[*].attack"))
    assert path.read_bytes() == before


def test_c4_owned_paths_cover_everything_below_them():
    before = {"run": {}, "findings": [{"id": "a", "state": "open"}, {"id": "b", "state": "open"}]}
    after = {
        "run": {"attack": {"x": {"y": 1}}},
        "findings": [{"id": "a", "state": "open", "attack": {"s": 1}}, before["findings"][1]],
    }
    changed = findings_io.changed_paths(before, after)
    assert changed == {"run.attack", "findings[a].attack"}
    owns = ("run.attack", "findings[*].attack")
    assert all(findings_io._owned(p, owns) for p in changed)
    assert not findings_io._owned("findings[a].state", owns)
    assert not findings_io._owned("run.attacked", owns)


def test_c4_a_nested_update_inside_a_mutate_is_refused(tmp_path):
    path = valid_doc(tmp_path)

    def nested(doc: dict[str, Any]) -> dict[str, Any]:
        locked_update(path, lambda d: d)
        return doc

    with pytest.raises(RuntimeError, match="inside a mutate"):
        locked_update(path, nested)


def test_reentrant_lock_is_entered_twice_by_its_holder(tmp_path):
    path = valid_doc(tmp_path)
    with findings_io.lock(path, wait=0.2), findings_io.lock(path, wait=0.2):
        locked_update(path, lambda d: d)  # the holder may update while holding it


def test_c2_a_second_writer_waits_then_gets_a_clear_error(tmp_path):
    path = valid_doc(tmp_path)
    holding, release = threading.Event(), threading.Event()

    def hold() -> None:
        with findings_io.lock(path):
            holding.set()
            release.wait(5)

    thread = threading.Thread(target=hold)
    thread.start()
    holding.wait(5)
    try:
        with pytest.raises(UsageError) as err:
            locked_update(path, lambda d: d, wait=0.3)
        assert str(err.value) == (
            "another write to findings.json is running (waited 0.3 s); try again"
        )
    finally:
        release.set()
        thread.join()


def test_c5_a_filesystem_without_flock_is_a_clear_usage_error(tmp_path, monkeypatch):
    path = valid_doc(tmp_path)

    def refuse(fd: int, op: int) -> None:
        raise OSError(errno.ENOLCK, "No locks available")

    monkeypatch.setattr(findings_io.fcntl, "flock", refuse)
    with pytest.raises(UsageError, match="does not support file locks"):
        locked_update(path, lambda d: d)


def test_c6_modes_are_kept_and_the_lock_file_is_private(tmp_path):
    path = valid_doc(tmp_path)
    path.chmod(0o640)
    locked_update(path, lambda d: d)
    assert path.stat().st_mode & 0o777 == 0o640
    assert findings_io.lock_path(path).stat().st_mode & 0o777 == 0o600


def test_a_document_that_does_not_validate_leaves_the_file(tmp_path):
    path = valid_doc(tmp_path)
    before = path.read_bytes()
    with pytest.raises(Exception, match=r"schema_version|required|valid"):
        locked_update(path, lambda d: {"findings": 1})
    assert path.read_bytes() == before


def test_write_document_creates_and_replaces_under_the_lock(tmp_path):
    path = valid_doc(tmp_path)
    doc = json.loads(path.read_text())
    other = tmp_path / "new" / "findings.json"
    write_document(other, doc)
    assert json.loads(other.read_text()) == doc and findings_io.lock_path(other).exists()


# ------------------------------------------------------------------ criterion 1: real processes


def _race(path: str, n: int) -> None:
    for _ in range(n):

        def bump(doc: dict[str, Any]) -> dict[str, Any]:
            doc["run"]["race_counter"] = doc["run"].get("race_counter", 0) + 1
            return doc

        locked_update(Path(path), bump, wait=30)


def _watch(path: str, stop: Any, bad: Any) -> None:
    while not stop.is_set():
        try:
            json.loads(Path(path).read_text())
        except ValueError:
            bad.set()


def test_c1_two_processes_racing_fifty_updates_each_lose_none(tmp_path):
    path = valid_doc(tmp_path)
    ctx = multiprocessing.get_context("spawn")
    stop, bad = ctx.Event(), ctx.Event()
    watcher = ctx.Process(target=_watch, args=(str(path), stop, bad))
    workers = [ctx.Process(target=_race, args=(str(path), 50)) for _ in range(2)]
    watcher.start()
    for w in workers:
        w.start()
    for w in workers:
        w.join(120)
        assert w.exitcode == 0
    stop.set()
    watcher.join(10)
    assert json.loads(path.read_text())["run"]["race_counter"] == 100
    assert not bad.is_set()


def test_c3_a_kill_between_the_temporary_file_and_the_rename_keeps_the_original(tmp_path):
    path = valid_doc(tmp_path)
    before = path.read_bytes()
    code = (
        "import os, signal, sys\n"
        "from pathlib import Path\n"
        "from assay.findings_io import locked_update\n"
        "def die(*a, **k):\n"
        "    os.kill(os.getpid(), signal.SIGKILL)\n"
        "os.replace = die\n"
        "def mut(d):\n"
        "    d['run']['crash_marker'] = 1\n"
        "    return d\n"
        "locked_update(Path(sys.argv[1]), mut)\n"
    )
    done = subprocess.run([sys.executable, "-c", code, str(path)], timeout=60, check=False)
    assert done.returncode == -9
    assert path.read_bytes() == before
    json.loads(path.read_text())
    locked_update(path, lambda d: d, wait=1)  # the lock died with the process


# ------------------------------------------------------------------ criterion 8: the closed list

SRC = Path(findings_io.__file__).parent
#  The modules that may name `write_atomic`: the definition, the shared writer, and files that are
#  not `findings.json` (SARIF, notes, report guides, the benchmark result). Adding a module here
#  is a claim change: a writer of `findings.json` must go through `assay.findings_io` instead.
WRITE_ATOMIC_ALLOWED = {
    "output.py",
    "findings_io.py",
    "sarif.py",
    "rdjson.py",
    "notes.py",
    "bench.py",
    "report/run.py",
}


def _names(tree: ast.AST, wanted: str) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id == wanted:
            return True
        if isinstance(node, ast.Attribute) and node.attr == wanted:
            return True
        if isinstance(node, ast.alias) and node.name == wanted:
            return True
    return False


def modules_naming(wanted: str, root: Path = SRC) -> set[str]:
    found = set()
    for path in root.rglob("*.py"):
        if _names(ast.parse(path.read_text(encoding="utf-8")), wanted):
            found.add(path.relative_to(root).as_posix())
    return found


def test_c8_no_module_calls_or_imports_write_findings():
    assert modules_naming("write_findings") == set()


def test_c8_write_atomic_is_named_only_by_the_closed_list():
    assert modules_naming("write_atomic") <= WRITE_ATOMIC_ALLOWED


def test_c8_the_detector_sees_a_bypass(tmp_path):
    (tmp_path / "sneaky.py").write_text("from assay.output import write_findings\n")
    (tmp_path / "other.py").write_text("import assay.output as o\no.write_atomic(1, 2)\n")
    assert modules_naming("write_findings", tmp_path) == {"sneaky.py"}
    assert modules_naming("write_atomic", tmp_path) == {"other.py"}


def test_the_lock_helper_never_leaves_a_temporary_file(tmp_path):
    path = valid_doc(tmp_path)
    locked_update(path, lambda d: d)
    assert not [p for p in path.parent.iterdir() if p.name.endswith(".tmp")]
    assert os.access(path, os.R_OK)


def test_a_repeated_coverage_tool_is_one_unit_not_a_whole_list_change():
    rows = [{"tool": "semgrep", "n": 1}, {"tool": "semgrep", "n": 2}, {"tool": "hunter", "n": 0}]
    after = [rows[0], rows[1], {"tool": "hunter", "n": 9}]
    assert findings_io.changed_paths({"coverage": rows}, {"coverage": after}) == {
        "coverage[hunter].n"
    }
    swapped = [{"tool": "semgrep", "n": 3}, rows[1], rows[2]]
    assert findings_io.changed_paths({"coverage": rows}, {"coverage": swapped}) == {
        "coverage[semgrep]"
    }
