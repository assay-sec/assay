#!/usr/bin/env python3
"""Run the tests a change can affect, or the whole suite when that cannot be known.

    uv run python scripts/affected_tests.py          # the tests the change can affect
    uv run python scripts/affected_tests.py --quick  # without the tests that start a program
    uv run python scripts/affected_tests.py --all    # the whole suite, and a fresh record

The first run is the whole suite: pytest-testmon records which functions each test executes. After
that, a change inside a function runs the tests that executed it. testmon alone gives a false pass
in the cases below, so this command adds to its choice:

- a file that is not executed Python (JSON, JS, docs, workflows, a fixture): the whole suite;
- code whose result tests share (a constant, a class, a signature, a docstring, a function called at
  import or by a fixture wider than a test): the whole suite, unless the change only adds an import,
  a function or a plain constant with a new name;
- a test that reads the changed file as text: that test;
- a test that starts another program, which may run our code: that test. They are the slow part:
  `--quick` leaves them for the next run without it.

It leaves out the tests marked `speed`, whose limits do not hold under the tracer: the pre-push
hook runs them, with everything else. Two things are not seen: a file git ignores, and a result our
code keeps between tests in a variable that is neither a functools cache nor a dict named as a
cache. The record is in `.pytest_cache/affected/`; it changes only when a run ends and no file
changed meanwhile.
"""

from __future__ import annotations

import argparse
import ast
import builtins
import contextlib
import fcntl
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
CACHE = Path(".pytest_cache") / "affected"
SHARED = "shared"  # as in affected_plugin
MARKS = "not real and not docker and not speed"
VERSION = 2
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


@dataclass
class Plan:
    """What to run: everything (with the reason), or testmon's choice and these extras."""

    whole: str = ""
    tests: set[str] = field(default_factory=set)
    files: set[str] = field(default_factory=set)
    children: set[str] = field(default_factory=set)  # the tests that start a program


def executed(path: str) -> bool:
    """Python that tests import, as opposed to Python that is only data (a fixture, an example)."""
    parts = path.split("/")
    return path.endswith(".py") and (
        parts[0] == "src" or (parts[0] in ("tests", "scripts") and len(parts) == 2)
    )


def is_test_file(path: str) -> bool:
    return path.startswith("tests/test_") and executed(path)


# -- the code that runs at import ----------------------------------------------------------------


class _WithoutBodies(ast.NodeTransformer):
    """Keep of each function what an import sees: decorators, signature and docstring."""

    def __init__(self, called: set[str]) -> None:
        self.called = called  # the functions an import calls: their bodies count too
        self.scope: list[str] = []

    def visit_ClassDef(self, node: ast.ClassDef) -> ast.AST:
        self.scope.append(node.name)
        self.generic_visit(node)
        self.scope.pop()
        return node

    def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:
        if ".".join([*self.scope, node.name]) not in self.called:
            node.body = [ast.Expr(ast.Constant(ast.get_docstring(node, clean=False)))]
        return node

    visit_AsyncFunctionDef = visit_FunctionDef  # type: ignore[assignment]


def _new_names(node: ast.stmt) -> list[str]:
    """The names `node` binds when it does nothing else, or [] when it may do more."""
    if isinstance(node, FUNCTIONS):
        plain = not node.decorator_list and not any(
            isinstance(n, ast.Call) for n in ast.walk(node.args)
        )
        return [node.name] if plain or node.name.startswith("test_") else []
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        return [a.asname or a.name.split(".")[0] for a in node.names]
    if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        if all(isinstance(t, ast.Name) for t in targets) and not any(
            isinstance(n, (ast.Call, ast.Await, ast.NamedExpr)) for n in ast.walk(node)
        ):
            return [t.id for t in targets if isinstance(t, ast.Name)]
    return []


def outline(source: str, called: Iterable[str] = ()) -> list[list[Any]]:
    """The statements an import runs, each as [digest, names it only adds, every name it binds]."""
    tree = _WithoutBodies(set(called)).visit(ast.parse(source))
    rows = []
    for node in tree.body:
        digest = hashlib.sha256(ast.dump(node).encode()).hexdigest()[:16]
        bound = {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}
        bound |= {n.name for n in ast.walk(node) if isinstance(n, (*FUNCTIONS, ast.ClassDef))}
        bound |= {
            a.asname or a.name.split(".")[0]
            for n in ast.walk(node)
            if isinstance(n, (ast.Import, ast.ImportFrom))
            for a in n.names
        }
        rows.append([digest, _new_names(node), sorted(bound)])
    return rows


def only_adds(old: list[list[Any]], new: list[list[Any]]) -> bool:
    """Whether `new` is `old` plus statements that only bind names nothing knew before."""
    if any("*" in bound for _, _, bound in old):
        return statements(old) == statements(new)  # a new name may hide one from the import
    known = {name for _, _, bound in old for name in bound} | set(dir(builtins)) | {"*"}
    rest = iter(old)
    expected = next(rest, None)
    for digest, names, _ in new:
        if expected is not None and digest == expected[0]:
            expected = next(rest, None)
        elif not names or any(n in known or n.startswith(("__", "pytest_")) for n in names):
            return False
    return expected is None


def statements(rows: list[list[Any]]) -> list[str]:
    return [digest for digest, _, _ in rows]


def called_in(path: str, called: Iterable[str]) -> list[str]:
    return [c.split("::")[1] for c in called if c.startswith(f"{path}::")]


def imported_test_files(sources: dict[str, str]) -> set[str]:
    """The test files another file takes names from: they are helpers too."""
    found = set()
    for path, source in sources.items():
        package = path.rpartition("/")[0].replace("/", ".")
        for node in ast.walk(ast.parse(source)):
            names: list[str] = []
            if isinstance(node, ast.ImportFrom):
                parts = [package] if node.level else []
                module = ".".join([*parts, *filter(None, [node.module])])
                names = [module, *(f"{module}.{a.name}" for a in node.names)]
            elif isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                names = [node.value]  # for importlib, or a path of monkeypatch
            found |= {
                f"{'/'.join(name.split('.')[:2])}.py"
                for name in names
                if name.startswith("tests.test_")
            }
    return found


# -- the state of the files ----------------------------------------------------------------------


def digests(root: Path) -> dict[str, str]:
    """The SHA-256 of every file git tracks or would track."""
    listed = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=root,
        capture_output=True,
        check=True,
    ).stdout
    found = {}
    for raw in filter(None, listed.split(b"\0")):
        path = root / os.fsdecode(raw)
        if path.is_symlink():
            content = os.fsencode(os.readlink(path))
        elif path.is_file():
            content = path.read_bytes() + (b"x" if os.access(path, os.X_OK) else b"-")
        else:
            continue  # deleted, or a submodule
        found[os.fsdecode(raw)] = hashlib.sha256(content).hexdigest()
    return found


def outlines(root: Path, paths: Iterable[str], called: Iterable[str]) -> dict[str, Any]:
    called = list(called)
    return {
        path: outline((root / path).read_text(encoding="utf-8"), called_in(path, called))
        for path in paths
        if executed(path)
    }


def decide(root: Path, state: dict[str, Any] | None, now: dict[str, str]) -> Plan:
    """What a change since `state` needs besides the choice of testmon."""
    if state is None:
        return Plan(whole="there is no record of a finished run")
    if state["version"] != VERSION or state["python"] != sys.version:
        return Plan(whole="the record is from another version")
    old = state["files"]
    changed = sorted(p for p in now.keys() | old.keys() if now.get(p) != old.get(p))
    plan = Plan(children=set(state["pending"]))
    called: list[str] = state["called"]
    helpers = set(state["helpers"])
    for path in changed:
        new_test_file = path not in old and is_test_file(path)
        if path.startswith("scripts/affected_"):
            return Plan(whole=f"{path} changed, and it made the record")
        if not executed(path):
            return Plan(whole=f"{path} changed, and testmon does not follow it")
        if path not in now or (path not in old and not new_test_file):
            return Plan(whole=f"{path} was added or removed")
        place = f"{path.rpartition('/')[0]}/" if new_test_file else path
        readers = set(state["reads"].get(place, []))
        if SHARED in readers | set(state["children"]):
            return Plan(whole=f"{path} changed, and tests share something made from it")
        plan.tests |= readers
        plan.children.update(state["children"])
        if new_test_file:
            continue
        try:
            source = (root / path).read_text(encoding="utf-8")
            same = only_adds(state["outlines"][path], outline(source, called_in(path, called)))
        except (SyntaxError, ValueError):
            return Plan(whole=f"{path} cannot be parsed")
        if same:
            continue
        if is_test_file(path) and path not in helpers:
            plan.files.add(path)  # nobody else imports it
        else:
            return Plan(whole=f"{path} changed in code that runs at import")
    return plan


def merge(state: dict[str, Any] | None, record: dict[str, Any]) -> dict[str, Any]:
    """The record of this run over the earlier one: a test that ran again is described anew."""
    old = state or {"reads": {}, "children": [], "called": []}
    ran = set(record["ran"])
    reads = {path: set(tests) - ran for path, tests in old["reads"].items()}
    for path, tests in record["reads"].items():
        reads.setdefault(path, set()).update(tests)
    return {
        "reads": {path: sorted(tests) for path, tests in reads.items() if tests},
        "children": sorted((set(old["children"]) - ran) | set(record["children"])),
        "called": sorted(set(old["called"]) | set(record["called"])),
    }


# -- the run -------------------------------------------------------------------------------------


def load(path: Path) -> dict[str, Any] | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def left(waiting: set[str]) -> str:
    return f"; {len(waiting)} tests that start a program were left out" if waiting else ""


def settle(database: Path) -> None:
    """Put everything in the one file, so that it can be moved and copied."""
    with contextlib.closing(sqlite3.connect(database)) as con:
        con.execute("PRAGMA journal_mode=DELETE")


def called_at_import(root: Path) -> list[str]:
    """Also the modules no test file imports at its top are imported, in a process of their own."""
    done = subprocess.run(
        [sys.executable, "-m", "scripts.affected_plugin"],
        cwd=root,
        stdout=subprocess.PIPE,
        text=True,
        check=True,
    )
    return json.loads(done.stdout.splitlines()[-1])


def run(root: Path, everything: bool = False, quick: bool = False) -> int:
    cache = root / CACHE
    state_file, data = cache / "state.json", cache / "testmon"
    work = cache / "running"
    state = load(state_file) if data.is_file() else None
    before = digests(root)
    plan = Plan(whole="--all") if everything else decide(root, state, before)
    waiting = plan.children - plan.tests if quick else set()
    same = state is not None and state["files"] == before and state["passed"]
    if same and not plan.whole and plan.children <= waiting:
        print(f"affected-tests: nothing changed since the last run, which passed{left(waiting)}")
        return 0

    # The run works on a copy: a run that stops half way leaves the last good record as it was.
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    if plan.whole:
        state = None
        print(f"affected-tests: the whole suite, because {plan.whole}", flush=True)
    else:
        shutil.copyfile(data, work / "testmon")
        print(f"affected-tests: the tests the change can affect{left(waiting)}", flush=True)
    extra, out = work / "extra.json", work / "record.json"
    extra.write_text(
        json.dumps(
            {"tests": sorted((plan.tests | plan.children) - waiting), "files": sorted(plan.files)}
        )
    )
    command = [sys.executable, "-m", "pytest", "-q", "-n", "auto", "-m", MARKS]
    command += ["--testmon", "--testmon-forceselect", "-p", "scripts.affected_plugin"]
    env = {
        **os.environ,
        "TESTMON_DATAFILE": str(work / "testmon"),
        "AFFECTED_EXTRA": str(extra),
        "AFFECTED_OUT": str(out),
    }
    code = subprocess.run(command, cwd=root, env=env).returncode
    record = load(out)
    if code not in (0, 1) or record is None or not record["complete"]:
        print(
            "affected-tests: the run did not finish, and the last record stays (--all: a new one)"
        )
        return code or 1
    if digests(root) != before:
        print("affected-tests: files changed during the run; the next one starts again")
        return code
    merged = merge(state, record)
    if plan.whole:
        merged["called"] = sorted({*merged["called"], *called_at_import(root)})
    sources = {p: (root / p).read_text(encoding="utf-8") for p in before if executed(p)}
    merged |= {
        "version": VERSION,
        "python": sys.version,
        "passed": code == 0,
        "pending": sorted(waiting - set(record["ran"])),
        "files": before,
        "helpers": sorted(imported_test_files(sources)),
        "outlines": outlines(root, before, merged["called"]),
    }
    state_file.unlink(missing_ok=True)  # never a new state with old data
    settle(work / "testmon")
    for suffix in ("-wal", "-shm"):  # a journal of the old file would be applied to the new one
        Path(f"{data}{suffix}").unlink(missing_ok=True)
    os.replace(work / "testmon", data)
    (work / "state.json").write_text(json.dumps(merged), encoding="utf-8")
    os.replace(work / "state.json", state_file)
    shutil.rmtree(work, ignore_errors=True)
    return code


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--all", action="store_true", help="run the whole suite and record it")
    parser.add_argument(
        "--quick", action="store_true", help="leave the tests that start a program for later"
    )
    args = parser.parse_args()
    (ROOT / CACHE).mkdir(parents=True, exist_ok=True)
    with (ROOT / CACHE / "lock").open("w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("affected-tests: another run of this command is going on here")
            return 2
        return run(ROOT, args.all, args.quick)


if __name__ == "__main__":
    sys.exit(main())
