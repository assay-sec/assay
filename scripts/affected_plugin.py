"""The pytest plugin of `scripts/affected_tests.py`: it writes down what testmon cannot see.

testmon knows which functions of the repository a test executed in its own process. This plugin
adds, for each test: the Python files it read as text, the folders it listed and whether it started
a program (which may run our code); and for the run: the functions whose result several tests
share, because they were called at import, at collection or by a fixture wider than a test. It
empties the caches of our modules before each test, so that no test uses what another one computed.
It also makes testmon run the extra tests the command asks for.
"""

from __future__ import annotations

import contextlib
import importlib
import inspect
import json
import os
import pkgutil
import re
import shutil
import sys
from collections.abc import Callable, Iterator
from multiprocessing import util as mp_util
from pathlib import Path
from types import CodeType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parent.parent
PREFIX = f"{ROOT}{os.sep}"
VENV = f"{ROOT / '.venv'}{os.sep}"
EXTRA = "AFFECTED_EXTRA"  # a JSON file: {"tests": [...], "files": [...]} to run whatever changed
OUT = "AFFECTED_OUT"  # where the controller writes the record of the run
SHARED = "shared"  # in place of a test: any test may use the result
FILE = "file:"  # before a test file: any test in it may use the result
# python or a .py file anywhere, uv, or one of these where a shell expects a command
RUNS_PYTHON = re.compile(
    r"python|\.py\b|\buvx?(?:\s|$)|(?:^|[;&|(`/])\s*"
    r"(?:(?:exec|time|env|command|nohup|if|then|else|do|while|until|!|\w+=\S*)\s+)*"
    r"(?:assay|pytest|make)(?:\s|$)",
    re.MULTILINE,
)
COMMENT_LINE = re.compile(r"^[ \t]*#(?!!).*$", re.MULTILINE)
GIT_WITHOUT_HOOKS = ("config", "init", "rev-parse", "clone")
READ_BY_PYTHON = ("importlib", "linecache.py", "tokenize.py")  # an import or a traceback


def inside(path: object) -> str | None:
    """`path` relative to the repository, or None when it is not one of our files."""
    if not isinstance(path, (str, os.PathLike)):
        return None
    full = os.path.normpath(os.path.join(os.getcwd(), os.fsdecode(path)))
    if not full.startswith(PREFIX) or full.startswith(VENV):
        return None
    return full.removeprefix(PREFIX)


def git_may_run_python(argv: list[str], cwd: str) -> bool:
    """git runs the hooks of its repository, and in this one it reads our files."""
    rest, where = argv[1:], cwd
    while rest and rest[0].startswith("-"):
        takes_value = rest[0] in ("-c", "-C", "--git-dir", "--work-tree")
        if rest[0] == "-C" and len(rest) > 1:
            where = os.path.join(where, rest[1])
        rest = rest[2 if takes_value else 1 :]
    if str(ROOT) not in argv and rest and rest[0] in GIT_WITHOUT_HOOKS:
        return False
    hooks = [h for h in Path(where, ".git", "hooks").glob("*") if h.suffix != ".sample"]
    return bool(hooks) or Path(where) == ROOT or inside(where) is not None


def may_run_python(argv: list[str], cwd: str) -> bool:
    """Whether a program may run our Python: it, its arguments or a script among them say so."""
    if os.path.basename(argv[0]) == "git":
        return git_may_run_python(argv, cwd)
    says_so = RUNS_PYTHON
    if os.path.basename(argv[0]) == "node":  # our JS tests name Python files only as sample data
        says_so = re.compile("child_process")
    texts = list(argv)
    for name in [shutil.which(argv[0]) or "", *argv]:  # a console script names its python
        with contextlib.suppress(OSError, ValueError):  # not a file, or a name too long for one
            path = Path(cwd, name)
            if path.is_file() and path.stat().st_size < 1_000_000:
                content = path.read_bytes()
                if b"\0" not in content:
                    texts.append(content.decode("utf-8", "replace"))
    return any(says_so.search(COMMENT_LINE.sub("", text)) for text in texts)


class Recorder:
    """What each test read, listed and started."""

    def __init__(self) -> None:
        self.current: str | None = SHARED  # until the first test: conftest, then collection
        self.reads: dict[str, set[str]] = {}
        self.children: set[str] = set()

    def start(self) -> None:
        sys.addaudithook(self.audit)
        find, spawn = inspect.findsource, mp_util.spawnv_passfds

        def findsource(obj: Any) -> Any:  # linecache may answer it without opening the file
            with contextlib.suppress(TypeError):
                self.read(inside(inspect.getsourcefile(obj)))
            return find(obj)

        def spawnv_passfds(*args: Any) -> Any:  # a multiprocessing worker raises no audit event
            self.child()
            return spawn(*args)

        inspect.findsource = findsource
        mp_util.spawnv_passfds = spawnv_passfds

    def child(self) -> None:
        if self.current == SHARED and not called_by_our_code():
            return  # pytest and testmon start git themselves
        if self.current:
            self.children.add(SHARED if importing() else self.current)

    def read(self, rel: str | None) -> None:
        if self.current and rel and called_by_our_code():
            self.reads.setdefault(rel, set()).add(SHARED if importing() else self.current)

    def audit(self, event: str, args: tuple[Any, ...]) -> None:
        if self.current is None:
            return
        if event == "open":
            if str(args[0]).endswith(".py"):
                self.read(inside(args[0]))
        elif event in ("os.listdir", "os.scandir"):
            rel = inside("." if args[0] is None else args[0])
            self.read(rel and f"{rel}/")
        elif event == "subprocess.Popen":
            argv = [args[1]] if isinstance(args[1], (str, bytes)) else list(args[1])
            cwd = os.getcwd() if args[2] is None else os.path.abspath(os.fsdecode(args[2]))
            if argv and may_run_python([os.fsdecode(a) for a in argv], cwd):
                self.child()
        elif event in ("os.posix_spawn", "os.fork", "os.exec", "os.system"):
            self.child()


def is_ours(filename: str) -> bool:
    """Whether code was compiled from a file of ours; `<string>` is no file."""
    return filename.startswith(PREFIX) and not filename.startswith(VENV)


def called_by_our_code() -> bool:
    """Whether the nearest caller that says something is a file of ours, not the import system."""
    frame = sys._getframe(2)
    while frame := frame.f_back:  # type: ignore[assignment]
        name = frame.f_code.co_filename
        if name == __file__:
            continue
        if is_ours(name):
            return True
        if any(part in name for part in READ_BY_PYTHON):
            return False
    return False


def importing() -> bool:
    """Whether a module of ours is being imported: what it computes stays for the next test."""
    frame = sys._getframe(1)
    while frame := frame.f_back:  # type: ignore[assignment]
        code = frame.f_code
        if code.co_name == "<module>" and is_ours(code.co_filename):
            return True
    return False


class Caches:
    """The caches of our modules: functools ones, and dicts whose name says cache."""

    def __init__(self) -> None:
        self.known = 0
        self.clear: list[Callable[[], None]] = []

    def empty(self) -> None:
        if len(sys.modules) != self.known:
            self.known = len(sys.modules)
            self.clear = list(self.find())
        for clear in self.clear:
            clear()

    def find(self) -> Iterator[Callable[[], None]]:
        for module in list(sys.modules.values()):
            if inside(getattr(module, "__file__", None)) is None:
                continue
            names = list(vars(module).items())
            for _, value in list(names):
                if isinstance(value, type) and value.__module__ == module.__name__:
                    names += vars(value).items()
            for name, attribute in names:
                value = getattr(attribute, "__func__", attribute)  # under a staticmethod
                if callable(getattr(value, "cache_clear", None)):
                    yield value.cache_clear
                elif isinstance(value, dict) and "cache" in name.lower():
                    yield value.clear


@contextlib.contextmanager
def functions_called() -> Iterator[tuple[set[str], Callable[[], None]]]:
    """The functions of ours that start until `stop` is called, as `path::Qualified.name`."""
    seen: set[str] = set()
    mon = sys.monitoring
    tool = next(i for i in (4, 3, 5) if mon.get_tool(i) is None)

    def started(code: CodeType, _offset: int) -> object:
        rel = inside(code.co_filename) if is_ours(code.co_filename) else None
        if rel and code.co_name != "<module>":
            seen.add(f"{rel}::{code.co_qualname.split('.<locals>')[0]}")
        return mon.DISABLE  # once for each function is enough

    def stop() -> None:
        if mon.get_tool(tool) == "affected-tests":
            mon.set_events(tool, 0)
            mon.free_tool_id(tool)

    mon.use_tool_id(tool, "affected-tests")
    mon.restart_events()
    mon.register_callback(tool, mon.events.PY_START, started)
    mon.set_events(tool, mon.events.PY_START)
    try:
        yield seen, stop
    finally:
        stop()


def import_everything(package: str) -> set[str]:
    """The functions that run while every module of `package` and every test helper is imported."""
    with functions_called() as (seen, _stop):
        found = pkgutil.walk_packages(importlib.import_module(package).__path__, f"{package}.")
        names = [module.name for module in found if not module.name.endswith("__main__")]
        helpers = [path.stem for path in (ROOT / "tests").glob("*.py")]
        names += [f"tests.{name}" for name in helpers if not name.startswith(("test_", "__"))]
        for name in names:
            with contextlib.suppress(ImportError):
                importlib.import_module(name)
    return seen


class Worker:
    """In each xdist worker: record, and hand the record to the controller at the end."""

    def __init__(self) -> None:
        self.recorder = Recorder()
        self.recorder.start()
        self.caches = Caches()
        self.called: set[str] = set()
        self.calls = functions_called()
        self.seen, self.stop = self.calls.__enter__()

    def pytest_collection_finish(self) -> None:
        self.stop()
        self.called |= self.seen
        self.recorder.current = None

    @pytest.hookimpl(hookwrapper=True, tryfirst=True)
    def pytest_runtest_protocol(self, item: pytest.Item) -> Iterator[None]:
        self.caches.empty()
        self.recorder.current = item.nodeid
        yield
        self.recorder.current = None

    @pytest.hookimpl(hookwrapper=True, tryfirst=True)
    def pytest_fixture_setup(self, fixturedef: pytest.FixtureDef[Any]) -> Iterator[None]:
        if fixturedef.scope == "function":
            yield
            return
        test = self.recorder.current
        if test and fixturedef.scope in ("class", "module"):
            self.recorder.current = FILE + test.split("::")[0]
        else:
            self.recorder.current = SHARED
        with functions_called() as (seen, _stop):
            yield
        self.called |= seen
        self.recorder.current = test

    def pytest_sessionfinish(self, session: pytest.Session) -> None:
        self.stop()
        session.config.workeroutput["affected"] = {  # type: ignore[attr-defined]
            "reads": {path: sorted(tests) for path, tests in self.recorder.reads.items()},
            "children": sorted(self.recorder.children),
            "called": sorted(self.called | self.seen),
        }


class Controller:
    """In the main process: force the extra tests, then write one record of the whole run."""

    def __init__(self, config: pytest.Config, out: Path) -> None:
        self.out = out
        self.reads: dict[str, set[str]] = {}
        self.children: set[str] = set()
        self.called: set[str] = set()
        self.expected: set[str] = set()
        self.finished: set[str] = set()
        self.broken = False
        self.records = 0  # none without xdist workers: then nothing was written down
        select = config.pluginmanager.get_plugin("TestmonSelect")
        if select is None:
            raise pytest.UsageError("affected_plugin needs --testmon")
        extra = json.loads(Path(os.environ[EXTRA]).read_text(encoding="utf-8"))
        files = set(extra["files"])
        select.deselected_tests = {
            test
            for test in set(select.deselected_tests) - set(extra["tests"])
            if test.split("::")[0] not in files
        }
        select.deselected_files -= files | {test.split("::")[0] for test in extra["tests"]}

    def pytest_collectreport(self, report: pytest.CollectReport) -> None:
        self.broken |= report.failed

    @pytest.hookimpl(optionalhook=True)
    def pytest_xdist_node_collection_finished(self, node: Any, ids: list[str]) -> None:
        self.expected.update(ids)

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        if report.when == "teardown":
            self.finished.add(report.nodeid)

    @pytest.hookimpl(optionalhook=True)
    def pytest_testnodedown(self, node: Any, error: object) -> None:
        record = getattr(node, "workeroutput", {}).get("affected")
        if record is None:
            self.broken = True
            return
        self.records += 1
        for path, tests in record["reads"].items():
            self.reads.setdefault(path, set()).update(tests)
        self.children.update(record["children"])
        self.called.update(record["called"])

    def by_test(self, users: set[str]) -> list[str]:
        """`users` with the tests that ran in place of their file."""
        files = {user.removeprefix(FILE) for user in users if user.startswith(FILE)}
        tests = {user for user in users if not user.startswith(FILE)}
        return sorted(tests | {t for t in self.finished if t.split("::")[0] in files})

    @pytest.hookimpl(trylast=True)
    def pytest_unconfigure(self) -> None:
        record = {
            "complete": not self.broken and self.records > 0 and self.expected <= self.finished,
            "ran": sorted(self.finished),
            "reads": {path: self.by_test(users) for path, users in self.reads.items()},
            "children": self.by_test(self.children),
            "called": sorted(self.called),
        }
        self.out.write_text(json.dumps(record), encoding="utf-8")


# Made when pytest loads the plugin, before conftest.py is imported. The controller imports it too,
# but runs no test.
_worker = Worker() if OUT in os.environ and "PYTEST_XDIST_WORKER" in os.environ else None


@pytest.hookimpl(trylast=True)  # after testmon has decided
def pytest_configure(config: pytest.Config) -> None:
    if _worker is not None:
        config.pluginmanager.register(_worker, "affected-worker")
    elif OUT in os.environ:
        config.pluginmanager.register(Controller(config, Path(os.environ[OUT])), "affected")


if __name__ == "__main__":
    print(json.dumps(sorted(import_everything("assay"))))
