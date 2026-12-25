"""The affected-tests command: each change testmon alone would pass by mistake still fails here.

A small repository gets a whole run once; each case copies it, makes one change and runs again.
"""

from __future__ import annotations

import fcntl
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from scripts import affected_tests
from scripts.affected_plugin import may_run_python
from scripts.affected_tests import only_adds, outline

from tests.conftest import git

ROOT = Path(__file__).resolve().parent.parent
FILES = {
    ".gitignore": ".pytest_cache/\n__pycache__/\n",
    "pyproject.toml": '[tool.pytest.ini_options]\nmarkers = ["real: r", "docker: d", "speed: s"]\n',
    "data.json": "1\n",
    "src/assay/__init__.py": "",
    "src/assay/a.py": '''LIMIT = 3


def build():
    return [1]


TABLE = build()


def used():
    return 1


def documented():
    """help"""


def say():
    print("hi")


if __name__ == "__main__":
    say()
''',
    "src/assay/b.py": """from assay.a import LIMIT, TABLE, documented


def limit():
    return LIMIT


def table():
    return TABLE


def text():
    return documented.__doc__
""",
    "src/assay/c.py": """import functools


def made():
    return 1


def load():
    return 1


@functools.cache
def cached():
    return load()


def load_static():
    return 1


class Box:
    @staticmethod
    @functools.cache
    def cached():
        return load_static()


def printed():
    print("one")


if __name__ == "__main__":
    printed()
""",
    "src/assay/d.py": "def text():\n    return 1\n",
    "scripts/check_map.py": """from pathlib import Path

raise SystemExit(any(p.name == "test_unmapped.py" for p in Path("tests").iterdir()))
""",
    "tests/__init__.py": "",
    "tests/conftest.py": """import os

from tests import early  # noqa: F401


def pytest_configure(config):
    os.environ["MODE"] = "a"
""",
    "tests/early.py": "def make():\n    return 1\n\n\nVALUE = make()\n",
    "tests/late.py": "def make():\n    return 1\n\n\nVALUE = make()\n",
    "tests/source.py": """from pathlib import Path

from assay import d

TEXT = Path(d.__file__).read_text()
""",
    "tests/test_x.py": "LIMIT = 1\n\n\ndef test_x():\n    assert LIMIT\n",
    "tests/test_y.py": "from .test_x import LIMIT\n\n\ndef test_y():\n    assert LIMIT == 1\n",
    "tests/test_output.py": """import subprocess
import sys

import pytest


@pytest.fixture(scope="module")
def output():
    run = [sys.executable, "-m", "assay.c"]
    return subprocess.run(run, capture_output=True, text=True).stdout


def test_output_first(output):
    assert output


def test_output_second(output):
    assert output == "one\\n"
""",
    "tests/test_shared.py": """import os
import subprocess
import sys

import pytest

from assay import c
from tests import early, source


@pytest.fixture(scope="module")
def built():
    return c.made()


def test_fixture_first(built):
    assert built


def test_fixture_second(built):
    assert built == 1


def test_cache_first():
    assert c.cached()


def test_cache_second():
    assert c.cached() == 1


def test_static_cache_first():
    assert c.Box.cached()


def test_static_cache_second():
    assert c.Box.cached() == 1


def test_late_first():
    from tests import late

    assert late.VALUE


def test_late_second():
    from tests import late

    assert late.VALUE == 1


def test_early():
    assert early.VALUE == 1


def test_mode():
    assert os.environ["MODE"] == "a"


def test_text_first():
    assert source.TEXT


def test_text_second():
    assert "forbidden" not in source.TEXT


def test_map():
    assert subprocess.run([sys.executable, "scripts/check_map.py"]).returncode == 0
""",
    "tests/helper.py": "def cases():\n    return [1, 2]\n",
    "tests/test_t.py": """import subprocess
import sys
from pathlib import Path

import pytest

from assay import a, b
from tests.helper import cases

A = Path(a.__file__)


def test_constant():
    assert b.limit() == 3


def test_table():
    assert b.table() == [1]


def test_docstring():
    assert b.text() == "help"


def test_used():
    assert a.used() == 1


def test_child():
    done = subprocess.run([sys.executable, "-m", "assay.a"], capture_output=True, text=True)
    assert done.stdout == "hi\\n"


def test_source():
    assert "forbidden" not in A.read_text()


def test_folder():
    assert Path("tests/test_bad.py") not in list(Path("tests").iterdir())


@pytest.mark.parametrize("case", cases())
def test_case(case):
    assert case < 3


@pytest.mark.speed
def test_speed():
    raise AssertionError("the tracer is on")
""",
}


def run(repo: Path, *args: str, workers: int = 1) -> tuple[int, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTEST_", "COV", "TESTMON"))}
    env |= {"PYTHONPATH": "src", "PYTEST_XDIST_AUTO_NUM_WORKERS": str(workers)}
    env |= {"PYTHONDONTWRITEBYTECODE": "1"}  # two edits in one second keep the size and the mtime
    done = subprocess.run(
        [sys.executable, "scripts/affected_tests.py", *args],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
    )
    return done.returncode, done.stdout + done.stderr


def edit(repo: Path, name: str, old: str, new: str) -> None:
    text = (repo / name).read_text()
    assert old in text
    (repo / name).write_text(text.replace(old, new))


@pytest.fixture(scope="module")
def recorded(tmp_path_factory: pytest.TempPathFactory) -> Path:
    repo = tmp_path_factory.mktemp("affected") / "repo"
    for name, text in FILES.items():
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(text)
    for name in ("affected_tests.py", "affected_plugin.py"):
        shutil.copy(ROOT / "scripts" / name, repo / "scripts" / name)
    git(repo, "init", "-q")
    code, out = run(repo)
    assert code == 0 and "the whole suite, because there is no record" in out, out
    assert "26 passed" in out, out  # the test marked `speed` is left out
    assert sorted(p.name for p in (repo / affected_tests.CACHE).iterdir()) == [
        "lock",
        "state.json",
        "testmon",
    ]
    return repo


@pytest.fixture
def repo(recorded: Path, tmp_path: Path) -> Path:
    return Path(shutil.copytree(recorded, tmp_path / "copy"))


def test_no_change_runs_nothing(repo: Path) -> None:
    code, out = run(repo)
    assert code == 0 and "nothing changed" in out


@pytest.mark.parametrize(
    ("name", "old", "new", "failing"),
    [
        ("src/assay/a.py", "return 1\n", "return 2\n", "test_used"),
        ("src/assay/a.py", "LIMIT = 3", "LIMIT = 4", "test_constant"),
        ("src/assay/a.py", "return [1]", "return [2]", "test_table"),
        ("src/assay/a.py", '"""help"""', '"""other"""', "test_docstring"),
        ("src/assay/a.py", 'print("hi")', 'print("ho")', "test_child"),
        ("src/assay/a.py", 'print("hi")', 'print("hi")  # forbidden', "test_source"),
        ("tests/helper.py", "[1, 2]", "[1, 3]", "test_case[3]"),
        ("src/assay/c.py", "made():\n    return 1", "made():\n    return 2", "test_fixture_second"),
        ("src/assay/c.py", 'print("one")', 'print("two")', "test_output_second"),
        ("src/assay/c.py", "load():\n    return 1", "load():\n    return 2", "test_cache_second"),
        (
            "src/assay/c.py",
            "load_static():\n    return 1",
            "load_static():\n    return 2",
            "test_static_cache_second",
        ),
        ("tests/late.py", "return 1", "return 2", "test_late_second"),
        ("src/assay/d.py", "return 1", "return 1  # forbidden", "test_text_second"),
        ("tests/early.py", "return 1", "return 2", "test_early"),
        ("tests/conftest.py", '"a"', '"b"', "test_mode"),
        ("tests/test_x.py", "LIMIT = 1", "LIMIT = 2", "test_y"),
    ],
)
def test_the_test_a_change_breaks_is_run(
    repo: Path, name: str, old: str, new: str, failing: str
) -> None:
    edit(repo, name, old, new)
    code, out = run(repo)
    assert code == 1 and f"::{failing}" in out.partition("short test summary")[2], out


def test_a_failed_test_runs_again_until_it_passes(repo: Path) -> None:
    edit(repo, "src/assay/a.py", "return 1\n", "return 2\n")
    for _ in range(2):
        code, out = run(repo)
        assert code == 1 and "FAILED tests/test_t.py::test_used" in out, out
    edit(repo, "src/assay/a.py", "return 2\n", "return 1\n")
    code, out = run(repo)
    assert code == 0, out


def test_a_function_body_runs_few_tests_and_a_data_file_runs_all(repo: Path) -> None:
    edit(repo, "src/assay/a.py", "return 1\n", "return 2 - 1\n")
    code, out = run(repo)
    # its test, the reader of the source, and the 4 tests that start a program
    assert code == 0 and "6 passed" in out, out
    edit(repo, "data.json", "1", "2")
    code, out = run(repo)
    assert code == 0 and "because data.json changed" in out and "26 passed" in out, out


def test_quick_leaves_the_tests_that_start_a_program_for_the_next_run(repo: Path) -> None:
    edit(repo, "src/assay/a.py", 'print("hi")', 'print("ho")')
    for _ in range(2):  # the source reader runs; the child does not, and it is said each time
        code, out = run(repo, "--quick")
        assert code == 0 and "4 tests that start a program were left out" in out, out
    code, out = run(repo)
    assert code == 1 and "FAILED tests/test_t.py::test_child" in out, out


def test_a_new_test_file_runs_with_the_tests_that_list_its_folder(repo: Path) -> None:
    (repo / "tests/test_bad.py").write_text("def test_new():\n    assert True\n")
    code, out = run(repo)
    assert code == 1 and "test_folder" in out and "1 failed, 5 passed" in out, out


def test_a_new_test_file_runs_the_tests_that_start_a_program(repo: Path) -> None:
    (repo / "tests/test_unmapped.py").write_text("def test_new():\n    assert True\n")
    code, out = run(repo)
    assert code == 1 and "::test_map" in out, out


def test_a_run_without_workers_keeps_the_last_record(repo: Path) -> None:
    before = (repo / affected_tests.CACHE / "state.json").read_bytes()
    code, out = run(repo, "--all", workers=0)
    assert code == 1 and "26 passed" in out and "did not finish" in out, out
    assert (repo / affected_tests.CACHE / "state.json").read_bytes() == before


def test_two_runs_at_once_are_refused(repo: Path) -> None:
    with (repo / affected_tests.CACHE / "lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        code, out = run(repo)
    assert code == 2 and "another run" in out


def test_a_run_that_cannot_collect_keeps_the_last_record(repo: Path) -> None:
    before = (repo / affected_tests.CACHE / "state.json").read_bytes()
    edit(repo, "tests/test_t.py", "def test_used", "import missing_module\n\n\ndef test_used")
    code, out = run(repo)
    assert code != 0 and "did not finish" in out, out
    assert (repo / affected_tests.CACHE / "state.json").read_bytes() == before


OLD = """import os

X = 1


def f(a=1):
    return a


class C:
    def m(self):
        return 1
"""


@pytest.mark.parametrize(
    ("new", "same"),
    [
        (OLD.replace("return a", "return a + 1"), True),
        (OLD.replace("return 1", "return 2"), True),
        (OLD + "\n\ndef g():\n    return 2\n", True),
        (OLD + "\n\nY = {1: 'a'}\n", True),
        (OLD.replace("import os", "import os\nimport sys"), True),
        (OLD + "\n\nX = 2\n", False),  # a name that was there
        (OLD + "\n\ndef len(x):\n    return 0\n", False),  # a builtin the module may use
        (OLD + "\n\nZ = f()\n", False),  # a call may do anything
        (OLD + "\n\ndef pytest_configure():\n    return 2\n", False),
        (OLD.replace("a=1", "a=2"), False),
        (OLD.replace("X = 1", "X = 2"), False),
        (OLD.replace("X = 1\n", ""), False),
        (OLD + "    def n(self):\n        return 1\n", False),  # may override a parent's
    ],
)
def test_which_changes_no_import_can_notice(new: str, same: bool) -> None:
    assert only_adds(outline(OLD), outline(new)) is same


def test_a_new_name_may_hide_one_from_a_star_import() -> None:
    old = "from x import *\n"
    assert not only_adds(outline(old), outline(old + "\n\ndef one():\n    return 5\n"))


def test_the_body_of_a_function_an_import_calls_counts() -> None:
    new = OLD.replace("return 1", "return 2")
    assert only_adds(outline(OLD, ["C.m"]), outline(new, ["C.m"])) is False


@pytest.mark.parametrize(
    ("argv", "may"),
    [
        ([sys.executable, "-c", "pass"], True),
        (["assay", "scan"], True),
        (["/x/bin/assay", "scan"], True),
        (["sh", "-c", "cd x && assay scan"], True),
        (["uv", "run", "x"], True),
        (["pytest", "x"], True),
        (["sh", "-c", "FOO=1 assay scan"], True),
        (["sh", "-c", "time assay scan"], True),
        (["sh", "-c", "if ! assay scan; then exit 1; fi"], True),
        (["sh", "calls.sh"], True),
        (["sh", "plain.sh"], False),
        (["bash", "-c", "echo 'the assay marker'"], False),
        (["bash", "-c", "# `assay scan` writes it\ngh api x"], False),
        (["bash", "-c", "x=`assay scan`"], True),
        (["node", "names.js"], False),
        (["node", "starts.js"], True),
        (["git", "-c", "a.b=c", "rev-parse", "HEAD"], False),
        (["git", "status"], False),
        (["git", "-C", str(ROOT), "status"], True),  # it reads our files
        (["git", "-C", "hooked", "commit"], True),
    ],
)
def test_which_programs_may_run_our_code(tmp_path: Path, argv: list[str], may: bool) -> None:
    (tmp_path / "calls.sh").write_text("x=1\nexec python3 -m assay\n")
    (tmp_path / "plain.sh").write_text("gh api x\n")
    (tmp_path / "names.js").write_text("const file = 'app.py'\n")
    (tmp_path / "starts.js").write_text("import { spawn } from 'node:child_process'\n")
    (tmp_path / "hooked/.git/hooks").mkdir(parents=True)
    (tmp_path / "hooked/.git/hooks/pre-commit").write_text("assay scan\n")
    assert may_run_python(argv, str(tmp_path)) is may
