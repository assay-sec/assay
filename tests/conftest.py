"""Shared test doubles: a runner that answers each binary with a recorded output."""

from __future__ import annotations

import io
import json
import os
import subprocess
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import pytest

# typer reads these when it is imported and colours the help text the tests look into: a CI runner
# sets them, a terminal does not
for _name in ("GITHUB_ACTIONS", "FORCE_COLOR", "PY_COLORS"):
    os.environ.pop(_name, None)

from assay.config import ScanOptions  # noqa: E402
from assay.runner import Outcome, run_binary  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"

Handler = Callable[[list[str]], Outcome]


def fixture(*parts: str) -> str:
    return (FIXTURES.joinpath(*parts)).read_text(encoding="utf-8")


def arg_after(argv: Sequence[str], flag: str) -> str:
    return argv[list(argv).index(flag) + 1]


@dataclass
class FakeRunner:
    """Answers `argv[0]` with a handler; `git` runs for real (tests make throwaway repos). A
    binary with no handler is "not installed"."""

    handlers: dict[str, Handler] = field(default_factory=dict)
    calls: list[list[str]] = field(default_factory=list)
    envs: list[Mapping[str, str] | None] = field(default_factory=list)

    def __call__(
        self,
        argv: Sequence[str],
        *,
        cwd: Path | None = None,
        timeout: float = 0,
        extra_env: Mapping[str, str] | None = None,
    ) -> Outcome:
        argv = list(argv)
        self.calls.append(argv)
        self.envs.append(extra_env)
        if argv[0] == "git":
            return run_binary(argv, cwd=cwd, extra_env=extra_env)
        handler = self.handlers.get(argv[0])
        if handler is None:
            return Outcome(127, "", f"{argv[0]}: not installed", missing=True)
        return handler(argv)


def trivy_handler(fs_json: str, rc: int = 0, stderr: str = "") -> Handler:
    def handle(argv: list[str]) -> Outcome:
        if argv[1] == "--version":
            return Outcome(0, "Version: 0.74.0\n")
        return Outcome(rc, fs_json if rc == 0 else "", stderr)

    return handle


def gitleaks_handler(report_json: str, rc: int = 2, stderr: str = "") -> Handler:
    def handle(argv: list[str]) -> Outcome:
        if argv[1] == "version":
            return Outcome(0, "8.30.1\n")
        if rc in (0, 2):
            Path(arg_after(argv, "--report-path")).write_text(report_json, encoding="utf-8")
        return Outcome(rc, "", stderr)

    return handle


EMPTY_TRIVY = json.dumps({"SchemaVersion": 2, "Results": []})


def default_handlers() -> dict[str, Handler]:
    return {
        "trivy": trivy_handler(fixture("trivy", "fs.json")),
        "gitleaks": gitleaks_handler(fixture("gitleaks", "git.json")),
    }


def git(repo: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", "-C", str(repo), "-c", "user.email=t@t", "-c", "user.name=t", *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return done.stdout.strip()


@pytest.fixture
def plain_dir(tmp_path: Path) -> Path:
    target = tmp_path / "target"
    target.mkdir()
    (target / "app.js").write_text("console.log(1)\n")
    return target


@pytest.fixture(autouse=True)
def _assay_home(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Every test gets its own `~/.assay/`: nothing touches the real one."""
    home = tmp_path_factory.mktemp("assay-home") / ".assay"
    monkeypatch.setenv("ASSAY_HOME", str(home))
    monkeypatch.delenv("ASSAY_CACHE_DIR", raising=False)
    return home


@pytest.fixture(autouse=True)
def _tools_may_start() -> Iterator[None]:
    """The stop flag of `terminate_children` is process-wide: no test may leak it to the next."""
    from assay.runner import resume_children

    resume_children()
    yield
    resume_children()


@pytest.fixture(autouse=True)
def _no_real_schedule_read(monkeypatch: pytest.MonkeyPatch) -> None:
    """`assay doctor` reads the alerts schedule (a plist or `crontab -l`): never the real ones."""
    monkeypatch.setattr("assay.doctor.alerts_schedule_status", lambda: {"installed": False})


@pytest.fixture(autouse=True)
def _mcp_roots(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The MCP server reads only inside its roots (AD-276): every test's temp folder is one."""
    monkeypatch.setenv("ASSAY_MCP_ROOTS", str(tmp_path))


@pytest.fixture
def git_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    (repo / "config.ini").write_text("x = 1\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "first")
    return repo


@dataclass
class CliRun:
    code: int
    out: str
    err: str


def run_cli(
    opts: ScanOptions, runner: FakeRunner, given: set[str] | None = None, **deps_kw: object
) -> CliRun:
    from assay.cli import run_scan
    from assay.scan import Deps

    out, err = io.StringIO(), io.StringIO()
    deps_kw.setdefault("code_analysis", False)  # S1 tests serve OSV only; S3 tests opt in
    deps_kw.setdefault("dependency_policy", False)  # the registry lookups: tests opt in
    code = run_scan(opts, given or set(), Deps(runner=runner, **deps_kw), stdout=out, stderr=err)
    return CliRun(code, out.getvalue(), err.getvalue())


# -- sqlmap-dast fixtures (tests/test_sq_s2.py, test_sq_s4.py) -----------------------------------


@pytest.fixture
def sq_recipe(tmp_path: Path) -> Path:
    from tests.test_s5_dynamic import ASSAY_YAML, COMPOSE

    target = tmp_path / "app"
    (target / "init").mkdir(parents=True)
    (target / "compose.yaml").write_text(COMPOSE)
    (target / "assay.yaml").write_text(ASSAY_YAML)
    return target


@pytest.fixture
def sq_tree(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    from assay.tools import sqlmap as sm

    home = tmp_path / "home"
    monkeypatch.setenv("ASSAY_HOME", str(home))
    pkg = home / "tools" / "sqlmap" / sm.PINNED_VERSION / "lib" / "python3.12"
    pkg = pkg / "site-packages" / "sqlmap"
    pkg.mkdir(parents=True)
    (pkg / "sqlmap.py").write_text("# fake tree\n")
    return pkg


# -- the maintainers' planning notes -------------------------------------------------------------

NOTES = Path(__file__).resolve().parent.parent / ".specs"


@pytest.hookimpl(wrapper=True)
def pytest_runtest_call(item: pytest.Item) -> Iterator[None]:
    """Some tests check the maintainers' own notes, which are not in the public repository. They
    run where the notes exist and are skipped, by name, in any other checkout."""
    try:
        return (yield)
    except FileNotFoundError as exc:
        missing = Path(str(exc.filename or ""))
        if NOTES in missing.parents and not NOTES.is_dir():
            pytest.skip("the planning notes are not part of this checkout")
        raise


@pytest.fixture
def new_docker_objects() -> Callable[[], set[str]]:
    """The containers, networks and volumes named `assay-*` made since the test began. What an
    older run left on this machine is not this test's."""

    def listed() -> set[str]:
        found: set[str] = set()
        for what in (["ps", "-a"], ["network", "ls"], ["volume", "ls"]):
            argv = ["docker", *what, "--filter", "name=assay-", "-q"]
            found |= set(run_binary(argv).stdout.split())
        return found

    before = listed()
    return lambda: listed() - before
