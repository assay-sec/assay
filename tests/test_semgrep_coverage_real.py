"""semgrep-coverage for real (criteria 1-3, 15, 16). Opt-in:
`uv run pytest -m real tests/test_semgrep_coverage_real.py`.

Semgrep needs the network (the `p/default` rules); Opengrep needs `assay install --tools opengrep`
and its test is skipped when the binary is absent."""

from __future__ import annotations

from pathlib import Path

import pytest

from assay.installer import run_install
from assay.redact import Redactor
from assay.runner import run_binary
from assay.tools import opengrep, semgrep, sg_coverage
from assay.tools.base import ToolContext, ToolRun, version_of

pytestmark = pytest.mark.real

VULN = 'import os\n\neval(os.environ["x"])\n'


def trap_repo(root: Path, semgrepignore: bool = False) -> Path:
    for name in ("src", "tests", "vendor"):
        (root / name).mkdir(parents=True)
        (root / name / "a.py").write_text(VULN, encoding="utf-8")
    (root / "big.min.py").write_text("x=1\n" * 600_000 + "eval(input())\n", encoding="utf-8")
    assert (root / "big.min.py").stat().st_size > 2_000_000
    (root / "bad.py").write_text("def (:\n eval(x\n", encoding="utf-8")
    if semgrepignore:
        (root / ".semgrepignore").write_text("src/\n", encoding="utf-8")
    return root


def run_tool(mod, name: str, root: Path, work: Path, harden: bool, scope=None) -> ToolRun:
    work.mkdir(exist_ok=True)
    pin_ok = mod.ignore_flag_allowed(run_binary)
    installed = version_of(run_binary, [name, "--version"])
    plan = sg_coverage.default_plan(name, root, harden, pin_ok, installed, mod.pinned_version())
    ctx = ToolContext(
        root, False, False, False, False, run_binary, Redactor(), work, harden_tool_config=harden
    )
    if scope is not None:
        ctx.scope = scope
    setattr(ctx, f"{name}_ignore_off", harden and pin_ok)
    setattr(ctx, f"{name}_default", plan)
    return mod.run(ctx)


def paths_of(run: ToolRun) -> set[str]:
    return {f.location["path"] for f in run.findings if f.kind == "sast"}


def test_semgrep_reads_tests_and_vendor_in_both_modes(tmp_path: Path) -> None:  # criteria 1, 2, 15
    root = trap_repo(tmp_path / "t")
    normal = run_tool(semgrep, "semgrep", root, tmp_path / "w1", False)
    hardened = run_tool(semgrep, "semgrep", root, tmp_path / "w2", True)
    for run in (normal, hardened):
        assert run.status == "ran", run.reason
        want = {"src/a.py", "tests/a.py", "vendor/a.py"}
        assert want <= paths_of(run), paths_of(run)
        assert not any(n.startswith("built-in ignore: ON") for n in run.notes), run.notes
    assert paths_of(normal) - {"big.min.py"} == paths_of(hardened) - {"big.min.py"}
    assert any(n.startswith("errors:") and "Syntax error" in n for n in normal.notes), normal.notes
    # the 2.4 MB file is read now (5 MB cap). On a busy machine the rule time limit stops it, and
    # that is said; on a free one its last line is a finding. It is never lost in silence.
    timed_out = any(n.startswith("errors:") and "Timeout" in n for n in normal.notes)
    assert timed_out or "big.min.py" in paths_of(normal), normal.notes
    assert [f.rule_id for f in normal.unfiltered] == ["semgrep-incomplete-analysis"]
    assert f"incomplete: {2 if timed_out else 1} files not fully analysed" in normal.notes


def test_own_root_semgrepignore_is_honoured_only_when_not_hardened(tmp_path: Path) -> None:  # 3
    root = trap_repo(tmp_path / "t", semgrepignore=True)
    normal = run_tool(semgrep, "semgrep", root, tmp_path / "w1", False)
    hardened = run_tool(semgrep, "semgrep", root, tmp_path / "w2", True)
    assert paths_of(normal) >= {"tests/a.py", "vendor/a.py"}
    assert "src/a.py" not in paths_of(normal)
    assert {"src/a.py", "tests/a.py", "vendor/a.py"} <= paths_of(hardened)


def test_size_cap_is_reported_when_a_file_is_over_it(tmp_path: Path) -> None:  # criteria 7, 15
    root = trap_repo(tmp_path / "t")
    (root / "huge.py").write_text("y=2\n" * 1_300_000, encoding="utf-8")  # > 5,000,000 bytes
    run = run_tool(semgrep, "semgrep", root, tmp_path / "w", False)
    assert run.status == "ran", run.reason
    skipped = next(n for n in run.notes if n.startswith("skipped files:"))
    assert "exceeded_size_limit 1" in skipped, run.notes
    assert any("huge.py" in n for n in run.notes if n.startswith("skipped sample:"))


@pytest.fixture(scope="module")
def opengrep_home(tmp_path_factory: pytest.TempPathFactory) -> Path | None:
    """A home with the pinned Opengrep and its rules; None (the test skips) when the install fails,
    for instance without a network."""
    home = tmp_path_factory.mktemp("home")
    mp = pytest.MonkeyPatch()
    mp.setenv("ASSAY_HOME", str(home))
    lines: list[str] = []
    code = run_install(["opengrep"], with_images=False, force=False, say=lines.append)
    mp.undo()
    return home if code == 0 else None


def test_opengrep_reads_tests_and_vendor_and_reports_partial_parsing(
    tmp_path: Path, opengrep_home: Path | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    if opengrep_home is None:
        pytest.skip("opengrep is not installed and could not be (assay install --tools opengrep)")
    monkeypatch.setenv("ASSAY_HOME", str(opengrep_home))
    root = trap_repo(tmp_path / "t")
    normal = run_tool(opengrep, "opengrep", root, tmp_path / "w1", False)
    hardened = run_tool(opengrep, "opengrep", root, tmp_path / "w2", True)
    assert normal.status == "ran", normal.reason
    assert paths_of(normal) == paths_of(hardened)
    assert paths_of(normal) >= {"tests/a.py", "vendor/a.py"}, paths_of(normal)
    assert any("PartialParsing" in n for n in normal.notes), normal.notes
    assert [f.rule_id for f in normal.unfiltered] == ["opengrep-incomplete-analysis"]


def git_repo(root: Path) -> Path:
    import subprocess

    root.mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    (root / "a.py").write_text(VULN, encoding="utf-8")
    assert list((root / ".git" / "hooks").glob("*.sample"))
    return root


@pytest.mark.parametrize("harden", [False, True])
def test_a_plain_git_checkout_has_no_incomplete_finding(tmp_path: Path, harden: bool) -> None:  # F1
    plain = run_tool(semgrep, "semgrep", trap_free(tmp_path / "p"), tmp_path / "w0", harden)
    root = git_repo(tmp_path / "g")
    run = run_tool(semgrep, "semgrep", root, tmp_path / "w1", harden)
    assert run.status == "ran", run.reason
    assert run.unfiltered == [], run.notes
    assert not any(n.startswith(("skipped files", "incomplete", "errors")) for n in run.notes)
    assert paths_of(run) == paths_of(plain) == {"a.py"}


def trap_free(root: Path) -> Path:
    root.mkdir(parents=True)
    (root / "a.py").write_text(VULN, encoding="utf-8")
    return root


def test_a_worktree_git_file_is_not_scanned(tmp_path: Path) -> None:  # F1
    import subprocess

    main = git_repo(tmp_path / "main")
    git = ["git", "-c", "user.email=a@b", "-c", "user.name=n"]
    subprocess.run([*git, "-C", str(main), "add", "."], check=True)
    subprocess.run([*git, "-C", str(main), "commit", "-qm", "x"], check=True)
    wt = tmp_path / "wt"
    subprocess.run([*git, "-C", str(main), "worktree", "add", "-q", str(wt), "-b", "b"], check=True)
    assert (wt / ".git").is_file()
    run = run_tool(semgrep, "semgrep", wt, tmp_path / "w", False)
    assert run.status == "ran", run.reason
    assert run.unfiltered == [] and paths_of(run) == {"a.py"}, run.notes
    assert not any(n.startswith(("skipped files", "incomplete")) for n in run.notes), run.notes


def test_include_scope_is_not_counted_and_an_unreadable_file_is_incomplete(
    tmp_path: Path,
) -> None:  # F3
    from assay.scope import Scope

    root = trap_free(tmp_path / "t")
    (root / "src").mkdir()
    (root / "src" / "b.py").write_text(VULN, encoding="utf-8")
    run = run_tool(semgrep, "semgrep", root, tmp_path / "w1", False, Scope(include=("src/**",)))
    assert run.status == "ran", run.reason
    assert paths_of(run) == {"src/b.py"}
    assert not any(n.startswith("skipped files") for n in run.notes), run.notes
    assert run.unfiltered == []
    locked = root / "locked.py"
    locked.write_text(VULN, encoding="utf-8")
    locked.chmod(0)
    try:
        run = run_tool(semgrep, "semgrep", root, tmp_path / "w2", False)
    finally:
        locked.chmod(0o644)
    assert any("insufficient_permissions 1" in n for n in run.notes), run.notes
    assert "incomplete: 1 files not fully analysed" in run.notes
    found = run.unfiltered[0]
    assert found.location["path"] == "locked.py" and found.severity == "medium"  # 1 of 3: 33%
