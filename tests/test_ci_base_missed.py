"""ci-ready: what the scan of the base missed is not what the change introduced, and a machine
without the kernel sandbox of GuardDog. Git is real, the scanners are fakes."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from assay import cli
from assay.base_missed import FIELD, candidates, recorded
from assay.runner import Outcome
from assay.scan import Deps
from assay.tools import supply_chain
from tests.conftest import FakeRunner, git
from tests.test_sc_s3 import GUARDDOG_JSON, Registry, ctx, npm_target, npm_url, sri, tgz

BAD = "eval(x)\n"


class Semgrep(FakeRunner):
    """One `high` finding per `*.py` file with `eval(`. In the base checkout a rule times out on
    the files of `lost`, so their findings are missing there, as on a busy machine."""

    lost: tuple[str, ...] = ()
    base_fails = False
    broken: tuple[tuple[str, str], ...] = ()  # (error type, path) in the scan of the head

    def __call__(self, argv, *, cwd=None, timeout=0, extra_env=None) -> Outcome:
        if argv[0] != "semgrep":
            return super().__call__(argv, cwd=cwd, timeout=timeout, extra_env=extra_env)
        if "--version" in argv:
            return Outcome(0, "1.176.0\n")
        root = Path(cwd)
        in_base = "assay-base-" in str(root)
        if in_base and self.base_fails:
            return Outcome(2, "", "boom")
        results, scanned = [], []
        broken = () if in_base else self.broken
        errors = [{"type": kind, "path": path, "level": "warn"} for kind, path in broken]
        for file in sorted(root.rglob("*.py")):
            path = file.relative_to(root).as_posix()
            scanned.append(path)
            if in_base and path in self.lost:
                errors.append({"type": "Timeout", "path": path, "rule_id": "r", "level": "warn"})
            elif "eval(" in file.read_text():
                extra = {"message": "eval", "severity": "ERROR", "lines": BAD, "metadata": {}}
                where = {"start": {"line": 1, "col": 1}, "end": {"line": 1, "col": 8}}
                results.append({"check_id": "r", "path": path, **where, "extra": extra})
        doc = {"version": "1.176.0", "results": results, "errors": errors}
        return Outcome(0, json.dumps({**doc, "paths": {"scanned": scanned, "skipped": []}}))


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """main has one old problem in vendor.py; the branch adds a clean file."""
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    (repo / "vendor.py").write_text(BAD)
    (repo / ".gitignore").write_text("build/\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "base")
    git(repo, "switch", "-qc", "feature")
    (repo / "new.py").write_text("x = 1\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "feature")
    return repo


@pytest.fixture
def scan(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    runner = Semgrep()
    runner.lost = ("vendor.py",)
    monkeypatch.setattr(
        cli, "Deps", lambda: Deps(runner=runner, code_analysis=False, dependency_policy=False)
    )

    def run(repo: Path, *args: str):
        out, base = tmp_path / "f.json", tmp_path / "base.json"
        argv = ["scan", str(repo), "--out", str(out), "--tools", "semgrep", "--no-cache"]
        argv += ["--baseline-ref", "main", "--baseline-out", str(base), "--fail-on", "medium"]
        result = CliRunner().invoke(cli.app, [*argv, *args])
        return result.exit_code, json.loads(out.read_text()), result.output

    run.runner = runner  # type: ignore[attr-defined]
    return run


def test_an_old_problem_the_base_scan_missed_does_not_fail_the_change(repo: Path, scan) -> None:
    code, doc, output = scan(repo)
    assert code == 0, output
    assert doc["run"]["baseline"]["introduced"] == 0
    assert doc["run"]["baseline"]["new_ids"] == []
    assert [f["location"]["path"] for f in doc["findings"]] == ["vendor.py"]  # still listed
    assert doc["run"]["baseline"][FIELD] == [doc["findings"][0]["id"]]
    assert "1 finding(s) in files identical to the base were missed" in output


def test_the_comment_says_it_and_does_not_list_it_as_new(repo: Path, scan, tmp_path: Path) -> None:
    scan(repo)
    out = tmp_path / "comment.md"
    argv = ["pr-comment", str(tmp_path / "f.json"), "--baseline", str(tmp_path / "base.json")]
    result = CliRunner().invoke(cli.app, [*argv, "--out", str(out)])
    assert result.exit_code == 0, result.output
    text = out.read_text()
    assert "### New (" not in text
    assert "1 finding(s) in files identical to the base were missed" in text
    assert "Unchanged: 1" in text


@pytest.mark.parametrize("commit", [True, False])
def test_a_file_the_change_touched_is_new(repo: Path, scan, commit: bool) -> None:
    (repo / "vendor.py").write_text(BAD + "y = 2\n")
    if commit:
        git(repo, "commit", "-qam", "touch")
    code, doc, output = scan(repo)
    assert code == 1, output
    assert doc["run"]["baseline"]["introduced"] == 1
    assert FIELD not in doc["run"]["baseline"]


def test_a_new_file_and_a_file_git_does_not_track_are_new(repo: Path, scan) -> None:
    (repo / "new.py").write_text(BAD)
    git(repo, "commit", "-qam", "problem")
    (repo / "untracked.py").write_text(BAD)
    code, doc, output = scan(repo)
    assert code == 1, output
    new = set(doc["run"]["baseline"]["new_ids"])
    paths = {f["location"]["path"] for f in doc["findings"] if f["id"] in new}
    assert paths == {"new.py", "untracked.py"}  # and not vendor.py


def test_a_link_in_place_of_the_file_is_new(repo: Path, scan) -> None:
    (repo / "copy").write_text(BAD)
    (repo / "vendor.py").unlink()
    (repo / "vendor.py").symlink_to("copy")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "link")
    code, doc, output = scan(repo)
    assert code == 1, output
    assert doc["run"]["baseline"]["introduced"] == 1


@pytest.mark.parametrize("name", [".gitignore", ".semgrepignore", "assay.yaml"])
def test_a_changed_scan_configuration_leaves_it_new(repo: Path, scan, name: str) -> None:
    (repo / name).write_text("fail_on: medium\n" if name == "assay.yaml" else "other/\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "config")
    code, doc, output = scan(repo)
    assert code == 1, output
    assert doc["run"]["baseline"]["introduced"] == 1


def test_an_engine_that_failed_on_the_whole_base_leaves_it_new(repo: Path, scan) -> None:
    scan.runner.base_fails = True
    code, doc, output = scan(repo)
    assert code == 1, output
    assert doc["run"]["baseline"]["introduced"] == 1


@pytest.mark.parametrize("also", [(), (("Timeout", "vendor.py"), ("Timeout", "a.py"))])
def test_a_file_the_scan_of_the_change_could_not_analyse_stays_new(repo: Path, scan, also) -> None:
    """The notice names the first file only: an unchanged one must not hide the new one."""
    git(repo, "switch", "-q", "main")
    (repo / "a.py").write_text("a = 1\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "a")
    git(repo, "switch", "-q", "feature")
    git(repo, "rebase", "-q", "main")
    scan.runner.lost = ()
    scan.runner.broken = (("Syntax error", "new.py"), *also)
    _code, doc, output = scan(repo)
    notice = [f for f in doc["findings"] if f["rule_id"] == "semgrep-incomplete-analysis"]
    assert notice[0]["location"]["path"] == ("a.py" if also else "new.py")
    assert doc["run"]["baseline"]["new_ids"] == [notice[0]["id"]], output


def test_only_findings_of_the_per_file_engines_qualify() -> None:
    def finding(fid: str, kind: str, *tools: str, line: int | None = 1) -> dict:
        sources, where = [{"tool": t} for t in tools], {"path": "a.py", "line": line}
        return {"id": fid, "kind": kind, "sources": sources, "location": where}

    tools = ("semgrep", "codeql", "gitleaks")
    base = {"findings": [{"id": "old"}], "coverage": [{"tool": t, "status": "ran"} for t in tools]}
    found = [
        finding("old", "sast", "semgrep"),
        finding("yes", "sast", "semgrep"),
        finding("notice", "sast", "semgrep", line=None),
        finding("crossfile", "sast", "codeql"),
        finding("both", "sast", "semgrep", "codeql"),
        finding("secret", "secret", "gitleaks"),
    ]
    assert candidates(base, found, set(tools)) == {"yes": "a.py"}
    assert candidates(base, found, {"codeql"}) == {}


def test_the_record_is_only_good_for_its_own_base() -> None:
    doc = {"run": {"baseline": {"commit": "a" * 40, FIELD: ["x"]}}}
    assert recorded({"target": {"commit": "a" * 40}}, doc) == {"x"}
    assert recorded({"target": {"commit": "b" * 40}}, doc) == frozenset()
    assert recorded({}, {"run": {"baseline": {"commit": None, FIELD: ["x"]}}}) == frozenset()


# -- GuardDog without its kernel sandbox -----------------------------------------------------------

NO_SANDBOX = (
    "ERROR: Kernel-level sandbox is not available on this platform. "
    "Use --no-sandbox to scan without it.\n"
)


def guarddog(answer: Outcome) -> FakeRunner:
    def handle(argv: list[str]) -> Outcome:
        return Outcome(0, "guarddog, version 3.2.0\n") if argv[1] == "--version" else answer

    return FakeRunner({"guarddog": handle})


def packages(tmp_path: Path) -> tuple[Path, Registry]:
    pkg = tgz({"index.js": "fetch('https://discord.com/api/webhooks/123456/abc-DEF')\n"})
    reg = Registry({npm_url("p", "1.0.0"): pkg})
    return npm_target(tmp_path, {"p": ("1.0.0", sri(pkg))}), reg


def test_no_kernel_sandbox_is_said_and_the_other_checks_still_run(tmp_path: Path) -> None:
    target, reg = packages(tmp_path)
    runner = guarddog(Outcome(1, "", NO_SANDBOX))
    run = supply_chain.run(ctx(target, reg, tmp_path, runner))
    assert run.status == "ran"
    assert any("partly skipped: guarddog: not run: this kernel" in n for n in run.notes)
    assert [f.rule_id for f in run.findings] == ["assay-exfil-discord-webhook"]
    assert not any("--no-sandbox" in call for call in runner.calls)  # never turned off


def test_an_analysis_without_guarddog_is_not_reused_where_it_can_run(tmp_path: Path) -> None:
    target, reg = packages(tmp_path)
    supply_chain.run(ctx(target, reg, tmp_path, guarddog(Outcome(1, "", NO_SANDBOX))))
    run = supply_chain.run(ctx(target, reg, tmp_path, guarddog(Outcome(0, GUARDDOG_JSON))))
    assert "guarddog-threat-filesystem-read" in {f.rule_id for f in run.findings}


def test_a_failed_analyzer_is_not_blamed_on_the_registry(tmp_path: Path) -> None:
    target, reg = packages(tmp_path)
    run = supply_chain.run(ctx(target, reg, tmp_path, guarddog(Outcome(1, "", "Traceback: boom"))))
    assert run.status == "failed"
    assert "the analyzer failed" in (run.reason or "") and "boom" in (run.reason or "")
    assert "registry" not in (run.reason or "")
