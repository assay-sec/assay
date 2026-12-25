"""app-controls S1 for real (criteria 1, 3, 6, 7). Opt-in:
`PATH=$HOME/.assay/tools/bin:$PATH uv run pytest -m real tests/test_app_controls_s1_real.py`.

Needs the network (the Semgrep registry) and an installed Semgrep; skipped with a reason when the
registry cannot be reached."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from assay import rules
from assay.redact import Redactor
from assay.runner import run_binary
from assay.tools import semgrep
from assay.tools.base import ToolContext

pytestmark = pytest.mark.real

VULN = 'import os\n\neval(os.environ["x"])\n'


@pytest.fixture
def pinned() -> dict:
    """The two default rulesets, downloaded for real into this test's own assay home."""
    try:
        return rules.fetch_all(list(rules.DEFAULT_RULESETS))
    except rules.RulesError as exc:
        pytest.skip(f"the Semgrep registry is not reachable: {exc}")


def _ctx(tmp_path: Path) -> ToolContext:
    root = tmp_path / "t"
    root.mkdir()
    (root / "a.py").write_text(VULN, encoding="utf-8")
    work = tmp_path / "w"
    work.mkdir()
    return ToolContext(root, False, False, False, False, run_binary, Redactor(), work)


def test_install_downloads_both_default_rulesets_and_records_the_lock(pinned: dict) -> None:
    lock = json.loads(rules.lock_path().read_text())["rulesets"]
    assert set(lock) == {"p/default", "p/owasp-top-ten"}
    assert lock["p/default"]["rules"] > 900 and lock["p/owasp-top-ten"]["rules"] > 400
    for entry in lock.values():
        assert len(entry["sha256"]) == 64 and entry["fetched"].startswith("20")
        assert (rules.lock_path().parent / entry["file"]).is_file()


def test_a_scan_loads_the_local_copies(pinned: dict, tmp_path: Path) -> None:
    result = semgrep.run(_ctx(tmp_path))
    assert result.status == "ran", result.reason
    note = next(n for n in result.notes if n.startswith("rules:"))
    assert note.count("@") == 2 and "unpinned" not in note
    assert any("eval" in (f.rule_id or "") for f in result.findings)
    # the registry's own rule id: Semgrep prefixes the path of a rule file, the adapter strips it
    assert "python.lang.security.audit.eval-detected.eval-detected" in {
        f.rule_id for f in result.findings
    }
    assert not any("semgrep-rules" in (f.rule_id or "") for f in result.findings)
    ids = [f.id for f in result.findings]
    assert len(ids) == len(set(ids))  # one finding per id, whichever pack held the rule


def test_a_changed_rule_file_fails_semgrep_without_a_download(pinned: dict, tmp_path: Path) -> None:
    lock = json.loads(rules.lock_path().read_text())["rulesets"]
    victim = rules.lock_path().parent / lock["p/owasp-top-ten"]["file"]
    original = victim.read_bytes()
    victim.write_bytes(original + b"\n# edited\n")
    try:
        result = semgrep.run(_ctx(tmp_path))
    finally:
        victim.write_bytes(original)
    assert result.status == "failed"
    assert "ruleset p/owasp-top-ten changed since install" in (result.reason or "")


ODD_WORK = ".we ird.dir é/a b_c-1"


def _registry_run(tmp_path: Path) -> list[tuple[str, str]]:
    """`--config p/default` straight from the registry (no lock, no copy): the ids a pinned run
    must reproduce."""
    tmp_path.mkdir()
    ctx = _ctx(tmp_path)
    argv = semgrep.argv(ctx.scope, False, False, False, ["p/default"])
    out = ctx.runner(argv, cwd=ctx.target)
    if out.rc not in (0, 1):
        pytest.skip(f"the registry run failed: {out.stderr[-200:]}")
    return sorted((f.rule_id or "", f.id) for f in semgrep.parse(out.stdout))


def test_ids_are_the_registry_ids_in_an_odd_work_folder(pinned: dict, tmp_path: Path) -> None:
    """The id-stability proof: a work folder with a space, a leading dot, a dot and a non-ASCII
    character gives the same rule ids and finding ids as the unpinned registry run."""
    registry = _registry_run(tmp_path / "reg")
    root = tmp_path / "pin"
    root.mkdir()
    ctx = _ctx(root)
    odd = tmp_path / ODD_WORK
    odd.mkdir(parents=True)
    ctx.workdir = odd
    ctx.semgrep_rulesets = ["p/default"]
    result = semgrep.run(ctx)
    assert result.status == "ran", result.reason
    note = next(n for n in result.notes if n.startswith("rules:"))
    assert "unpinned" not in note  # these ids came from the pinned copy
    got = sorted((f.rule_id or "", f.id) for f in result.findings)
    assert got and got == registry
    assert not any(rules.PIN_MARKER in r or "weird" in r for r, _i in got)
