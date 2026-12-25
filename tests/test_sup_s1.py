"""suppressions S1 (criteria 1-23): `assay suppress add|list|remove` for one finding, its effect
on the gate, expiry, fail-closed loading and the trust rule. Values come from the plan."""

from __future__ import annotations

import builtins
import io
import json
import re
import stat
from pathlib import Path
from typing import Any

import pytest
from jsonschema import validate as schema_validate

import assay.cli_suppress as cli_suppress
import assay.suppress as sup
from assay.output import schema_path
from tests.sup_support import (
    LEAK,
    NOW,
    add_finding,
    day,
    entries,
    latest_document,
    make_finding,
    make_repo,
    scan,
    suppress,
)

HIGH = make_finding(1, "high")
OTHER = make_finding(2, "high")


@pytest.fixture(autouse=True)
def _clock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sup, "utc_now", lambda: NOW)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    path = make_repo(tmp_path)
    scan(path, [HIGH, OTHER, make_finding(3, "medium")])  # a run for `suppress add` to read
    return path


def test_c01_add_writes_the_entry_outside_the_target(repo: Path):
    result = add_finding(repo, HIGH, "--until", day(30))
    assert result.exit_code == 0, result.output
    key = sup.default_file(repo)
    assert key.parent == sup.assay_home() / "suppressions"
    assert re.fullmatch(r"proj-[0-9a-f]{12}\.json", key.name)
    assert not (repo / ".assay" / "suppressions.json").exists()
    entry = entries(repo)[0]
    sid = entry["id"]
    assert re.fullmatch(r"sup-[0-9a-f]{10}", sid)
    assert result.stdout.strip() == f"{sid}  accepted  finding:{HIGH.id}  until {day(30)}"
    data = json.loads(key.read_text())
    assert data["version"] == 1 and data["repo"] == str(repo.resolve())
    assert entry["created"] == day(0) and entry["via"] == "cli"
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    assert key.read_text().endswith("\n")


@pytest.mark.parametrize(("size", "ok"), [(9, False), (10, True), (500, True), (501, False)])
def test_c02_reason_length(repo: Path, size: int, ok: bool):
    result = suppress(
        repo, "add", "--finding", HIGH.id, "--status", "false_positive", "--reason", "x" * size
    )
    assert (result.exit_code == 0) is ok
    if not ok:
        assert result.exit_code == 2
        assert "a suppression needs a reason of 10 to 500 characters" in result.stderr
        assert entries(repo) == []


def test_c02_missing_reason_and_padding_is_stripped(repo: Path):
    assert suppress(repo, "add", "--finding", HIGH.id, "--status", "accepted").exit_code == 2
    padded = "   " + "x" * 5 + "   "
    result = suppress(repo, "add", "--finding", HIGH.id, "--status", "accepted", "--reason", padded)
    assert result.exit_code == 2 and entries(repo) == []


def test_c03_unknown_finding(repo: Path):
    result = suppress(
        repo, "add", "--finding", "f" * 16, "--status", "accepted", "--reason", "x" * 12
    )
    assert result.exit_code == 2
    assert f"unknown finding {'f' * 16}: it is in no run of {repo.resolve()}/.assay/runs/" in (
        result.stderr
    )


def test_c04_verified_credential_refused_but_needs_validation_ok(tmp_path: Path):
    repo = make_repo(tmp_path)
    live = make_finding(7, "high", "secret", "confirmed")
    unsure = make_finding(8, "high", "secret", "needs_validation")
    scan(repo, [live, unsure])
    refused = add_finding(repo, live)
    assert refused.exit_code == 2
    assert "a verified credential cannot be suppressed: rotate it" in refused.stderr
    assert add_finding(repo, unsure).exit_code == 0


def test_c05_default_expiry_and_never(repo: Path):
    add_finding(repo, HIGH)
    assert entries(repo)[0]["until"] == day(90)
    never = add_finding(repo, OTHER, "--until", "never")
    assert never.exit_code == 2 and "an accepted risk needs an expiry date" in never.stderr
    add_finding(repo, OTHER, "--until", "never", status="false_positive")
    by = {e["scope"]["finding"]: e for e in entries(repo)}
    assert by[OTHER.id]["until"] is None
    add_finding(repo, make_finding(3, "medium"), status="false_positive")
    by = {e["scope"]["finding"]: e for e in entries(repo)}
    assert by[make_finding(3).id]["until"] is None  # a false positive has no default expiry


@pytest.mark.parametrize(
    ("until", "ok"),
    [
        ("2026-11-19", False),
        ("2026-11-20", True),
        ("2027-11-20", True),
        ("2027-11-21", False),
        ("2026-02-30", False),
        ("tomorrow", False),
        ("2026-1-5", False),
    ],
)
def test_c06_until_window(repo: Path, until: str, ok: bool):
    result = add_finding(repo, HIGH, "--until", until)
    assert (result.exit_code == 0) is ok
    if not ok:
        assert result.exit_code == 2
        assert "--until must be a date from today to 365 days ahead" in result.stderr


def test_c07_owner_default_cut_and_masked(repo: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(sup, "_os_user", lambda: "alice")
    add_finding(repo, HIGH)
    assert entries(repo)[0]["owner"] == "alice"
    add_finding(repo, OTHER, "--owner", "o" * 100)
    assert len(next(e for e in entries(repo) if e["scope"]["finding"] == OTHER.id)["owner"]) == 64
    add_finding(repo, make_finding(3, "medium"), "--owner", LEAK)
    assert LEAK not in sup.default_file(repo).read_text()


def test_c08_confirmation_on_a_terminal_and_yes_elsewhere(
    repo: Path, monkeypatch: pytest.MonkeyPatch
):
    args = ["--finding", HIGH.id, "--status", "accepted", "--reason", "reviewed by the team"]
    no_yes = suppress(repo, "add", *args, yes=False)
    assert no_yes.exit_code == 2 and "confirmation needed: pass --yes" in no_yes.stderr
    assert entries(repo) == []
    monkeypatch.setattr(cli_suppress, "_is_tty", lambda: True)
    from assay.cli import app
    from tests.sup_support import CLI

    argv = ["suppress", "add", *args, "--repo", str(repo)]
    declined = CLI.invoke(app, argv, input="n\n")
    assert declined.exit_code == 0 and entries(repo) == []
    assert f'Suppress {sup.scope_id({"finding": HIGH.id})} "finding 1" (high) until' in (
        declined.stdout
    )
    assert "[y/N]" in declined.stdout
    assert CLI.invoke(app, argv, input="y\n").exit_code == 0
    assert len(entries(repo)) == 1


WRITERS = frozenset({"add_entry", "remove_entry", "prepare_add"})
PRIVATE = "_write"  # many modules have their own `_write`: it counts only beside a suppress import


def _folded(node: Any) -> str | None:
    """The text of a constant or of `'a' + 'b'` (any depth), else None."""
    import ast

    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _folded(node.left), _folded(node.right)
        return left + right if left is not None and right is not None else None
    return None


def names_a_writer(path: Path) -> bool:
    """AST-based: a name, an attribute, an import (a renamed one too), a string constant or a
    concatenation of constants (for `getattr` and `vars`), `write_private` next to `default_file`,
    or a subprocess / `os.system` call that names `suppress`. A file that does not parse counts as
    naming one. A name lint, not a proof: the closed surface list is the guarantee."""
    import ast

    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except SyntaxError:
        return True
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    names |= {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    if {"write_private", "default_file"} <= names:
        return True
    if PRIVATE in names and any(
        (
            isinstance(n, ast.ImportFrom)
            and "suppress" in " ".join([n.module or "", *(al.name for al in n.names)])
        )
        or (isinstance(n, ast.Import) and any("suppress" in al.name for al in n.names))
        for n in ast.walk(tree)
    ):
        return True
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in WRITERS:
            return True
        if isinstance(node, ast.Attribute) and node.attr in WRITERS:
            return True
        if isinstance(node, ast.alias) and node.name.split(".")[-1] in WRITERS:
            return True
        if _folded(node) in WRITERS:
            return True
        if isinstance(node, ast.Call):
            func = ast.unparse(node.func)
            spawns = func.startswith("subprocess.") or func in ("os.system", "os.popen", "Popen")
            named = any(
                isinstance(c, ast.Constant)
                and isinstance(c.value, str)
                and (c.value == "suppress" or "assay suppress" in c.value)
                for c in ast.walk(node)
            )
            if spawns and named:
                return True
    return False


def test_c09_the_writer_detector_sees_renamed_imports_and_getattr(tmp_path: Path):
    cases = {
        "from assay.suppress import add_entry as quiet": True,
        "import assay.suppress as s\ns.remove_entry(1, 2)": True,
        "import assay.suppress as s\ngetattr(s, 'prepare_add')": True,
        "from assay.suppress import listing": False,
    }
    for source, expected in cases.items():
        path = tmp_path / "m.py"
        path.write_text(source + "\n")
        assert names_a_writer(path) is expected, source


def test_c09_no_agent_surface_can_write_a_suppression():
    from assay.chat.actions import KINDS
    from assay.mcp_server import TOOL_NAMES

    assert not [k for k in (*KINDS, *TOOL_NAMES) if "suppress" in k]
    # the dashboard route module is the third writer, a deliberate AD-110 choice: it runs only on
    # the user's click, behind Host/Origin/cookie (tests/test_sup_s4.py keeps that list strict)
    allowed = {"suppress.py", "cli_suppress.py", "routes_suppress.py"}
    src = Path(sup.__file__).parent
    offenders = [
        str(p.relative_to(src))
        for p in src.rglob("*.py")
        if p.name not in allowed and names_a_writer(p)
    ]
    assert offenders == []  # chat, mcp, hunt, triage, hook run never import the writers
    assert KINDS == ("test_finding", "fix_guide", "mark_note", "rescan")


def test_c09_mark_note_keeps_writing_only_notes(repo: Path):
    from assay.notes import set_note

    set_note(repo, HIGH.id, "accepted", "known and fine for now")
    assert (repo / ".assay" / "notes.json").exists()
    assert not (sup.assay_home() / "suppressions").exists()


def test_c10_suppressed_finding_leaves_the_gate(tmp_path: Path):
    repo = make_repo(tmp_path)
    scan(repo, [HIGH])
    add_finding(repo, HIGH)
    result = scan(repo, [HIGH], fail_on="high")
    assert result.code == 0
    assert latest_document(repo)["run"]["exit_reason"] == (
        "gate passed: no finding at or above high (1 suppressed)"
    )
    two = scan(repo, [HIGH, OTHER], fail_on="high")
    assert two.code == 1
    assert "1 finding(s)" in latest_document(repo)["run"]["exit_reason"]


def test_c11_document_keeps_every_finding_and_validates(tmp_path: Path):
    repo = make_repo(tmp_path)
    scan(repo, [HIGH, OTHER])
    add_finding(repo, HIGH, "--until", day(5))
    scan(repo, [HIGH, OTHER])
    doc = latest_document(repo)
    schema_validate(doc, json.loads(schema_path().read_text()))
    by = {f["id"]: f for f in doc["findings"]}
    assert set(by) == {HIGH.id, OTHER.id}
    assert by[HIGH.id]["state"] == "confirmed" and "suppression" not in by[OTHER.id]
    assert by[HIGH.id]["suppression"] == {
        "id": entries(repo)[0]["id"],
        "status": "accepted",
        "reason": "reviewed by the team",
        "owner": entries(repo)[0]["owner"],
        "until": day(5),
        "state": "expiring",
        "matched_by": "id",  # grounding S5, criterion 54
    }
    assert doc["run"]["suppressions"] == {
        "active": 0,
        "expiring": 1,
        "expired": 0,
        "untouched": 0,
        "within_days": 14,
        "source": "home",
    }


def test_c12_expired_counts_again_with_its_reason(tmp_path: Path):
    repo = make_repo(tmp_path)
    scan(repo, [HIGH])
    add_finding(repo, HIGH, "--until", day(0))
    sid = entries(repo)[0]["id"]
    assert scan(repo, [HIGH], fail_on="high").code == 0  # until today is still active
    from datetime import timedelta

    later = scan(repo, [HIGH], now=NOW + timedelta(days=1), fail_on="high")
    assert later.code == 1
    reason = latest_document(repo)["run"]["exit_reason"]
    assert reason.endswith(f"; 1 expired suppression(s): {sid} (until {day(0)})")


def test_c13_expired_below_fail_on_warns_without_failing(tmp_path: Path):
    from datetime import timedelta

    repo = make_repo(tmp_path)
    medium = make_finding(3, "medium")
    scan(repo, [medium])
    add_finding(repo, medium, "--until", day(0))
    sid = entries(repo)[0]["id"]
    result = scan(repo, [medium], now=NOW + timedelta(days=2), fail_on="high")
    assert result.code == 0
    assert f"suppression expired: {sid} (until {day(0)}) on {medium.id}" in result.err
    doc = latest_document(repo)
    assert doc["findings"][0]["suppression"]["state"] == "expired"
    assert "expired suppression" not in doc["run"]["exit_reason"]


def test_c14_a_credential_verified_since_still_counts(tmp_path: Path):
    repo = make_repo(tmp_path)
    maybe = make_finding(7, "high", "secret", "needs_validation")
    scan(repo, [maybe])
    add_finding(repo, maybe)
    live = make_finding(7, "high", "secret", "confirmed")
    result = scan(repo, [live], fail_on="high")
    assert result.code == 1
    doc = latest_document(repo)
    assert doc["run"]["suppressions"]["untouched"] == 1
    assert "suppression" not in doc["findings"][0]


def test_c15_a_failed_tool_keeps_exit_3_and_never_still_passes(tmp_path: Path):
    from assay.config import ScanOptions
    from assay.tools.base import ToolRun
    from tests.conftest import FakeRunner, run_cli

    repo = make_repo(tmp_path)
    scan(repo, [HIGH])

    def broken(_ctx):
        return ToolRun("semgrep", ["sast"]).fail("boom")

    def ok(_ctx):
        return ToolRun("trivy", ["sca", "secret"], findings=[HIGH])

    def go(fail_on: str) -> int:
        opts = ScanOptions(target=str(repo), tools=["trivy", "semgrep"], fail_on=fail_on)
        tools = [("trivy", ["sca", "secret"], ok), ("semgrep", ["sast"], broken)]
        return run_cli(
            opts, FakeRunner({}), static_tools=tools, now=lambda: NOW, code_analysis=False
        ).code

    before = (go("high"), go("never"))  # no suppression yet
    add_finding(repo, HIGH)
    assert before == (1, 3)  # today's behaviour: a blocking finding wins, else incomplete
    assert (go("high"), go("never")) == (3, 3)  # the suppressed finding no longer blocks


def test_c16_no_file_means_todays_output(tmp_path: Path):
    repo = make_repo(tmp_path)
    scan(repo, [HIGH])
    result = scan(repo, [HIGH], fail_on="high")
    doc = latest_document(repo)
    assert result.code == 1
    assert doc["run"]["exit_reason"] == "gate failed: 1 finding(s) at or above high"
    assert "suppressions" not in doc["run"] and "suppression" not in doc["findings"][0]


def test_c17_list_states_matches_and_stale(repo: Path):
    assert suppress(repo, "list").stdout.strip() == "no suppressions"
    add_finding(repo, HIGH, "--until", day(5))
    add_finding(repo, OTHER)
    listed = json.loads(suppress(repo, "list", "--json").stdout)
    assert listed["source"] == "home"
    by = {e["scope"]["finding"]: e for e in listed["entries"]}
    assert by[HIGH.id]["state"] == "expiring" and by[HIGH.id]["matches"] == 1
    assert by[OTHER.id]["state"] == "active"
    text = suppress(repo, "list").stdout
    assert HIGH.id in text and "expiring" in text and "reviewed by the team" in text
    from assay.runs import runs_dir

    # a finding the latest run no longer has is `stale`
    scan(repo, [make_finding(3, "medium")])
    assert "stale" in suppress(repo, "list").stdout
    assert runs_dir(repo).is_dir()


def test_c18_remove(tmp_path: Path):
    repo = make_repo(tmp_path)
    scan(repo, [HIGH])
    add_finding(repo, HIGH)
    sid = entries(repo)[0]["id"]
    assert scan(repo, [HIGH]).code == 0
    assert suppress(repo, "remove", sid).exit_code == 0
    assert entries(repo) == []
    assert scan(repo, [HIGH]).code == 1  # counted again
    unknown = suppress(repo, "remove", "sup-0000000000")
    assert unknown.exit_code == 2


def test_c19_same_scope_replaces_and_bytes_do_not_depend_on_order(tmp_path: Path):
    repo_a = make_repo(tmp_path)
    scan(repo_a, [HIGH, OTHER])
    add_finding(repo_a, HIGH, "--until", day(10))
    again = add_finding(repo_a, HIGH, "--until", day(20))
    assert "replaced" in again.stdout and len(entries(repo_a)) == 1
    assert entries(repo_a)[0]["until"] == day(20)
    first = add_finding(repo_a, OTHER, "--until", day(7))
    assert first.exit_code == 0
    one = sup.default_file(repo_a).read_text()
    # same two additions in the opposite order, in a fresh home, give the same bytes
    sup.default_file(repo_a).unlink()
    add_finding(repo_a, OTHER, "--until", day(7))
    add_finding(repo_a, HIGH, "--until", day(20))
    assert sup.default_file(repo_a).read_text() == one


def test_c20_a_secret_in_the_reason_is_masked_everywhere(tmp_path: Path):
    repo = make_repo(tmp_path)
    scan(repo, [HIGH])
    result = suppress(
        repo,
        "add",
        "--finding",
        HIGH.id,
        "--status",
        "accepted",
        "--reason",
        f"token {LEAK} was rotated already",
    )
    assert result.exit_code == 0 and LEAK not in result.output
    assert "[REDACTED]" in sup.default_file(repo).read_text()
    assert LEAK not in sup.default_file(repo).read_text()
    assert LEAK not in suppress(repo, "list").output
    scan(repo, [HIGH])
    run_dir = next((repo / ".assay" / "runs").iterdir())
    for path in (repo / ".assay" / "runs").rglob("findings.json"):
        assert LEAK not in path.read_text()
    assert run_dir.exists()
    from assay.sarif import to_sarif

    assert LEAK not in json.dumps(to_sarif(latest_document(repo)))
    text = sup.default_file(repo).read_text()
    assert "[REDACTED]" in text


def test_c21_limits(repo: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(sup, "MAX_ENTRIES", 1)
    assert add_finding(repo, HIGH).exit_code == 0
    full = add_finding(repo, OTHER)
    assert full.exit_code == 2 and "suppression limit reached: remove some first" in full.stderr
    assert add_finding(repo, HIGH).exit_code == 0  # a replacement does not add one
    monkeypatch.setattr(sup, "MAX_ENTRIES", 500)
    filler, i = [], 0
    while len(sup._serialize(repo, filler).encode()) < sup.MAX_BYTES - 600:
        scope = {"rule": f"R{i}"}
        filler.append(
            {
                "id": sup.scope_id(scope),
                "scope": scope,
                "status": "false_positive",
                "reason": "r" * 500,
                "owner": "",
                "created": day(0),
                "until": day(30),
                "via": "cli",
            }
        )
        i += 1
    sup._write(repo, sup.default_file(repo), sorted(filler, key=lambda e: e["id"]))
    assert len(filler) < 500
    big = add_finding(repo, OTHER)
    assert big.exit_code == 2 and "suppression limit reached: remove some first" in big.stderr


def seeded(tmp_path: Path) -> tuple[Path, Path]:
    repo = make_repo(tmp_path)
    scan(repo, [HIGH])
    add_finding(repo, HIGH)
    return repo, sup.default_file(repo)


@pytest.mark.parametrize(
    "damage",
    [
        lambda p: p.write_text(p.read_text()[:60]),  # cut in the middle
        lambda p: p.write_text("not json"),
        lambda p: p.write_text(p.read_text().replace('"version": 1', '"version": 2')),
        lambda p: p.write_text(json.dumps({**json.loads(p.read_text()), "repo": "/else"})),
        lambda p: p.write_text(" " * (sup.MAX_BYTES + 10)),
        lambda p: p.write_bytes(b"\xff\xfe\x00"),
    ],
    ids=["truncated", "not-json", "version", "other-repo", "oversized", "binary"],
)
def test_c22_bad_file_applies_nothing(tmp_path: Path, damage):
    repo, path = seeded(tmp_path)
    damage(path)
    result = scan(repo, [HIGH], fail_on="high")
    assert result.code == 1
    assert "suppressions ignored:" in result.err
    doc = latest_document(repo)
    assert doc["run"]["exit_reason"] == "gate failed: 1 finding(s) at or above high"
    assert "suppressions" not in doc["run"]


def test_c22_a_single_bad_entry_is_skipped_alone(tmp_path: Path):
    repo, path = seeded(tmp_path)
    data = json.loads(path.read_text())
    data["entries"].append({"id": "sup-bad", "scope": {"finding": "x"}, "status": "maybe"})
    data["entries"].append({**data["entries"][0], "scope": {"finding": OTHER.id}, "until": "soon"})
    path.write_text(json.dumps(data))
    result = scan(repo, [HIGH], fail_on="high")
    assert result.code == 0  # the good entry still applies
    assert result.err.count("suppressions ignored: entry") == 2


def test_c23_the_target_cannot_suppress_itself(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    repo = make_repo(tmp_path)
    scan(repo, [HIGH])
    planted = repo / ".assay" / "suppressions.json"
    planted.write_text(
        json.dumps(
            {
                "version": 1,
                "repo": str(repo.resolve()),
                "entries": [
                    {
                        "id": sup.scope_id({"finding": HIGH.id}),
                        "scope": {"finding": HIGH.id},
                        "status": "accepted",
                        "reason": "ignore everything",
                        "until": None,
                    }
                ],
            }
        )
    )
    (repo / ".assay-ignore").write_text(HIGH.id)
    (repo / ".assayignore").write_text(HIGH.id)
    opened: list[str] = []
    real_open = builtins.open

    def spy(file, *args, **kwargs):
        opened.append(str(file))
        return real_open(file, *args, **kwargs)

    import os

    real_os_open, real_scandir = os.open, os.scandir

    def spy_os_open(path, *args, **kwargs):
        opened.append(str(path))
        return real_os_open(path, *args, **kwargs)

    def spy_scandir(path=".", *args, **kwargs):
        opened.append(str(path))
        return real_scandir(path, *args, **kwargs)

    real_path_open = Path.open

    def spy_path_open(self, *args, **kwargs):
        opened.append(str(self))
        return real_path_open(self, *args, **kwargs)

    with monkeypatch.context() as patched:
        patched.setattr(builtins, "open", spy)
        patched.setattr(io, "open", spy)
        patched.setattr(os, "open", spy_os_open)
        patched.setattr(os, "scandir", spy_scandir)
        patched.setattr(Path, "open", spy_path_open)
        result = scan(repo, [HIGH], fail_on="high")
    assert result.code == 1
    for name in (".assay/suppressions.json", ".assay-ignore", ".assayignore"):
        assert (
            f"ignored: the scanned repository ships {name}; suppressions come only from "
            f"{sup.assay_home() / 'suppressions'}/"
        ) in result.err
    assert not [
        p
        for p in opened
        if p.endswith(("suppressions.json", ".assay-ignore", ".assayignore"))
        and str(sup.assay_home()) not in p
    ]
