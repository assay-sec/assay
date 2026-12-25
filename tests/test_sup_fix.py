"""suppressions fix pass: one or more tests per review problem (P1-P8), each written against the
review's reproduction. Every test runs under a temporary `ASSAY_HOME` (conftest)."""

from __future__ import annotations

import ast
import itertools
import json
import os
import subprocess
import sys
import threading
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

import assay.suppress as sup
from assay.config import UsageError
from assay.gate import Baseline
from assay.insight.overview import build_overview, render_overview
from assay.report.data import build_report_data
from assay.triggers import report as trg_report
from tests.sup_support import (
    CLI,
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
from tests.test_pf_s2 import comment
from tests.test_sup_s1 import WRITERS, names_a_writer
from tests.test_sup_s3 import hook_finding
from tests.web_support import make_client, post_headers
from tests.web_support import make_repo as make_web_repo

HIGH = make_finding(1, "high")
OTHER = make_finding(2, "high")
BASE = "/api/suppressions"


@pytest.fixture(autouse=True)
def _clock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sup, "utc_now", lambda: NOW)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    path = make_repo(tmp_path)
    scan(path, [HIGH, OTHER, make_finding(3, "medium")])
    return path


def seeded(tmp_path: Path) -> tuple[Path, Path]:
    path = make_repo(tmp_path)
    scan(path, [HIGH])
    add_finding(path, HIGH)
    return path, sup.default_file(path)


def add_path(repo: Path, glob: str, **kw: str):
    args = ["add", "--path", glob, "--status", kw.get("status", "accepted"), "--reason"]
    return suppress(repo, *args, "reviewed by the team")


# ------------------------------------------------------------ P1: any parse failure fails closed

DIGITS = "9" * 5000
HUGE = '{"x": ' + DIGITS + ', "version": 1, "repo": "R", "entries": []}'
DEEP_ARRAY = "[" * 100000 + "]" * 100000
DEEP_OBJECT = '{"a":' * 50000 + "1" + "}" * 50000
DUPLICATE = '{"version": 1, "version": 1, "repo": "R", "entries": []}'
BAD_P1 = {
    "huge-integer": HUGE,
    "deep-array": DEEP_ARRAY,
    "deep-object": DEEP_OBJECT,
    "duplicate-key": DUPLICATE,
    "nan": '{"version": 1, "repo": "R", "entries": [], "x": NaN}',
    "version-true": '{"version": true, "repo": "R", "entries": []}',
    "many-brackets": '{"version": 1, "repo": "R", "entries": [' + "[]," * 6000 + "[]]}",
}


@pytest.mark.parametrize("name", list(BAD_P1))
def test_p1_a_hostile_file_applies_nothing_and_never_raises(tmp_path: Path, name: str):
    repo, path = seeded(tmp_path)
    text = BAD_P1[name].replace('"repo": "R"', f'"repo": {json.dumps(str(repo.resolve()))}')
    path.write_text(text)
    assert sup.load_file(path, str(repo.resolve())).fatal is not None
    result = scan(repo, [HIGH], fail_on="high")
    assert result.code == 1 and "suppressions ignored:" in result.err
    doc = latest_document(repo)
    assert doc["run"]["exit_reason"] == "gate failed: 1 finding(s) at or above high"
    assert "suppressions" not in doc["run"]
    listed = suppress(repo, "list")
    assert listed.exit_code == 0 and "suppressions ignored:" in listed.stderr
    assert "Traceback" not in listed.output


def test_p1_memory_error_while_parsing_is_ignored_too(tmp_path: Path, monkeypatch):
    _, path = seeded(tmp_path)

    def boom(*_a: Any, **_k: Any) -> Any:
        raise MemoryError

    monkeypatch.setattr(sup.json, "loads", boom)
    assert sup.load_file(path).fatal is not None


def test_p1_the_dashboard_get_and_put_survive_a_hostile_file(tmp_path: Path):
    repo = make_web_repo(tmp_path)
    client, _ = make_client(repo)
    path = sup.default_file(repo.resolve())
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(HUGE)
    got = client.get(BASE)
    assert got.status_code == 200 and "suppressions ignored" in got.json()["warning"]
    body = {"finding": f"{3:016x}", "status": "accepted", "reason": "reviewed by the team"}
    assert client.put(BASE, json=body, headers=post_headers()).status_code == 422
    deep = client.put(BASE, content=DEEP_ARRAY[:16000], headers=post_headers())
    assert deep.status_code == 422


# ---------------------------------------------------------------- P2: broad globs by meaning

REFUSED = [
    "*", "**", "**/*", ".", "**/**", "***", "*/**", "**/", "*/", "/**", "//", "**//**",
    "./**", "*.*", "?", "??", "**/?", "[a-z]", "*/*/*", "**/.", "/", "***/***",
]  # fmt: skip
ALLOWED = ["vendor/**", "*.min.js", "src/**/gen/*", "**/node_modules/**", "a", "docs/", "x/*.py"]


@pytest.mark.parametrize("glob", REFUSED)
def test_p2_equivalent_broad_globs_are_refused(repo: Path, glob: str):
    assert sup.too_broad(glob), glob
    result = add_path(repo, glob)
    assert result.exit_code == 2 and entries(repo) == [], glob
    assert "the path glob is too broad or invalid" in result.stderr


@pytest.mark.parametrize("glob", ALLOWED)
def test_p2_anchored_globs_are_kept(glob: str):
    assert not sup.too_broad(glob)


def test_p2_fuzzed_variants_of_star_slash_dot_are_all_refused():
    count = 0
    for size in range(1, 6):
        for chars in itertools.product("*/?.", repeat=size):
            glob = "".join(chars)
            assert sup.too_broad(glob), glob
            count += 1
    assert count > 1000
    # one literal letter anchors it, whatever surrounds it
    for glob in ("**/a", "a/**", "*a*", "**/**/a/**", "./a"):
        assert not sup.too_broad(glob), glob


def test_p2_a_hand_edited_broad_glob_is_skipped_on_load(tmp_path: Path):
    repo, path = seeded(tmp_path)
    data = json.loads(path.read_text())
    scope = {"path": "**/**"}
    data["entries"].append({**data["entries"][0], "id": sup.scope_id(scope), "scope": scope})
    path.write_text(json.dumps(data))
    loaded = sup.load_file(path, str(repo.resolve()))
    assert [e["scope"] for e in loaded.entries] == [{"finding": HIGH.id}]
    assert "bad path glob" in loaded.warnings[0]


# ---------------------------------------------------------------- P3: a lock around every write


def run_cli_process(*args: str) -> subprocess.Popen:
    return subprocess.Popen(
        [sys.executable, "-m", "assay", "suppress", *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=os.environ.copy(),
    )


def add_args(repo: Path, i: int) -> list[str]:
    return [
        "add", "--path", f"d{i}/**", "--status", "accepted", "--reason", "reviewed by the team",
        "--yes", "--repo", str(repo),
    ]  # fmt: skip


def test_p3_sixteen_parallel_adds_lose_nothing(repo: Path):
    procs = [run_cli_process(*add_args(repo, i)) for i in range(16)]
    codes = [p.wait(timeout=120) for p in procs]
    assert codes == [0] * 16, [p.stderr.read() for p in procs if p.returncode]
    assert sorted(e["scope"]["path"] for e in entries(repo)) == sorted(
        f"d{i}/**" for i in range(16)
    )
    leftovers = [p.name for p in sup.default_file(repo).parent.iterdir() if p.name.endswith(".tmp")]
    assert leftovers == []


def test_p3_parallel_add_and_remove_keep_every_update(repo: Path):
    for i in range(8):
        assert suppress(repo, *add_args(repo, i)[:-3], "--repo", str(repo)).exit_code == 0
    old = [e["id"] for e in entries(repo)]
    procs = [run_cli_process("remove", sid, "--repo", str(repo)) for sid in old]
    procs += [run_cli_process(*add_args(repo, i)) for i in range(8, 16)]
    assert [p.wait(timeout=120) for p in procs] == [0] * 16
    assert sorted(e["scope"]["path"] for e in entries(repo)) == sorted(
        f"d{i}/**" for i in range(8, 16)
    )


def test_p3_threads_through_the_python_api_and_the_web_routes_share_the_lock(tmp_path: Path):
    repo = make_web_repo(tmp_path)
    client, _ = make_client(repo)
    errors: list[BaseException] = []

    def put(i: int) -> None:
        try:
            body = {"path": f"w{i}/**", "status": "accepted", "reason": "reviewed by the team"}
            assert client.put(BASE, json=body, headers=post_headers()).status_code == 200
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=put, args=(i,)) for i in range(12)]
    [t.start() for t in threads]
    [t.join(60) for t in threads]
    assert errors == []
    stored = json.loads(sup.default_file(repo.resolve()).read_text())["entries"]
    assert len(stored) == 12


def test_p3_the_lock_is_exclusive_and_gives_up_with_a_usage_error(tmp_path: Path):
    target = tmp_path / "s" / "x.json"
    with (
        sup.registry_lock(target),
        pytest.raises(UsageError, match="another write"),
        sup.registry_lock(target, wait=0.05),
    ):
        pass
    with sup.registry_lock(target, wait=0.05):  # released with the first holder
        pass


def test_p3_the_temporary_name_is_unique_per_write(repo: Path, monkeypatch):
    seen: list[str] = []
    real = os.replace
    monkeypatch.setattr(os, "replace", lambda a, b: (seen.append(Path(a).name), real(a, b))[1])
    add_finding(repo, HIGH)
    add_finding(repo, OTHER)
    assert len(seen) == 2 and len(set(seen)) == 2 and all(n.endswith(".tmp") for n in seen)


# ---------------------------------------------------------------- P4: expired is not "new"


def expired_pair(tmp_path: Path) -> Path:
    repo = make_repo(tmp_path)
    scan(repo, [HIGH])
    add_finding(repo, HIGH, "--until", day(0))
    scan(repo, [HIGH])  # run A: suppressed, active
    scan(repo, [HIGH], now=NOW + timedelta(days=1))  # run B: the same finding, expired
    return repo


def run_ids_of(repo: Path) -> list[str]:
    return sorted(p.name for p in (repo / ".assay" / "runs").iterdir())


def test_p4_pr_comment_does_not_list_an_expired_suppression_as_new(tmp_path: Path):
    repo = expired_pair(tmp_path)
    a, b = run_ids_of(repo)[-2:]
    out = comment(repo, "--json", run=b, base=a)
    model = json.loads(out.output)
    assert model["new"] == [] and model["counts"]["high"] == 1
    assert [i["finding"] for i in model["suppressed"]["expired"]] == [HIGH.id]
    assert model["unchanged"] == 1
    assert "### New" not in comment(repo, run=b, base=a).output


def test_p4_overview_does_not_count_it_as_entered(tmp_path: Path):
    repo = expired_pair(tmp_path)
    b = run_ids_of(repo)[-1]
    overview = build_overview(repo, repo / ".assay" / "runs" / b / "findings.json")
    assert overview["changes"]["entered"] == 0
    assert "0 entered" in render_overview(overview)


def test_p4_the_hook_short_report_agrees(hook=None):
    base = {"findings": [hook_finding("s1", "active")], "coverage": []}
    now = {"findings": [hook_finding("s1", "expired")], "coverage": []}
    assert trg_report.new_findings(now, Baseline("b", base)) == []


def test_p4_a_finding_that_is_really_new_still_is_new(tmp_path: Path):
    repo = make_repo(tmp_path)
    scan(repo, [HIGH])
    add_finding(repo, HIGH, "--until", day(0))
    scan(repo, [HIGH])
    scan(repo, [HIGH, OTHER], now=NOW + timedelta(days=1))
    a, b = run_ids_of(repo)[-2:]
    assert [f["id"] for f in json.loads(comment(repo, "--json", run=b, base=a).output)["new"]] == [
        OTHER.id
    ]


# ---------------------------------------------------------------- P5: control characters

ESC_REASON = "esc \x1b]0;PWNED\x07 and \x1b[2J here"


def test_p5_control_characters_are_refused_at_add(repo: Path):
    for field, value in (
        ("--reason", ESC_REASON),
        ("--reason", "a reason with\na newline in it"),
        ("--reason", "nul \x00 inside the reason"),
        ("--owner", "ow\x1b[31mner"),
        ("--owner", "ow\nFAKE: line"),
    ):
        args = ["add", "--finding", HIGH.id, "--status", "accepted", "--reason", "reviewed here"]
        args += [field, value] if field == "--owner" else []
        if field == "--reason":
            args[args.index("--reason") + 1] = value
        result = suppress(repo, *args)
        assert result.exit_code == 2 and "control character" in result.stderr, (field, value)
    assert entries(repo) == []


def test_p5_bidi_controls_are_stripped(repo: Path):
    result = add_finding(repo, HIGH, "--owner", "an‮a")
    assert result.exit_code == 0
    suppress(repo, "remove", entries(repo)[0]["id"])
    bidi = suppress(
        repo, "add", "--finding", HIGH.id, "--status", "accepted", "--reason",
        "fine ‮exe.txt⁩ for now",
    )  # fmt: skip
    assert bidi.exit_code == 0
    assert entries(repo)[0]["reason"] == "fine exe.txt for now"
    assert entries(repo)[0]["owner"] == "" or "‮" not in entries(repo)[0]["owner"]


def test_p5_the_web_put_refuses_them_with_422(tmp_path: Path):
    repo = make_web_repo(tmp_path)
    client, _ = make_client(repo)
    for body in (
        {"reason": ESC_REASON},
        {"reason": "x" * 12, "owner": "a\nb"},
    ):
        full = {"finding": f"{3:016x}", "status": "accepted", **body}
        res = client.put(BASE, json=full, headers=post_headers())
        assert res.status_code == 422 and "control character" in res.json()["error"]


def test_p5_a_hand_edited_file_cannot_forge_a_list_row_or_move_the_terminal(tmp_path: Path):
    repo, path = seeded(tmp_path)
    data = json.loads(path.read_text())
    data["entries"][0]["owner"] = "ow\x1b[31mner\nFAKE: line"
    data["entries"][0]["reason"] = ESC_REASON + "‮"
    path.write_text(json.dumps(data))
    listed = suppress(repo, "list")
    assert "\x1b" not in listed.stdout and "‮" not in listed.stdout
    assert len(listed.stdout.strip().splitlines()) == 1
    result = scan(repo, [HIGH], fail_on="high")
    assert "\x1b" not in result.out and "\x07" not in result.out


def test_p5_summary_lines_escape_a_title_with_control_characters():
    f = {
        **make_finding(1, "low", title="t\x1b[2Jitle‮").to_json(),
        "suppression": {"id": "sup-1234567890", "status": "accepted", "reason": "why\nnot",
                        "owner": "o", "until": day(30), "state": "active"},
    }  # fmt: skip
    text = "\n".join(sup.summary_lines([f]))
    assert "\x1b" not in text and "‮" not in text and len(text.splitlines()) == 2
    assert "\\u001b" in text and "\\u000a" in text


# ---------------------------------------------------------------- P6: hand-edit hardening


def critical_entry(created: str, until: str) -> dict[str, Any]:
    scope = {"finding": "a"}
    return {"id": sup.scope_id(scope), "scope": scope, "status": "accepted", "reason": "r" * 12,
            "owner": "", "created": created, "until": until, "via": "cli"}  # fmt: skip


def test_p6_a_critical_entry_created_in_the_future_does_not_beat_the_cap():
    crit = make_finding(0xA, "critical").__class__(
        id="a", kind="sca", severity="critical", state="confirmed", title="t", rule_id="R",
        sources=[], location={},
    )  # fmt: skip
    future = critical_entry("2030-01-01", "2030-01-01")
    assert sup.partition([crit], [future], NOW.date()).suppressed == frozenset()
    over = critical_entry(day(0), day(91))
    assert sup.partition([crit], [over], NOW.date()).suppressed == frozenset()
    ok = critical_entry(day(-10), day(80))
    assert sup.partition([crit], [ok], NOW.date()).suppressed == frozenset({"a"})
    # created long ago, until within 90 days of created but in the past: expired, not active
    stale = critical_entry(day(-100), day(-20))
    assert sup.partition([crit], [stale], NOW.date()).suppressed == frozenset()


def test_p6_a_future_created_critical_entry_is_untouched_in_a_real_scan(tmp_path: Path):
    crit = make_finding(1, "critical")
    repo = make_repo(tmp_path)
    scan(repo, [crit])
    add_finding(repo, crit)
    path = sup.default_file(repo)
    data = json.loads(path.read_text())
    data["entries"][0].update(created="2030-01-01", until="2030-01-01")
    path.write_text(json.dumps(data))
    assert scan(repo, [crit], fail_on="critical").code == 1


def test_p6_version_true_and_duplicate_keys_fail_closed(tmp_path: Path):
    repo, path = seeded(tmp_path)
    good = path.read_text()
    path.write_text(good.replace('"version": 1', '"version": true'))
    assert sup.load_file(path, str(repo.resolve())).fatal is not None
    path.write_text(
        good.replace('"status": "accepted"', '"status": "false_positive", "status": "accepted"')
    )
    loaded = sup.load_file(path, str(repo.resolve()))
    assert loaded.fatal is not None and loaded.entries == []
    result = scan(repo, [HIGH], fail_on="high")
    assert result.code == 1 and "suppressions ignored:" in result.err


# ------------------------------------------------------------ P7: writers stay behind the user


@pytest.mark.parametrize(
    "source",
    [
        "from assay import suppress\nsuppress._write(1, 2, 3)",
        "import importlib\nm = importlib.import_module('x')\ngetattr(m, 'add_' + 'entry')",
        "vars(s)['remove' + '_entry']",
        "from assay.home import write_private\nwrite_private(default_file(1), 'x')",
        "import subprocess\nsubprocess.run(['assay', 'suppress', 'add', '--yes'])",
        "import os\nos.system('assay suppress remove sup-1')",
    ],
)
def test_p7_the_detector_sees_private_writer_and_subprocess_evasions(tmp_path: Path, source: str):
    path = tmp_path / "m.py"
    path.write_text(source + "\n")
    assert names_a_writer(path) is True, source


def test_p7_the_detector_leaves_plain_code_alone(tmp_path: Path):
    path = tmp_path / "m.py"
    path.write_text("from assay.suppress import listing\nx = 'add' + 'ed'\nwrite_private(p, 't')\n")
    assert names_a_writer(path) is False
    assert "_write" not in WRITERS


def home_tree(home: Path) -> dict[str, tuple[bytes, int]]:
    return {
        str(p.relative_to(home)): (p.read_bytes(), p.stat().st_mtime_ns)
        for p in sorted(home.rglob("*"))
        if p.is_file() and "suppressions" in p.relative_to(home).parts
    }


def test_p7_runtime_mcp_and_hook_surfaces_never_touch_the_registry(tmp_path: Path):
    from assay.mcp_server import TOOL_NAMES, build_server
    from tests.test_s9_mcp import OPTS, call, manager, wait_done
    from tests.test_trg_s1 import Hook, commit
    from tests.test_trg_s1 import make_repo as make_git_repo

    repo, _ = seeded(tmp_path)
    home = Path(os.environ["ASSAY_HOME"])
    before = home_tree(home)
    assert before  # the seeded entry is there to be compared

    (tmp_path / "g").mkdir()
    git = make_git_repo(tmp_path / "g")
    commit(git, "first", {"a.py": "x = 1\n"})
    hook = Hook(tmp_path / "g", git)
    hook.fake.config(findings=[hook_finding("n1", None)])
    hook.run(as_json=True)

    server = build_server(manager(tmp_path))
    err, started = call(server, "scan_start", {"target": str(repo), **OPTS})
    assert not err, started
    wait_done(server, started["run_id"])
    for name in TOOL_NAMES:
        if name == "scan_start":
            continue
        call(server, name, {"run_id": started["run_id"]})
    assert home_tree(home) == before


def test_p7_runtime_chat_actions_write_only_notes(tmp_path: Path):
    from assay.notes import set_note

    repo, _ = seeded(tmp_path)
    home = Path(os.environ["ASSAY_HOME"])
    before = home_tree(home)
    set_note(repo, HIGH.id, "accepted", "known and fine for now")  # what `mark_note` calls
    assert home_tree(home) == before


def test_p7_every_module_naming_a_writer_is_on_the_closed_list():
    src = Path(sup.__file__).parent
    allowed = {"suppress.py", "cli_suppress.py", "routes_suppress.py"}
    found = {p.name for p in src.rglob("*.py") if names_a_writer(p)}
    assert found <= allowed, found - allowed
    tree = ast.parse((src / "cli.py").read_text())
    assert not [n for n in ast.walk(tree) if isinstance(n, ast.Name) and n.id in WRITERS]


# ---------------------------------------------------------------- P8: the literal pins


def entry_for(i: int) -> dict[str, Any]:
    scope = {"rule": f"R{i}"}
    return {"id": sup.scope_id(scope), "scope": scope, "status": "false_positive",
            "reason": "reason " + "r" * 10, "owner": "", "created": day(0), "until": day(30),
            "via": "cli"}  # fmt: skip


def test_p8_the_500th_entry_is_accepted_and_the_501st_refused(repo: Path):
    rules = [make_finding(n, "low", rule=f"R{n}") for n in range(1, 4)]
    scan(repo, rules)
    sup._write(repo, sup.default_file(repo), sorted([entry_for(i) for i in range(499)],
                                                  key=lambda e: e["id"]))  # fmt: skip
    ok = suppress(repo, "add", "--rule", "RULE-1", "--status", "false_positive", "--reason",
                  "reviewed by the team", "--until", day(30))  # fmt: skip
    assert ok.exit_code == 0 and len(entries(repo)) == 500
    refused = suppress(repo, "add", "--rule", "RULE-2", "--status", "false_positive", "--reason",
                       "reviewed by the team", "--until", day(30))  # fmt: skip
    assert refused.exit_code == 2 and "suppression limit reached" in refused.stderr
    assert len(entries(repo)) == 500
    again = suppress(repo, "add", "--rule", "RULE-1", "--status", "false_positive", "--reason",
                     "reviewed by the team", "--until", day(30))  # fmt: skip
    assert again.exit_code == 0  # a replacement is not a 501st


def many_suppressed(tmp_path: Path, n: int) -> Path:
    repo = make_repo(tmp_path)
    found = [make_finding(i, "low") for i in range(1, n + 1)]
    scan(repo, found)
    assert add_path(repo, "package-lock.json").exit_code == 0
    scan(repo, found)
    return repo


def test_p8_twenty_lines_on_the_page_and_in_the_overview_not_twenty_one(tmp_path: Path):
    repo = many_suppressed(tmp_path, 21)
    path = sorted((repo / ".assay" / "runs").iterdir())[-1] / "findings.json"
    data = build_report_data(json.loads(path.read_text()), path)
    assert data["suppressed"]["count"] == 21
    assert len(data["suppressed"]["items"]) == 20 and data["suppressed"]["more"] == 1
    overview = build_overview(repo, path)
    assert len(overview["suppressed"]["items"]) == 20 and overview["suppressed"]["more"] == 1
    (tmp_path / "t").mkdir()
    twenty = many_suppressed(tmp_path / "t", 20)
    path = sorted((twenty / ".assay" / "runs").iterdir())[-1] / "findings.json"
    assert build_report_data(json.loads(path.read_text()), path)["suppressed"]["more"] == 0
    assert build_overview(twenty, path)["suppressed"]["more"] == 0


def exact_body(size: int) -> bytes:
    body = json.dumps({"finding": f"{3:016x}", "status": "accepted", "reason": "reviewed by us"})
    return body.encode() + b" " * (size - len(body))


def test_p8_the_dashboard_body_cap_is_exactly_16_kib(tmp_path: Path):
    repo = make_web_repo(tmp_path)
    client, _ = make_client(repo)
    headers = {**post_headers(), "content-type": "application/json"}
    at = client.put(BASE, content=exact_body(16 * 1024), headers=headers)
    assert at.status_code == 200, at.text
    over = client.put(BASE, content=exact_body(16 * 1024 + 1), headers=headers)
    assert over.status_code == 422 and "larger than 16 KiB" in over.json()["error"]


def test_p8_the_expiring_boundary_is_the_14th_day_and_the_cap_of_rules():
    entry = {"until": day(14)}
    assert sup.entry_state(entry, NOW.date()) == "expiring"
    assert sup.entry_state({"until": day(15)}, NOW.date()) == "active"
    assert sup.entry_state({"until": day(0)}, NOW.date()) == "expiring"
    assert sup.entry_state({"until": day(-1)}, NOW.date()) == "expired"
    assert sup.EXPIRING_DAYS == 14 and CLI is not None
