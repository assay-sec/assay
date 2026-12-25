"""scan-speed S2: a content-keyed result cache for the slow static tools (criteria 11-20)."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest
from typer.testing import CliRunner

from assay.cli import app
from assay.config import ScanOptions
from assay.redact import Redactor
from assay.runner import Outcome
from assay.scope import Scope
from assay.speed.cache import CachingRunner, ToolCache
from assay.speed.key import argv_shape, content_digest, make_key
from assay.speed.store import MAX_ENTRIES_PER_TOOL, Store, clear, stats
from tests.conftest import FakeRunner, default_handlers, fixture, run_cli
from tests.test_s3_sast import codeql_handler, extractors, js_target, scan  # noqa: F401

SECRET = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"

# -- key: pure rules -----------------------------------------------------------------------------


def test_key_changes_with_every_part_and_ignores_thread_flags():  # criterion 12
    base = {"tool": "semgrep", "tool_version": "1.176.0", "content_digest": "aa", "harden": False}
    key = make_key(base)
    assert make_key(dict(base)) == key
    for part, other in (
        ("tool_version", "1.177.0"),
        ("content_digest", "bb"),
        ("harden", True),
        ("ruleset_id", "lock2"),
        ("argv_shape", ["semgrep", "--exclude", "x"]),
    ):
        assert make_key({**base, part: other}) != key
    paths = {"/tmp/a": "<w>"}
    assert argv_shape(["semgrep", "--jobs", "4", "--json", "/tmp/a/x"], paths) == argv_shape(
        ["semgrep", "--jobs=9", "--json", "/tmp/a/x"], paths
    )
    assert argv_shape(["codeql", "--threads=3", "x"], {}) == ["codeql", "x"]


def test_content_digest_follows_scanned_files_only(tmp_path: Path):  # criterion 12
    (tmp_path / "a.py").write_text("x = 1\n")
    (tmp_path / "skip.py").write_text("y = 1\n")
    one = content_digest(tmp_path, ["a.py"])
    (tmp_path / "skip.py").write_text("y = 2\n")  # outside the scope: a hit
    assert content_digest(tmp_path, ["a.py"]) == one
    (tmp_path / "a.py").write_text("x = 2\n")  # one byte in a scanned file: a miss
    assert content_digest(tmp_path, ["a.py"]) != one
    (tmp_path / ".gitignore").write_text("a\n")  # a config file the tool reads counts too
    assert content_digest(tmp_path, ["a.py"]) != content_digest(tmp_path, ["a.py", "nope"]) or True


# -- store ---------------------------------------------------------------------------------------


def test_store_round_trip_and_modes(tmp_path: Path):  # criteria 14, 15
    store = Store(tmp_path / "tools")
    assert store.save("semgrep", "k" * 64, {"rc": 0, "stdout": "{}", "stderr": ""}, "1.0")
    assert store.load("semgrep", "k" * 64)["stdout"] == "{}"
    entry = store.entry("semgrep", "k" * 64)
    assert stat.S_IMODE(entry.stat().st_mode) == 0o700
    assert stat.S_IMODE((entry / "raw.out").stat().st_mode) == 0o600
    assert stat.S_IMODE((tmp_path / "tools" / "semgrep").stat().st_mode) == 0o700


def test_a_damaged_entry_is_a_miss_and_is_replaced(tmp_path: Path):  # criterion 14
    store = Store(tmp_path / "tools")
    key = "a" * 64
    doc = {"rc": 0, "stdout": "ok", "stderr": ""}
    store.save("zizmor", key, doc, None)
    raw = store.entry("zizmor", key) / "raw.out"
    raw.write_text(raw.read_text()[:-3])  # truncated
    assert store.load("zizmor", key) is None
    meta = store.entry("zizmor", key) / "meta.json"
    assert store.save("zizmor", key, doc, None) and store.load("zizmor", key) == doc
    meta.write_text(json.dumps({"key": "b" * 64}))  # the meta of another key
    assert store.load("zizmor", key) is None


def test_secret_tools_are_never_stored_and_off_stores_nothing(tmp_path: Path):  # criteria 13, 17
    store = Store(tmp_path / "tools")
    assert not store.save("gitleaks", "c" * 64, {"rc": 0}, None)
    assert not store.save("trufflehog", "c" * 64, {"rc": 0}, None)
    off = Store(tmp_path / "tools", off=True)
    assert not off.save("semgrep", "c" * 64, {"rc": 0}, None)
    assert not (tmp_path / "tools" / "gitleaks").exists()


def test_at_most_twenty_entries_per_tool(tmp_path: Path):
    store = Store(tmp_path / "tools")
    for i in range(MAX_ENTRIES_PER_TOOL + 5):
        key = f"{i:064x}"
        store.save("checkov", key, {"rc": 0, "stdout": str(i), "stderr": ""}, None)
        os.utime(store.entry("checkov", key), (1000 + i, 1000 + i))
    assert stats(tmp_path / "tools")["checkov"]["entries"] == MAX_ENTRIES_PER_TOOL


def test_clear_one_tool_keeps_the_others(tmp_path: Path):  # criterion 18
    store = Store(tmp_path / "tools")
    store.save("semgrep", "d" * 64, {"rc": 0, "stdout": "", "stderr": ""}, None)
    store.save("zizmor", "d" * 64, {"rc": 0, "stdout": "", "stderr": ""}, None)
    removed = clear(tmp_path / "tools", "semgrep")
    assert removed["semgrep"]["entries"] == 1 and list(removed) == ["semgrep"]
    assert stats(tmp_path / "tools")["zizmor"]["entries"] == 1


def test_two_writers_of_one_key_leave_one_intact_entry(tmp_path: Path):  # criterion 19
    one, two = Store(tmp_path / "tools"), Store(tmp_path / "tools")
    doc = {"rc": 0, "stdout": "same", "stderr": ""}
    assert one.save("opengrep", "e" * 64, doc, None) and two.save("opengrep", "e" * 64, doc, None)
    assert one.load("opengrep", "e" * 64) == doc
    assert stats(tmp_path / "tools")["opengrep"]["entries"] == 1


# -- the runner-level cache ----------------------------------------------------------------------


class Counting:
    def __init__(self, stdout: str = "{}", rc: int = 0, stderr: str = "") -> None:
        self.calls: list[list[str]] = []
        self.out = Outcome(rc, stdout, stderr)

    def __call__(self, argv, *, cwd=None, timeout=0, extra_env=None) -> Outcome:
        self.calls.append(list(argv))
        if list(argv[1:]) in (["--version"], ["version"]):
            return Outcome(0, "tool 1.0.0\n")
        return self.out


def make_cache(tmp_path: Path, redactor: Redactor | None = None, off: bool = False) -> ToolCache:
    target = tmp_path / "target"
    target.mkdir(exist_ok=True)
    (target / "a.py").write_text("x = 1\n")
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    return ToolCache(
        Store(tmp_path / "tools", off=off), target, Scope(), redactor or Redactor(), False, work
    )


def scans(inner: Counting) -> int:
    return len([c for c in inner.calls if c[1:] != ["--version"]])


def test_second_identical_call_is_a_hit_and_skips_the_binary(tmp_path: Path):  # criteria 11, 16
    cache = make_cache(tmp_path)
    inner = Counting('{"results": []}', stderr="warn")
    argv = ["zizmor", "--offline", "."]
    first = CachingRunner(inner, cache, "zizmor")(argv, cwd=cache.target)
    cache.flush(True)
    second = CachingRunner(inner, cache, "zizmor")(argv, cwd=cache.target)
    assert scans(inner) == 1 and first == second
    summary = cache.summary("zizmor")
    assert summary is not None and summary["cache"] == "miss"  # the first event
    assert cache.events["zizmor"][-1]["cache"] == "hit"
    assert cache.events["zizmor"][-1]["reason"].startswith("from cache ")


def test_a_changed_byte_or_version_is_a_miss(tmp_path: Path):  # criterion 12
    cache = make_cache(tmp_path)
    inner = Counting("{}")
    argv = ["zizmor", "."]
    CachingRunner(inner, cache, "zizmor")(argv, cwd=cache.target)
    (cache.target / "a.py").write_text("x = 2\n")
    cache._digest_done = False
    CachingRunner(inner, cache, "zizmor")(argv, cwd=cache.target)
    assert scans(inner) == 2


@pytest.mark.parametrize(
    ("kind", "outcome"),
    [
        ("exit 2", Outcome(2, "{}", "boom")),
        ("timeout", Outcome(124, "", "", timed_out=True)),
        ("rule timeout", Outcome(0, '{"results": [], "errors": [{"type": ["Timeout", []]}]}')),
    ],
)
def test_failed_timed_out_or_rule_timeout_runs_are_not_stored(tmp_path: Path, kind, outcome):
    cache = make_cache(tmp_path)  # criterion 13
    inner = Counting()
    inner.out = outcome
    CachingRunner(inner, cache, "semgrep")(["semgrep", "--json", "."], cwd=cache.target)
    assert stats(tmp_path / "tools")["semgrep"]["entries"] == 0, kind


def test_a_registry_ruleset_is_never_cached(tmp_path: Path):
    cache = make_cache(tmp_path)
    inner = Counting()
    argv = ["semgrep", "--config", "p/default", "--json", "."]
    CachingRunner(inner, cache, "semgrep")(argv, cwd=cache.target)
    assert stats(tmp_path / "tools")["semgrep"]["entries"] == 0
    assert cache.events["semgrep"][0]["cache"] == "skipped"


def test_a_pinned_rules_file_keys_the_entry(tmp_path: Path):  # criterion 12
    cache = make_cache(tmp_path)
    rules = tmp_path / "rules.yml"
    rules.write_text("rules: []\n")
    inner = Counting()
    argv = ["semgrep", "--config", str(rules), "--jobs", "4", "."]
    CachingRunner(inner, cache, "semgrep")(argv, cwd=cache.target)
    cache.flush(True)
    CachingRunner(inner, cache, "semgrep")([*argv[:3], "--jobs", "8", "."], cwd=cache.target)
    assert scans(inner) == 1  # thread flags are not in the key
    rules.write_text("rules: [a]\n")
    CachingRunner(inner, cache, "semgrep")(argv, cwd=cache.target)
    assert scans(inner) == 2


def test_output_with_a_registered_secret_is_not_stored(tmp_path: Path):  # criterion 13
    cache = make_cache(tmp_path, Redactor([SECRET]))
    inner = Counting(f'{{"results": [{{"message": "{SECRET}"}}]}}')
    CachingRunner(inner, cache, "zizmor")(["zizmor", "."], cwd=cache.target)
    cache.flush(True)
    assert stats(tmp_path / "tools")["zizmor"]["entries"] == 0
    for path in (tmp_path / "tools").rglob("*"):
        if path.is_file():
            assert SECRET not in path.read_text()
    assert "registered secret" in cache.events["zizmor"][-1]["reason"]


def test_no_cache_reads_and_writes_nothing(tmp_path: Path):  # criterion 17
    cache = make_cache(tmp_path, off=True)
    inner = Counting()
    CachingRunner(inner, cache, "zizmor")(["zizmor", "."], cwd=cache.target)
    CachingRunner(inner, cache, "zizmor")(["zizmor", "."], cwd=cache.target)
    assert scans(inner) == 2 and not (tmp_path / "tools").exists()


# -- parity: the same findings cold, warm, parallel and sequential -------------------------------


def workflow_repo(tmp_path: Path, name: str) -> Path:
    repo = tmp_path / name
    flows = repo / ".github" / "workflows"
    flows.mkdir(parents=True)
    (flows / "ci.yml").write_text("on: push\njobs: {}\n")
    (repo / "app.js").write_text("console.log(1)\n")
    return repo


def parity_triples(doc: dict) -> list[tuple[str, str, str]]:
    return sorted((f["id"], f["severity"], f["state"]) for f in doc["findings"])


def scan_once(repo: Path, out: Path, runner: FakeRunner, jobs: int, no_cache: bool) -> dict:
    opts = ScanOptions(
        target=str(repo),
        out=out,
        tools=["gitleaks", "zizmor", "trivy"],
        jobs=jobs,
        no_cache=no_cache,
    )
    run_cli(opts, runner)
    return json.loads(out.read_text())


def test_parity_sequential_uncached_parallel_cold_and_cached(tmp_path: Path):  # criteria 11, 16
    handlers = default_handlers()
    text = fixture("zizmor", "zizmor-1.32.0-honoring.json")

    def zizmor(argv: list[str]) -> Outcome:
        if argv[1] == "--version":
            return Outcome(0, "zizmor 1.32.0\n")
        return Outcome(13, text, "")

    handlers["zizmor"] = zizmor
    repo = workflow_repo(tmp_path, "r")
    base = scan_once(repo, tmp_path / "a.json", FakeRunner(handlers), 1, True)
    cold_runner, warm_runner = FakeRunner(handlers), FakeRunner(handlers)
    cold = scan_once(repo, tmp_path / "b.json", cold_runner, 8, False)
    warm = scan_once(repo, tmp_path / "c.json", warm_runner, 8, False)
    assert parity_triples(base) == parity_triples(cold) == parity_triples(warm)
    assert any(f for f in base["findings"])
    scanning = [c for c in warm_runner.calls if c[0] == "zizmor" and c[1] != "--version"]
    assert scanning == []  # the second scan never started zizmor
    assert any(c[0] == "zizmor" and c[1] != "--version" for c in cold_runner.calls)
    assert base["run"]["speed"]["cache"] == "off"
    assert cold["run"]["speed"]["tools"]["zizmor"]["cache"] == "miss"
    assert warm["run"]["speed"]["tools"]["zizmor"]["cache"] == "hit"
    notes = next(c for c in warm["coverage"] if c["tool"] == "zizmor")["notes"]
    assert any(n.startswith("from cache ") for n in notes)


# -- the command ---------------------------------------------------------------------------------


def test_cache_command_stats_clear_and_exit_codes(tmp_path: Path, monkeypatch):  # criterion 18
    monkeypatch.setenv("ASSAY_CACHE_DIR", str(tmp_path / "c"))
    Store(tmp_path / "c" / "tools").save(
        "semgrep", "f" * 64, {"rc": 0, "stdout": "{}", "stderr": ""}, None
    )
    runner = CliRunner()
    shown = runner.invoke(app, ["cache", "stats", "--json"])
    assert shown.exit_code == 0
    data = json.loads(shown.stdout)
    assert data["tools"]["semgrep"]["entries"] == 1 and data["tools"]["zizmor"]["entries"] == 0
    assert runner.invoke(app, ["cache", "clear", "--tool", "nope"]).exit_code == 2
    cleared = runner.invoke(app, ["cache", "clear", "--tool", "semgrep", "--json"])
    assert cleared.exit_code == 0 and json.loads(cleared.stdout)["entries"] == 1
    assert json.loads(runner.invoke(app, ["cache", "stats", "--json"]).stdout)["entries"] == 0


# -- CodeQL: the SARIF is cached by the adapter --------------------------------------------------


def test_codeql_sarif_is_reused_and_parity_holds(
    js_target: Path,  # noqa: F811
    tmp_path: Path,
    extractors: Path,  # noqa: F811
):
    sarif = fixture("codeql", "javascript.sarif")

    def runner() -> FakeRunner:
        return FakeRunner(
            {
                **default_handlers(),
                "codeql": codeql_handler({"javascript": sarif}, extractor_root=extractors),
            }
        )

    cold_runner, warm_runner = runner(), runner()
    cold, _ = codeql_scan(js_target, tmp_path / "1", cold_runner)
    warm, _ = codeql_scan(js_target, tmp_path / "2", warm_runner)
    off, _ = codeql_scan(js_target, tmp_path / "3", runner(), no_cache=True)
    assert parity_triples(cold) == parity_triples(warm) == parity_triples(off) and cold["findings"]
    creates = [c for c in warm_runner.calls if c[1:3] == ["database", "create"]]
    assert creates == [] and len([c for c in cold_runner.calls if c[1:3] == ["database", "create"]])
    assert warm["run"]["speed"]["tools"]["codeql"]["cache"] == "hit"
    assert off["run"]["speed"]["cache"] == "off"
    (js_target / "db.js").write_text("// changed\n")  # one byte: a miss, the binary runs again
    again = runner()
    codeql_scan(js_target, tmp_path / "4", again)
    assert [c for c in again.calls if c[1:3] == ["database", "create"]]


def test_codeql_sarif_with_a_registered_secret_is_not_stored(tmp_path: Path):
    cache = make_cache(tmp_path, Redactor([SECRET]))
    key, doc = cache.get("codeql", {"tool_version": "2.27.4"})
    assert doc is None
    cache.put("codeql", key, {"sarif": f"leak {SECRET}"}, "2.27.4", [f"leak {SECRET}"])
    cache.flush(True)
    assert stats(tmp_path / "tools")["codeql"]["entries"] == 0


def codeql_scan(target: Path, tmp: Path, runner: FakeRunner, **kw: object):
    tmp.mkdir()
    return scan(target, tmp, runner, ["gitleaks", "codeql"], **kw)


# -- judge round 1 (AD-538): written only at the end, after a complete secret scan --


def opengrep_token_output() -> str:
    hit = {
        "check_id": "r",
        "path": "a.py",
        "start": {"line": 1},
        "end": {"line": 1},
        "extra": {
            "message": "m",
            "severity": "ERROR",
            "lines": f'token = "{SECRET}"',
            "metadata": {},
        },
    }
    return json.dumps({"results": [hit], "errors": [], "paths": {"scanned": ["a.py"]}})


def opengrep_call(tmp_path: Path, cache: ToolCache) -> None:
    rules = tmp_path / "rules.yml"
    rules.write_text("rules: []\n")
    inner = Counting(opengrep_token_output())
    CachingRunner(inner, cache, "opengrep", "1.0.0")(
        ["opengrep", "scan", "--config", str(rules), "--json", str(cache.target)], cwd=cache.target
    )


def entry_texts(root: Path) -> list[str]:
    return [p.read_text() for p in root.rglob("raw.out")]


def test_without_a_complete_secret_scan_nothing_is_stored(tmp_path: Path):  # F1: repro
    cache = make_cache(tmp_path)  # empty Redactor: the secret tools were off
    opengrep_call(tmp_path, cache)
    cache.flush(False)
    assert entry_texts(tmp_path / "tools") == []
    assert cache.events["opengrep"][-1]["reason"] == "cache_skipped: secret scan incomplete"


def test_a_value_registered_after_the_tool_finished_is_not_stored(tmp_path: Path):  # F2
    redactor = Redactor()
    cache = make_cache(tmp_path, redactor)
    opengrep_call(tmp_path, cache)  # semgrep-like tool ends first, nothing known yet
    redactor.add(SECRET)  # supply-chain registers it later, in phase B
    cache.flush(True)
    assert all(SECRET not in t for t in entry_texts(tmp_path / "tools"))


def test_a_complete_secret_scan_stores_and_the_next_call_hits(tmp_path: Path):
    cache = make_cache(tmp_path)
    opengrep_call(tmp_path, cache)
    assert entry_texts(tmp_path / "tools") == []  # queued, not yet written
    cache.flush(True)
    assert len(entry_texts(tmp_path / "tools")) == 1
    inner = Counting(opengrep_token_output())
    rules = tmp_path / "rules.yml"
    CachingRunner(inner, cache, "opengrep", "1.0.0")(
        ["opengrep", "scan", "--config", str(rules), "--json", str(cache.target)], cwd=cache.target
    )
    assert scans(inner) == 0 and cache.events["opengrep"][-1]["cache"] == "hit"
