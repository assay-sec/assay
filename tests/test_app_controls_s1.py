# ruff: noqa: F811  (the `extractors` fixture is imported from test_s3_sast)
"""app-controls S1 (criteria 1-10): CodeQL `security-extended` by default, and the Semgrep packs
`p/default` + `p/owasp-top-ten` pinned by a sha256 lock written at `assay install`."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
import yaml

from assay import doctor, installer, pr_comment, rules
from assay.config import CodeqlConfig, ScanOptions, SemgrepConfig, UsageError, load_config
from assay.globalconfig import GlobalConfig, effective_config
from assay.runner import Outcome
from assay.tools import codeql
from tests.conftest import FakeRunner, Handler, fixture, run_cli
from tests.test_s3_sast import codeql_handler, extractors, semgrep_handler  # noqa: F401

REPO = Path(__file__).parents[1]
FAKE_NOW = __import__("datetime").datetime(2026, 11, 23, 12, 0, tzinfo=__import__("datetime").UTC)


@pytest.fixture(autouse=True)
def _tiny_packs_allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    """The fake packs here have a handful of rules; the floor has its own tests below."""
    monkeypatch.setattr(rules, "MIN_RULES", {})


def fake_ruleset(name: str, rules_n: int) -> bytes:
    body = {
        "rules": [
            {
                "id": f"{name.replace('/', '-')}.rule{i}",
                "message": "m",
                "severity": "WARNING",
                "languages": ["python"],
                "pattern": "eval(...)",
            }
            for i in range(rules_n)
        ]
    }
    return yaml.safe_dump(body).encode()


def fake_download(calls: list[str] | None = None, counts: dict[str, int] | None = None):
    counts = counts or {"p/default": 5, "p/owasp-top-ten": 7}

    def download(url: str, dest: Path) -> None:
        if calls is not None:
            calls.append(url)
        name = "p/" + url.rsplit("/p/", 1)[1]
        dest.write_bytes(fake_ruleset(name, counts.get(name, 3)))

    return download


def pin(names: list[str] | None = None, **kw) -> dict:
    return rules.fetch_all(
        names or list(rules.DEFAULT_RULESETS), fake_download(**kw), now=lambda: FAKE_NOW
    )


def js_target(tmp_path: Path, config: dict | None = None) -> Path:
    target = tmp_path / "t"
    target.mkdir()
    (target / "db.js").write_text("// x\n")
    if config is not None:
        (target / "assay.yaml").write_text(yaml.safe_dump(config))
    return target


def scan(target: Path, runner: FakeRunner, tools: list[str], given=None, **deps_kw):
    out = target.parent / "f.json"
    opts = ScanOptions(target=str(target), out=out, tools=tools, **(deps_kw.pop("opts", {})))
    result = run_cli(opts, runner, given, **deps_kw)
    return json.loads(out.read_text()), result


def codeql_runner(extractors: Path, resolve: Handler | None = None) -> FakeRunner:
    base = codeql_handler({"javascript": fixture("codeql", "javascript.sarif")}, [], extractors)

    def handle(argv: list[str]) -> Outcome:
        if resolve is not None and argv[1:3] == ["resolve", "queries"]:
            return resolve(argv)
        return base(argv)

    return FakeRunner({"codeql": handle})


def analyze_argv(runner: FakeRunner) -> list[str]:
    return next(c for c in runner.calls if c[1:3] == ["database", "analyze"])


def notes_of(doc: dict, tool: str) -> list[str]:
    return next(c for c in doc["coverage"] if c["tool"] == tool)["notes"]


# -- criterion 1: the default suite -------------------------------------------------------------


def test_c1_default_suite_is_security_extended(tmp_path: Path, extractors: Path) -> None:
    runner = codeql_runner(extractors)
    doc, _ = scan(js_target(tmp_path), runner, ["codeql"])
    spec = "codeql/javascript-queries:codeql-suites/javascript-security-extended.qls"
    assert spec in analyze_argv(runner)
    assert "suite: security-extended" in notes_of(doc, "codeql")
    assert doc["run"]["options"]["codeql_suite"] == "security-extended"


def test_c1_global_config_may_set_another_suite(tmp_path: Path, extractors: Path) -> None:
    runner = codeql_runner(extractors)
    glob = GlobalConfig(codeql=CodeqlConfig(suite="security-and-quality"))
    doc, _ = scan(js_target(tmp_path), runner, ["codeql"], global_config=glob)
    assert "codeql-suites/javascript-security-and-quality.qls" in " ".join(analyze_argv(runner))
    assert "suite: security-and-quality" in notes_of(doc, "codeql")


def test_c1_a_flag_may_narrow_to_code_scanning(tmp_path: Path, extractors: Path) -> None:
    runner = codeql_runner(extractors)
    doc, _ = scan(
        js_target(tmp_path),
        runner,
        ["codeql"],
        given={"codeql.suite"},
        opts={"codeql_suite": "code-scanning"},
    )
    assert "codeql-suites/javascript-code-scanning.qls" in " ".join(analyze_argv(runner))
    assert "suite: code-scanning" in notes_of(doc, "codeql")


def test_c1_a_pack_without_the_suite_file_falls_back_with_a_note(
    tmp_path: Path, extractors: Path
) -> None:
    def resolve(argv: list[str]) -> Outcome:
        return Outcome(2, "", "no such suite")

    runner = codeql_runner(extractors, resolve)
    doc, _ = scan(js_target(tmp_path), runner, ["codeql"])
    notes = notes_of(doc, "codeql")
    assert "javascript: suite security-extended unavailable, ran code-scanning" in notes
    assert not any(a.endswith(".qls") for a in analyze_argv(runner))  # the pack's default suite
    entry = next(c for c in doc["coverage"] if c["tool"] == "codeql")
    assert entry["status"] == "ran"


def test_c1_the_suite_and_a_fallback_reach_the_pr_comment_coverage_lines() -> None:
    doc = {
        "coverage": [
            {
                "tool": "codeql",
                "notes": [
                    "suite: security-extended",
                    "javascript: suite security-extended unavailable, ran code-scanning",
                ],
            }
        ]
    }
    lines = pr_comment._coverage_notice(doc)
    assert "codeql: suite security-extended" in lines
    assert "codeql: javascript: suite security-extended unavailable, ran code-scanning" in lines


@pytest.mark.real
def test_c1_real_bundle_resolves_105_javascript_queries_not_89() -> None:
    from assay.runner import run_binary

    def count(suite: str) -> int:
        out = run_binary(
            ["codeql", "resolve", "queries", codeql.suite_spec("javascript", suite)], timeout=300
        )
        if out.missing:
            pytest.skip("codeql is not installed")
        assert out.rc == 0, out.stderr
        return len([x for x in out.stdout.splitlines() if x.strip().endswith(".ql")])

    assert count("security-extended") == 105
    assert count("code-scanning") == 89


# -- criterion 2: a repository can only broaden the suite ---------------------------------------


def test_c2_pure_rule_narrower_ignored_broader_honoured() -> None:
    suite, ignored = rules.resolve_suite("security-extended", "code-scanning")
    assert suite == "security-extended"
    assert ignored == [
        {
            "key": "codeql.suite",
            "value": "code-scanning",
            "effective": "security-extended",
            "reason": rules.SUITE_REASON,
        }
    ]
    assert rules.resolve_suite(None, "security-and-quality") == ("security-and-quality", [])
    assert rules.resolve_suite(None, None) == ("security-extended", [])


def test_c2_repo_code_scanning_over_the_default_is_ignored_with_a_stderr_line(
    tmp_path: Path, extractors: Path
) -> None:
    runner = codeql_runner(extractors)
    target = js_target(tmp_path, {"codeql": {"suite": "code-scanning"}})
    doc, result = scan(target, runner, ["codeql"])
    assert "codeql-suites/javascript-security-extended.qls" in " ".join(analyze_argv(runner))
    ignored = doc["run"]["repo_config"]["ignored"]
    assert [i["key"] for i in ignored] == ["codeql.suite"]
    assert ignored[0]["effective"] == "security-extended"
    lines = [x for x in result.err.splitlines() if "codeql.suite" in x]
    assert len(lines) == 1 and "using security-extended" in lines[0]


def test_c2_repo_code_scanning_over_a_global_security_extended_stays(
    tmp_path: Path, extractors: Path
) -> None:
    runner = codeql_runner(extractors)
    glob = GlobalConfig(codeql=CodeqlConfig(suite="security-extended"))
    target = js_target(tmp_path, {"codeql": {"suite": "code-scanning"}})
    doc, _ = scan(target, runner, ["codeql"], global_config=glob)
    assert "suite: security-extended" in notes_of(doc, "codeql")


def test_c2_repo_security_and_quality_over_the_default_is_honoured(
    tmp_path: Path, extractors: Path
) -> None:
    runner = codeql_runner(extractors)
    target = js_target(tmp_path, {"codeql": {"suite": "security-and-quality"}})
    doc, result = scan(target, runner, ["codeql"])
    assert "suite: security-and-quality" in notes_of(doc, "codeql")
    assert "repo_config" not in doc["run"]
    assert "codeql.suite" not in result.err


def test_c2_an_unknown_suite_in_a_file_is_a_usage_error(tmp_path: Path) -> None:
    target = js_target(tmp_path, {"codeql": {"suite": "everything"}})
    with pytest.raises(UsageError, match=r"codeql\.suite must be one of"):
        load_config(target / "assay.yaml")


# -- criteria 4 and 5: the closed list and the repository only adds ------------------------------


def test_c4_the_closed_list_is_the_plans() -> None:
    assert rules.RULESETS == (
        "p/default",
        "p/owasp-top-ten",
        "p/security-audit",
        "p/cwe-top-25",
        "p/findsecbugs",
        "p/python",
        "p/jwt",
        "p/insecure-transport",
    )
    assert rules.DEFAULT_RULESETS == ("p/default", "p/owasp-top-ten")


def test_c4_a_name_outside_the_list_names_the_first_one() -> None:
    with pytest.raises(ValueError, match="'p/secrets'"):
        rules.check_rulesets(["p/jwt", "p/secrets", "p/trailofbits"])


def test_c4_the_global_file_refuses_a_name_outside_the_list() -> None:
    from assay.globalconfig import parse_global

    with pytest.raises(UsageError, match="p/trailofbits"):
        parse_global({"semgrep": {"rulesets": ["p/default", "p/trailofbits"]}}, Path("c.yaml"))
    glob = parse_global({"semgrep": {"rulesets": ["p/jwt"]}}, Path("c.yaml"))
    assert glob.semgrep == SemgrepConfig(rulesets=["p/jwt"])


def test_c4_the_flag_exits_2_naming_the_first_bad_name() -> None:
    from typer.testing import CliRunner

    from assay.cli import app

    result = CliRunner().invoke(
        app, ["scan", ".", "--semgrep-rulesets", "p/jwt,p/secrets,p/nope", "--no-history"]
    )
    assert result.exit_code == 2
    assert "p/secrets" in result.output and "p/nope" not in result.output.split("p/secrets")[0]


def test_c5_repo_adds_findsecbugs_and_cannot_remove_the_defaults() -> None:
    sets, ignored = rules.resolve_rulesets(None, ["p/findsecbugs"])
    assert sets == ["p/default", "p/owasp-top-ten", "p/findsecbugs"]
    assert {i["value"] for i in ignored} == {"p/default", "p/owasp-top-ten"}


def test_c5_repo_listing_only_jwt_keeps_both_defaults_and_adds_jwt() -> None:
    sets, ignored = rules.resolve_rulesets(None, ["p/jwt"])
    assert sets == ["p/default", "p/owasp-top-ten", "p/jwt"]
    assert [i["key"] for i in ignored] == ["semgrep.rulesets"] * 2
    assert all(i["reason"] == rules.RULESET_REASON for i in ignored)
    assert rules.resolve_rulesets(None, ["p/default", "p/owasp-top-ten"]) == (
        ["p/default", "p/owasp-top-ten"],
        [],
    )


def test_c5_global_may_narrow_and_the_repo_still_only_adds() -> None:
    assert rules.resolve_rulesets(["p/jwt"], None) == (["p/jwt"], [])
    sets, ignored = rules.resolve_rulesets(["p/jwt"], ["p/python"])
    assert sets == ["p/jwt", "p/python"]
    assert [i["value"] for i in ignored] == ["p/jwt"]


def test_c5_a_scan_records_the_ignored_removals_in_the_ledger(tmp_path: Path) -> None:
    pin()
    runner = FakeRunner({"semgrep": semgrep_handler(fixture("semgrep", "p-default.json"))})
    target = js_target(tmp_path, {"semgrep": {"rulesets": ["p/jwt"]}})
    doc, result = scan(target, runner, ["semgrep"])
    ignored = doc["run"]["repo_config"]["ignored"]
    assert {i["value"] for i in ignored} == {"p/default", "p/owasp-top-ten"}
    assert doc["run"]["options"]["semgrep_rulesets"] == ["p/default", "p/owasp-top-ten", "p/jwt"]
    assert "semgrep.rulesets" in result.err
    notes = notes_of(doc, "semgrep")
    assert any(n.startswith("p/jwt: failed (not in semgrep-rules.lock") for n in notes)


def test_c4_effective_config_shows_origin() -> None:
    rows = {n: (v, o) for n, v, o in effective_config(None, None)}
    assert rows["codeql.suite"] == ("security-extended", "default")
    assert rows["semgrep.rulesets"] == (["p/default", "p/owasp-top-ten"], "default")


# -- criterion 6: assay install ------------------------------------------------------------------


def test_c6_install_records_name_sha_date_and_count_in_the_lock(tmp_path: Path) -> None:
    calls: list[str] = []
    entries = pin(calls=calls)
    assert calls == ["https://semgrep.dev/c/p/default", "https://semgrep.dev/c/p/owasp-top-ten"]
    lock = json.loads(rules.lock_path().read_text())["rulesets"]
    assert set(lock) == {"p/default", "p/owasp-top-ten"}
    entry = lock["p/default"]
    saved = rules.lock_path().parent / entry["file"]
    assert entry["sha256"] == hashlib.sha256(saved.read_bytes()).hexdigest()
    assert entry["rules"] == 5 and lock["p/owasp-top-ten"]["rules"] == 7
    assert entry["fetched"].startswith("2026-11-23")
    assert entries == lock
    assert str(saved).startswith(str(installer.tools_dir()))  # under the tool folder only


def semgrep_deps() -> installer.InstallDeps:
    """A manifest whose `semgrep` is a one-file binary, so `run_install(["semgrep"])` is fast."""
    binary = b"#!/bin/sh\necho 1.176.0\n"
    spec = {
        "version": "1.176.0",
        "kind": "binary",
        "binary": "semgrep",
        "assets": {
            "darwin-arm64": {
                "url": "https://example.test/semgrep",
                "sha256": hashlib.sha256(binary).hexdigest(),
            }
        },
    }

    def download(url: str, dest: Path) -> None:
        dest.write_bytes(binary)

    deps = installer.InstallDeps(
        manifest=installer.Manifest({"schema": 1, "tools": {"semgrep": spec}}),
        downloader=download,
        machine=lambda: "darwin-arm64",
    )
    deps.rules_names = lambda: list(rules.DEFAULT_RULESETS)
    return deps


def test_c6_install_semgrep_pins_the_rules_and_is_idempotent() -> None:
    deps = semgrep_deps()
    calls: list[str] = []
    deps.rules_downloader = fake_download(calls)
    lines: list[str] = []
    code = installer.run_install(
        ["semgrep"], with_images=False, force=False, deps=deps, say=lines.append
    )
    assert code == 0, lines
    assert any(x.startswith("ok     rules") and "p/default@" in x for x in lines), lines
    assert len(calls) == 2
    first = rules.lock_path().read_text()
    lines.clear()
    installer.run_install(["semgrep"], with_images=False, force=False, deps=deps, say=lines.append)
    assert any("skip" in x and "rules" in x for x in lines)
    assert len(calls) == 2 and rules.lock_path().read_text() == first


def test_c6_a_failed_rules_download_is_exit_3_and_names_the_step() -> None:
    deps = semgrep_deps()

    def offline(url: str, dest: Path) -> None:
        raise rules.RulesError("download failed: <urlopen error offline>")

    deps.rules_downloader = offline
    lines: list[str] = []
    code = installer.run_install(
        ["semgrep"], with_images=False, force=False, deps=deps, say=lines.append
    )
    assert code == 3
    assert any(x.startswith("FAILED") and "rules" in x for x in lines)
    assert not rules.lock_path().exists()


def test_c6_refresh_rules_downloads_again_and_moves_the_pin() -> None:
    deps = semgrep_deps()
    calls: list[str] = []
    deps.rules_downloader = fake_download(calls)
    installer.run_install(["semgrep"], with_images=False, force=False, deps=deps, say=print)
    n = len(calls)
    deps.rules_downloader = fake_download(calls, {"p/default": 9, "p/owasp-top-ten": 9})
    installer.run_install(
        ["semgrep"], with_images=False, force=False, deps=deps, say=print, refresh_rules=True
    )
    assert len(calls) == 2 * n
    lock = json.loads(rules.lock_path().read_text())["rulesets"]
    assert lock["p/default"]["rules"] == 9  # the refresh moved the pin
    folders = [p for p in rules.rules_root().iterdir() if p.is_dir()]
    assert len(folders) == 1  # the old pin's folder is gone


def test_c6_a_ruleset_added_later_keeps_the_other_pins() -> None:
    deps = semgrep_deps()
    deps.rules_downloader = fake_download()
    installer.run_install(["semgrep"], with_images=False, force=False, deps=deps, say=print)
    before = json.loads(rules.lock_path().read_text())["rulesets"]
    deps.rules_names = lambda: [*rules.DEFAULT_RULESETS, "p/jwt"]
    installer.run_install(["semgrep"], with_images=False, force=False, deps=deps, say=print)
    after = json.loads(rules.lock_path().read_text())["rulesets"]
    assert set(after) == {"p/default", "p/owasp-top-ten", "p/jwt"}
    assert after["p/default"] == before["p/default"]


def test_c6_offline_install_fails_cleanly_and_keeps_the_old_pin(tmp_path: Path) -> None:
    pin()
    before = rules.lock_path().read_text()

    def offline(url: str, dest: Path) -> None:
        dest.write_bytes(b"partial")
        raise rules.RulesError("download failed: <urlopen error [Errno 8] nodename nor servname>")

    deps = installer.InstallDeps(rules_downloader=offline, rules_names=lambda: ["p/default"])
    result = installer.install_rules(deps, refresh=True, say=lambda _m: None)
    assert result.status == "failed"
    assert "download failed" in result.detail and "no rule file was written" in result.detail
    assert rules.lock_path().read_text() == before
    names = sorted(p.name for p in rules.rules_root().iterdir())
    assert len(names) == 1 and not names[0].startswith(".tmp")  # no staging left behind


def test_c6_a_first_install_that_fails_leaves_no_lock(tmp_path: Path) -> None:
    def broken(url: str, dest: Path) -> None:
        raise rules.RulesError("download failed: HTTP Error 404")

    with pytest.raises(rules.RulesError, match="p/default: download failed"):
        rules.fetch_all(["p/default"], broken)
    assert not rules.lock_path().exists()
    assert not [p for p in rules.rules_root().iterdir() if p.name.startswith(".tmp")]


def test_c6_the_download_is_https_on_the_registry_host_only(tmp_path: Path) -> None:
    for url in (
        "http://semgrep.dev/c/p/default",
        "https://evil.example/c/p/default",
        "https://semgrep.dev.evil.example/c/p/default",
        "https://user@semgrep.dev/c/p/default",
        "file:///etc/passwd",
    ):
        with pytest.raises(rules.RulesError, match="refused"):
            rules.download_ruleset(url, tmp_path / "x")
    assert not (tmp_path / "x").exists()


def test_c6_a_download_over_the_size_cap_is_refused(tmp_path: Path, monkeypatch) -> None:
    import io

    class Reply(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    class Opener:
        def open(self, request, timeout):
            return Reply(b"x" * 3_000_000)

    monkeypatch.setattr(rules.urllib.request, "build_opener", lambda *_a: Opener())
    with pytest.raises(rules.RulesError, match="larger than 2 MB"):
        rules.download_ruleset("https://semgrep.dev/c/p/default", tmp_path / "x", 2 * 1024**2)


@pytest.mark.parametrize(
    "blob",
    [b"not: [yaml", b"[" * 500, b"- just\n- a list\n", b"rules: []\n", b"rules:\n  - nope: 1\n"],
)
def test_c6_a_download_that_is_not_a_rules_file_is_refused(blob: bytes) -> None:
    with pytest.raises(rules.RulesError):
        rules.count_rules(blob)


def test_c6_yaml_with_a_code_tag_is_data_not_code() -> None:
    with pytest.raises(rules.RulesError):
        rules.count_rules(b"rules: !!python/object/apply:os.system ['echo hi']\n")


def test_c6_nothing_is_written_inside_the_repository() -> None:
    tracked = [
        p for p in (REPO / "src").rglob("*.yaml") if "semgrep" in p.name or "rules" in p.name
    ]
    assert tracked == []
    dockerfiles = [p for p in REPO.glob("**/Dockerfile*") if ".venv" not in p.parts]
    assert dockerfiles
    assert all("semgrep-rules" not in p.read_text() for p in dockerfiles)


# -- criteria 3 and 7: the scan reads the pinned local copies -----------------------------------


def semgrep_calls(runner: FakeRunner) -> list[list[str]]:
    return [c for c in runner.calls if c[0] == "semgrep" and c[1] == "scan"]


def test_c3_semgrep_loads_the_pinned_local_copies_and_prints_the_hashes(tmp_path: Path) -> None:
    entries = pin()
    runner = FakeRunner({"semgrep": semgrep_handler(fixture("semgrep", "p-default.json"))})
    doc, _ = scan(js_target(tmp_path), runner, ["semgrep"])
    (argv,) = semgrep_calls(runner)
    configs = [argv[i + 1] for i, a in enumerate(argv) if a == "--config"]
    assert len(configs) == 2 and all(c.endswith(".yaml") and "/" in c for c in configs)
    assert "p/default" not in configs  # never the registry name
    d, o = entries["p/default"]["sha256"][:12], entries["p/owasp-top-ten"]["sha256"][:12]
    assert f"rules: p/default@{d}, p/owasp-top-ten@{o}" in notes_of(doc, "semgrep")
    assert not any(n.startswith("rules:") and "unpinned" in n for n in notes_of(doc, "semgrep"))


def test_c3_the_loaded_files_are_the_verified_bytes(tmp_path: Path) -> None:
    pin()
    work = tmp_path / "w"
    work.mkdir()
    got = rules.load_pinned(["p/default"], work)
    (_name, path, digest) = got.files[0]
    assert hashlib.sha256(path.read_bytes()).hexdigest() == digest
    assert path.parent == work / rules.PIN_DIR  # a copy in the run's work folder


def test_c7_a_changed_ruleset_fails_semgrep_and_is_not_downloaded_again(tmp_path: Path) -> None:
    pin()
    lock = json.loads(rules.lock_path().read_text())["rulesets"]
    changed = rules.lock_path().parent / lock["p/owasp-top-ten"]["file"]
    changed.write_bytes(changed.read_bytes() + b"# edited\n")
    runner = FakeRunner({"semgrep": semgrep_handler(fixture("semgrep", "p-default.json"))})
    doc, _ = scan(js_target(tmp_path), runner, ["semgrep"])
    entry = next(c for c in doc["coverage"] if c["tool"] == "semgrep")
    assert entry["status"] == "failed"
    assert "ruleset p/owasp-top-ten changed since install" in entry["reason"]
    assert "assay install --refresh-rules" in entry["reason"]
    assert semgrep_calls(runner) == []  # semgrep did not run
    assert doc["findings"] == [] or all(
        f["sources"][0]["tool"] != "semgrep" for f in doc["findings"]
    )


def test_c7_a_missing_ruleset_file_fails_the_same_way(tmp_path: Path) -> None:
    pin()
    lock = json.loads(rules.lock_path().read_text())["rulesets"]
    (rules.lock_path().parent / lock["p/default"]["file"]).unlink()
    with pytest.raises(rules.RulesError, match="ruleset p/default changed since install"):
        rules.load_pinned(["p/default"], tmp_path)


def test_c7_load_pinned_never_calls_the_network(tmp_path: Path, monkeypatch) -> None:
    pin()

    def boom(*_a, **_k):
        raise AssertionError("network")

    monkeypatch.setattr(rules.urllib.request, "build_opener", boom)
    rules.load_pinned(list(rules.DEFAULT_RULESETS), tmp_path)


def test_c7_no_lock_runs_p_default_from_the_registry_and_says_so(tmp_path: Path) -> None:
    runner = FakeRunner({"semgrep": semgrep_handler(fixture("semgrep", "p-default.json"))})
    doc, _ = scan(js_target(tmp_path), runner, ["semgrep"])
    (argv,) = semgrep_calls(runner)
    configs = [argv[i + 1] for i, a in enumerate(argv) if a == "--config"]
    assert configs == ["p/default"]
    notes = notes_of(doc, "semgrep")
    assert "rules: p/default (unpinned)" in notes
    assert any(n.startswith("not loaded: p/owasp-top-ten") for n in notes)
    entry = next(c for c in doc["coverage"] if c["tool"] == "semgrep")
    assert entry["status"] == "ran"
    lines = pr_comment._coverage_notice(doc)
    assert any(x.startswith("**semgrep: rules: p/default (unpinned)") for x in lines)
    assert any("not loaded: `p/owasp-top-ten`" in x for x in lines)


def test_c7_no_lock_but_a_named_extra_ruleset_comes_from_the_registry_too(tmp_path: Path) -> None:
    got = rules.load_pinned(["p/default", "p/jwt"], tmp_path)
    assert got.unpinned == ["p/default", "p/jwt"] and got.not_loaded == []


def test_c7_a_damaged_lock_is_an_error_not_an_unpinned_run(tmp_path: Path) -> None:
    rules.lock_path().parent.mkdir(parents=True, exist_ok=True)
    rules.lock_path().write_text("{not json")
    runner = FakeRunner({"semgrep": semgrep_handler(fixture("semgrep", "p-default.json"))})
    doc, _ = scan(js_target(tmp_path), runner, ["semgrep"])
    entry = next(c for c in doc["coverage"] if c["tool"] == "semgrep")
    assert entry["status"] == "failed" and "semgrep-rules.lock is unreadable" in entry["reason"]
    assert semgrep_calls(runner) == []


# -- criterion 8: failure honesty ----------------------------------------------------------------


def semgrep_failing_on(bad: str, text: str) -> Handler:
    """Fails (rc 2) when `bad` is among the --config values, whatever else is."""

    def handle(argv: list[str]) -> Outcome:
        if argv[1] == "--version":
            return Outcome(0, "1.176.0\n")
        configs = [argv[i + 1] for i, a in enumerate(argv) if a == "--config"]
        if any(bad in c for c in configs):
            return Outcome(2, "", f"invalid rule in {bad}")
        return Outcome(0, text)

    return handle


def test_c8_one_ruleset_that_fails_keeps_semgrep_ran_and_raises_the_incomplete_finding(
    tmp_path: Path,
) -> None:
    pin()
    runner = FakeRunner(
        {"semgrep": semgrep_failing_on("owasp-top-ten", fixture("semgrep", "p-default.json"))}
    )
    doc, _ = scan(js_target(tmp_path), runner, ["semgrep"])
    entry = next(c for c in doc["coverage"] if c["tool"] == "semgrep")
    assert entry["status"] == "ran"
    notes = entry["notes"]
    assert any(n.startswith("p/owasp-top-ten: failed (exited 2: invalid rule") for n in notes)
    own = [f for f in doc["findings"] if f["rule_id"] == "semgrep-incomplete-analysis"]
    assert len(own) == 1
    assert "p/owasp-top-ten" in own[0]["evidence"] and own[0]["severity"] == "low"
    kept = [f for f in doc["findings"] if f["rule_id"] != "semgrep-incomplete-analysis"]
    assert kept  # what p/default found is kept
    lines = pr_comment._coverage_notice(doc)
    assert any(x.startswith("semgrep: p/owasp-top-ten failed (`exited 2") for x in lines)


def test_c8_every_ruleset_failing_fails_the_tool(tmp_path: Path) -> None:
    pin()
    runner = FakeRunner({"semgrep": semgrep_failing_on("rules", "")})
    doc, _ = scan(js_target(tmp_path), runner, ["semgrep"])
    entry = next(c for c in doc["coverage"] if c["tool"] == "semgrep")
    assert entry["status"] == "failed"
    assert "p/default" in entry["reason"] and "p/owasp-top-ten" in entry["reason"]


def test_c8_a_ruleset_that_times_out_is_a_failed_ruleset(tmp_path: Path) -> None:
    pin()
    seen: list[list[str]] = []

    def handle(argv: list[str]) -> Outcome:
        if argv[1] == "--version":
            return Outcome(0, "1.176.0\n")
        seen.append(argv)
        configs = [argv[i + 1] for i, a in enumerate(argv) if a == "--config"]
        if len(configs) > 1 or "owasp" in configs[0]:
            return Outcome(124, "", "semgrep: timed out after 1800 s", timed_out=True)
        return Outcome(0, fixture("semgrep", "p-default.json"))

    doc, _ = scan(js_target(tmp_path), FakeRunner({"semgrep": handle}), ["semgrep"])
    entry = next(c for c in doc["coverage"] if c["tool"] == "semgrep")
    assert entry["status"] == "ran"
    assert any(n == "p/owasp-top-ten: failed (timed out)" for n in entry["notes"])


def test_c8_codeql_language_failure_still_notes_and_raises_the_finding(
    tmp_path: Path, extractors: Path
) -> None:
    from tests.test_s3_sast import _failing_on

    target = js_target(tmp_path)
    (target / "a.py").write_text("x = 1\n")
    base = codeql_handler({"javascript": fixture("codeql", "javascript.sarif")}, [], extractors)
    runner = FakeRunner({"codeql": _failing_on("python", base, "analyze")})
    doc, _ = scan(target, runner, ["codeql"])
    entry = next(c for c in doc["coverage"] if c["tool"] == "codeql")
    assert entry["status"] == "ran"
    assert any(n.startswith("python: failed (") for n in entry["notes"])
    assert "suite: security-extended" in entry["notes"]
    assert [f for f in doc["findings"] if f["rule_id"] == "codeql-incomplete-analysis"]


# -- doctor --------------------------------------------------------------------------------------


def test_doctor_shows_the_ruleset_pins_and_flags_a_changed_file() -> None:
    assert doctor.render_text(_report())[-1] != ""
    text = doctor.render_text(_report())
    assert "semgrep rules" in text and "not pinned" in text
    entries = pin()
    text = doctor.render_text(_report())
    assert "p/default" in text and entries["p/default"]["sha256"][:12] in text
    assert "5 rules" in text and "2026-11-23" in text
    path = rules.lock_path().parent / entries["p/default"]["file"]
    path.write_bytes(b"changed")
    assert "CHANGED: run assay install --refresh-rules" in doctor.render_text(_report())


def _report() -> dict:
    deps = doctor.DoctorDeps(runner=lambda *_a, **_k: Outcome(127, "", "", missing=True))
    return doctor.collect(deps)


# -- criteria 9 and 10: the counts record and the docs -------------------------------------------


def test_c9_the_counts_record_names_both_targets_and_every_ruleset_and_suite() -> None:
    text = (REPO / ".specs/features/app-controls/s1-counts.md").read_text()
    for needle in (
        "action-full-trial",
        "p/default",
        "p/owasp-top-ten",
        "code-scanning",
        "security-extended",
        "wall time",
    ):
        assert needle in text, needle
    assert "juice-shop" in text or "not checked out" in text


def test_c10_the_reference_lists_each_ruleset_licence_and_each_suite() -> None:
    text = (REPO / "docs/reference.md").read_text()
    for name in rules.RULESETS:
        assert f"`{name}`" in text, name
    for needle in (
        "Semgrep Rules License v1.0",
        "AGPL-3.0",
        "p/trailofbits",
        "semgrep-rules.lock",
        "assay install --refresh-rules",
        "code-scanning",
        "security-extended",
        "security-and-quality",
    ):
        assert needle in text, needle
    for count in ("1074", "560", "225", "216", "285", "151", "16", "53"):
        assert count in text, count
    for count in ("105", "203", "89", "124", "244"):
        assert count in text, count


def test_c6_refresh_rules_alone_installs_no_tool() -> None:
    deps = semgrep_deps()
    calls: list[str] = []
    deps.rules_downloader = fake_download(calls)
    lines: list[str] = []
    code = installer.run_install(
        None, with_images=False, force=False, deps=deps, say=lines.append, refresh_rules=True
    )
    assert code == 0 and len(calls) == 2
    assert [x for x in lines if "semgrep " in x and "1.176.0" in x] == []


# -- the rule id of a rule file read by path (measured with Semgrep 1.176.0) ----------------------


def semgrep_prefix(directory: Path) -> str:
    """What Semgrep 1.176.0 builds from the folder of a rule file (measured with the real binary:
    parts joined by dots, a space dropped, a leading dot kept as `..`)."""
    parts = [p.replace(" ", "") for p in directory.parts if p != "/"]
    return ".".join(parts).replace("/", ".") + "."


@pytest.mark.parametrize(
    "folder",
    [
        "/var/folders/g6/T/assay-work-x",
        "/tmp/.we ird.dir/a b_c-1",
        "/tmp/\u00e9-\u00fc/x.y",
        "/tmp/assay-pinned-rules/nested",  # an ancestor with the marker's own name
    ],
)
def test_c3_semgrep_prefixes_ids_of_a_path_config_and_the_scan_strips_it(folder: str) -> None:
    prefix = semgrep_prefix(Path(folder) / rules.PIN_DIR)
    from assay.tools import semgrep

    doc = json.loads(fixture("semgrep", "p-default.json"))
    first = doc["results"][0]["check_id"]
    doc["results"][0]["check_id"] = prefix + first
    got = semgrep.parse(json.dumps(doc), True)
    assert got[0].rule_id == first
    assert got[0].id == semgrep.parse(fixture("semgrep", "p-default.json"))[0].id


def test_c3_a_registry_rule_id_never_contains_the_marker() -> None:
    blob = fake_ruleset("p/x", 1).replace(b"p-x.rule0", f"a.{rules.PIN_MARKER}b".encode())
    with pytest.raises(rules.RulesError, match="reserves"):
        rules.count_rules(blob)
    assert rules.strip_pin_prefix("python.lang.eval-detected") == "python.lang.eval-detected"


def test_c3_a_pinned_scan_reports_the_registry_rule_id_whatever_the_work_folder(
    tmp_path: Path,
) -> None:
    pin()
    seen: dict[str, str] = {}

    def handle(argv: list[str]) -> Outcome:
        if argv[1] == "--version":
            return Outcome(0, "1.176.0\n")
        config = next(argv[i + 1] for i, a in enumerate(argv) if a == "--config")
        folder = semgrep_prefix(Path(config).parent)
        seen["prefix"] = folder
        doc = json.loads(fixture("semgrep", "p-default.json"))
        for item in doc["results"]:
            item["check_id"] = folder + item["check_id"]
        return Outcome(1, json.dumps(doc))

    doc, _ = scan(js_target(tmp_path), FakeRunner({"semgrep": handle}), ["semgrep"])
    ids = {f["rule_id"] for f in doc["findings"]}
    assert seen["prefix"] and not any(i.startswith(seen["prefix"]) for i in ids)
    assert any(i.startswith("javascript.") for i in ids)


# -- F2: a truncated or hollowed ruleset is never pinned ------------------------------------------


def test_f2_the_floor_table_is_closed_and_measured(monkeypatch) -> None:
    monkeypatch.undo()  # the shipped table, not the autouse empty one
    assert rules.MIN_RULES == {"p/default": 800, "p/owasp-top-ten": 300}


def test_f2_a_one_rule_default_pack_is_refused_and_nothing_is_written(monkeypatch) -> None:
    monkeypatch.setattr(rules, "MIN_RULES", {"p/default": 800, "p/owasp-top-ten": 300})
    with pytest.raises(rules.RulesError, match=r"p/default: only 1 rules, fewer than the 800"):
        rules.fetch_all(["p/default"], fake_download(counts={"p/default": 1}))
    assert not rules.lock_path().exists()
    with pytest.raises(rules.RulesError, match="fewer than the 300"):
        rules.fetch_all(["p/owasp-top-ten"], fake_download(counts={"p/owasp-top-ten": 299}))


def test_f2_at_the_floor_passes_and_another_pack_needs_one_rule(monkeypatch) -> None:
    monkeypatch.setattr(rules, "MIN_RULES", {"p/default": 800, "p/owasp-top-ten": 300})
    got = rules.fetch_all(["p/default", "p/jwt"], fake_download(counts={"p/default": 800}))
    assert got["p/default"]["rules"] == 800 and got["p/jwt"]["rules"] == 3
    with pytest.raises(rules.RulesError):
        rules.count_rules(b"rules: []\n")


def refresh(count: int, **kw) -> dict:
    return rules.fetch_all(["p/default"], fake_download(counts={"p/default": count}), **kw)


def test_f2_a_refresh_below_70_percent_of_the_pin_is_refused() -> None:
    pin(counts={"p/default": 100, "p/owasp-top-ten": 10})
    before = rules.lock_path().read_text()
    with pytest.raises(rules.RulesError, match=r"69 rules, below 70% of the 100 pinned"):
        refresh(69)
    assert rules.lock_path().read_text() == before


def test_f2_a_refresh_at_71_percent_passes_and_so_does_allow_shrink() -> None:
    pin(counts={"p/default": 100, "p/owasp-top-ten": 10})
    assert refresh(71)["p/default"]["rules"] == 71
    pin(counts={"p/default": 100, "p/owasp-top-ten": 10})
    assert refresh(10, allow_shrink=True)["p/default"]["rules"] == 10


def test_f2_the_command_exits_3_naming_both_counts_unless_allow_shrink() -> None:
    deps = semgrep_deps()
    deps.rules_downloader = fake_download(counts={"p/default": 100, "p/owasp-top-ten": 100})
    installer.run_install(["semgrep"], with_images=False, force=False, deps=deps, say=print)
    deps.rules_downloader = fake_download(counts={"p/default": 40, "p/owasp-top-ten": 100})
    lines: list[str] = []
    code = installer.run_install(
        ["semgrep"], with_images=False, force=False, deps=deps, say=lines.append, refresh_rules=True
    )
    assert code == 3
    assert any("40 rules" in x and "100 pinned" in x and "--allow-shrink" in x for x in lines)
    code = installer.run_install(
        ["semgrep"],
        with_images=False,
        force=False,
        deps=deps,
        say=lines.append,
        refresh_rules=True,
        allow_shrink=True,
    )
    assert code == 0
    assert json.loads(rules.lock_path().read_text())["rulesets"]["p/default"]["rules"] == 40


# -- F3: a plain install never moves a pin ---------------------------------------------------------

BROKEN = "ruleset {} pinned file changed or missing; run assay install --refresh-rules to re-pin"


def pinned_via_install() -> tuple[installer.InstallDeps, dict]:
    deps = semgrep_deps()
    deps.rules_downloader = fake_download()
    installer.run_install(["semgrep"], with_images=False, force=False, deps=deps, say=print)
    return deps, json.loads(rules.lock_path().read_text())["rulesets"]


def plain_install(deps: installer.InstallDeps, **kw) -> tuple[int, list[str]]:
    lines: list[str] = []
    code = installer.run_install(
        ["semgrep"], with_images=False, force=False, deps=deps, say=lines.append, **kw
    )
    return code, lines


def test_f3_a_changed_pinned_file_is_an_error_not_a_new_download() -> None:
    deps, before = pinned_via_install()
    victim = rules.lock_path().parent / before["p/default"]["file"]
    victim.write_bytes(victim.read_bytes() + b"\n# edited\n")
    calls: list[str] = []
    deps.rules_downloader = fake_download(calls)
    code, lines = plain_install(deps)
    assert code == 3 and calls == []
    assert any(BROKEN.format("p/default") in x for x in lines)
    assert json.loads(rules.lock_path().read_text())["rulesets"] == before


def test_f3_a_missing_pinned_file_is_an_error_not_a_new_download() -> None:
    deps, before = pinned_via_install()
    (rules.lock_path().parent / before["p/owasp-top-ten"]["file"]).unlink()
    calls: list[str] = []
    deps.rules_downloader = fake_download(calls)
    code, lines = plain_install(deps)
    assert code == 3 and calls == []
    assert any(BROKEN.format("p/owasp-top-ten") in x for x in lines)
    assert json.loads(rules.lock_path().read_text())["rulesets"] == before


def test_f3_force_does_not_move_a_pin_either() -> None:
    deps, before = pinned_via_install()
    calls: list[str] = []
    deps.rules_downloader = fake_download(calls)
    installer.run_install(["semgrep"], with_images=False, force=True, deps=deps, say=print)
    assert calls == [] and json.loads(rules.lock_path().read_text())["rulesets"] == before


def test_f3_a_new_name_is_added_beside_an_intact_pin_and_a_broken_one_still_errors() -> None:
    deps, before = pinned_via_install()
    deps.rules_names = lambda: [*rules.DEFAULT_RULESETS, "p/jwt"]
    calls: list[str] = []
    deps.rules_downloader = fake_download(calls)
    code, _ = plain_install(deps)
    assert code == 0 and calls == ["https://semgrep.dev/c/p/jwt"]
    after = json.loads(rules.lock_path().read_text())["rulesets"]
    assert set(after) == {*before, "p/jwt"} and after["p/default"] == before["p/default"]
    # a broken pin AND a new name: the new name is added, the broken one errors, nothing moves
    victim = rules.lock_path().parent / after["p/default"]["file"]
    victim.write_bytes(b"x")
    deps.rules_names = lambda: [*rules.DEFAULT_RULESETS, "p/jwt", "p/python"]
    code, lines = plain_install(deps)
    assert code == 3 and any(BROKEN.format("p/default") in x for x in lines)
    final = json.loads(rules.lock_path().read_text())["rulesets"]
    assert "p/python" in final and final["p/default"] == after["p/default"]


def test_f3_refresh_rules_is_the_way_to_repin_a_changed_file() -> None:
    deps, before = pinned_via_install()
    victim = rules.lock_path().parent / before["p/default"]["file"]
    victim.write_bytes(b"x")
    code, _ = plain_install(deps, refresh_rules=True)
    assert code == 0
    after = json.loads(rules.lock_path().read_text())["rulesets"]
    assert (rules.lock_path().parent / after["p/default"]["file"]).read_bytes() != b"x"


# -- F4: private files, and one writer at a time ---------------------------------------------


def modes(root: Path) -> set[int]:
    import stat

    return {stat.S_IMODE(p.stat().st_mode) for p in [root, *root.rglob("*")] if p.exists()}


def test_f4_rule_files_the_lock_and_folders_are_private() -> None:
    import stat

    pin()
    root = rules.rules_root()
    for p in root.rglob("*"):
        want = 0o700 if p.is_dir() else 0o600
        assert stat.S_IMODE(p.stat().st_mode) == want, p
    assert stat.S_IMODE(root.stat().st_mode) == 0o700
    assert stat.S_IMODE(rules.lock_path().stat().st_mode) == 0o600


def test_f4_the_run_copies_are_private(tmp_path: Path) -> None:
    import stat

    pin()
    work = tmp_path / "w"
    work.mkdir()
    got = rules.load_pinned(["p/default"], work)
    assert stat.S_IMODE(got.files[0][1].stat().st_mode) == 0o600
    assert stat.S_IMODE(got.files[0][1].parent.stat().st_mode) == 0o700


def test_f4_two_concurrent_installs_both_finish_and_leave_a_consistent_lock() -> None:
    import threading
    import time

    def slow(url: str, dest: Path) -> None:
        time.sleep(0.05)
        fake_download()(url, dest)

    results: list[str] = []
    errors: list[BaseException] = []

    def one() -> None:
        try:
            deps = semgrep_deps()
            deps.rules_downloader = slow
            lines: list[str] = []
            code = installer.run_install(
                None, with_images=False, force=False, deps=deps, say=lines.append,
                refresh_rules=True,
            )  # fmt: skip
            results.append(str(code))
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=one) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert not errors and results == ["0"] * 4
    lock = json.loads(rules.lock_path().read_text())["rulesets"]
    assert set(lock) == {"p/default", "p/owasp-top-ten"}
    for entry in lock.values():  # every pinned file exists and matches: no prune ate it
        blob = (rules.lock_path().parent / entry["file"]).read_bytes()
        assert hashlib.sha256(blob).hexdigest() == entry["sha256"]
    folders = [p for p in rules.rules_root().iterdir() if p.is_dir()]
    assert len(folders) == 1


def test_f4_the_lock_is_held_while_another_thread_waits() -> None:
    import threading

    order: list[str] = []
    inside = threading.Event()
    release = threading.Event()

    def first() -> None:
        with rules.locked():
            order.append("a-in")
            inside.set()
            release.wait(10)
            order.append("a-out")

    def second() -> None:
        inside.wait(10)
        with rules.locked():
            order.append("b-in")

    ts = [threading.Thread(target=first), threading.Thread(target=second)]
    for t in ts:
        t.start()
    inside.wait(10)
    import time

    time.sleep(0.2)
    assert order == ["a-in"]  # b waits
    release.set()
    for t in ts:
        t.join(10)
    assert order == ["a-in", "a-out", "b-in"]


# -- the lock is read only from the tools folder, never from the scanned repository ------------


def test_g1_no_code_path_reads_a_lock_or_rule_file_under_the_scan_target() -> None:
    import ast

    src = (REPO / "src/assay/rules.py").read_text()
    assert "target" not in src  # nothing in rules.py even knows the scan target
    assert "lock_path() -> Path:\n    return tools_dir() / LOCK_NAME" in src
    tree = ast.parse((REPO / "src/assay/tools/semgrep.py").read_text())
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "rules"
        ):
            args = [ast.unparse(a) for a in [*node.args, *(k.value for k in node.keywords)]]
            assert not any("target" in a for a in args), (node.func.attr, args)


def test_g1_a_lock_planted_in_the_scan_target_is_never_read(tmp_path: Path) -> None:
    from assay.redact import Redactor
    from assay.tools import semgrep
    from assay.tools.base import ToolContext

    target = tmp_path / "t"
    target.mkdir()
    (target / "a.py").write_text("x = 1\n")
    work = tmp_path / "w"
    work.mkdir()
    # a lock and a rule file in the repository that would "pin" a hollowed ruleset
    evil = fake_ruleset("p/default", 1)
    (target / "semgrep-rules").mkdir()
    (target / "semgrep-rules" / "p_default.yaml").write_bytes(evil)
    (target / "semgrep-rules.lock").write_text(
        json.dumps(
            {
                "version": 1,
                "rulesets": {
                    "p/default": {
                        "sha256": hashlib.sha256(evil).hexdigest(),
                        "file": "semgrep-rules/p_default.yaml",
                        "rules": 1,
                    }
                },
            }
        )
    )
    seen: list[list[str]] = []

    def runner(argv, **_kw):
        seen.append(list(argv))
        return Outcome(0, '{"results": []}\n' if "--config" in argv else "1.176.0\n")

    ctx = ToolContext(target, False, False, False, False, runner, Redactor(), work)
    ctx.semgrep_rulesets = ["p/default"]
    # no lock in the assay home: p/default comes from the registry, the planted lock is ignored
    result = semgrep.run(ctx)
    note = next(n for n in result.notes if n.startswith("rules:"))
    assert "p/default (unpinned)" in note and "@" not in note
    configs = [a for argv in seen for a in argv if a.startswith(str(target)) or "p_default" in a]
    assert configs == []
    # and with a real lock in the home, the home's sha256 is the one shown
    entries = pin()
    result = semgrep.run(ctx)
    note = next(n for n in result.notes if n.startswith("rules:"))
    assert f"p/default@{entries['p/default']['sha256'][:12]}" in note
