"""S3: SAST with Semgrep and CodeQL (criteria 22-26)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from assay.config import ScanOptions
from assay.runner import Outcome
from assay.tools import codeql
from tests.conftest import FakeRunner, Handler, fixture, run_cli

SQLI_RULE = (
    "javascript.sequelize.security.audit.sequelize-injection-express.express-sequelize-injection"
)


def semgrep_handler(text: str, rc: int = 0, stderr: str = "") -> Handler:
    def handle(argv: list[str]) -> Outcome:
        if argv[1] == "--version":
            return Outcome(0, "1.176.0\n")
        return Outcome(rc, text if rc in (0, 1) else "", stderr)

    return handle


def codeql_handler(
    sarif_by_lang: dict[str, str],
    no_build: list[str] | None = None,
    extractor_root: Path | None = None,
) -> Handler:
    """Answers `codeql version`, `resolve languages`, `database create` and `analyze`."""

    def handle(argv: list[str]) -> Outcome:
        if argv[1] == "version":
            return Outcome(0, "2.27.4\n")
        if argv[1:3] == ["resolve", "languages"]:
            assert extractor_root is not None
            return Outcome(
                0,
                json.dumps(
                    {
                        lang: [str(extractor_root / lang)]
                        for lang in ("javascript", "python", "go", "java", "swift")
                    }
                ),
            )
        if argv[1:3] == ["resolve", "queries"]:  # S1: the suite file of the language's pack
            return Outcome(0, "/bundle/qlpacks/query.ql\n")
        if argv[1:3] == ["database", "create"]:
            Path(argv[3]).mkdir(parents=True, exist_ok=True)
            return Outcome(0, "", "Successfully created database")
        if argv[1:3] == ["database", "analyze"]:
            db = Path(argv[3])
            lang = db.name.removeprefix("codeql-db-")
            out = next(a for a in argv if a.startswith("--output=")).split("=", 1)[1]
            Path(out).write_text(sarif_by_lang.get(lang, json.dumps({"runs": []})))
            return Outcome(0, "", "")
        return Outcome(2, "", "unexpected codeql call")

    return handle


@pytest.fixture
def extractors(tmp_path: Path) -> Path:
    """Fake extractor packs with codeql-extractor.yml declaring their build modes."""
    root = tmp_path / "extractors"
    modes = {
        "javascript": ["none"],
        "python": ["none"],
        "java": ["autobuild", "manual", "none"],
        "go": ["autobuild", "manual"],
        "swift": ["autobuild", "manual"],
    }
    for lang, lang_modes in modes.items():
        (root / lang).mkdir(parents=True)
        body = "name: x\nbuild_modes:\n" + "".join(f"  - {m}\n" for m in lang_modes)
        (root / lang / "codeql-extractor.yml").write_text(body)
    return root


def scan(target: Path, tmp: Path, runner: FakeRunner, tools: list[str], **kw: object):
    out = tmp / "f.json"
    opts = ScanOptions(target=str(target), out=out, tools=tools, **kw)
    result = run_cli(opts, runner)
    return json.loads(out.read_text()), result


@pytest.fixture
def js_target(tmp_path: Path) -> Path:
    target = tmp_path / "js"
    target.mkdir()
    (target / "db.js").write_text("// sqli\n")
    (target / "node_modules" / "x").mkdir(parents=True)
    (target / "node_modules" / "x" / "lib.go").write_text("package x\n")  # ignored dir
    return target


# criterion 22
def test_semgrep_result_is_sast_with_file_line_rule_and_cwe(js_target: Path, tmp_path: Path):
    runner = FakeRunner({"semgrep": semgrep_handler(fixture("semgrep", "p-default.json"))})
    doc, _ = scan(js_target, tmp_path, runner, ["semgrep"])
    sqli = next(f for f in doc["findings"] if f["rule_id"] == SQLI_RULE)
    assert sqli["kind"] == "sast"
    assert sqli["state"] == "needs_validation"
    assert sqli["location"] == {"path": "db.js", "line": 5}
    assert sqli["references"]["cwe"] == ["CWE-89"]
    assert sqli["severity"] == "high"  # ERROR
    csrf = next(f for f in doc["findings"] if "csurf" in f["rule_id"])
    assert csrf["references"]["cwe"] == ["CWE-352"]
    assert csrf["severity"] == "low"  # INFO


def test_semgrep_rule_without_cwe_has_empty_list():
    data = json.loads(fixture("semgrep", "p-default.json"))
    for item in data["results"]:
        item["extra"]["metadata"].pop("cwe", None)
    from assay.tools import semgrep

    assert all(f.cwe == [] for f in semgrep.parse(json.dumps(data)))


# criterion 23
def test_codeql_runs_javascript_and_emits_sast_with_cwe(
    js_target: Path, tmp_path: Path, extractors: Path
):
    runner = FakeRunner(
        {
            "codeql": codeql_handler(
                {"javascript": fixture("codeql", "javascript.sarif")}, extractor_root=extractors
            )
        }
    )
    doc, _ = scan(js_target, tmp_path, runner, ["codeql"])
    creates = [c for c in runner.calls if c[1:3] == ["database", "create"]]
    assert [c[4] for c in creates] == ["--language=javascript"]
    sql = [f for f in doc["findings"] if "CWE-89" in f["references"]["cwe"]]
    assert sql, doc["findings"]
    assert all(f["kind"] == "sast" and f["sources"][0]["tool"] == "codeql" for f in sql)
    entry = next(c for c in doc["coverage"] if c["tool"] == "codeql")
    assert entry["status"] == "ran"
    assert {"name": "codeql", "version": "2.27.4"} in doc["tools"]


# AD-023: Java never runs, even though its extractor declares `none` (it would run Maven)
def test_codeql_java_is_skipped_as_requiring_a_build(tmp_path: Path, extractors: Path):
    target = tmp_path / "j"
    target.mkdir()
    (target / "A.java").write_text("class A {}\n")
    runner = FakeRunner({"codeql": codeql_handler({}, extractor_root=extractors)})
    doc, _ = scan(target, tmp_path, runner, ["codeql"])
    entry = next(c for c in doc["coverage"] if c["tool"] == "codeql")
    assert (entry["status"], entry["reason"]) == ("skipped", "java requires a build")
    assert not [c for c in runner.calls if c[1:3] == ["database", "create"]]


def test_codeql_kotlin_is_skipped_as_requiring_a_build(tmp_path: Path, extractors: Path):
    target = tmp_path / "k"
    target.mkdir()
    (target / "A.kt").write_text("class A\n")
    runner = FakeRunner({"codeql": codeql_handler({}, extractor_root=extractors)})
    doc, _ = scan(target, tmp_path, runner, ["codeql"])
    entry = next(c for c in doc["coverage"] if c["tool"] == "codeql")
    assert (entry["status"], entry["reason"]) == ("skipped", "kotlin requires a build")


def test_codeql_java_next_to_javascript_runs_only_javascript(tmp_path: Path, extractors: Path):
    target = tmp_path / "jj"
    target.mkdir()
    (target / "A.java").write_text("class A {}\n")
    (target / "db.js").write_text("// x\n")
    runner = FakeRunner({"codeql": codeql_handler({}, extractor_root=extractors)})
    doc, _ = scan(target, tmp_path, runner, ["codeql"])
    creates = [c for c in runner.calls if c[1:3] == ["database", "create"]]
    assert [c[4] for c in creates] == ["--language=javascript"]
    entry = next(c for c in doc["coverage"] if c["tool"] == "codeql")
    assert entry["status"] == "ran"
    assert "java requires a build" in entry["notes"]


def _failing_on(lang: str, base: Handler, step: str) -> Handler:
    def handle(argv: list[str]) -> Outcome:
        if argv[1:3] == ["database", step] and f"codeql-db-{lang}" in argv[3]:
            return Outcome(2, "", f"{lang} extractor crashed")
        return base(argv)

    return handle


def test_codeql_one_language_failing_keeps_the_other_languages_findings(
    tmp_path: Path, extractors: Path
):
    target = tmp_path / "m"
    target.mkdir()
    (target / "db.js").write_text("// x\n")
    (target / "a.py").write_text("x = 1\n")
    base = codeql_handler({"javascript": fixture("codeql", "javascript.sarif")}, [], extractors)
    runner = FakeRunner({"codeql": _failing_on("python", base, "create")})
    doc, result = scan(target, tmp_path, runner, ["codeql"])
    entry = next(c for c in doc["coverage"] if c["tool"] == "codeql")
    assert entry["status"] == "ran"
    assert "analyzed: javascript" in entry["notes"]
    assert any(n.startswith("python: failed (") and "crashed" in n for n in entry["notes"])
    assert [f for f in doc["findings"] if f["sources"][0]["tool"] == "codeql"]
    assert result.code != 3  # 3 is "a tool failed"; 1 is the gate on the findings kept


def test_codeql_analyze_failure_of_one_language_is_also_a_note(tmp_path: Path, extractors: Path):
    target = tmp_path / "m"
    target.mkdir()
    (target / "db.js").write_text("// x\n")
    (target / "a.py").write_text("x = 1\n")
    base = codeql_handler({"javascript": fixture("codeql", "javascript.sarif")}, [], extractors)
    runner = FakeRunner({"codeql": _failing_on("javascript", base, "analyze")})
    doc, _ = scan(target, tmp_path, runner, ["codeql"])
    entry = next(c for c in doc["coverage"] if c["tool"] == "codeql")
    assert entry["status"] == "ran"
    assert any(n.startswith("javascript: failed (") for n in entry["notes"])
    assert "analyzed: python" in entry["notes"]


def test_codeql_is_failed_only_when_every_runnable_language_failed(
    tmp_path: Path, extractors: Path
):
    target = tmp_path / "m"
    target.mkdir()
    (target / "db.js").write_text("// x\n")
    (target / "a.py").write_text("x = 1\n")
    base = codeql_handler({}, [], extractors)

    def always_fail(argv: list[str]) -> Outcome:
        if argv[1:3] == ["database", "create"]:
            return Outcome(2, "", "boom")
        return base(argv)

    runner = FakeRunner({"codeql": always_fail})
    doc, result = scan(target, tmp_path, runner, ["codeql"])
    entry = next(c for c in doc["coverage"] if c["tool"] == "codeql")
    assert entry["status"] == "failed"
    assert "javascript" in entry["reason"] and "python" in entry["reason"]
    assert result.code == 3


def test_codeql_only_build_language_is_skipped_with_reason(tmp_path: Path, extractors: Path):
    target = tmp_path / "g"
    target.mkdir()
    (target / "main.go").write_text("package main\n")
    runner = FakeRunner({"codeql": codeql_handler({}, extractor_root=extractors)})
    doc, result = scan(target, tmp_path, runner, ["codeql"])
    entry = next(c for c in doc["coverage"] if c["tool"] == "codeql")
    assert (entry["status"], entry["reason"]) == ("skipped", "go requires a build")
    assert not [c for c in runner.calls if c[1:3] == ["database", "create"]]
    assert result.code == 0


def test_codeql_mixed_languages_runs_what_it_can_and_notes_the_rest(
    tmp_path: Path, extractors: Path
):
    target = tmp_path / "m"
    target.mkdir()
    (target / "main.go").write_text("package main\n")
    (target / "a.py").write_text("x = 1\n")
    runner = FakeRunner({"codeql": codeql_handler({}, extractor_root=extractors)})
    doc, _ = scan(target, tmp_path, runner, ["codeql"])
    entry = next(c for c in doc["coverage"] if c["tool"] == "codeql")
    assert entry["status"] == "ran"
    assert "go requires a build" in entry["notes"]
    assert "analyzed: python" in entry["notes"]


def test_language_detection_ignores_dependency_dirs(js_target: Path):
    assert codeql.detect_languages(js_target) == ["javascript"]


def test_extractor_build_modes_are_read_from_codeql_extractor_yml(extractors: Path):
    runner = FakeRunner({"codeql": codeql_handler({}, extractor_root=extractors)})
    assert codeql.none_build_languages(runner) == ("java", "javascript", "python")
    assert {"java", "kotlin"} <= codeql.NEVER_RUNNABLE  # AD-023: filtered out in `run`


# criterion 24
def test_static_stage_never_builds_installs_or_runs_target(
    js_target: Path, tmp_path: Path, extractors: Path
):
    (js_target / "package.json").write_text('{"scripts": {"postinstall": "touch pwned"}}')
    runner = FakeRunner(
        {
            "semgrep": semgrep_handler(fixture("semgrep", "p-default.json")),
            "codeql": codeql_handler({}, extractor_root=extractors),
        }
    )
    scan(js_target, tmp_path, runner, ["semgrep", "codeql"])
    binaries = {c[0] for c in runner.calls}
    # gitleaks: the masking pass over the run's own `logs/` (live-logs), never the target's code
    assert binaries <= {"semgrep", "codeql", "git", "gitleaks"}
    for c in runner.calls:
        if c[1:3] == ["database", "create"]:
            assert "--build-mode=none" in c
            assert not any(a.startswith("--command") for a in c)
    assert not (js_target / "pwned").exists()


# criterion 25
def test_semgrep_rules_download_failure_is_failed_not_ran(js_target: Path, tmp_path: Path):
    runner = FakeRunner(
        {
            "semgrep": semgrep_handler(
                "",
                rc=7,
                stderr="Failed to download configuration from https://semgrep.dev/c/p/default",
            )
        }
    )
    doc, result = scan(js_target, tmp_path, runner, ["semgrep"])
    entry = next(c for c in doc["coverage"] if c["tool"] == "semgrep")
    assert entry["status"] == "failed"
    assert "semgrep exited 7" in entry["reason"]
    assert result.code == 3


# criterion 26
def _codeql_on(path: str, line: int) -> str:
    """The recorded SARIF with its SQL injection result moved to `path:line`."""
    data = json.loads(fixture("codeql", "javascript.sarif"))
    for result in data["runs"][0]["results"]:
        if result["ruleId"] == "js/sql-injection":
            loc = result["locations"][0]["physicalLocation"]
            loc["artifactLocation"]["uri"] = path
            loc["region"]["startLine"] = line
    return json.dumps(data)


def test_semgrep_and_codeql_findings_are_never_merged(
    js_target: Path, tmp_path: Path, extractors: Path
):
    runner = FakeRunner(
        {
            "semgrep": semgrep_handler(fixture("semgrep", "p-default.json")),
            "codeql": codeql_handler(
                {"javascript": _codeql_on("db.js", 5)}, extractor_root=extractors
            ),
        }
    )
    doc, _ = scan(js_target, tmp_path, runner, ["semgrep", "codeql"])
    sast = [f for f in doc["findings"] if f["kind"] == "sast"]
    assert all(len(f["sources"]) == 1 for f in sast)
    assert {f["sources"][0]["tool"] for f in sast} == {"semgrep", "codeql"}
    same_line = [f for f in sast if f["location"] == {"path": "db.js", "line": 5}]
    assert sorted(f["sources"][0]["tool"] for f in same_line) == ["codeql", "semgrep"]
    assert all("CWE-89" in f["references"]["cwe"] for f in same_line)
