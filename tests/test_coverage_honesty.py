"""coverage-honesty (criteria 2, 4, 9-12, 14-18, 20-22): recorded outputs and fakes, no binaries."""

from __future__ import annotations

import json
from pathlib import Path

from assay import output, pr_comment, severity
from assay.model import Finding, Source
from assay.redact import Redactor
from assay.runner import Outcome
from assay.tools import codeql, gitleaks, trivy, trufflehog
from assay.tools.base import ToolContext, ToolRun, failure_reason
from tests.conftest import FakeRunner, arg_after, fixture
from tests.test_s3_sast import _failing_on, codeql_handler, extractors, scan  # noqa: F401

PIN = gitleaks.pinned_version()


def ctx_for(root: Path, work: Path, runner, **kw) -> ToolContext:
    work.mkdir(parents=True, exist_ok=True)
    return ToolContext(root, False, False, False, False, runner, Redactor(), work, **kw)


# S1
def test_other_version_keeps_the_default_and_says_so(tmp_path: Path) -> None:  # criterion 2
    root = tmp_path / "t"
    root.mkdir()
    ctx = ctx_for(root, tmp_path / "w", FakeRunner())
    ctx.engine_version["gitleaks"] = "8.99.0"
    assert gitleaks.default_allowlist_note(ctx).startswith("default allowlist: ON")
    cfg = gitleaks.scope_config(ctx, ["^x$"]).read_text()
    assert "useDefault = true" in cfg and "gitleaks_default" not in cfg


def test_pinned_version_extends_the_vendored_rules(tmp_path: Path) -> None:  # criterion 3
    root = tmp_path / "t"
    root.mkdir()
    ctx = ctx_for(root, tmp_path / "w", FakeRunner())
    ctx.engine_version["gitleaks"] = PIN
    assert gitleaks.default_allowlist_note(ctx) is None
    cfg = gitleaks.scope_config(ctx, []).read_text()
    assert "gitleaks_default.toml" in cfg and "useDefault" not in cfg
    assert "--config" in gitleaks.config_args(ctx)  # even with no scope regex


def test_own_config_is_extended_without_a_note(tmp_path: Path) -> None:  # criterion 4
    root = tmp_path / "t"
    root.mkdir()
    (root / ".gitleaks.toml").write_text("[extend]\nuseDefault = true\n")
    ctx = ctx_for(root, tmp_path / "w", FakeRunner())
    ctx.engine_version["gitleaks"] = "8.99.0"
    assert gitleaks.default_allowlist_note(ctx) is None
    assert str(root / ".gitleaks.toml") in gitleaks.scope_config(ctx, []).read_text()


# S2 comment line
def _doc(tool: str, notes: list[str]) -> dict:
    cov = [{"tool": tool, "kind": "secret", "status": "ran", "reason": None, "notes": notes}]
    return {"coverage": cov, "findings": [], "scope": {}}


def test_comment_line_for_a_shallow_clone() -> None:  # criterion 9
    note = "history: shallow clone, 1 commit(s) scanned (use fetch-depth: 0)"
    lines = pr_comment._coverage_notice(_doc("gitleaks", [note]))
    assert len(lines) == 1 and "fetch-depth: 0" in lines[0] and "gitleaks" in lines[0]
    assert pr_comment._coverage_notice(_doc("gitleaks", ["history: all refs"])) == []


# S3
def two_langs(tmp_path: Path) -> Path:
    target = tmp_path / "m"
    target.mkdir()
    (target / "db.js").write_text("// x\n")
    (target / "a.py").write_text("x = 1\n")
    return target


def test_one_failed_language_is_a_low_finding(  # criterion 10
    tmp_path: Path,
    extractors: Path,  # noqa: F811
) -> None:
    target = two_langs(tmp_path)
    base = codeql_handler({"javascript": fixture("codeql", "javascript.sarif")}, [], extractors)
    runner = FakeRunner({"codeql": _failing_on("python", base, "create")})
    doc, _ = scan(target, tmp_path, runner, ["codeql"])
    entry = next(c for c in doc["coverage"] if c["tool"] == "codeql")
    assert entry["status"] == "ran"
    own = [f for f in doc["findings"] if f["rule_id"] == "codeql-incomplete-analysis"]
    assert len(own) == 1 and own[0]["severity"] == "low" and own[0]["kind"] == "sast"
    assert own[0]["state"] == "needs_validation" and own[0]["location"]["path"] == "."


def test_majority_failed_is_medium() -> None:  # criterion 11
    two_of_three = codeql.incomplete_finding(["a: x", "b: y"], 3)
    one_of_two = codeql.incomplete_finding(["a: x"], 2)
    assert (two_of_three.severity, one_of_two.severity) == ("medium", "low")
    assert two_of_three.id == one_of_two.id


def test_comment_lists_failed_and_unbuilt_languages() -> None:  # criterion 12
    notes = [
        "java requires a build",
        "kotlin requires a build",
        "javascript: failed (codeql database create timed out)",
        "analyzed: python",
    ]
    lines = pr_comment._coverage_notice(_doc("codeql", notes))
    assert "codeql: java, kotlin not analysed (no build mode)" in lines
    assert any(x.startswith("codeql: javascript failed (") for x in lines)
    assert not any("python" in x for x in lines)


# S4
def trufflehog_ctx(tmp_path: Path, rc: int, stdout: str) -> ToolRun:
    def handle(argv: list[str]) -> Outcome:
        if argv[1] == "--version":
            return Outcome(0, "", "trufflehog 3.97.5\n")
        return Outcome(rc, stdout, "")

    root = tmp_path / "t"
    root.mkdir(parents=True, exist_ok=True)
    return trufflehog.run(ctx_for(root, tmp_path / "w", FakeRunner({"trufflehog": handle})))


def two_lines() -> list[str]:
    first = next(x for x in fixture("trufflehog", "filesystem.jsonl").splitlines() if x.strip())
    return [first, first.replace("cur.ini", "other.ini")]


def test_trufflehog_keeps_findings_after_a_failure(tmp_path: Path) -> None:  # criterion 14
    both = trufflehog_ctx(tmp_path, 0, "\n".join(two_lines()) + "\n")
    assert both.status == "ran"
    run = trufflehog_ctx(tmp_path, 1, "\n".join(two_lines()) + "\n")
    assert run.status == "failed" and run.keep_findings
    assert len(run.findings) == len(both.findings) > 0
    assert f"kept {len(run.findings)} partial finding(s)" in run.notes


def test_trufflehog_cut_last_line_keeps_the_whole_ones(tmp_path: Path) -> None:  # criterion 15
    a, b = two_lines()
    whole = trufflehog_ctx(tmp_path, 0, a + "\n")
    run = trufflehog_ctx(tmp_path, 1, a + "\n" + b[: len(b) // 2])
    assert run.status == "failed"
    assert len(run.findings) == len(whole.findings) > 0
    assert "other.ini" not in run.raw_out


def trivy_run(tmp_path: Path, rc: int, stdout: str):
    def handle(argv: list[str]) -> Outcome:
        if argv[1] == "--version":
            return Outcome(0, "Version: 0.74.0\n")
        return Outcome(rc, stdout, "db error")

    root = tmp_path / "t"
    root.mkdir(parents=True, exist_ok=True)
    return trivy.run(ctx_for(root, tmp_path / "w", FakeRunner({"trivy": handle})))


def test_trivy_partial_output(tmp_path: Path) -> None:  # criterion 16
    text = fixture("trivy", "fs.json")
    whole = trivy_run(tmp_path, 0, text)
    run = trivy_run(tmp_path, 1, text)
    assert run.status == "failed" and len(run.findings) == len(whole.findings) > 0
    cut = trivy_run(tmp_path, 1, text[: len(text) // 2])
    assert cut.status == "failed" and cut.findings == []
    assert "kept 0 partial finding(s): output unreadable" in cut.notes


def gitleaks_run(tmp_path: Path, report: str):
    def handle(argv: list[str]) -> Outcome:
        if argv[1] == "version":
            return Outcome(0, "8.30.1\n")
        Path(arg_after(argv, "--report-path")).write_text(report)
        return Outcome(1, "", "killed")

    root = tmp_path / "t"
    root.mkdir(parents=True, exist_ok=True)
    return gitleaks.run(ctx_for(root, tmp_path / "w", FakeRunner({"gitleaks": handle})))


def test_gitleaks_partial_report(tmp_path: Path) -> None:  # criterion 17
    text = fixture("gitleaks", "dir.json")
    n = len(json.loads(text))
    run = gitleaks_run(tmp_path, text)
    assert run.status == "failed" and len(run.findings) == n > 0
    assert f"kept {n} partial finding(s)" in run.notes
    cut = gitleaks_run(tmp_path / "c", text[: len(text) // 2])
    assert cut.status == "failed" and cut.findings == []
    assert "kept 0 partial finding(s): output unreadable" in cut.notes


def test_a_partial_run_reaches_findings_json(tmp_path: Path) -> None:  # criterion 14, scan level
    from tests.test_s2_secrets import handlers

    target = tmp_path / "t"
    target.mkdir()
    (target / "app.js").write_text("x = 1\n")
    h = handlers()
    h["trufflehog"] = lambda argv: (
        Outcome(0, "", "trufflehog 3.97.5\n")
        if argv[1] == "--version"
        else Outcome(
            1, fixture("trufflehog", "filesystem.jsonl").replace("__TARGET__", str(target))
        )
    )
    doc, result = scan(target, tmp_path, FakeRunner(h), ["trufflehog"], history=False)
    entry = next(c for c in doc["coverage"] if c["tool"] == "trufflehog")
    assert entry["status"] == "failed"
    assert result.code == 1 and "also incomplete: trufflehog failed" in result.out  # a real key
    assert [f for f in doc["findings"] if f["kind"] == "secret"]


# S5
def test_unknown_severity_is_medium_everywhere() -> None:  # criterion 18
    assert severity.trivy("UNKNOWN") == "medium" and severity.trivy("LOW") == "low"
    assert severity.trivy(None) == "medium" and severity.trivy("CRITICAL") == "critical"
    assert severity.semgrep("SOMETHING") == "medium" and severity.semgrep("ERROR") == "high"
    assert severity.nuclei("unknown") == "medium" and severity.nuclei("info") == "info"
    assert severity.zap(None, "Unknown") == "medium" and severity.zap(0) == "info"
    assert severity.zap(None, "Informational (High)") == "info"


# S6
def test_summary_and_comment_say_git_ignored_paths() -> None:  # criterion 20
    def doc(n: int) -> dict:
        return {
            "findings": [],
            "coverage": [],
            "scope": {"ignored_skipped": n, "skipped": [], "include": [], "exclude": []},
            "run": {"exit_code": 0, "exit_reason": "ok", "fail_on": "high"},
        }

    assert "4 git-ignored paths not scanned" in output.summary(doc(4), Path("f.json"))
    assert "git-ignored" not in output.summary(doc(0), Path("f.json"))
    assert any("4 git-ignored paths not scanned" in x for x in pr_comment._scope_notice(doc(4)))
    assert not any("git-ignored" in x for x in pr_comment._scope_notice(doc(0)))


def test_summary_prints_grounding_skipped() -> None:  # criterion 22
    document = {
        "findings": [],
        "coverage": [],
        "run": {"grounding": {"skipped": 600}, "exit_code": 0, "exit_reason": "ok"},
    }
    assert "grounding skipped for 600 finding(s)" in output.summary(document, Path("f.json"))


def test_comment_says_rows_below_min_severity() -> None:  # criterion 21
    from assay.comment_policy import Policy
    from assay.gate import Baseline
    from assay.pr_comment import build, render
    from tests.test_dynamic_trust_s3 import cov, doc, zap

    base = doc([], [cov("zap", "dast", "ran")])
    head = doc(
        [zap("low", "a"), zap("low", "b"), zap("low", "c"), zap("critical", "d")],
        [cov("zap", "dast", "ran")],
        exit_code=1,
        exit_reason="gate failed",
    )
    text = render(build("r", head, Baseline("b1", base), policy=Policy(min_severity="high")))
    assert "3 below min_severity" in text
    plain = render(build("r", head, Baseline("b1", base), policy=Policy(min_severity="info")))
    assert "below min_severity" not in plain


# F1: a cut line must leave no secret anywhere
def _planted() -> str:
    return "ghp_" + "Zq7" * 12  # 36 characters, built here so no source line holds a token


def _cut_trufflehog_line() -> str:
    return (
        '{"SourceMetadata":{"Data":{"Filesystem":{"file":"a.ini","line":1}}},"Raw":"'
        + _planted()[:30]
    )


def _walk_for(root: Path, needle: str) -> list[str]:
    return [
        str(p) for p in root.rglob("*") if p.is_file() and needle in p.read_text(errors="replace")
    ]


def test_failure_reason_never_quotes_stdout() -> None:
    secret = _planted()
    out = Outcome(1, '{"Raw":"' + secret[:30], "")
    reason = failure_reason("trufflehog", out)
    assert reason == "trufflehog exited 1 with no error output"
    long_err = Outcome(2, "", "boom " + "x" * 500)
    assert len(failure_reason("x", long_err)) < 230
    masked = failure_reason("x", Outcome(2, "", "token " + secret))
    assert secret not in masked


def test_cut_trufflehog_line_leaks_nothing(tmp_path: Path) -> None:
    secret = _planted()
    a, _ = two_lines()
    for rc in (1, 0):
        run = trufflehog_ctx(tmp_path / str(rc), rc, a + "\n" + _cut_trufflehog_line())
        blob = " ".join([run.reason, run.raw_out, run.raw_err, *run.notes])
        assert secret[:12] not in blob


def test_cut_line_scan_leaves_the_secret_nowhere(tmp_path: Path, capsys) -> None:
    from tests.test_s2_secrets import handlers

    secret = _planted()
    target = tmp_path / "t"
    target.mkdir()
    (target / "app.js").write_text("x = 1\n")
    a, _ = two_lines()
    body = a.replace("__TARGET__", str(target)) + "\n" + _cut_trufflehog_line()
    h = handlers()
    h["trufflehog"] = lambda argv: (
        Outcome(0, "", "trufflehog 3.97.5\n") if argv[1] == "--version" else Outcome(1, body, "")
    )
    doc, _ = scan(target, tmp_path, FakeRunner(h), ["trufflehog"], history=False)
    entry = next(c for c in doc["coverage"] if c["tool"] == "trufflehog")
    assert entry["status"] == "failed"
    seen = capsys.readouterr()
    assert secret[:12] not in seen.out + seen.err
    assert _walk_for(tmp_path, secret[:12]) == []


def test_cut_trivy_and_gitleaks_leak_nothing(tmp_path: Path) -> None:
    secret = _planted()
    cut_json = '{"Results":[{"Secrets":[{"Match":"' + secret[:30]
    t = trivy_run(tmp_path / "t", 1, cut_json)
    g = gitleaks_run(tmp_path / "g", '[{"Secret":"' + secret[:30])
    for run in (t, g):
        blob = " ".join([run.reason, run.raw_out, *run.notes])
        assert secret[:12] not in blob


# a failed run with partial results must not hide a coverage finding
def _coverage_finding() -> Finding:
    return Finding(
        id="cov-1",
        kind="secret",
        severity="info",
        state="needs_validation",
        title="coverage",
        rule_id="secret-history-shallow",
        sources=[Source("trufflehog", "secret-history-shallow")],
        location={"path": ".", "line": None},
    )


def _collected(status: str, keep: bool):
    from assay.scan import ScanOptions, _collect
    from assay.scope import Scope

    run = ToolRun("trufflehog", ["secret"])
    run.unfiltered.append(_coverage_finding())
    run.status = status
    run.keep_findings = keep
    opts = ScanOptions(target=".", out=Path("f.json"))
    found, _, _ = _collect([run], opts, Scope())
    return [f.rule_id for f in found]


def test_failed_run_with_partial_results_keeps_coverage_findings() -> None:
    assert _collected("ran", False) == ["secret-history-shallow"]
    assert _collected("failed", True) == ["secret-history-shallow"]
    assert _collected("failed", False) == []


def test_failure_reason_skips_the_docker_desktop_build_link_after_the_error() -> None:
    stderr = (
        'failed to solve: ResourceExhausted: process "/bin/sh -c ./bin/rails assets:precompile" '
        "did not complete successfully: cannot allocate memory\n\n"
        "View build details: docker-desktop://dashboard/build/default/default/abc123\n"
    )
    reason = failure_reason("docker", Outcome(1, "", stderr))
    assert "cannot allocate memory" in reason
    assert "docker-desktop://" not in reason
    only_hint = failure_reason("docker", Outcome(1, "", "View build details: docker-desktop://x\n"))
    assert "View build details" in only_hint
