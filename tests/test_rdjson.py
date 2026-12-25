"""rdjson S1-S2 (criteria 1-10): reviewdog's Diagnostic Format from findings.json. Every output is
validated against the vendored official JSON Schemas (tests/fixtures/rdf). No network."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest
from typer.testing import CliRunner

from assay.cli import app
from assay.config import ScanOptions
from assay.rdjson import build, render
from tests.conftest import FakeRunner, run_cli
from tests.test_pf_s1 import finding as model_finding
from tests.test_pf_s1 import jf
from tests.test_pf_s2 import BASE_ID, RUN_ID, pair, write_run
from tests.test_s2_secrets import VALUES
from tests.test_s2_secrets import handlers as secret_handlers

RDF = Path(__file__).parent / "fixtures" / "rdf"
SCHEMA = json.loads((RDF / "DiagnosticResult.json").read_text())
DIAGNOSTIC = json.loads((RDF / "Diagnostic.json").read_text())


def known_keys_only(value: Any, node: dict, defs: dict) -> None:
    """The schema allows extra keys; Assay must write only keys the schema names."""
    while "$ref" in node:
        node = defs[node["$ref"].rsplit("/", 1)[1]]
    if isinstance(value, dict):
        props = node.get("properties", {})
        assert set(value) <= set(props), (set(value) - set(props), list(props))
        for key, item in value.items():
            known_keys_only(item, props[key], defs)
    elif isinstance(value, list):
        for item in value:
            known_keys_only(item, node["items"], defs)


def validate(text: str, fmt: str = "rdjson") -> list[dict]:
    if fmt == "rdjson":
        doc = json.loads(text)
        jsonschema.Draft4Validator(SCHEMA).validate(doc)
        known_keys_only(doc, SCHEMA["definitions"]["DiagnosticResult"], SCHEMA["definitions"])
        return doc["diagnostics"]
    out = []
    for line in text.splitlines():
        assert len(line.encode()) + 1 < 64 * 1024
        diag = json.loads(line)
        jsonschema.Draft4Validator(DIAGNOSTIC).validate(diag)
        known_keys_only(diag, DIAGNOSTIC["definitions"]["Diagnostic"], DIAGNOSTIC["definitions"])
        out.append(diag)
    return out


def fl(i: int, path: Any = "src/app.py", line: Any = 38, sev: str = "high", **x: Any) -> dict:
    f = jf("a", sev)
    f.update({"id": f"{i:016x}", "rule_id": "r1", "title": f"t{i}"})
    f["location"] = {} if path is None else {"path": path, "line": line}
    f.update(x)
    return f


def docs(findings: list[dict]) -> dict:
    return {"findings": findings, "run": {}, "coverage": [], "target": {"commit": "abc"}}


# criteria 1, 2
def test_path_and_start_line_only_and_a_missing_line_is_file_level() -> None:
    diags, left = build(docs([fl(1), fl(2, line=None), fl(3, line=0)]))
    assert left == {}
    assert diags[0]["location"] == {"path": "src/app.py", "range": {"start": {"line": 38}}}
    assert diags[1]["location"] == {"path": "src/app.py"}
    assert diags[2]["location"] == {"path": "src/app.py"}
    for fmt in ("rdjson", "rdjsonl"):
        validate(render(diags, fmt), fmt)


# criterion 3
@pytest.mark.parametrize(
    ("sev", "want"),
    [("critical", "ERROR"), ("high", "ERROR"), ("medium", "WARNING"), ("low", "INFO"),
     ("info", "INFO")],
)  # fmt: skip
def test_severity_mapping(sev: str, want: str) -> None:
    (d,), _ = build(docs([fl(1, sev=sev)]))
    assert d["severity"] == want


# criterion 4
def test_code_url_only_for_a_canonical_id_and_source_names() -> None:
    cve = fl(1, references={"cve": "CVE-2024-1234", "cwe": []})
    cwe = fl(2, references={"cve": None, "cwe": ["CWE-89"]})
    none = fl(3, rule_id=None, references={"cve": "not-an-id", "cwe": []}, kind="secret")
    none["sources"] = [{"tool": "gitleaks", "rule_id": None}]
    diags, _ = build(docs([cve, cwe, none]))
    assert diags[0]["code"] == {
        "value": "r1",
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-1234",
    }
    assert diags[1]["code"]["url"] == "https://cwe.mitre.org/data/definitions/89.html"
    assert diags[2]["code"] == {"value": "secret"}
    assert diags[2]["source"] == {"name": "assay/gitleaks"}
    result = json.loads(render(diags))
    assert result["source"]["name"] == "assay"
    validate(render(diags))


# criterion 5
def test_message_is_the_masked_title_without_evidence_or_control_characters() -> None:
    f = fl(1, title="leak‮\x1b[31m  of\nkey", evidence="SECRET-EVIDENCE-VALUE-123456")
    f["snippet"] = "SECRET-SNIPPET-VALUE-123456"
    f["state"] = "needs_validation"
    (d,), _ = build(docs([f]))
    assert d["message"] == f"leak[31m of key (needs validation) [assay {f['id']}]"
    text = render([d])
    assert "SECRET-" not in text


def test_a_real_scan_never_writes_the_secret_value(git_repo: Path, tmp_path: Path) -> None:
    out, rd = tmp_path / "f.json", tmp_path / "f.rdjson"
    opts = ScanOptions(target=str(git_repo), out=out, rdjson=rd, tools=["gitleaks", "trufflehog"])
    run_cli(opts, FakeRunner(secret_handlers()))
    text = rd.read_text()
    for value in VALUES:
        assert value not in text
    assert validate(text)


# criterion 6
def test_left_out_findings_are_counted_by_reason() -> None:
    noisy = fl(5, noise={"hint": "likely_noise", "score": 9, "signals": []})
    floor = fl(6, noise={"hint": "likely_noise", "score": 9, "signals": [], "floor": True})
    findings = [
        fl(1, state="rejected"),
        fl(2, suppression={"id": "s", "status": "active", "reason": "r", "state": "active"}),
        fl(3, path=None),
        fl(4, path="../etc/passwd"),
        noisy,
        floor,
        fl(7),
    ]
    diags, left = build(docs(findings))
    assert left == {"rejected": 1, "suppressed": 1, "no_path": 1, "unsafe_path": 1}
    assert len(diags) == 3 and len(findings) == len(diags) + sum(left.values())
    by_id = {d["message"].rsplit(" ", 1)[1]: d for d in diags}
    assert by_id[f"{5:016x}]"]["severity"] == "INFO"
    assert "(likely noise)" in by_id[f"{5:016x}]"]["message"]
    assert "likely noise" not in by_id[f"{6:016x}]"]["message"]
    assert by_id[f"{6:016x}]"]["severity"] == by_id[f"{7:016x}]"]["severity"]
    diags, left = build(docs([fl(1), fl(2)]), new_ids={f"{2:016x}"})
    assert len(diags) == 1 and left == {"not_new": 1}


# criterion 7
def test_scan_with_a_baseline_writes_only_the_introduced_findings(tmp_path: Path) -> None:
    from tests.test_pf_s1 import base_from

    both = [model_finding("a"), model_finding("b")]
    base = base_from(tmp_path, [model_finding("a")])
    target = tmp_path / "target"
    rd = tmp_path / "pr.rdjson"
    from assay.tools.base import ToolRun

    def tool(_ctx: Any) -> ToolRun:
        return ToolRun("semgrep", ["sast"], findings=list(both))

    opts = ScanOptions(
        target=str(target), out=tmp_path / "pr" / "findings.json", rdjson=rd,
        tools=["semgrep"], fail_on="high", baseline=base,
    )  # fmt: skip
    run_cli(opts, FakeRunner(), {"tools", "fail_on"}, static_tools=[("semgrep", ["sast"], tool)])
    diags = validate(rd.read_text())
    assert [d["location"]["path"] for d in diags] == ["b.js"]
    opts2 = ScanOptions(
        target=str(target), out=tmp_path / "all" / "findings.json", rdjson=tmp_path / "all.rd",
        tools=["semgrep"], fail_on="high",
    )  # fmt: skip
    run_cli(opts2, FakeRunner(), {"tools", "fail_on"}, static_tools=[("semgrep", ["sast"], tool)])
    assert len(validate((tmp_path / "all.rd").read_text())) == 2


# criteria 8, 9, 10: the converter
def convert(repo: Path, *extra: str, run: str | None = RUN_ID) -> Any:
    args = ["rdjson", *([run] if run else []), "--repo", str(repo), *extra]
    return CliRunner().invoke(app, args)


def test_converter_writes_a_valid_file_and_a_json_summary(tmp_path: Path) -> None:
    pair(tmp_path, [fl(1)], [fl(1), fl(2, path=None), fl(3, sev="low", line=None)])
    out = tmp_path / "o.rdjson"
    res = convert(tmp_path, "--out", str(out), "--json")
    assert res.exit_code == 0, res.output
    assert json.loads(res.stdout) == {
        "v": 1, "format": "rdjson", "path": str(out), "diagnostics": 2,
        "left_out": {"no_path": 1},
    }  # fmt: skip
    assert len(validate(out.read_text())) == 2
    res = convert(tmp_path, "--out", str(out), "--baseline", BASE_ID)
    assert res.exit_code == 0
    diags = validate(out.read_text())
    assert [d["severity"] for d in diags] == ["INFO"]  # fl(2) has no path; fl(1) is not new


def test_converter_keeps_the_recorded_baseline_and_all_ignores_it(tmp_path: Path) -> None:
    pair(tmp_path, [], [fl(1), fl(2)])
    write_run(tmp_path, RUN_ID, docs([fl(1), fl(2)]) | {"run": {}}, baseline={
        "id": "b", "new_ids": [f"{2:016x}"]})  # fmt: skip
    out = tmp_path / "o.rdjson"
    assert convert(tmp_path, "--out", str(out)).exit_code == 0
    assert len(validate(out.read_text())) == 1
    assert convert(tmp_path, "--out", str(out), "--all").exit_code == 0
    assert len(validate(out.read_text())) == 2


def test_rdjsonl_one_valid_line_per_diagnostic_and_a_long_title_is_cut(tmp_path: Path) -> None:
    pair(tmp_path, [], [fl(1, title="x" * 5000), fl(2, path="p" * 500 + ".py")])
    out = tmp_path / "o.jsonl"
    assert convert(tmp_path, "--out", str(out), "--format", "rdjsonl").exit_code == 0
    diags = validate(out.read_text(), "rdjsonl")
    assert len(diags) == 2 and len(out.read_text().splitlines()) == 2
    assert len(diags[0]["message"]) < 400


def test_converter_usage_errors_exit_2_and_write_nothing(tmp_path: Path) -> None:
    pair(tmp_path, [], [fl(1)])
    out = tmp_path / "o.rdjson"
    cases = [
        ("--out", str(out), "--format", "xml"),
        (),  # neither --out nor --json
        ("--out", str(out), "--baseline", "no-such-run"),
        ("--out", str(tmp_path / "missing" / "dir" / "x"), "--baseline", "x"),
        ("--out", str(out), "--all", "--baseline", BASE_ID),
    ]
    for extra in cases:
        res = convert(tmp_path, *extra)
        assert res.exit_code == 2, extra
        assert "Traceback" not in res.output
    assert not out.exists()
    res = convert(tmp_path, "--out", str(out), run="no-such-run")
    assert res.exit_code == 2
    blocker = tmp_path / "file"
    blocker.write_text("x")
    res = convert(tmp_path, "--out", str(blocker / "o.json"))
    assert res.exit_code == 2 and "cannot write" in res.output


def test_scan_rdjson_equal_to_out_or_unwritable_is_exit_2_before_the_scan(
    git_repo: Path, tmp_path: Path
) -> None:
    out = tmp_path / "f.json"
    same = run_cli(ScanOptions(target=str(git_repo), out=out, rdjson=out), FakeRunner({}))
    assert same.code == 2 and "same file" in same.err and not out.exists()
    blocker = tmp_path / "file"
    blocker.write_text("x")
    for bad in (blocker / "sub" / "f.rdjson", tmp_path):
        run = run_cli(ScanOptions(target=str(git_repo), out=out, rdjson=bad), FakeRunner({}))
        assert run.code == 2 and "cannot write" in run.err and not out.exists()
    ro = tmp_path / "ro"
    ro.mkdir()
    ro.chmod(0o500)
    try:
        run = run_cli(
            ScanOptions(target=str(git_repo), out=out, rdjson=ro / "f.rdjson"), FakeRunner({})
        )
    finally:
        ro.chmod(0o700)
    assert run.code == 2 and not out.exists()


def test_scan_rdjson_reports_what_it_left_out_on_stderr(tmp_path: Path) -> None:
    import io

    from assay.cli import _write_rdjson_noting

    err = io.StringIO()
    rd = tmp_path / "f.rdjson"
    _write_rdjson_noting(
        ScanOptions(target=".", rdjson=rd),
        docs([fl(1), fl(2, path=None), fl(3, state="rejected")]),
        err,
    )
    assert err.getvalue() == "assay: rdjson: 1 written, left out: 1 rejected, 1 no_path\n"
