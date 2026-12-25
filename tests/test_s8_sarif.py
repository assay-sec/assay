"""S8: SARIF for any CI (criteria 53-57)."""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest

from assay.config import ScanOptions
from assay.sarif import to_sarif
from tests.conftest import FakeRunner, default_handlers, fixture, run_cli
from tests.test_s2_secrets import COMMIT_A, VALUES
from tests.test_s2_secrets import handlers as secret_handlers
from tests.test_s5_dynamic import ASSAY_YAML, COMPOSE, FakeClock, FakeDocker, trivy_with_image

SCHEMA = json.loads(fixture("sarif", "sarif-schema-2.1.0.json"))


def validate_sarif(doc: dict) -> None:
    jsonschema.Draft4Validator(SCHEMA).validate(doc)


def scan(target: Path, tmp: Path, runner: FakeRunner, tools: list[str], **deps):
    out, sarif = tmp / "f.json", tmp / "f.sarif"
    opts = ScanOptions(target=str(target), out=out, sarif=sarif, tools=tools)
    result = run_cli(opts, runner, **deps)
    return json.loads(out.read_text()), json.loads(sarif.read_text()), result


def finding(sev: str, **kw) -> dict:
    base = {
        "id": f"{sev:0<16}"[:16].replace("i", "1").replace("n", "2"),
        "kind": "sast",
        "severity": sev,
        "state": "needs_validation",
        "title": "t",
        "rule_id": "r",
        "sources": [{"tool": "semgrep", "rule_id": "r"}],
        "location": {"path": "a.js", "line": 3},
        "references": {"cve": None, "cwe": []},
    }
    return base | kw


def document(findings: list[dict]) -> dict:
    return {
        "schema_version": 1,
        "run": {"assay_version": "0.1.0", "exit_code": 0, "exit_reason": "x"},
        "target": {"source": "/repo", "commit": None},
        "tools": [],
        "findings": findings,
        "coverage": [{"tool": "semgrep", "kind": "sast", "status": "ran", "reason": None}],
    }


# criterion 53
def test_sarif_written_beside_findings_and_valid(git_repo: Path, tmp_path: Path):
    _doc, sarif, _ = scan(git_repo, tmp_path, FakeRunner(default_handlers()), ["trivy", "gitleaks"])
    validate_sarif(sarif)
    assert sarif["version"] == "2.1.0"


def test_without_flag_no_sarif(git_repo: Path, tmp_path: Path):
    opts = ScanOptions(target=str(git_repo), out=tmp_path / "f.json", tools=["trivy"])
    run_cli(opts, FakeRunner(default_handlers()))
    assert not list(tmp_path.glob("*.sarif"))


# criterion 54
@pytest.mark.parametrize(
    ("sev", "level", "score"),
    [
        ("critical", "error", "9.5"),
        ("high", "error", "8.0"),
        ("medium", "warning", "5.0"),
        ("low", "note", "2.0"),
        ("info", "note", "0.0"),
    ],
)
def test_result_per_finding_with_door_8_mapping(sev: str, level: str, score: str):
    f = finding(sev)
    sarif = to_sarif(document([f]))
    validate_sarif(sarif)
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "assay"
    (result,) = run["results"]
    assert result["level"] == level
    assert result["properties"]["security-severity"] == score
    assert result["ruleId"] == "r"
    assert result["partialFingerprints"]["assay/v1"] == f["id"]
    assert result["properties"]["state"] == "needs_validation"
    assert result["properties"]["kind"] == "sast"


def test_one_run_and_one_result_for_a_secret_seen_by_two_tools(git_repo: Path, tmp_path: Path):
    doc, sarif, _ = scan(
        git_repo, tmp_path, FakeRunner(secret_handlers()), ["gitleaks", "trufflehog"]
    )
    assert len(sarif["runs"]) == 1
    assert len(sarif["runs"][0]["results"]) == len(doc["findings"])
    two = [r for r in sarif["runs"][0]["results"] if len(r["properties"]["sources"]) == 2]
    assert two


# criterion 55
def test_physical_location_relative_path_and_line(git_repo: Path, tmp_path: Path):
    _doc, sarif, _ = scan(git_repo, tmp_path, FakeRunner(default_handlers()), ["trivy", "gitleaks"])
    iac = next(r for r in sarif["runs"][0]["results"] if r["ruleId"] == "DS-0001")
    phys = iac["locations"][0]["physicalLocation"]
    assert phys["artifactLocation"]["uri"] == "Dockerfile"
    assert phys["region"]["startLine"] == 1


def test_history_only_secret_carries_path_and_commit(git_repo: Path, tmp_path: Path):
    _, sarif, _ = scan(
        git_repo, tmp_path, FakeRunner(secret_handlers()), ["gitleaks", "trufflehog"]
    )
    old = [
        r
        for r in sarif["runs"][0]["results"]
        if r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "old.ini"
    ]
    assert old and all(r["properties"]["commit"] == COMMIT_A for r in old)


# criterion 56
def test_dast_and_image_use_logical_locations(tmp_path: Path):
    target = tmp_path / "app"
    target.mkdir()
    (target / "init").mkdir()
    (target / "compose.yaml").write_text(COMPOSE)
    (target / "assay.yaml").write_text(ASSAY_YAML)
    _doc, sarif, _ = scan(
        target,
        tmp_path,
        trivy_with_image(),
        ["trivy", "zap"],
        docker=FakeDocker(),
        clock=FakeClock(),
    )
    validate_sarif(sarif)
    for result in sarif["runs"][0]["results"]:
        if result["properties"]["kind"] in ("dast", "image"):
            loc = result["locations"][0]
            assert "physicalLocation" not in loc
            name = loc["logicalLocations"][0]["fullyQualifiedName"]
            assert name.startswith("http://") or name in ("nginx:1.27-alpine", "postgres:16")


# criterion 57
def test_no_secret_value_and_coverage_in_run_properties(git_repo: Path, tmp_path: Path):
    doc, sarif, _ = scan(
        git_repo, tmp_path, FakeRunner(secret_handlers()), ["gitleaks", "trufflehog"]
    )
    text = (tmp_path / "f.sarif").read_text()
    for value in VALUES:
        assert value not in text
    assert sarif["runs"][0]["properties"]["coverage"] == doc["coverage"]
