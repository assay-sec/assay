"""Fix pass: finding id keys, output safety, redaction, version probes, file modes."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from assay import output, redact
from assay.model import finding_id
from assay.redact import REPLACEMENT, Redactor
from assay.runner import Outcome
from assay.tools import codeql, nuclei, trivy, trufflehog, zap
from assay.tools.base import ToolContext
from assay.versions import tool_versions


def sha(kind: str, key: str) -> str:
    return hashlib.sha256(f"{kind}\n{key}".encode()).hexdigest()[:16]


# ---- finding id keys (door 2) ----
def test_finding_id_keys_per_kind():
    assert finding_id("sast", ["a.js", "js/sqli", 5]) == sha("sast", "a.js\njs/sqli\n5")
    assert finding_id("sca", ["go.sum", "libfoo", "CVE-1"]) == sha("sca", "go.sum\nlibfoo\nCVE-1")
    assert finding_id("image", ["nginx:1", "libc6", "CVE-2"]) == sha(
        "image", "nginx:1\nlibc6\nCVE-2"
    )
    assert finding_id("dast", ["GET", "/a", "q", "10020"]) == sha("dast", "GET\n/a\nq\n10020")


def test_sast_id_depends_on_path_rule_and_line():
    base = finding_id("sast", ["a.js", "r", 5])
    assert base != finding_id("sast", ["b.js", "r", 5])
    assert base != finding_id("sast", ["a.js", "r2", 5])
    assert base != finding_id("sast", ["a.js", "r", 6])


def test_codeql_sca_image_dast_parsers_use_those_keys(tmp_path: Path):
    sarif = {
        "runs": [
            {
                "results": [
                    {
                        "ruleId": "js/x",
                        "message": {"text": "m"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/a.js"},
                                    "region": {"startLine": 7},
                                }
                            }
                        ],
                    }
                ]
            }
        ]
    }
    (found,) = codeql.parse_sarif(json.dumps(sarif), tmp_path)
    assert found.id == finding_id("sast", ["src/a.js", "js/x", 7])

    vuln = {"VulnerabilityID": "CVE-9", "PkgName": "libz", "Severity": "HIGH"}
    doc = json.dumps({"Results": [{"Target": "package-lock.json", "Vulnerabilities": [vuln]}]})
    (sca,) = trivy.parse_fs(doc)
    assert sca.id == finding_id("sca", ["package-lock.json", "libz", "CVE-9"])
    (img,) = trivy.parse_image(doc, "nginx:1.25")
    assert img.id == finding_id("image", ["nginx:1.25", "libz", "CVE-9"])

    report = {
        "site": [
            {
                "alerts": [
                    {
                        "pluginid": "40012",
                        "riskcode": "3",
                        "alert": "XSS",
                        "instances": [
                            {"method": "post", "uri": "http://t:80/search?x=1", "param": "q"}
                        ],
                    }
                ]
            }
        ]
    }
    (dast,) = zap.parse_report(json.dumps(report))
    assert dast.id == finding_id("dast", ["POST", "/search", "q", "40012"])


def test_trivy_misconfigurations_that_did_not_fail_are_dropped():
    def misconf(status: str, ident: str) -> dict:
        return {"ID": ident, "Status": status, "Severity": "HIGH", "Title": "t"}

    doc = json.dumps(
        {
            "Results": [
                {
                    "Target": "Dockerfile",
                    "Misconfigurations": [
                        misconf("FAIL", "DS001"),
                        misconf("PASS", "DS002"),
                        misconf("EXCEPTION", "DS003"),
                    ],
                }
            ]
        }
    )
    assert [f.rule_id for f in trivy.parse_fs(doc)] == ["DS001"]


# ---- output ----
SCHEMA_BREAKING = {"schema_version": "1", "findings": "not a list"}


def test_write_findings_rejects_a_document_that_breaks_the_schema(tmp_path: Path):
    path = tmp_path / "findings.json"
    with pytest.raises(Exception):  # noqa: B017 - jsonschema.ValidationError
        output.write_findings(path, SCHEMA_BREAKING)
    assert not path.exists()
    assert list(tmp_path.iterdir()) == []


def test_write_atomic_keeps_the_old_file_when_the_replace_fails(tmp_path: Path, monkeypatch):
    path = tmp_path / "findings.json"
    path.write_text("old")

    def boom(*_a, **_k):
        raise OSError("disk gone")

    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError):
        output.write_atomic(path, "new content")
    assert path.read_text() == "old"
    assert [p.name for p in tmp_path.iterdir()] == ["findings.json"]  # no temporary left


def test_write_atomic_keeps_the_old_file_when_the_write_fails(tmp_path: Path, monkeypatch):
    path = tmp_path / "findings.json"
    path.write_text("old")

    def boom(_fd):
        raise OSError("fsync failed")

    monkeypatch.setattr(os, "fsync", boom)
    with pytest.raises(OSError):
        output.write_atomic(path, "new content")
    assert path.read_text() == "old"
    assert [p.name for p in tmp_path.iterdir()] == ["findings.json"]


def mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_written_file_is_readable_by_other_users(tmp_path: Path):
    old = os.umask(0o022)
    try:
        path = tmp_path / "findings.json"
        output.write_atomic(path, "{}")
        assert mode(path) == 0o644
    finally:
        os.umask(old)


def test_written_file_respects_a_stricter_umask(tmp_path: Path):
    # its own process: the umask is read once per process, as a shell sets it before `assay` starts
    path = tmp_path / "findings.json"
    code = (
        "import sys; from pathlib import Path; from assay import output; "
        "output.write_atomic(Path(sys.argv[1]), '{}')"
    )
    subprocess.run([sys.executable, "-c", code, str(path)], check=True, umask=0o077)
    assert mode(path) == 0o600


def test_run_dir_is_world_readable_and_traversable(tmp_path: Path):
    old = os.umask(0o022)
    try:
        out = tmp_path / "findings.json"
        run = output.write_run_dir(out, [], None, lambda text: text)
        assert mode(run) == 0o755
    finally:
        os.umask(old)


# ---- redaction ----
def test_redactor_masks_the_longest_value_first():
    inner = "abcd1234"
    outer = "abcd1234-and-more"
    mask = Redactor([inner, outer])
    assert mask.text(f"x {outer} y") == f"x {REPLACEMENT} y"  # not "[REDACTED]-and-more"


def test_redactor_masks_dict_keys_and_nested_values():
    mask = Redactor(["S3cr3tPassw0rd!"])
    walked = mask.walk({"k S3cr3tPassw0rd!": ["v S3cr3tPassw0rd!", {"n": "S3cr3tPassw0rd!"}]})
    assert walked == {f"k {REPLACEMENT}": [f"v {REPLACEMENT}", {"n": REPLACEMENT}]}


def test_redactor_ignores_values_shorter_than_the_minimum():
    assert redact.MIN_SECRET_LENGTH == 8
    short = "x" * (redact.MIN_SECRET_LENGTH - 1)
    mask = Redactor([short])
    assert mask.values == frozenset()
    assert mask.text(f"a {short} b") == f"a {short} b"
    exact = "y" * redact.MIN_SECRET_LENGTH
    assert Redactor([exact]).text(exact) == REPLACEMENT


def _ctx(redactor: Redactor, tmp_path: Path) -> ToolContext:
    return ToolContext(
        target=tmp_path,
        is_git=False,
        history=False,
        verification=False,
        active=False,
        runner=lambda *a, **k: Outcome(0, ""),
        redactor=redactor,
        workdir=tmp_path,
    )


def _result(**extra) -> str:
    item = {
        "SourceMetadata": {"Data": {"Filesystem": {"file": "cfg.ini", "line": 1}}},
        "DetectorName": "JDBC",
        "Verified": False,
        **extra,
    }
    return json.dumps(item)


def test_trufflehog_registers_raw_and_rawv2_whole(tmp_path: Path):
    mask = Redactor()
    line = _result(Raw="rawvalue-123456", RawV2="user:rawv2-secret-9876@host")
    trufflehog.parse(line, _ctx(mask, tmp_path), mask)
    assert mask.values == {"rawvalue-123456", "user:rawv2-secret-9876@host"}


def test_trufflehog_masks_secret_parts_but_not_ordinary_paths(tmp_path: Path):
    mask = Redactor()
    line = _result(
        Raw="postgres://postgres:S3cr3tPassw0rd!@db/app",
        SecretParts={"username": "postgres", "password": "S3cr3tPassw0rd!"},
    )
    trufflehog.parse(line, _ctx(mask, tmp_path), mask)
    assert "S3cr3tPassw0rd!" in mask.values
    assert "postgres" not in mask.values
    assert mask.text("pw S3cr3tPassw0rd!") == f"pw {REPLACEMENT}"
    assert mask.text("services/postgres/app.py") == "services/postgres/app.py"
    assert mask.text("org/owasp/webgoat/x") == "org/owasp/webgoat/x"


def test_trufflehog_registers_only_secret_named_parts(tmp_path: Path):
    mask = Redactor()
    parts = {
        "host": "internal.example.com",
        "user": "administrator",
        "api_key": "KeyValue-1234567",
        "client_secret": "SecretValue-7654",
        "token": "TokenValue-0000",
    }
    trufflehog.parse(_result(SecretParts=parts), _ctx(mask, tmp_path), mask)
    assert mask.values == {"KeyValue-1234567", "SecretValue-7654", "TokenValue-0000"}


def test_trufflehog_does_not_split_rawv2_on_colons(tmp_path: Path):
    mask = Redactor()
    trufflehog.parse(
        _result(RawV2="webgoat:hostname-long:Passw0rd-long"), _ctx(mask, tmp_path), mask
    )
    assert mask.values == {"webgoat:hostname-long:Passw0rd-long"}


def test_trufflehog_six_character_secret_part_is_not_registered(tmp_path: Path):
    mask = Redactor()
    trufflehog.parse(_result(SecretParts={"password": "abc123"}), _ctx(mask, tmp_path), mask)
    assert mask.values == frozenset()


# ---- nuclei version ----
NUCLEI_STDERR = """
                     __     _
   ____  __  _______/ /__  (_)
  / __ \\/ / / / ___/ / _ \\/ /
 / / / / /_/ / /__/ /  __/ /
/_/ /_/\\__,_/\\___/_/\\___/_/   v3.4.10

\t\tprojectdiscovery.io

[INF] Nuclei Engine Version: v3.4.10
[INF] Nuclei Config Directory: /home/u/.config/nuclei
[WRN] warning: go1.17 requires newer toolchain
"""


def test_nuclei_version_comes_from_the_engine_line_not_a_go_warning():
    noisy = "[WRN] built with go1.17\n[INF] Nuclei Engine Version: v3.4.10\n"
    assert nuclei.parse_version(noisy) == "3.4.10"
    assert nuclei.parse_version(NUCLEI_STDERR) == "3.4.10"


def test_nuclei_version_falls_back_to_first_vx_y_z_token():
    assert nuclei.parse_version("go1.17 warning\nbanner v3.2.1\n") == "3.2.1"
    assert nuclei.parse_version("nothing here") is None


def test_assay_version_reports_the_nuclei_engine_version():
    def runner(argv, **_kw):
        if argv[0] == "nuclei":
            return Outcome(0, "", NUCLEI_STDERR)
        return Outcome(0, "1.2.3\n")

    assert tool_versions(runner)["nuclei"] == "3.4.10"


@pytest.mark.parametrize(
    "text", ['"Author": "Jane"', "author: Jane", "authored_by: Jane", "authority=example.com"]
)
def test_author_is_not_a_credential_key(text: str):
    assert redact.mask_secrets(text) == text


@pytest.mark.parametrize(
    "text",
    ["auth: q1w2e3r4", "authToken: q1w2e3r4", "authorization: q1w2e3r4", "author_token: q1w2e3r4"],
)
def test_auth_keys_stay_masked(text: str):
    assert "q1w2e3r4" not in redact.mask_secrets(text)
