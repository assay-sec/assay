"""Tests for Sprint C2:
- Deterministic remediation commands, transitive overrides, and secret revocation playbooks
- Trivy IaC `Resolution` & `Message` preservation + `report/groups.fix_for` integration
- `assay fixes --commands` & JSON enrichment
- PR comment `Suggested upgrades` section
- Fast Docker-free static `assay retest <finding_id>`
"""

from __future__ import annotations

import io
import json
from pathlib import Path

from typer.testing import CliRunner

from assay import fixes, pr_comment, remediation
from assay.cli import app
from assay.hunt.run import HuntDeps
from assay.report import groups
from assay.retest.run import run_retest
from assay.runner import Outcome
from assay.tools import trivy
from tests.conftest import FakeRunner
from tests.test_s5_dynamic import FakeClock, FakeDocker


def test_upgrade_commands_and_shell_injection_safety() -> None:
    assert (
        remediation.upgrade_command("npm", "package-lock.json", "lodash", "4.17.21", direct=True)
        == "npm install lodash@4.17.21"
    )
    assert (
        remediation.upgrade_command(
            "npm", "package-lock.json", "lodash", "4.17.21", direct=False, carried_by="express"
        )
        == "npm update express"
    )
    assert (
        remediation.upgrade_command("npm", "pnpm-lock.yaml", "ws", "8.17.1") == "pnpm up ws@8.17.1"
    )
    assert remediation.upgrade_command("npm", "yarn.lock", "ws", "8.17.1") == "yarn up ws@8.17.1"
    assert (
        remediation.upgrade_command("PyPI", "uv.lock", "urllib3", "2.2.2")
        == "uv lock --upgrade-package urllib3"
    )
    assert (
        remediation.upgrade_command("PyPI", "poetry.lock", "requests", "2.32.3")
        == "poetry update requests"
    )
    assert (
        remediation.upgrade_command("PyPI", "requirements.txt", "requests", "2.32.3")
        == 'pip install "requests>=2.32.3"'
    )
    assert (
        remediation.upgrade_command("Go", "go.sum", "golang.org/x/net", "0.23.0")
        == "go get golang.org/x/net@v0.23.0 && go mod tidy"
    )
    assert (
        remediation.upgrade_command("RubyGems", "Gemfile.lock", "rack", "3.0.10")
        == "bundle update rack"
    )
    assert (
        remediation.upgrade_command("crates.io", "Cargo.lock", "serde", "1.0.200")
        == "cargo update -p serde --precise 1.0.200"
    )
    assert (
        remediation.upgrade_command("Packagist", "composer.lock", "symfony/http-kernel", "6.4.8")
        == "composer require symfony/http-kernel:^6.4.8"
    )

    # Hostile names / versions with shell metacharacters are rejected
    assert remediation.upgrade_command("npm", "package-lock.json", "foo;rm -rf /", "1.0.0") is None
    assert remediation.upgrade_command("npm", "package-lock.json", "foo", "1.0.0$(id)") is None
    assert remediation.upgrade_command("npm", "package-lock.json", "../evil", "1.0.0") is None


def test_transitive_override_snippets() -> None:
    assert (
        remediation.transitive_override("npm", "package-lock.json", "lodash", "4.17.21")
        == 'package.json -> "overrides": { "lodash": "4.17.21" }'
    )
    assert (
        remediation.transitive_override("npm", "pnpm-lock.yaml", "lodash", "4.17.21")
        == 'package.json -> "pnpm": { "overrides": { "lodash": "4.17.21" } }'
    )
    assert (
        remediation.transitive_override("npm", "yarn.lock", "lodash", "4.17.21")
        == 'package.json -> "resolutions": { "lodash": "4.17.21" }'
    )
    assert (
        remediation.transitive_override("PyPI", "uv.lock", "urllib3", "2.2.2")
        == 'pyproject.toml -> [tool.uv] override-dependencies = ["urllib3>=2.2.2"]'
    )
    assert (
        remediation.transitive_override("Go", "go.mod", "golang.org/x/net", "0.23.0")
        == "go.mod -> replace golang.org/x/net => golang.org/x/net v0.23.0"
    )


def test_secret_playbooks_and_groups_fix_for() -> None:
    aws = remediation.secret_playbook("aws-access-token")
    assert aws is not None and aws["provider"] == "AWS IAM"
    assert "CloudTrail" in aws["text"] and "git filter-repo" in aws["text"]

    gh = remediation.secret_playbook("github-pat")
    assert gh is not None and "github.com/settings/tokens" in gh["url"]

    assert remediation.secret_playbook("unknown-custom-rule-xyz") is None

    secret_finding = {
        "id": "0123456789abcdef",
        "kind": "secret",
        "severity": "critical",
        "state": "confirmed",
        "title": "Stripe live key",
        "rule_id": "stripe-access-token",
        "sources": [{"tool": "gitleaks", "rule_id": "stripe-access-token"}],
        "location": {"path": "app.py", "line": 4},
        "references": {"cve": None, "cwe": []},
    }
    fix = groups.fix_for(secret_finding)
    assert "Stripe" in (fix["text"] or "")
    assert fix["url"] == "https://dashboard.stripe.com/apikeys"

    sca_finding = {
        "id": "1123456789abcdef",
        "kind": "sca",
        "severity": "high",
        "state": "confirmed",
        "title": "lodash vuln",
        "rule_id": "CVE-2021-23337",
        "sources": [{"tool": "osv", "rule_id": "GHSA-1"}],
        "location": {
            "path": "package-lock.json",
            "ecosystem": "npm",
            "package": "lodash",
            "installed_version": "4.17.15",
            "fixed_version": "4.17.21",
            "direct": True,
        },
        "references": {"cve": "CVE-2021-23337", "cwe": []},
    }
    sca_fix = groups.fix_for(sca_finding)
    assert sca_fix.get("command") == "npm install lodash@4.17.21"


def test_trivy_iac_preserves_resolution_and_message() -> None:
    raw = json.dumps(
        {
            "Results": [
                {
                    "Target": "Dockerfile",
                    "Misconfigurations": [
                        {
                            "ID": "DS002",
                            "Title": "Image user should not be 'root'",
                            "Message": "Specify at least 1 USER command in Dockerfile",
                            "Resolution": "Add 'USER <non root user name>' line to the Dockerfile",
                            "Severity": "HIGH",
                            "Status": "FAIL",
                            "CauseMetadata": {"StartLine": 1},
                        }
                    ],
                }
            ]
        }
    )
    (finding,) = trivy.parse_fs(raw)
    assert finding.references.get("resolution") == (
        "Add 'USER <non root user name>' line to the Dockerfile"
    )
    assert finding.evidence == "Specify at least 1 USER command in Dockerfile"
    fix = groups.fix_for(finding.to_json())
    assert fix["text"] == "Add 'USER <non root user name>' line to the Dockerfile"


def test_fixes_cli_commands_flag_and_pr_comment_suggested_upgrades(tmp_path: Path) -> None:
    doc = {
        "schema_version": 1,
        "run": {"exit_code": 1, "exit_reason": "gate failed"},
        "target": {"source": str(tmp_path), "commit": None, "ref": None},
        "tools": [],
        "coverage": [],
        "findings": [
            {
                "id": "aaaaaaaaaaaaaaaa",
                "kind": "sca",
                "severity": "high",
                "state": "confirmed",
                "title": "lodash vuln",
                "rule_id": "CVE-2021-23337",
                "sources": [{"tool": "osv", "rule_id": "GHSA-1"}],
                "location": {
                    "path": "package-lock.json",
                    "package": "lodash",
                    "installed_version": "4.17.15",
                    "fixed_version": "4.17.21",
                },
                "references": {"cve": "CVE-2021-23337", "cwe": []},
            }
        ],
        "remediation": [
            {
                "ecosystem": "npm",
                "package": "lodash",
                "path": "package-lock.json",
                "installed_version": "4.17.15",
                "fix_version": "4.17.21",
                "major_bump": False,
                "fixes": ["CVE-2021-23337"],
                "unfixed": [],
                "finding_ids": ["aaaaaaaaaaaaaaaa"],
                "max_severity": "high",
                "direct": False,
                "carried_by": "express",
            }
        ],
    }
    fjson = tmp_path / "findings.json"
    fjson.write_text(json.dumps(doc))

    payload = fixes.load(fjson)
    assert payload["items"][0]["command"] == "npm update express"
    assert '"overrides": { "lodash": "4.17.21" }' in (payload["items"][0]["override"] or "")

    res = CliRunner().invoke(app, ["fixes", str(fjson), "--commands"])
    assert res.exit_code == 0
    assert "run: npm update express" in res.output
    assert 'override: package.json -> "overrides": { "lodash": "4.17.21" }' in res.output

    # PR comment includes Suggested upgrades when remediation is present
    model = pr_comment.build("run-1", doc)
    md = pr_comment.render(model)
    assert "### Suggested upgrades" in md
    assert "`lodash` `4.17.15` -> `4.17.21`" in md
    assert "`npm update express`" in md


def test_static_retest_without_docker_fixed_and_still_reproducible(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("eval(input())\n")
    fid = "abcdef0123456789"
    run_dir = repo / ".assay" / "runs" / "2026-12-10T10-00-00Z"
    run_dir.mkdir(parents=True)
    finding = {
        "id": fid,
        "kind": "sast",
        "severity": "high",
        "state": "needs_validation",
        "title": "Avoid eval",
        "rule_id": "python.lang.security.audit.eval-detected",
        "sources": [{"tool": "semgrep", "rule_id": "python.lang.security.audit.eval-detected"}],
        "location": {"path": "app.py", "line": 1},
        "references": {"cve": None, "cwe": ["CWE-95"]},
    }
    (run_dir / "findings.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "run": {"finished_at": "2026-12-10T10:05:00+00:00", "fail_on": "high"},
                "target": {"source": str(repo), "commit": None, "ref": None},
                "tools": [],
                "findings": [finding],
                "coverage": [],
            }
        )
    )

    def make_deps(semgrep_results: list[dict]) -> HuntDeps:
        payload = json.dumps({"results": semgrep_results, "errors": []})

        class _StaticRunner(FakeRunner):
            def __call__(self, argv, cwd=None, timeout=None, **kwargs):
                if argv and argv[0] == "semgrep" and "--version" in argv:
                    return Outcome(rc=0, stdout="1.100.0\n", stderr="")
                if argv and argv[0] == "semgrep":
                    return Outcome(rc=0, stdout=payload, stderr="")
                return super().__call__(argv, cwd=cwd, timeout=timeout, **kwargs)

        return HuntDeps(
            runner=_StaticRunner(),
            docker=FakeDocker(daemon=False),  # Docker is DOWN — static retest must not need it!
            clock=FakeClock(),
            env={},
            which=lambda b: "/usr/local/bin/semgrep" if b == "semgrep" else None,
        )

    # Case 1: still present -> exit 1 (still_reproducible), no assay.yaml or Docker needed
    out1, err1 = io.StringIO(), io.StringIO()
    code1 = run_retest(
        fid,
        repo,
        deps=make_deps(
            [
                {
                    "check_id": "python.lang.security.audit.eval-detected",
                    "path": "app.py",
                    "start": {"line": 1},
                    "extra": {"message": "Avoid eval", "severity": "ERROR", "metadata": {}},
                }
            ]
        ),
        stdout=out1,
        stderr=err1,
    )
    assert code1 == 1, err1.getvalue()
    assert "still_reproducible" in out1.getvalue()
    assert "mode static (semgrep) on app.py" in out1.getvalue()

    # Case 2: developer fixed app.py -> semgrep returns empty -> exit 0 (fixed)
    out2, err2 = io.StringIO(), io.StringIO()
    code2 = run_retest(
        fid,
        repo,
        as_json=True,
        deps=make_deps([]),
        stdout=out2,
        stderr=err2,
    )
    assert code2 == 0, err2.getvalue()
    doc2 = json.loads(out2.getvalue())
    assert doc2["result"] == "fixed"
    assert doc2["mode"] == "static"
    assert doc2["tool"] == "semgrep"
    assert doc2["path"] == "app.py"

    # Case 3: target file removed -> exit 0 (fixed) without even invoking scanner
    (repo / "app.py").unlink()
    out3, err3 = io.StringIO(), io.StringIO()
    code3 = run_retest(fid, repo, as_json=True, deps=make_deps([]), stdout=out3, stderr=err3)
    assert code3 == 0, err3.getvalue()
    assert json.loads(out3.getvalue())["result"] == "fixed"
