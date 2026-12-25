"""finding-evidence S4 (criteria 18-21): SAST data flow, Semgrep detail, secrets without the value,
and the whole advisory of a dependency or image finding."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from typer.testing import CliRunner

from assay.chat.engine import ChatDeps
from assay.cli import app
from assay.web.deps import WebDeps
from tests.conftest import FakeRunner, gitleaks_handler
from tests.evidence_support import RUN, hunter_finding, make_hunt_repo
from tests.web_support import document, make_client, write_run

FIX = Path(__file__).parent / "fixtures"
FLOW_ID = "aaaaaaaaaaaaaaa1"
SEMGREP_ID = "aaaaaaaaaaaaaaa2"
GITLEAKS_ID = "aaaaaaaaaaaaaaa3"
TRUFFLE_ID = "aaaaaaaaaaaaaaa4"
IMAGE_ID = "aaaaaaaaaaaaaaa5"
AWS_KEY = "AKIAZ3MSJV4WWMEXEUFW"


def finding(fid: str, kind: str, tool: str, rule: str | None, loc: dict, **kw: Any) -> dict:
    base = hunter_finding(
        id=fid, kind=kind, sources=[{"tool": tool, "rule_id": rule}], rule_id=rule, location=loc
    )
    del base["poc"]
    base["evidence"] = None
    base.update(kw)
    return base


INTEL = {
    "v": 1,
    "status": "found",
    "as_of": "2026-12-10",
    "canonical": "GHSA-5mrr-rgp6-x4gr",
    "ids": {"ghsa": ["GHSA-5mrr-rgp6-x4gr"]},
    "aliases": [],
    "cvss": [
        {
            "source": "osv",
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "score": 9.8,
            "severity": "critical",
        },
        {
            "source": "nvd",
            "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        },
    ],
    "published": "2018-07-01T00:00:00Z",
    "modified": "2023-01-02T10:00:00Z",
    "fixed_in": [{"ecosystem": "npm", "package": "marsdb", "versions": ["0.6.12"]}],
    "sources": [{"name": "osv", "fetched": "2026-12-09", "sha256": "abcdef012345678901"}],
    "affected_check": "yes",
}


def make_repo(tmp_path: Path) -> Path:
    findings = [
        finding(FLOW_ID, "sast", "codeql", "js/sql-injection", {"path": "app.js", "line": 7}),
        finding(
            SEMGREP_ID,
            "sast",
            "semgrep",
            "javascript.express.security.audit.express-check-csurf-middleware-usage."
            "express-check-csurf-middleware-usage",
            {"path": "app.js", "line": 3},
        ),
        finding(
            GITLEAKS_ID,
            "secret",
            "gitleaks",
            "aws-access-token",
            {"path": "config.ini", "line": 1, "commit": None},
        ),
        finding(
            TRUFFLE_ID,
            "secret",
            "trufflehog",
            "Github",
            {"path": "cur.ini", "line": 1, "commit": None, "verification_error": True},
        ),
        finding(
            IMAGE_ID,
            "image",
            "trivy",
            "GHSA-5mrr-rgp6-x4gr",
            {"image": "i:1", "package": "marsdb", "installed_version": "0.6.11"},
            references={"cve": "GHSA-5mrr-rgp6-x4gr", "cwe": []},
            intel=INTEL,
        ),
    ]
    repo = make_hunt_repo(tmp_path, findings)
    run = repo / ".assay" / "runs" / RUN
    write_run(repo, RUN, document(findings))
    tools = run / "findings.run" / "tools"
    tools.mkdir(parents=True, exist_ok=True)
    shutil.copy(FIX / "codeql" / "javascript.sarif", tools / "codeql.out")
    shutil.copy(FIX / "semgrep" / "p-default.json", tools / "semgrep.out")
    shutil.copy(FIX / "gitleaks" / "dir.json", tools / "gitleaks.out")
    leak = {
        "SourceMetadata": {"Data": {"Filesystem": {"file": "/t/cur.ini", "line": 1}}},
        "DetectorName": "Github",
        "Verified": False,
        "VerificationError": "dial tcp: lookup api.github.com: no such host",
        "Raw": "ghp_kwC4ZviwPjzV87GlLisMnBqFTXp1a2WA3kns",
    }
    (tools / "trufflehog.out").write_text(json.dumps(leak) + "\n")
    return repo


def evidence(repo: Path, fid: str) -> dict:
    client, _ = make_client(repo)
    res = client.get(f"/api/runs/{RUN}/findings/{fid}/evidence")
    assert res.status_code == 200, res.text
    return res.json()["evidence"]


def test_codeql_flow_steps(tmp_path: Path) -> None:  # criterion 18
    flow = evidence(make_repo(tmp_path), FLOW_ID)["flow"]
    assert [(s["path"], s["line"], s["message"]) for s in flow][:3] == [
        ("app.js", 6, "req.query.id"),
        ("app.js", 6, "id"),
        ("app.js", 7, "id"),
    ]
    assert len(flow) == 4


def test_flow_step_opens_the_code_excerpt_by_index(tmp_path: Path) -> None:  # criterion 18
    repo = make_repo(tmp_path)
    (repo / "app.js").write_text("\n".join(f"line {i}" for i in range(1, 20)) + "\n")
    runner = FakeRunner(handlers={"gitleaks": gitleaks_handler("[]", rc=0)})
    client, _ = make_client(repo, WebDeps(chat_deps=ChatDeps(runner=runner)))
    base = f"/api/runs/{RUN}/findings/{FLOW_ID}/code"
    ok = client.get(base + "?context=1&step=0")
    assert ok.status_code == 200 and ok.json()["line"] == 6
    assert client.get(base + "?step=99").status_code == 422
    assert client.get(base + "?step=../../etc/passwd").status_code == 422


def test_finding_without_a_flow_has_none(tmp_path: Path) -> None:  # criterion 18
    repo = make_repo(tmp_path)
    ev = evidence(repo, SEMGREP_ID)
    assert "flow" not in ev


def test_semgrep_message_and_metavariables(tmp_path: Path) -> None:  # criterion 19
    tool = evidence(make_repo(tmp_path), SEMGREP_ID)["tool"]
    assert tool["matched"] is True and tool["message"].startswith("No CSRF protection middleware")
    assert tool["matched_lines"] is None  # the OSS engine prints "requires login"
    assert isinstance(tool["metavariables"], dict)


def test_semgrep_metavariables_and_lines_when_present(tmp_path: Path) -> None:  # criterion 19
    repo = make_repo(tmp_path)
    out = repo / ".assay/runs" / RUN / "findings.run/tools/semgrep.out"
    doc = json.loads(out.read_text())
    extra = doc["results"][0]["extra"]
    extra["lines"] = "app.use(express())"
    extra["metavars"] = {"$X": {"abstract_content": "express()"}}
    out.write_text(json.dumps(doc))
    tool = evidence(repo, SEMGREP_ID)["tool"]
    assert tool["matched_lines"] == "app.use(express())"
    assert tool["metavariables"] == {"$X": "express()"}


def test_gitleaks_never_the_value(tmp_path: Path) -> None:  # criterion 20
    ev = evidence(make_repo(tmp_path), GITLEAKS_ID)
    tool = ev["tool"]
    assert tool["rule"] == "aws-access-token" and tool["path"] == "config.ini" and tool["line"] == 1
    # gitleaks records no verification: "not recorded", never inferred from the finding's state
    assert tool["verified"] is None and tool["description"].startswith("Identified a pattern")
    text = CliRunner().invoke(app, ["finding", GITLEAKS_ID, "--repo", str(tmp_path / "repo")])
    assert "verification: not recorded" in text.output
    assert AWS_KEY not in json.dumps(ev)


def test_trufflehog_error_and_no_value(tmp_path: Path) -> None:  # criterion 20
    ev = evidence(make_repo(tmp_path), TRUFFLE_ID)
    tool = ev["tool"]
    assert tool["verification_error"] == "dial tcp: lookup api.github.com: no such host"
    assert tool["verified"] is False  # TruffleHog's own `Verified` field
    assert "ghp_kwC4ZviwPjzV87GlLisMnBqFTXp1a2WA3kns" not in json.dumps(ev)
    out = CliRunner().invoke(app, ["finding", TRUFFLE_ID, "--repo", str(repo := tmp_path / "repo")])
    assert "ghp_kwC4ZviwPjzV87GlLisMnBqFTXp1a2WA3kns" not in out.output and repo.exists()


def test_image_finding_shows_the_whole_advisory(tmp_path: Path) -> None:  # criterion 21
    adv = evidence(make_repo(tmp_path), IMAGE_ID)["advisory"]
    assert adv["published"] == "2018-07-01T00:00:00Z" and adv["modified"] == "2023-01-02T10:00:00Z"
    assert [s["name"] for s in adv["sources"]] == ["osv"]
    assert len(adv["cvss"]) == 2 and adv["cvss"][0]["vector"].startswith("CVSS:3.1")
    assert adv["fixed_in"][0]["versions"] == ["0.6.12"]


def test_cli_text_shows_flow_and_advisory(tmp_path: Path) -> None:  # criteria 18, 21
    repo = make_repo(tmp_path)
    run = CliRunner()
    text = run.invoke(app, ["finding", IMAGE_ID, "--repo", str(repo)]).output
    assert "published 2018-07-01" in text and "source osv fetched 2026-12-09" in text
    flow = run.invoke(app, ["finding", FLOW_ID, "--repo", str(repo)]).output
    assert "data flow:" in flow and "app.js:6" in flow and "req.query.id" in flow
