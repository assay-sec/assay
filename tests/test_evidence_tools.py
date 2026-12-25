"""finding-evidence S3 (criteria 14-17): the detail a DAST tool kept in the run folder."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

from tests.evidence_support import RUN, hunter_finding, make_hunt_repo
from tests.web_support import make_client

FIX = Path(__file__).parent / "fixtures"
NUCLEI_ID = "1111111111111111"
ZAP_ID = "2222222222222222"
SQLMAP_ID = "3333333333333333"
DALFOX_ID = "4444444444444444"


def dast(fid: str, tool: str, rule: str | None, loc: dict[str, Any], **kw: Any) -> dict[str, Any]:
    base = hunter_finding(
        id=fid,
        sources=[{"tool": tool, "rule_id": rule}],
        rule_id=rule,
        location=loc,
        evidence=kw.pop("evidence", "stored text"),
    )
    del base["poc"]
    base.update(kw)
    return base


def make_repo(tmp_path: Path) -> Path:
    findings = [
        dast(
            NUCLEI_ID,
            "nuclei",
            "waf-detect",
            {"method": "POST", "url": "http://sfrec-web:80", "param": None},
        ),
        dast(
            ZAP_ID,
            "zap",
            "10020",
            {"method": "GET", "url": "http://sfrec-web:80", "param": "x-frame-options"},
        ),
        dast(
            SQLMAP_ID,
            "sqlmap",
            "sqlmap-sqli",
            {"method": "GET", "url": "http://t/search?q=1", "param": "q"},
            evidence=(
                "param q (GET); DBMS SQLite; error-based: q=1' AND 1=CAST((SELECT 1) AS int)--; "
                "boolean-based blind: q=1' AND 1=1--"
            ),
            poc={"path": f"findings.run/dast/sqlmap/poc-{SQLMAP_ID}.sh", "replayed": False},
        ),
        dast(
            DALFOX_ID,
            "dalfox",
            "dalfox-xss",
            {"method": "GET", "url": "http://t/search", "param": "q"},
            evidence=(
                "param q (GET); dalfox verified the payload (1 line); "
                'payload: "><img src=x onerror=alert(1)>'
            ),
            poc={"path": f"findings.run/dast/dalfox/poc-{DALFOX_ID}.sh", "replayed": False},
        ),
    ]
    repo = make_hunt_repo(tmp_path, findings)
    run = repo / ".assay" / "runs" / RUN / "findings.run"
    (run / "tools").mkdir(parents=True)
    shutil.copy(FIX / "nuclei" / "scan.jsonl", run / "tools" / "nuclei.out")
    shutil.copy(FIX / "zap" / "baseline.json", run / "tools" / "zap.out")
    for tool, fid, text in (
        ("sqlmap", SQLMAP_ID, "#!/bin/sh\nsqlmap -u http://t/search?q=1 -p q --batch\n"),
        ("dalfox", DALFOX_ID, "#!/bin/sh\ncurl -sS 'http://t/search?q=%22%3E'\n"),
    ):
        (run / "dast" / tool).mkdir(parents=True)
        (run / "dast" / tool / f"poc-{fid}.sh").write_text(text)
    return repo


def tool(repo: Path, fid: str) -> dict[str, Any]:
    client, _ = make_client(repo)
    res = client.get(f"/api/runs/{RUN}/findings/{fid}/evidence?full=1")
    assert res.status_code == 200, res.text
    return res.json()["evidence"]["tool"]


def test_nuclei_request_response_and_curl(tmp_path: Path) -> None:  # criterion 14
    t = tool(make_repo(tmp_path), NUCLEI_ID)
    assert t["name"] == "nuclei" and t["matched"] is True
    assert t["template_id"] == "waf-detect" and t["matcher_name"] == "nginxgeneric"
    assert t["request"]["head"].startswith("POST ") or "HTTP/1.1" in t["request"]["head"]
    assert t["response"]["head"].startswith("HTTP/")
    assert t["curl_command"].startswith("curl -X 'POST'")


def test_nuclei_body_is_cut_unless_full(tmp_path: Path) -> None:  # criterion 14, head 4096 / full
    repo = make_repo(tmp_path)
    path = repo / ".assay/runs" / RUN / "findings.run/tools/nuclei.out"
    import json

    item = json.loads(path.read_text().splitlines()[0])
    item["response"] = "HTTP/1.1 200 OK\r\n\r\n" + "r" * 9_000
    path.write_text(json.dumps(item) + "\n")
    client, _ = make_client(repo)
    cut = client.get(f"/api/runs/{RUN}/findings/{NUCLEI_ID}/evidence").json()["evidence"]["tool"]
    assert len(cut["response"]["head"]) == 4_096 and cut["response"]["cut"] is True
    full = tool(repo, NUCLEI_ID)
    assert len(full["response"]["head"]) == 9_019 and full["response"]["cut"] is False


def test_zap_attack_solution_references(tmp_path: Path) -> None:  # criterion 15
    t = tool(make_repo(tmp_path), ZAP_ID)
    assert t["name"] == "zap" and t["matched"] is True and t["plugin_id"] == "10020"
    assert "ClickJacking" in t["description"] and "<p>" not in t["description"]
    assert t["solution"].startswith("Modern Web browsers")
    assert t["references"] == [
        "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Frame-Options"
    ]
    assert t["confidence"] == "Medium (Medium)" and t["attack"] == ""


def test_sqlmap_payload_dbms_and_poc(tmp_path: Path) -> None:  # criterion 16
    t = tool(make_repo(tmp_path), SQLMAP_ID)
    assert t["dbms"] == "SQLite" and t["parameter"] == "q"
    assert t["techniques"][0] == {
        "type": "error-based",
        "payload": "q=1' AND 1=CAST((SELECT 1) AS int)--",
    }
    assert [x["type"] for x in t["techniques"]] == ["error-based", "boolean-based blind"]
    assert t["poc"]["content"].startswith("#!/bin/sh") and t["poc"]["truncated"] is False


def test_dalfox_verified_payload_and_poc(tmp_path: Path) -> None:  # criterion 16
    t = tool(make_repo(tmp_path), DALFOX_ID)
    assert t["state"] == "verified" and t["payload"] == '"><img src=x onerror=alert(1)>'
    assert "curl -sS" in t["poc"]["content"]


def test_no_matching_record_shows_the_stored_text(tmp_path: Path) -> None:  # criterion 17
    repo = make_repo(tmp_path)
    (repo / ".assay/runs" / RUN / "findings.run/tools/zap.out").write_text("{}")
    (repo / ".assay/runs" / RUN / "findings.run/tools/nuclei.out").unlink()
    for fid in (NUCLEI_ID, ZAP_ID):
        t = tool(repo, fid)
        assert t["matched"] is False and t["stored_evidence"] == "stored text"


def test_zap_with_other_param_does_not_match(tmp_path: Path) -> None:  # criterion 15 filter
    repo = make_repo(tmp_path)
    client, _ = make_client(repo)
    other = dast(
        "5555555555555555",
        "zap",
        "10020",
        {"method": "GET", "url": "http://sfrec-web:80", "param": "another"},
    )
    from tests.web_support import document, write_run

    write_run(repo, RUN, document([other]))
    got = client.get(f"/api/runs/{RUN}/findings/5555555555555555/evidence").json()
    assert got["evidence"]["tool"]["matched"] is False
