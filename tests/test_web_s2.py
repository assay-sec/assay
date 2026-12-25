"""web-mode S2 (checks C9-C13): actions from the page. Fake scan, triage and fix-guide functions;
no tool, model, browser or Docker."""

from __future__ import annotations

import hashlib
import io
import json
import re
import threading
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

from assay.config import ScanOptions
from assay.notes import load_notes, notes_path, summary_lines
from assay.output import summary
from assay.report.guide import GuideDeps
from assay.report.run import run_report
from assay.supply_chain.triage import TriageDeps
from assay.tools.base import ToolRun
from assay.web.deps import WebDeps
from tests.web_support import (
    RUN_A,
    RUN_B,
    document,
    fid,
    finding,
    make_client,
    make_repo,
    post_headers,
    write_run,
)

NEW_RUN = "2026-11-21T09-00-00Z"


def events_of(client: TestClient, task_id: str) -> list[tuple[str, dict[str, Any]]]:
    out: list[tuple[str, dict[str, Any]]] = []
    with client.stream("GET", f"/api/scans/{task_id}/events") as response:
        assert response.status_code == 200
        name = None
        for line in response.iter_lines():
            if line.startswith("event:"):
                name = line.split(":", 1)[1].strip()
            elif line.startswith("data:") and name:
                out.append((name, json.loads(line.split(":", 1)[1])))
    return out


def fake_scan(repo: Path, captured: dict[str, Any], gate: threading.Event | None = None):
    def run_scan(opts: ScanOptions, given: set[str], **kw: Any) -> int:
        captured.update(opts=opts, given=given, **kw)
        if gate is not None:
            gate.wait(5)
        for name in ("semgrep", "trivy"):
            kw["progress"](name, ToolRun(name, ["sast"]))
        opts.out = write_run(repo, NEW_RUN, document([finding(7)]))
        opts.keep_latest = True
        return 1

    return run_scan


def test_scan_post_maps_options_and_streams_progress(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = make_repo(tmp_path)
    captured: dict[str, Any] = {}
    monkeypatch.setattr("assay.cli.run_scan", fake_scan(repo, captured))
    client, _ = make_client(repo)
    body = {
        "tools": ["semgrep", "trivy"],
        "fail_on": "high",
        "no_verification": True,
        "html": True,
        "lang": "pt-BR",
    }
    res = client.post("/api/scans", json=body, headers=post_headers())
    assert res.status_code == 202
    events = events_of(client, res.json()["id"])
    names = [n for n, _ in events]
    assert names.count("tool") == 2 and names[-1] == "done"
    assert [d["name"] for n, d in events if n == "tool"] == ["semgrep", "trivy"]
    assert events[-1][1] == {"exit_code": 1, "run_id": NEW_RUN}
    opts = captured["opts"]
    assert opts.target == str(repo.resolve())
    assert opts.tools == ["semgrep", "trivy"] and opts.fail_on == "high"
    assert opts.verification is False and captured["given"] == {"tools", "fail_on"}
    assert captured["html_lang"] == "pt-BR"
    assert client.get("/api/runs").json()["runs"][0]["id"] == NEW_RUN


def test_second_scan_409_with_running_id(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = make_repo(tmp_path)
    gate = threading.Event()
    monkeypatch.setattr("assay.cli.run_scan", fake_scan(repo, {}, gate))
    client, _ = make_client(repo)
    first = client.post("/api/scans", json={}, headers=post_headers())
    assert first.status_code == 202
    second = client.post("/api/scans", json={}, headers=post_headers())
    assert second.status_code == 409 and second.json()["task_id"] == first.json()["id"]
    gate.set()
    events_of(client, first.json()["id"])
    third = client.post("/api/scans", json={}, headers=post_headers())
    assert third.status_code == 202  # the slot is free again
    events_of(client, third.json()["id"])


def has_claude(name: str) -> str | None:
    return f"/usr/bin/{name}"


def test_triage_and_fix_guide_actions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = make_repo(tmp_path)
    (repo / "assay.yaml").write_text(
        "hunt:\n  driver: claude-code\n  model: sonnet\n  max_usd: 1\n  max_minutes: 5\n"
        "  max_steps: 5\n",
        encoding="utf-8",
    )
    calls: list[tuple[str, Any]] = []
    gate = threading.Event()

    def fake_triage(findings: Path, settings: Any, *args: Any, **kw: Any) -> int:
        calls.append(("triage", (findings, settings.driver)))
        gate.wait(5)
        return 0

    def fake_report(findings: Path, out: Any, lang: str, *args: Any, **kw: Any) -> int:
        calls.append(("fix-guide", (findings, lang, args[2].config)))
        return 0

    monkeypatch.setattr("assay.supply_chain.triage.run_triage", fake_triage)
    monkeypatch.setattr("assay.report.run.run_report", fake_report)
    deps = WebDeps(
        triage_deps=TriageDeps(which=has_claude, env={}),
        guide_deps=GuideDeps(which=has_claude, env={}),
    )
    client, _ = make_client(repo, deps)
    first = client.post(f"/api/runs/{RUN_B}/triage", json={}, headers=post_headers())
    assert first.status_code == 202
    busy = client.post(f"/api/runs/{RUN_B}/fix-guide", json={}, headers=post_headers())
    assert busy.status_code == 409 and busy.json()["task_id"] == first.json()["id"]
    gate.set()
    done = events_of(client, first.json()["id"])[-1]
    assert done == ("done", {"exit_code": 0, "run_id": RUN_B})
    guide = client.post(
        f"/api/runs/{RUN_B}/fix-guide", json={"lang": "pt-BR"}, headers=post_headers()
    )
    assert guide.status_code == 202
    events_of(client, guide.json()["id"])
    path = repo.resolve() / ".assay" / "runs" / RUN_B / "findings.json"
    assert calls[0] == ("triage", (path, "claude-code"))  # the default driver of the merged config
    assert calls[1][0] == "fix-guide" and calls[1][1][:2] == (path, "pt-BR")
    assert client.post("/api/runs/nope/triage", json={}, headers=post_headers()).status_code == 404


def test_action_without_hunt_driver_422(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    deps = WebDeps(
        triage_deps=TriageDeps(which=lambda n: None, env={}),
        guide_deps=GuideDeps(which=lambda n: None, env={}),
    )
    client, _ = make_client(repo, deps)
    for kind, word in (("triage", "hunt.driver"), ("fix-guide", "claude")):
        res = client.post(f"/api/runs/{RUN_B}/{kind}", json={}, headers=post_headers())
        assert res.status_code == 422
        assert word in res.json()["error"]  # triage has no default driver; fix-guide wants claude
    assert client.app.state.web.tasks.running() is None


def put_note(client: TestClient, finding_id: str, status: str, text: str):
    return client.put(
        f"/api/notes/{finding_id}", json={"status": status, "text": text}, headers=post_headers()
    )


def test_note_put_persists_and_shows_in_runs(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    client, _ = make_client(repo)
    for status in ("accepted", "false_positive"):
        res = put_note(client, fid(1), status, f"reason {status}")
        assert res.status_code == 200 and res.json()["status"] == status
    stored = json.loads(notes_path(repo.resolve()).read_text(encoding="utf-8"))
    assert set(stored) == {fid(1)}
    assert stored[fid(1)]["status"] == "false_positive"
    assert stored[fid(1)]["text"] == "reason false_positive" and stored[fid(1)]["at"]
    for run in (RUN_A, RUN_B):  # finding 1 is in both runs
        data = client.get(f"/api/runs/{run}").json()["data"]
        notes = [o["note"] for g in data["groups"] for o in g["occurrences"] if "note" in o]
        assert [n["text"] for n in notes] == ["reason false_positive"]
    assert put_note(client, fid(1), "wontfix", "x").status_code == 422
    assert put_note(client, fid(1), "accepted", "  ").status_code == 422
    assert put_note(client, "ffffffffffffffff", "accepted", "x").status_code == 422


def test_note_never_changes_state_or_gate(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    client, _ = make_client(repo)
    before = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in repo.rglob("findings.json")}
    assert put_note(client, fid(1), "accepted", "known").status_code == 200
    after = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in repo.rglob("findings.json")}
    assert before == after
    data = client.get(f"/api/runs/{RUN_A}").json()["data"]
    assert data["header"]["exit_code"] == 1
    occ = [o for g in data["groups"] for o in g["occurrences"]]
    assert {o["id"]: (o["state"], o["severity"]) for o in occ} == {
        fid(1): ("needs_validation", "high"),
        fid(2): ("needs_validation", "low"),
    }


def test_report_html_shows_notes(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    client, _ = make_client(repo)
    put_note(client, fid(3), "accepted", "internal tool only")
    findings = repo / ".assay" / "runs" / RUN_B / "findings.json"
    out, err = io.StringIO(), io.StringIO()
    assert run_report(findings, None, stdout=out, stderr=err) == 0
    html = (findings.parent / "report.html").read_text(encoding="utf-8")
    data = json.loads(
        re.search(r'<script id="data" type="application/json">(.*?)</script>', html, re.S).group(1)
    )
    notes = [o["note"] for g in data["groups"] for o in g["occurrences"] if "note" in o]
    assert [(n["status"], n["text"]) for n in notes] == [("accepted", "internal tool only")]
    assert "o.note" in html  # the page script draws it


def test_terminal_summary_shows_notes(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    client, _ = make_client(repo)
    put_note(client, fid(3), "accepted", "internal tool only")
    put_note(client, fid(1), "false_positive", "test fixture")
    doc = json.loads(
        (repo / ".assay" / "runs" / RUN_B / "findings.json").read_text(encoding="utf-8")
    )
    lines = summary_lines(doc, load_notes(notes_path(repo.resolve())))
    text = summary(doc, repo / "findings.json", note_lines=lines)
    assert "notes: 2 findings marked by you (1 accepted, 1 false_positive)" in text
    assert "internal tool only" in text and "test fixture" in text
    plain = summary(doc, repo / "findings.json")
    assert "notes:" not in plain
