"""attack-map S1: techniques on each finding (criteria 1-8). Fixtures are trimmed copies of the
MITRE CWE, CAPEC and ATT&CK files (tests/fixtures/attackmap)."""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from assay.attackmap import build, parse
from assay.attackmap import view as attack_view
from assay.cli import app
from assay.intel import fetch
from assay.intel import update as intel_update
from assay.intel.store import Store
from tests import attackmap_support as sup
from tests.intel_support import FakeHttp, scan

CLI = CliRunner()


@pytest.fixture(autouse=True)
def _no_sockets(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("socket used by an offline test")

    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket.socket, "connect", refuse)


def update(monkeypatch: pytest.MonkeyPatch, http: Any, *args: str) -> Any:
    monkeypatch.setattr(intel_update, "default_http", lambda: http)
    return CLI.invoke(app, ["intel", "update", *args])


# criterion 1 -----------------------------------------------------------------------------------


def test_c1_update_downloads_both_and_builds_the_index(monkeypatch: pytest.MonkeyPatch) -> None:
    result = update(
        monkeypatch,
        FakeHttp(sup.routes()),
        "--source", "cwe", "--source", "capec", "--source", "attack",
    )  # fmt: skip
    assert result.exit_code == 0, result.output
    store = Store()
    table = json.loads(store.read_source("attack") or b"")
    # only id, name, tactics and deprecated survive of each attack-pattern; other objects go
    assert set(table) == {"T1190", "T1059.007", "T1574.006", "T1574.007", "T1562.003", "T1027"}
    assert set(table["T1190"]) == {"name", "tactics", "deprecated"}
    assert table["T1190"] == {
        "name": "Exploit Public-Facing Application",
        "tactics": ["initial-access"],
        "deprecated": False,
    }
    assert table["T1562.003"]["deprecated"] is True  # revoked
    index = json.loads(store.read_source("attack-index") or b"")
    assert index["CWE-89"] == [{"technique": "T1190", "capec": ["CAPEC-66"]}]
    assert "capec  fresh" in result.output and "attack  fresh" in result.output


def test_c1_a_failed_source_exits_1_and_the_other_completes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    http = FakeHttp({fetch.ATTACK_URL: sup.stix()})  # capec answers 404
    result = update(monkeypatch, http, "--source", "capec", "--source", "attack")
    assert result.exit_code == 1
    assert "intel: capec: HTTP 404" in result.output
    store = Store()
    assert store.read_source("attack") is not None and store.entry("capec") is None


def test_c1_capec_and_attack_are_not_default_sources(monkeypatch: pytest.MonkeyPatch) -> None:
    assert "capec" not in intel_update.DEFAULT_SOURCES
    assert "attack" not in intel_update.DEFAULT_SOURCES
    http = FakeHttp(sup.routes())
    update(monkeypatch, http, "--source", "cwe")
    assert fetch.CAPEC_URL not in http.urls() and fetch.ATTACK_URL not in http.urls()


def test_c1_hosts_are_allowlisted_and_the_attack_path_is_pinned() -> None:
    assert fetch.HOSTS["capec"] == frozenset({"capec.mitre.org"})
    assert fetch.HOSTS["attack"] == frozenset({"raw.githubusercontent.com"})
    http = FakeHttp({})
    with pytest.raises(fetch.FetchError, match="not an official source"):
        fetch.get(http, "attack", "https://raw.githubusercontent.com/evil/repo/x.json")
    assert http.calls == []


def test_c1_a_document_with_a_dtd_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    bad = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><Attack_Pattern_Catalog/>'
    result = update(monkeypatch, FakeHttp({fetch.CAPEC_URL: bad}), "--source", "capec")
    assert result.exit_code == 1 and "DTD" in result.output


# criteria 2 and 3 --------------------------------------------------------------------------------


def test_c2_fixture_link_cwe_89_to_t1190_through_capec_66() -> None:
    index = _index()
    assert index["CWE-89"] == [{"technique": "T1190", "capec": ["CAPEC-66"]}]


def test_c2_a_revoked_technique_is_dropped_and_the_others_of_that_capec_stay() -> None:
    capec_attack = parse.capec_to_attack(sup.capec_xml())
    assert "T1562.003" in capec_attack["CAPEC-13"]  # the fixture maps CAPEC-13 to a revoked one
    got = _index()["CWE-20"]
    assert [i["technique"] for i in got] == ["T1059.007", "T1574.006", "T1574.007"]
    assert all(i["technique"] != "T1562.003" for i in got)


def test_c2_a_cwe_with_no_capec_has_no_entry() -> None:
    cwe_capec = parse.cwe_to_capec(sup.cwe_xml())
    assert "CWE-1004" not in cwe_capec and "CWE-1004" not in _index()


def test_c2_sorted_deduplicated_and_unknown_techniques_dropped() -> None:
    table = {
        "T1059": {"name": "a", "tactics": ["execution"], "deprecated": False},
        "T1059.007": {"name": "b", "tactics": ["execution"], "deprecated": False},
        "T1190": {"name": "c", "tactics": ["initial-access"], "deprecated": False},
    }
    index = build.build_index(
        {"CWE-1": ["CAPEC-9", "CAPEC-10", "CAPEC-2"]},
        {"CAPEC-9": ["T1190", "T1059.007"], "CAPEC-10": ["T1190", "T1059"], "CAPEC-2": ["T9999"]},
        table,
    )
    assert index == {
        "CWE-1": [
            {"technique": "T1059", "capec": ["CAPEC-10"]},
            {"technique": "T1059.007", "capec": ["CAPEC-9"]},
            {"technique": "T1190", "capec": ["CAPEC-9", "CAPEC-10"]},
        ]
    }


def test_c3_entry_ids_are_normalised_to_t_ids() -> None:
    assert parse.normalize_entry("1190") == "T1190"
    assert parse.normalize_entry("1059.007") == "T1059.007"
    assert parse.normalize_entry("T1190") is None and parse.normalize_entry("1190.1") is None
    got = parse.capec_to_attack(sup.capec_xml())
    assert got["CAPEC-66"] == ["T1190"] and got["CAPEC-63"] == ["T1059.007"]


# criteria 4, 5 and 8 -----------------------------------------------------------------------------


def _index() -> dict[str, Any]:
    table = parse.reduce_techniques(sup.stix())
    return build.build_index(
        parse.cwe_to_capec(sup.cwe_xml()), parse.capec_to_attack(sup.capec_xml()), table
    )


def test_c4_fixture_links_a_scan_adds_the_field_only_where_there_is_a_mapping(
    tmp_path: Path,
) -> None:
    sup.seed_map()
    repo = tmp_path / "r"
    repo.mkdir()
    findings = [
        sup.sast(1, ["CWE-89"]),
        sup.sast(2, ["CWE-20"], "python.other"),
        sup.sast(3, ["CWE-1004"], "python.third"),  # a CWE with no mapping
        sup.sast(4, [], "python.fourth"),  # no CWE
    ]
    _result, doc = scan(repo, findings, now=sup.NOW)
    by_id = {f["id"]: f for f in doc["findings"]}
    assert by_id[f"{1:016x}"]["attack_techniques"] == [
        {
            "id": "T1190",
            "name": "Exploit Public-Facing Application",
            "tactics": ["initial-access"],
            "capec": ["CAPEC-66"],
        }
    ]
    assert [t["id"] for t in by_id[f"{2:016x}"]["attack_techniques"]] == [
        "T1059.007",
        "T1574.006",
        "T1574.007",
    ]
    assert "attack_techniques" not in by_id[f"{3:016x}"]
    assert "attack_techniques" not in by_id[f"{4:016x}"]


def test_c5_no_index_the_scan_is_as_before_and_says_nothing(tmp_path: Path) -> None:
    repo = tmp_path / "r"
    repo.mkdir()
    result, doc = scan(repo, [sup.sast(1)], now=sup.NOW)
    assert "attack_techniques" not in doc["findings"][0]
    text = (result.out + result.err).lower()
    assert "att&ck" not in text and "attack_techniques" not in text


def test_c8_the_gate_severity_state_and_noise_do_not_change(tmp_path: Path) -> None:
    plain_repo, mapped_repo = tmp_path / "a", tmp_path / "b"
    plain_repo.mkdir()
    mapped_repo.mkdir()
    findings = [sup.sast(1, ["CWE-89"]), sup.sast(2, ["CWE-20"], "python.other")]
    plain_result, plain = scan(plain_repo, findings, now=sup.NOW)
    sup.seed_map()
    mapped_result, mapped = scan(mapped_repo, findings, now=sup.NOW)
    assert any("attack_techniques" in f for f in mapped["findings"])
    assert plain_result.code == mapped_result.code
    assert plain["run"]["exit_code"] == mapped["run"]["exit_code"]
    assert plain["run"]["exit_reason"] == mapped["run"]["exit_reason"]
    for a, b in zip(plain["findings"], mapped["findings"], strict=True):
        b = {k: v for k, v in b.items() if k != "attack_techniques"}
        assert a == b  # id, severity, state, noise and everything else are equal


# criteria 6 and 7 --------------------------------------------------------------------------------

TECHNIQUES = [
    {
        "id": "T1190",
        "name": "Exploit Public-Facing Application",
        "tactics": ["initial-access"],
        "capec": ["CAPEC-66"],
    }
]


def test_c7_the_text_lines_name_id_tactic_and_capec() -> None:
    assert attack_view.lines(TECHNIQUES) == [
        "ATT&CK:",
        "  T1190 Exploit Public-Facing Application - Initial Access - via CAPEC-66",
    ]
    assert attack_view.lines([]) == [] and attack_view.lines(None) == []


def test_c7_the_closed_view_drops_what_does_not_fit() -> None:
    odd = [
        {"id": "T1190", "name": "ok\x00‮", "tactics": ["initial-access", "../x"], "capec": []},
        {"id": "javascript:1", "name": "x", "tactics": [], "capec": []},
        {"id": "T1059", "name": "x", "tactics": [], "capec": ["CAPEC-1", "evil"]},
        "text",
    ]
    got = attack_view.safe(odd)
    assert [t["id"] for t in got] == ["T1059", "T1190"]
    assert got[1]["name"] == "ok" and got[1]["tactics"] == ["initial-access"]
    assert got[0]["capec"] == ["CAPEC-1"]


def test_c7_fixture_link_assay_finding_prints_the_lines_and_json_carries_the_field(
    tmp_path: Path,
) -> None:
    sup.seed_map()
    repo = tmp_path / "r"
    repo.mkdir()
    _result, doc = scan(repo, [sup.sast(1)], now=sup.NOW)
    run = repo / ".assay" / "runs" / "2026-12-10T12-00-00Z"
    run.mkdir(parents=True)
    (run / "findings.json").write_text(json.dumps(doc), encoding="utf-8")
    fid = f"{1:016x}"
    text = CLI.invoke(app, ["finding", fid, "--repo", str(repo), "--run", run.name])
    assert text.exit_code == 0, text.output
    assert "T1190 Exploit Public-Facing Application - Initial Access - via CAPEC-66" in text.output
    as_json = CLI.invoke(app, ["finding", fid, "--repo", str(repo), "--run", run.name, "--json"])
    assert json.loads(as_json.output)["finding"]["attack_techniques"][0]["id"] == "T1190"
    from assay.attackmap.view import for_model_finding
    from assay.mcp_server import McpError  # noqa: F401  (the module imports offline)

    assert for_model_finding(doc["findings"][0])["attack_techniques"][0]["id"] == "T1190"
    assert "attack_techniques" not in for_model_finding(
        {"id": "x", "attack_techniques": [{"id": "bad"}]}
    )


def test_c1_the_schema_declares_the_field() -> None:
    schema = json.loads(Path("schema/findings.v1.json").read_text())
    text = json.dumps(schema)
    assert '"attack_techniques"' in text and schema["$id"]


# review fix pass: unmapped findings, real data, MCP through the tool ------------------------------

REAL = sup.FIX / "real"


def _real_index() -> dict[str, Any]:
    table = json.loads((REAL / "techniques.json").read_text())
    return build.build_index(
        parse.cwe_to_capec((REAL / "cwe.xml").read_bytes()),
        parse.capec_to_attack((REAL / "capec.xml").read_bytes()),
        table,
    )


def test_real_mitre_slice_cwe_400_reaches_t1499_through_capec_227() -> None:
    # recorded from the published MITRE files (see the comment in tests/fixtures/attackmap/real)
    assert _real_index()["CWE-400"] == [{"technique": "T1499", "capec": ["CAPEC-227"]}]


def test_real_mitre_slice_cwe_89_and_cwe_79_have_no_technique() -> None:
    index = _real_index()
    assert "CWE-89" not in index and "CWE-79" not in index
    assert "CWE-89" in parse.cwe_to_capec((REAL / "cwe.xml").read_bytes())  # CAPEC lists, no ATT&CK


def _doc_run(tmp_path: Path, findings: list[Any]) -> tuple[Path, str]:
    repo = tmp_path / "r"
    repo.mkdir()
    _result, doc = scan(repo, findings, now=sup.NOW)
    run = repo / ".assay" / "runs" / "2026-12-10T12-00-00Z"
    run.mkdir(parents=True)
    (run / "findings.json").write_text(json.dumps(doc), encoding="utf-8")
    return repo, run.name


def test_unmapped_finding_says_none_linked_by_mitre_in_text_and_json(tmp_path: Path) -> None:
    sup.seed_map()
    findings = [sup.sast(1, ["CWE-1004"]), sup.sast(2, [], "python.other")]
    repo, run = _doc_run(tmp_path, findings)
    args = ["--repo", str(repo), "--run", run]
    text = CLI.invoke(app, ["finding", f"{1:016x}", *args]).output
    assert "ATT&CK: none linked by MITRE for CWE-1004" in text
    none = CLI.invoke(app, ["finding", f"{2:016x}", *args]).output
    assert "ATT&CK: no CWE, so no ATT&CK link" in none
    got = json.loads(CLI.invoke(app, ["finding", f"{1:016x}", *args, "--json"]).output)
    assert got["attack_map"] == {"state": "none_linked", "cwe": ["CWE-1004"]}
    got = json.loads(CLI.invoke(app, ["finding", f"{2:016x}", *args, "--json"]).output)
    assert got["attack_map"] == {"state": "no_cwe"}


def test_without_the_index_a_finding_says_nothing_about_attack(tmp_path: Path) -> None:
    repo, run = _doc_run(tmp_path, [sup.sast(1, ["CWE-1004"])])
    args = ["--repo", str(repo), "--run", run]
    assert "ATT&CK" not in CLI.invoke(app, ["finding", f"{1:016x}", *args]).output
    got = json.loads(CLI.invoke(app, ["finding", f"{1:016x}", *args, "--json"]).output)
    assert "attack_map" not in got


def test_a_mapped_finding_has_no_unlinked_note(tmp_path: Path) -> None:
    sup.seed_map()
    repo, run = _doc_run(tmp_path, [sup.sast(1, ["CWE-89"])])
    args = ["--repo", str(repo), "--run", run]
    assert "none linked" not in CLI.invoke(app, ["finding", f"{1:016x}", *args]).output


def test_mcp_finding_get_through_the_tool_returns_attack_techniques(tmp_path: Path) -> None:
    from assay.mcp_server import Run, ScanManager, build_server
    from assay.scan import Deps
    from tests.conftest import FakeRunner, default_handlers
    from tests.test_s9_mcp import call

    sup.seed_map()
    _result, doc = scan(tmp_path, [sup.sast(1)], now=sup.NOW)
    out = tmp_path / "findings.json"
    out.write_text(json.dumps(doc), encoding="utf-8")
    mgr = ScanManager(lambda: Deps(runner=FakeRunner(default_handlers())))
    mgr.runs["r"] = Run("r", out, status="done", exit_code=0)
    err, one = call(build_server(mgr), "finding_get", {"run_id": "r", "id": f"{1:016x}"})
    assert not err
    assert [t["id"] for t in one["attack_techniques"]] == ["T1190"]
