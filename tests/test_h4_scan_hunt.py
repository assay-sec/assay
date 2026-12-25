"""Hunter S4: `assay scan --hunt` and the gate over both (criteria 32-36), and the criterion 20
merge against a finding that came from ZAP. Fake Docker, fake driver; no model, no network."""

from __future__ import annotations

import io
import json
import subprocess
from pathlib import Path
from typing import Any

from assay.cli import run_scan
from assay.config import ScanOptions
from assay.hunt import driver as driver_mod
from assay.hunt.candidate import Candidate, identity, merge_reproduced, validate
from assay.hunt.run import HuntDeps, HuntFlags, run_hunt
from assay.model import Finding, Source
from assay.scan import Deps
from assay.tools.base import ToolRun
from assay.tools.zap import parse_report
from tests.conftest import FakeRunner
from tests.test_h1_hunt_session import ASSAY_YAML, FakeDriver, HuntDocker, deps_for, document
from tests.test_h2_hunt_replay import LOC, PocDocker, args, poc_when_up, report_all
from tests.test_s5_dynamic import COMPOSE, FakeClock

BASE = "http://web:80"


def semgrep_medium(_ctx: Any) -> ToolRun:
    finding = Finding(
        "aaaaaaaaaaaaaaaa",
        "sast",
        "medium",
        "needs_validation",
        "weak hash",
        "r1",
        [Source("semgrep", "r1")],
        {"path": "app.js", "line": 1},
    )
    return ToolRun("semgrep", ["sast"], findings=[finding])


def make_target(root: Path) -> Path:
    target = root / "target"
    target.mkdir()
    (target / "compose.yaml").write_text(COMPOSE.replace('ports: ["8080:80"]', ""))
    (target / "assay.yaml").write_text(ASSAY_YAML)
    (target / "app.js").write_text("console.log(1)\n")
    return target


def options(target: str, tmp_path: Path, **kw: Any) -> ScanOptions:
    kw.setdefault("trust_repo_recipe", True)
    return ScanOptions(
        target=target, out=tmp_path / "out" / "findings.json", tools=["semgrep"], **kw
    )


def run(
    opts: ScanOptions, docker: HuntDocker, hunt_deps: HuntDeps, hunt: bool = True
) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    scan_deps = Deps(
        runner=FakeRunner(),
        static_tools=[("semgrep", ["sast"], semgrep_medium)],
        docker=lambda runner: docker,
        clock=FakeClock(),
    )
    code = run_scan(
        opts,
        {"tools"},
        scan_deps,
        stdout=out,
        stderr=err,
        hunt=HuntFlags(open=True) if hunt else None,
        hunt_deps=hunt_deps,
    )
    return code, out.getvalue(), err.getvalue()


def load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text())


def hunter_entries(doc: dict[str, Any]) -> list[dict[str, Any]]:
    return [c for c in doc["coverage"] if c["tool"] == "hunter"]


def forbidden_driver(settings: Any, sink: Any) -> Any:
    raise AssertionError("a model driver was made")


def test_c33_without_hunt_no_model_is_called_and_the_ledger_has_no_hunter(tmp_path: Path) -> None:
    opts = options(str(make_target(tmp_path)), tmp_path)
    docker = HuntDocker()
    deps, _ = deps_for(docker)
    deps.driver_factory = forbidden_driver
    code, _, _ = run(opts, docker, deps, hunt=False)
    assert code == 0  # a medium finding under the default high gate
    assert hunter_entries(load(opts.out)) == []


def test_c32_c34_c36_scan_first_then_the_hunt_and_the_gate_covers_both(tmp_path: Path) -> None:
    opts = options(str(make_target(tmp_path)), tmp_path, sarif=tmp_path / "out" / "f.sarif")
    seen: list[dict[str, Any]] = []

    def script(t: Any) -> None:
        seen.append(load(opts.out))  # criterion 32: findings.json is already on disk
        report_all(args())(t)

    docker = PocDocker(poc_when_up)
    deps, made = deps_for(docker, script)
    code, out, _ = run(opts, docker, deps)
    assert [f["severity"] for f in seen[0]["findings"]] == ["medium"]
    assert hunter_entries(seen[0]) == []
    doc = load(opts.out)
    # 34: scan medium only, hunter high reproduced -> 1
    assert code == 1 and doc["run"]["exit_code"] == 1
    assert sorted(f["severity"] for f in doc["findings"]) == ["high", "medium"]
    assert [e["status"] for e in hunter_entries(doc)] == ["ran"]
    assert "hunter: ran" in out and len(made) == 1
    # 36: the SARIF is rewritten with the hunter finding, marked poc_replayed
    results = load(opts.sarif)["runs"][0]["results"]
    flagged = [r for r in results if r["properties"].get("poc_replayed") is True]
    assert len(results) == 2 and len(flagged) == 1
    assert flagged[0]["properties"]["sources"] == [{"tool": "hunter", "rule_id": None}]


class Failing(FakeDriver):
    def __init__(self) -> None:
        super().__init__(lambda t: t.box_exec("id"), cost=0.0)

    def stop(self) -> driver_mod.DriverResult:
        return driver_mod.DriverResult("error", "model does not support tool calls", 0.0, [])


def test_c34_a_failed_hunter_and_no_high_finding_exits_3(tmp_path: Path) -> None:
    opts = options(str(make_target(tmp_path)), tmp_path)
    docker = HuntDocker()
    deps, _ = deps_for(docker)
    deps.driver_factory = lambda settings, sink: Failing()
    code, _, _ = run(opts, docker, deps)
    doc = load(opts.out)
    assert code == 3 and doc["run"]["exit_code"] == 3
    assert hunter_entries(doc)[0]["status"] == "failed"
    assert [f["severity"] for f in doc["findings"]] == ["medium"]


def test_c35_a_scan_that_exits_2_starts_no_hunt(tmp_path: Path) -> None:
    opts = options(str(tmp_path / "missing"), tmp_path)
    docker = HuntDocker()
    deps, _ = deps_for(docker)
    deps.driver_factory = forbidden_driver
    code, _, err = run(opts, docker, deps)
    assert code == 2 and "assay: error:" in err
    assert docker.calls == [] and not opts.out.exists()


def git(repo: Path, *args_: str) -> str:
    done = subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", *args_],
        check=True,
        capture_output=True,
        text=True,
    )
    return done.stdout.strip()


def test_ad040_a_git_url_target_is_hunted_from_a_clone_at_the_scanned_commit(
    tmp_path: Path,
) -> None:
    repo = make_target(tmp_path)
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "one")
    scanned = git(repo, "rev-parse", "HEAD")
    (repo / "later.txt").write_text("later\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "two")
    opts = options(repo.as_uri(), tmp_path, ref=scanned)
    seen: list[bool] = []
    docker = PocDocker(poc_when_up)
    deps, _ = deps_for(docker, lambda t: seen.append(True))
    code, _, err = run(opts, docker, deps)
    doc = load(opts.out)
    assert code == 0, err
    assert doc["target"]["commit"] == scanned
    assert hunter_entries(doc)[0]["status"] == "ran" and seen == [
        True
    ]  # assay.yaml read from the clone


# -- criterion 20, door 2 against door 5: a finding that came from ZAP ---------------------------

ZAP_REPORT = {
    "site": [
        {
            "alerts": [
                {
                    "pluginid": "40018",
                    "alertRef": "40018",
                    "alert": "SQL Injection",
                    "riskcode": "3",
                    "riskdesc": "High (Medium)",
                    "cweid": "89",
                    "instances": [
                        {
                            "id": "1",
                            "uri": "http://web:80/rest/products/search?q=%27",
                            "method": "GET",
                            "param": "q",
                            "attack": "'",
                            "evidence": "",
                            "otherinfo": "",
                        }
                    ],
                }
            ]
        }
    ]
}


def zap_finding() -> dict[str, Any]:
    (found,) = parse_report(json.dumps(ZAP_REPORT))
    return found.to_json()


def candidate(**over: Any) -> Candidate:
    c = validate(args(**over), BASE)
    assert isinstance(c, Candidate)
    return c


def test_c20_a_zap_finding_of_the_same_request_param_and_cwe_merges_with_the_hunter() -> None:
    zap, c = zap_finding(), candidate()
    assert zap["id"] != c.id  # ZAP's id uses its plugin id, the hunter's uses the CWE
    merged = merge_reproduced([zap], [(c, "findings.run/hunt/pocs/x.sh")])
    assert len(merged) == 1 and merged[0]["id"] == zap["id"]  # the existing id is kept
    assert [s["tool"] for s in merged[0]["sources"]] == ["zap", "hunter"]
    assert merged[0]["poc"] == {
        "path": "findings.run/hunt/pocs/x.sh",
        "replayed": True,
        "candidate_id": c.id,  # the hunt files are indexed by the hunter's id, not by ZAP's
    }
    assert merged[0]["title"] == "SQL Injection"


def test_c20_a_different_parameter_cwe_method_or_path_stays_a_second_finding() -> None:
    zap = zap_finding()
    for over in (
        {"location": LOC | {"param": "id"}},
        {"location": LOC | {"method": "POST"}},
        {"location": LOC | {"url": "http://web:80/rest/products/other"}},
        {"cwe": "CWE-79"},
    ):
        assert len(merge_reproduced([zap], [(candidate(**over), "p.sh")])) == 2, over


def test_c20_end_to_end_a_hunt_reproducing_what_zap_reported_adds_a_source_not_a_finding(
    tmp_path: Path,
) -> None:
    out = tmp_path / "out" / "findings.json"
    out.parent.mkdir()
    d = document(str(make_target(tmp_path)))
    d["findings"].append(zap_finding())
    out.write_text(json.dumps(d))
    (tmp_path / "out" / "findings.run").mkdir()
    docker = PocDocker(poc_when_up)
    other = args(location=LOC | {"param": "id"}, title="other param")
    deps, _ = deps_for(docker, report_all(args(), other))
    code = run_hunt(out, HuntFlags(open=True), deps, stdout=io.StringIO(), stderr=io.StringIO())
    findings = load(out)["findings"]
    zap = next(f for f in findings if f["id"] == zap_finding()["id"])
    assert [s["tool"] for s in zap["sources"]] == ["zap", "hunter"] and "poc" in zap
    assert len(findings) == 3  # the scan's sast, ZAP and hunter merged, the other parameter
    assert code == 1


def test_c20_code_findings_match_on_path_line_and_cwe() -> None:
    sast = {
        "id": "semgrep-id",
        "kind": "sast",
        "severity": "high",
        "state": "needs_validation",
        "title": "t",
        "rule_id": "r",
        "sources": [{"tool": "semgrep", "rule_id": "r"}],
        "location": {"path": "app.js", "line": 7},
        "references": {"cve": None, "cwe": ["CWE-79", "CWE-80"]},
    }

    def code(path: str, line: int, cwe: str = "CWE-80") -> Candidate:
        c = validate(args(kind="sast", cwe=cwe, location={"path": path, "line": line}), None)
        assert isinstance(c, Candidate)
        return c

    assert len(merge_reproduced([sast], [(code("app.js", 7), "p.sh")])) == 1
    for other in (code("app.js", 8), code("b.js", 7), code("app.js", 7, "CWE-1")):
        assert len(merge_reproduced([sast], [(other, "p.sh")])) == 2
    assert identity("sast", "CWE-80", {"path": "app.js", "line": 7}) != sast["id"]
