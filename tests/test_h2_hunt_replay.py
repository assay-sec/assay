"""Hunter S2: every accepted candidate is replayed without an LLM and only what reproduces enters
findings.json (criteria 14-24). Values come from the plan's criteria; fake Docker, fake driver."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from assay.hunt.candidate import (
    Candidate,
    identity,
    merge_reproduced,
    replay_verdict,
    validate,
)
from assay.hunt.run import Prepared, write_result
from assay.hunt.tools import HuntTools
from assay.output import run_dir_for
from assay.redact import Redactor
from assay.runner import Outcome
from assay.sarif import to_sarif
from tests.test_h1_hunt_session import (
    ASSAY_YAML,
    SECRET,
    HuntDocker,
    deps_for,
    document,
    hunt,
    ledger,
    torn_down,
)
from tests.test_s5_dynamic import COMPOSE


@pytest.fixture
def scan(tmp_path: Path) -> Path:
    """A finished scan: target dir with a recipe, findings.json and its run directory."""
    target = tmp_path / "target"
    target.mkdir()
    (target / "compose.yaml").write_text(COMPOSE.replace('ports: ["8080:80"]', ""))
    (target / "assay.yaml").write_text(ASSAY_YAML)
    (target / "app.js").write_text("console.log(1)\n")
    out = tmp_path / "out" / ".assay" / "runs" / "r1" / "findings.json"
    out.parent.mkdir(parents=True)
    out.write_text(json.dumps(document(str(target))))
    (run_dir_for(out) / "tools").mkdir(parents=True)
    return out


BASE = "http://web:80"
LOC = {"method": "GET", "url": "http://web:80/rest/products/search", "param": "q"}


def args(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "title": "SQL injection in search",
        "kind": "dast",
        "severity": "high",
        "cwe": "CWE-89",
        "location": dict(LOC),
        "description": "q is concatenated into a query",
        "poc": "curl -s $TARGET_URL/rest/products/search?q=%27 | grep -q SQLITE_ERROR",
    }
    base.update(over)
    return base


class PocDocker(HuntDocker):
    """A fake that also runs PoCs: `poc_handler(script, target_stopped)` answers each replay box."""

    def __init__(self, poc_handler: Callable[[str, bool], Outcome], **kw: Any) -> None:
        super().__init__(**kw)
        self.poc_handler = poc_handler
        self.target_stopped = False
        self.poc_runs: list[tuple[str, bool, list[str]]] = []
        # hunt-proof S5: what the fake recorder sees during a PoC run, by (stopped, nonce)
        self.exchanges_for: Callable[[bool, str], list[dict[str, Any]]] | None = None

    def compose(self, project, file, project_dir, *a, timeout=0.0) -> Outcome:  # type: ignore
        if a and a[0] == "stop":
            self.target_stopped = True
        if a and a[0] == "up":
            self.target_stopped = False
        return super().compose(project, file, project_dir, *a, timeout=timeout)

    def calls_rec_name(self) -> str:
        """The name of the recorder container this fake was asked to start."""
        return next(
            c[c.index("--name") + 1]
            for c in self.calls
            if c[:2] == ("container", "run")
            and "--name" in c
            and c[c.index("--name") + 1].endswith("-rec")
        )

    def container(self, *a: str, timeout: float = 0.0) -> Outcome:
        if a[0] == "run" and "--name" in a and "-poc-" in a[a.index("--name") + 1]:
            self.calls.append(("container", *a))
            self.poc_runs.append((a[-1], self.target_stopped, list(a)))
            if self.exchanges_for is not None:
                nonce = next((x[12:] for x in a if x.startswith("ASSAY_NONCE=")), "")
                for e in self.exchanges_for(self.target_stopped, nonce):
                    self.rec_log.append({**e, "label": self.rec_label})
            return self.poc_handler(a[-1], self.target_stopped)
        return super().container(*a, timeout=timeout)


def poc_when_up(script: str, stopped: bool) -> Outcome:
    """A real PoC: needs the target, so it fails stopped and exits 0 on the clean target."""
    return Outcome(1 if stopped else 0, "SQLITE_ERROR\n" if not stopped else "")


def report_all(*payloads: dict[str, Any]) -> Callable[[HuntTools], None]:
    def script(t: HuntTools) -> None:
        for p in payloads:
            t.box_exec("id")
            t.report_finding(**p)

    return script


def doc(scan_path: Path) -> dict[str, Any]:
    return json.loads(scan_path.read_text())


# -- criterion 14 --------------------------------------------------------------------------


def test_c14_brief_has_summary_skipped_tools_log_paths_and_the_instruction(scan: Path) -> None:
    d = doc(scan)
    d["coverage"][0]["log"] = "findings.run/tools/semgrep.log"
    scan.write_text(json.dumps(d))
    deps, made = deps_for(HuntDocker())
    hunt(scan, deps)
    brief = made[0].brief
    assert "codeql: skipped, go requires a build" in brief
    assert "semgrep: " not in brief.split("Coverage the scan did NOT have:")[1].split("Logs")[0]
    assert "/run/tools/semgrep.log" in brief
    assert "Findings of the scan: 1" in brief and "sast: medium 1" in brief
    assert "Look for what is not listed" in brief


# -- criterion 15 --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("over", "field"),
    [
        ({"poc": ""}, "poc"),
        ({"kind": "logic"}, "kind"),
        ({"severity": "urgent"}, "severity"),
        ({"cwe": "89"}, "cwe"),
        ({"title": " "}, "title"),
        ({"description": ""}, "description"),
        ({"location": {"method": "GET", "url": "http://evil.test/x", "param": "q"}}, "location"),
        ({"location": {"method": "GET", "url": "http://web:8080/x", "param": "q"}}, "location"),
        ({"location": {"path": "app.js"}}, "location"),
        ({"location": {"url": LOC["url"], "param": "q"}}, "location"),
        ({"poc": "x" * 20_001}, "poc"),
    ],
)
def test_c15_rejected_names_the_wrong_field(over: dict[str, Any], field: str) -> None:
    assert validate(args(**over), BASE) == field


def test_c15_accepts_request_and_code_locations_and_a_poc_of_exactly_20000() -> None:
    assert isinstance(validate(args(poc="x" * 20_000), BASE), Candidate)
    code = validate(args(kind="sast", location={"path": "routes/search.ts", "line": 12}), BASE)
    assert isinstance(code, Candidate) and code.location == {"path": "routes/search.ts", "line": 12}


def test_c15_report_finding_through_the_tool_answers_accepted_or_rejected(scan: Path) -> None:
    seen: list[dict[str, Any]] = []

    def script(t: HuntTools) -> None:
        seen.append(t.report_finding(**args(poc="")))
        seen.append(t.report_finding(**args(kind="logic")))
        seen.append(t.report_finding(**args()))
        seen.append(t.report_finding(**args()))  # the same identity again

    deps, _ = deps_for(PocDocker(poc_when_up), script)
    hunt(scan, deps)
    assert seen[0]["rejected"] == "poc" and seen[1]["rejected"] == "kind"
    assert seen[2] == {
        "accepted": identity("dast", "CWE-89", LOC | {"param": "q"}),
        "location": "reported",  # grounding S3, criterion 34
    }
    assert seen[3]["rejected"] == "duplicate"


# -- criterion 22 --------------------------------------------------------------------------


def test_c22_the_21st_candidate_is_rejected_with_limit(scan: Path) -> None:
    results: list[dict[str, Any]] = []
    src = Path(doc(scan)["target"]["source"])
    (src / "assay.yaml").write_text(
        (src / "assay.yaml").read_text().replace("max_steps: 10", "max_steps: 99")
    )

    def script(t: HuntTools) -> None:
        for n in range(21):
            loc = {"method": "GET", "url": f"http://web:80/p{n}", "param": "q"}
            results.append(t.report_finding(**args(location=loc)))

    deps, _ = deps_for(PocDocker(poc_when_up), script)
    hunt(scan, deps)
    assert all("accepted" in r for r in results[:20])
    assert results[20]["rejected"] == "limit"
    assert ledger(scan)["candidates"] == 20


# -- criterion 17: the verdict ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("stopped", "stopped_to", "clean", "clean_to", "reproduced", "reason"),
    [
        (1, False, 0, False, True, None),
        (0, False, 0, False, False, "passes_with_target_stopped"),
        (1, False, 1, False, False, "not_reproduced"),
        (1, False, 124, True, False, "timeout"),
        (124, True, None, False, False, "timeout"),
        (2, False, None, False, False, "target_not_ready"),
    ],
)
def test_c17_replay_verdict(stopped, stopped_to, clean, clean_to, reproduced, reason) -> None:  # type: ignore[no-untyped-def]
    v = replay_verdict(stopped, stopped_to, clean, clean_to)
    assert (v.reproduced, v.reason) == (reproduced, reason)


# -- criteria 16-19, 21, 23: a hunt end to end ------------------------------------------------


def mixed_handler(script: str, stopped: bool) -> Outcome:
    if script.strip() == "exit 0":
        return Outcome(0)  # passes with the target stopped
    if script.strip() == "exit 1":
        return Outcome(1)
    if "sleep" in script:
        return Outcome(124, "", "", timed_out=True)
    if "BIG" in script:
        return Outcome(1 if stopped else 0, ("A" * 30_000) + f" {SECRET}")
    return poc_when_up(script, stopped)


def test_c16_to_c19_c21_c23_replay_keeps_reproduced_and_discards_the_rest(scan: Path) -> None:
    def loc(n: int) -> dict[str, Any]:
        return {"method": "GET", "url": f"http://web:80/p{n}", "param": "q"}

    docker = PocDocker(mixed_handler)
    good = args(location=loc(1), poc="curl $TARGET_URL/p1 | grep -q x")
    always = args(location=loc(2), poc="exit 0")
    never = args(location=loc(3), poc="exit 1")
    slow = args(location=loc(4), poc="sleep 200")
    big = args(location=loc(5), poc="echo BIG")
    deps, _ = deps_for(docker, report_all(good, always, never, slow, big), env={"K": SECRET})
    deps.env = {"ANTHROPIC_API_KEY": SECRET}
    code, out, _ = hunt(scan, deps, replay_runs=1)  # criterion 19: one control, one run
    d = doc(scan)
    ids = {n: identity("dast", "CWE-89", loc(n)) for n in range(1, 6)}
    # 18: reproduced -> needs_validation, source hunter, poc replayed, path in hunt/pocs
    new = {f["id"]: f for f in d["findings"]}
    for n in (1, 5):
        f = new[ids[n]]
        assert f["state"] == "needs_validation"
        assert f["sources"] == [{"tool": "hunter", "rule_id": None}]
        oracle = f["poc"].pop("oracle")  # S5: this fake recorder saw nothing at the location
        assert oracle["result"] == "not_corroborated"
        assert f["poc"].pop("quotes")["result"] == "none_given"  # criterion 51
        assert f["poc"] == {
            "path": f"findings.run/hunt/pocs/{ids[n]}.sh",
            "replayed": True,
            "runs": 1,
            "passed": 1,
            "reliability": "full",
        }
    # 19: discarded are not findings, but counted, with PoC and replay log kept
    assert not {ids[2], ids[3], ids[4]} & set(new)
    entry = ledger(scan)
    assert (entry["candidates"], entry["reproduced"], entry["discarded"]) == (5, 2, 3)
    run = run_dir_for(scan) / "hunt"
    for n in (2, 3, 4):
        assert (run / "pocs" / f"{ids[n]}.sh").is_file()
    assert (
        "verdict: discarded: passes_with_target_stopped"
        in (run / "replays" / f"{ids[2]}.log").read_text()
    )
    assert "verdict: discarded: not_reproduced" in (run / "replays" / f"{ids[3]}.log").read_text()
    assert "verdict: discarded: timeout" in (run / "replays" / f"{ids[4]}.log").read_text()
    # 16: each replay in a fresh box: first with the target stopped, TARGET_URL set, 120 s
    first = [r for r in docker.poc_runs if r[1]]
    second = [r for r in docker.poc_runs if not r[1]]
    assert len(first) == 5 and len(second) == 3  # no clean run after `exit 0` or a timeout
    argv = first[0][2]
    # criterion 27: TARGET_URL is the recorder in front of http://web:80
    assert any(re.fullmatch(r"TARGET_URL=http://assay-\w+-rec:18080", a) for a in argv)
    assert argv[-6:-3] == ["-k", "5", "120"]
    assert "--cap-drop" in argv and "-v" not in argv
    # a clean target between the two runs: recreated (down -v, up) before every clean replay
    assert docker.calls.count(("compose", "stop", "--timeout", "10")) == 1
    # 21: never confirmed or rejected
    assert all(f["state"] != "confirmed" for f in d["findings"] if "poc" in f)
    # 23: the replay log is cut at 20000 characters and masked
    log = (run / "replays" / f"{ids[5]}.log").read_text()
    assert SECRET not in log and "log cut" in log and len(log) < 20_200
    assert code == 1  # a high reproduced: the gate fails
    torn_down(docker)
    assert "reproduced 2, discarded 3" in out
    assert f"findings.run/hunt/pocs/{ids[1]}.sh" in out


def test_c18_the_poc_file_is_the_candidate_script_masked(scan: Path) -> None:
    deps, _ = deps_for(
        PocDocker(poc_when_up),
        report_all(args(poc=f"curl -H 'X: {SECRET}' $TARGET_URL | grep ok")),
    )
    deps.env = {"ANTHROPIC_API_KEY": SECRET}
    hunt(scan, deps)
    pocs = list((run_dir_for(scan) / "hunt" / "pocs").glob("*.sh"))
    assert len(pocs) == 1 and SECRET not in pocs[0].read_text()
    assert SECRET not in scan.read_text()


# -- criterion 20: same identity merges ---------------------------------------------------------


def test_c20_same_identity_adds_a_source_and_the_poc_to_the_existing_finding(scan: Path) -> None:
    ident = identity("dast", "CWE-89", LOC)
    d = doc(scan)
    d["findings"].append(
        {
            "id": ident,
            "kind": "dast",
            "severity": "high",
            "state": "needs_validation",
            "title": "SQL Injection",
            "rule_id": "40018",
            "sources": [{"tool": "zap", "rule_id": "40018"}],
            "location": dict(LOC),
            "references": {"cve": None, "cwe": ["CWE-89"]},
        }
    )
    scan.write_text(json.dumps(d))
    other = args(location=LOC | {"param": "id"}, title="other param")
    deps, _ = deps_for(PocDocker(poc_when_up), report_all(args(), other))
    hunt(scan, deps)
    findings = {f["id"]: f for f in doc(scan)["findings"]}
    merged = findings[ident]
    assert [s["tool"] for s in merged["sources"]] == ["zap", "hunter"]
    assert merged["poc"]["replayed"] is True and merged["title"] == "SQL Injection"
    different = identity("dast", "CWE-89", LOC | {"param": "id"})
    assert different in findings and different != ident
    assert len(findings) == 3  # the scan's sast, the merged one, the new param


def test_c20_merge_is_pure_and_keeps_an_existing_confirmed_state() -> None:
    c = validate(args(), BASE)
    assert isinstance(c, Candidate)
    existing = {
        "id": c.id,
        "kind": "dast",
        "severity": "medium",
        "state": "confirmed",
        "title": "t",
        "rule_id": None,
        "sources": [{"tool": "hunter", "rule_id": None}],
        "location": {},
        "references": {"cve": None, "cwe": []},
    }
    merged = merge_reproduced([existing], [(c, "p.sh")])
    assert merged[0]["state"] == "confirmed" and len(merged[0]["sources"]) == 1


# -- criterion 24 ------------------------------------------------------------------------------


def test_c24_scan_findings_and_ledger_survive_and_the_result_validates(scan: Path) -> None:
    before = doc(scan)
    deps, _ = deps_for(PocDocker(poc_when_up), report_all(args()))
    hunt(scan, deps)
    after = doc(scan)
    scan_ids = {f["id"] for f in before["findings"]}
    assert scan_ids <= {f["id"] for f in after["findings"]}
    kept = [c for c in after["coverage"] if c["tool"] != "hunter"]
    assert kept == before["coverage"]
    from assay.output import validate as schema_validate

    schema_validate(after)


def test_c24_a_document_that_does_not_validate_never_replaces_the_old_file(
    scan: Path, tmp_path: Path
) -> None:
    before = scan.read_text()
    prepared = Prepared(doc(scan), run_dir_for(scan), None, None, tmp_path, None, scan)  # type: ignore[arg-type]
    bad = {"tool": "hunter", "kind": "hunt", "status": "bogus", "reason": None}
    from datetime import UTC, datetime

    with pytest.raises(jsonschema.ValidationError):
        write_result(prepared, bad, None, Redactor(), datetime.now(UTC))
    assert scan.read_text() == before
    assert not list(scan.parent.glob(".findings.json.*"))


# -- schema and SARIF ---------------------------------------------------------------------------


def test_poc_is_an_optional_additive_schema_field_and_sarif_carries_poc_replayed(
    scan: Path,
) -> None:
    from assay.output import validate as schema_validate

    d = doc(scan)
    schema_validate(d)  # a v1 file without poc stays valid
    c = validate(args(), BASE)
    assert isinstance(c, Candidate)
    d["findings"] = merge_reproduced(d["findings"], [(c, "findings.run/hunt/pocs/x.sh")])
    schema_validate(d)
    results = {r["partialFingerprints"]["assay/v1"]: r for r in to_sarif(d)["runs"][0]["results"]}
    assert results[c.id]["properties"]["poc_replayed"] is True
    assert "poc_replayed" not in results["0123456789abcdef"]["properties"]
    d["findings"][0]["poc"] = {"path": "x", "replayed": "yes"}
    with pytest.raises(jsonschema.ValidationError):
        schema_validate(d)
