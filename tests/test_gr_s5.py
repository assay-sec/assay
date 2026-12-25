"""grounding S5 (criteria 49-56): `snippet_fp`, a second key for the baseline and suppressions.
Fake static tools over a temp checkout and a temp ASSAY_HOME (conftest); no network, no model."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from assay import suppress as sup
from assay.config import ScanOptions
from assay.gate import Baseline, introduced
from assay.grounding import GroundingContext
from assay.grounding.fingerprint import compute_all, digest, window_of
from assay.model import Finding, Source
from assay.tools.base import ToolRun
from tests.conftest import FakeRunner, run_cli
from tests.sup_support import (
    NOW,
    add_finding,
    entries,
    latest_document,
    make_repo,
    suppress,
)

KINDS = ["sast", "iac", "secret", "sca"]


def scan(repo: Path, findings: list[Finding], now=NOW, **opts: Any):
    def run(_ctx):
        return ToolRun("trivy", KINDS, findings=list(findings))

    options = ScanOptions(target=str(repo), tools=["trivy"], **opts)
    return run_cli(options, FakeRunner({}), static_tools=[("trivy", KINDS, run)], now=lambda: now)


CODE = [
    "import os",
    "",
    "def run(cmd):",
    "    os.system(cmd)",
    "    return 1",
    "",
    "def other():",
    "    pass",
]
PAD = ["# pad"] * 12


def write_src(repo: Path, lines: list[str], name: str = "app.py") -> None:
    (repo / name).write_text("\n".join(lines) + "\n", encoding="utf-8")


def mk(
    line: int,
    path: str = "app.py",
    kind: str = "sast",
    severity: str = "high",
    rule: str = "py.os-system",
    cwe: list[str] | None = None,
    state: str = "needs_validation",
) -> Finding:
    return Finding(
        id=hashlib.sha256(f"{path}:{line}:{rule}:{kind}".encode()).hexdigest()[:16],
        kind=kind,
        severity=severity,
        state=state,
        title=f"finding at {line}",
        rule_id=rule,
        sources=[Source("semgrep", rule)],
        location={"path": path, "line": line},
        cwe=cwe or [],
    )


def fps(repo: Path, findings: list[Finding]) -> dict[str, str]:
    return compute_all([f.to_json() for f in findings], GroundingContext(repo))


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    r = make_repo(tmp_path)
    write_src(r, CODE)
    return r


def scan_fp(repo: Path, findings: list[Finding], **opts: Any) -> dict[str, dict[str, Any]]:
    scan(repo, findings, **opts)
    return {f["id"]: f for f in latest_document(repo)["findings"]}


# criterion 49
def test_g49_only_readable_sast_and_iac_get_a_fingerprint(repo: Path) -> None:
    a = mk(4)
    iac = mk(4, kind="iac", rule="tf.x", path="main.tf")
    write_src(repo, ["resource a {", "  open = true", "}"], "main.tf")
    iac.location["line"] = 1
    secret = mk(4, kind="secret", rule="aws-key", path="creds.py")
    write_src(repo, ["KEY = 'x'", "other"], "creds.py")
    secret.location["line"] = 1
    sca = mk(0, kind="sca", path="package-lock.json")
    sca.location.pop("line")
    missing = mk(2, path="gone.py")
    docs = scan_fp(repo, [a, iac, secret, sca, missing])
    assert docs[a.id]["snippet_fp"].startswith("sf1:") and len(docs[a.id]["snippet_fp"]) == 20
    assert "snippet_fp" in docs[iac.id]
    for other in (secret, sca, missing):
        assert "snippet_fp" not in docs[other.id]


def test_g49_credential_cwe_a_secret_in_the_window_and_an_empty_window_omit_it(
    repo: Path,
) -> None:
    # a neutral line: the CWE and secret guards are tested alone (the keyword guard is review P3)
    write_src(repo, ["value = compute()", "x = 1", "y = 2", "", "", "z = 3"], "cred.py")
    cwe = mk(1, path="cred.py", cwe=["CWE-798"])
    plain = mk(1, path="cred.py", rule="py.other")
    leak = mk(2, kind="secret", rule="generic-api-key", path="cred.py")
    got = fps(repo, [cwe, plain])
    assert cwe.id not in got and plain.id in got
    assert plain.id not in fps(repo, [plain, leak])  # a secret on the second line of the window
    outside = mk(6, kind="secret", rule="generic-api-key", path="cred.py")
    assert plain.id in fps(repo, [plain, outside])
    for number in ("259", "321"):
        assert mk(1, path="cred.py", cwe=[f"CWE-{number}"]).id not in fps(
            repo, [mk(1, path="cred.py", cwe=[f"CWE-{number}"])]
        )
    blank = mk(5, path="cred.py")  # line 5 is blank: an empty window
    assert fps(repo, [blank]) == {}


def test_g49_format_and_the_normalized_window(repo: Path) -> None:
    window, last = window_of(["a  ", "", "  b", "", "c", "d"], 1)
    assert window == ["a", "b", "c"] and last == 5
    raw = "app.py\0py.os-system\0os.system(cmd)\nreturn 1\ndef other():"
    expected = "sf1:" + hashlib.sha256(raw.encode()).hexdigest()[:16]
    assert fps(repo, [mk(4)])[mk(4).id] == expected
    assert (
        digest("app.py", "py.os-system", ["os.system(cmd)", "return 1", "def other():"]) == expected
    )
    crlf = repo / "w.py"
    crlf.write_bytes(b"os.system(cmd)\r\nreturn 1\r\ndef other():\r\n")
    assert fps(repo, [mk(1, path="w.py")])[mk(1, path="w.py").id] == digest(
        "w.py", "py.os-system", ["os.system(cmd)", "return 1", "def other():"]
    )


# criterion 50
def test_g50_same_code_elsewhere_is_the_same_and_any_real_change_differs(repo: Path) -> None:
    here = fps(repo, [mk(4)])[mk(4).id]
    write_src(repo, PAD + CODE)
    assert fps(repo, [mk(16)])[mk(16).id] == here  # moved down 12 lines
    write_src(
        repo,
        [
            "import os",
            "",
            "def run(cmd):",
            "    os.system(cmx)",
            "    return 1",
            "",
            "def other():",
        ],
    )
    assert fps(repo, [mk(4)])[mk(4).id] != here  # one character changed
    write_src(repo, CODE, "other.py")
    assert fps(repo, [mk(4, path="other.py")])[mk(4, path="other.py").id] != here
    write_src(repo, CODE)
    assert fps(repo, [mk(4, rule="py.other")])[mk(4, rule="py.other").id] != here


def test_g50_the_rule_key_falls_back_to_the_cwe_then_empty(repo: Path) -> None:
    no_rule = mk(4, rule="", cwe=["CWE-78"])
    no_rule.sources = [Source("semgrep", None)]
    bare = mk(4, rule="")
    bare.sources = [Source("semgrep", None)]
    a, b = fps(repo, [no_rule])[no_rule.id], fps(repo, [bare])[bare.id]
    assert a != b and a == digest("app.py", "CWE-78", window_of(CODE, 4)[0])
    assert b == digest("app.py", "", window_of(CODE, 4)[0])


# criterion 51
def test_g51_the_finding_id_formula_and_the_recorded_ids_are_unchanged() -> None:
    from assay.tools import codeql, semgrep, trivy

    fx = Path(__file__).parent / "fixtures"
    got = {
        "semgrep": [f.id for f in semgrep.parse((fx / "semgrep/p-default.json").read_text())],
        "trivy_fs": [f.id for f in trivy.parse_fs((fx / "trivy/fs.json").read_text())],
        "trivy_image": [
            f.id for f in trivy.parse_image((fx / "trivy/image-nginx.json").read_text(), "nginx")
        ],
        "codeql": [
            f.id
            for f in codeql.parse_sarif((fx / "codeql/javascript.sarif").read_text(), Path("/x"))
        ],
    }
    golden = {
        "semgrep": "304cd3656a18a924",
        "trivy_fs": "92128f3585373afb",
        "trivy_image": "6a111198d536cd0f",
        "codeql": "de8fce4c0e5d020f",
    }
    for name, ids in got.items():
        assert hashlib.sha256("\n".join(ids).encode()).hexdigest()[:16] == golden[name], name
    assert got["semgrep"][0] == "67de206eb3686a09"
    assert (
        "snippet_fp"
        not in (Path(__file__).parent.parent / "src/assay/model.py")
        .read_text()
        .split("def finding_id")[1]
        .split("class Source")[0]
    )


# criterion 52
def doc_of(*items: dict[str, Any]) -> dict[str, Any]:
    return {"findings": list(items), "coverage": []}


def fj(fid: str, line: int, fp: str | None = "sf1:" + "a" * 16, severity: str = "medium", **kw):
    out = {
        "id": fid,
        "kind": "sast",
        "severity": severity,
        "state": "needs_validation",
        "rule_id": "r",
        "sources": [{"tool": "semgrep", "rule_id": "r"}],
        "location": {"path": "app.py", "line": line},
        "references": {"cwe": []},
    }
    if fp:
        out["snippet_fp"] = fp
    out.update(kw)
    return out


def test_g52_a_moved_finding_is_persistent_and_a_pasted_copy_is_introduced() -> None:
    base = doc_of(fj("b" * 16, 4))
    assert introduced(base, doc_of(fj("c" * 16, 16))).ids == frozenset()
    assert introduced(base, doc_of(fj("c" * 16, 16))).moved == 1
    pasted = introduced(base, doc_of(fj("c" * 16, 16), fj("d" * 16, 40)))
    assert pasted.ids == frozenset({"d" * 16}) and pasted.moved == 1  # one-to-one, nearest line
    worse = introduced(base, doc_of(fj("c" * 16, 16, severity="high")))
    assert worse.ids == frozenset({"c" * 16}) and worse.moved == 0


def test_g52_the_id_rule_and_every_other_key_still_apply() -> None:
    base = doc_of(fj("b" * 16, 4))
    assert introduced(base, doc_of(fj("b" * 16, 4))).moved == 0  # the same id
    other_path = fj("c" * 16, 16, location={"path": "z.py", "line": 16})
    assert introduced(base, doc_of(other_path)).ids == frozenset({"c" * 16})
    other_fp = fj("c" * 16, 16, fp="sf1:" + "b" * 16)
    assert introduced(base, doc_of(other_fp)).ids == frozenset({"c" * 16})
    other_rule = fj("c" * 16, 16, sources=[{"tool": "semgrep", "rule_id": "q"}])
    assert introduced(base, doc_of(other_rule)).ids == frozenset({"c" * 16})
    # an id kept by the current run is matched by id: its base finding is not spare
    both = introduced(base, doc_of(fj("b" * 16, 4), fj("c" * 16, 16)))
    assert both.ids == frozenset({"c" * 16}) and both.moved == 0


# criterion 53
def test_g53_scan_records_and_prints_how_many_moved(repo: Path, capsys) -> None:
    scan(repo, [mk(4)])
    base = Baseline("run-base", latest_document(repo))
    write_src(repo, PAD + CODE)
    capsys.readouterr()
    res = scan(repo, [mk(16)], baseline=base, fail_on="high")
    doc = latest_document(repo)
    assert doc["run"]["baseline"]["moved"] == 1 and doc["run"]["baseline"]["introduced"] == 0
    assert (
        res.code == 0
        and "1 finding(s) moved (same code, new line)" in res.err + capsys.readouterr().err
    )


def test_g53_without_a_fingerprint_the_id_rule_applies_as_before(repo: Path) -> None:
    secret_like = mk(4, kind="secret", rule="aws")
    scan(repo, [secret_like])
    base = Baseline("run-base", latest_document(repo))
    moved = mk(16, kind="secret", rule="aws")
    write_src(repo, PAD + CODE)
    scan(repo, [moved], baseline=base, fail_on="high")
    run = latest_document(repo)["run"]["baseline"]
    assert run["introduced"] == 1 and run["moved"] == 0


# criterion 54
def shifted_scan(repo: Path, finding: Finding, now=NOW, **opts: Any):
    write_src(repo, PAD + CODE)
    return scan(repo, [finding], now=now, **opts)


def test_g54_a_finding_suppression_survives_a_line_shift(repo: Path) -> None:
    a = mk(4)
    scan(repo, [a])
    assert add_finding(repo, a).exit_code == 0
    (entry,) = entries(repo)
    assert entry["snippet_fp"].startswith("sf1:") and entry["path"] == "app.py"
    assert entry["rule"] == "py.os-system" and entry["scope"] == {"finding": a.id}
    moved = mk(16)
    res = shifted_scan(repo, moved)
    doc = latest_document(repo)
    (f,) = doc["findings"]
    assert f["suppression"]["matched_by"] == "snippet_fp" and f["suppression"]["state"] == "active"
    assert res.code == 0 and "(1 suppressed)" in doc["run"]["exit_reason"]
    listed = suppress(repo, "list").stdout
    assert "stale" not in listed and "matches 1" in listed
    # the same id is matched by id
    scan(repo, [a])
    # (the old code is back in place only when the file is: here the finding is the old one)
    assert latest_document(repo)["findings"][0]["suppression"]["matched_by"] == "id"


def test_g54_every_rule_of_suppressions_still_applies_to_the_moved_finding(repo: Path) -> None:
    a = mk(4)
    scan(repo, [a])
    # `suppress add` reads the real clock for its --until check, so the dates follow today
    today = datetime.now(UTC)

    def until(days: int) -> str:
        return (today.date() + timedelta(days=days)).isoformat()

    assert add_finding(repo, a, "--until", until(5)).exit_code == 0
    later = today + timedelta(days=10)
    shifted_scan(repo, mk(16), now=later)
    (f,) = latest_document(repo)["findings"]
    assert f["suppression"]["state"] == "expired" and f["suppression"]["matched_by"] == "snippet_fp"
    # a critical moved finding needs its entry's own expiry within 90 days of creation
    crit = mk(4, severity="critical", rule="py.crit")
    write_src(repo, CODE)
    scan(repo, [crit], now=later + timedelta(minutes=1))
    assert add_finding(repo, crit, "--until", until(30)).exit_code == 0
    moved = mk(16, severity="critical", rule="py.crit")
    shifted_scan(repo, moved, now=later + timedelta(minutes=2))
    (g,) = latest_document(repo)["findings"]
    assert g["suppression"]["matched_by"] == "snippet_fp"
    # a hand edit that makes the entry a broken critical (until null) is not applied
    path = sup.default_file(repo)
    data = json.loads(path.read_text())
    for e in data["entries"]:
        if e["scope"] == {"finding": crit.id}:
            e["until"] = None
    path.write_text(json.dumps(data))
    shifted_scan(repo, moved, now=later + timedelta(minutes=3))
    assert "suppression" not in latest_document(repo)["findings"][0]


def test_g54_an_entry_without_a_fingerprint_or_with_a_bad_one_stays_id_only(repo: Path) -> None:
    sec = mk(4, kind="secret", rule="aws")
    scan(repo, [sec])
    assert add_finding(repo, sec).exit_code == 0
    (entry,) = entries(repo)
    assert not {"snippet_fp", "path", "rule"} & set(entry)
    a = mk(4)
    scan(repo, [a])
    add_finding(repo, a)
    path = sup.default_file(repo)
    data = json.loads(path.read_text())
    data["entries"][-1]["snippet_fp"] = "sf1:nothex"
    path.write_text(json.dumps(data))
    loaded = sup.load_file(path, sup.repo_key(repo))
    assert all("snippet_fp" not in e for e in loaded.entries)


# criterion 55
def test_g55_two_findings_sharing_the_snippet_match_none(repo: Path, capsys) -> None:
    a = mk(4)
    scan(repo, [a])
    add_finding(repo, a)
    write_src(repo, [*PAD, *CODE, "", *CODE])  # the code twice: lines 16 and 25
    first, second = mk(16), mk(25)
    capsys.readouterr()
    res = scan(repo, [first, second])
    doc = latest_document(repo)
    assert {f["id"] for f in doc["findings"]} == {first.id, second.id}
    assert all("suppression" not in f for f in doc["findings"])
    assert "is ambiguous: 2 findings share its snippet" in res.err + capsys.readouterr().err
    assert doc["run"]["suppressions"]["untouched"] == 2


def test_g55_a_live_finding_with_the_entrys_id_blocks_the_secondary_match(repo: Path) -> None:
    a = mk(4)
    scan(repo, [a])
    add_finding(repo, a)
    copy = mk(12)
    write_src(repo, [*CODE, "", *CODE])
    scan(repo, [a, copy])
    by_id = {f["id"]: f for f in latest_document(repo)["findings"]}
    assert by_id[a.id]["suppression"]["matched_by"] == "id"
    assert "suppression" not in by_id[copy.id]  # a pasted copy does not inherit it


# criterion 56
def test_g56_only_the_findings_own_source_file_is_read(repo: Path, monkeypatch) -> None:
    write_src(repo, ["secret = 1"], "unrelated.py")
    seen: list[str] = []
    real = GroundingContext._read

    def spy(self, path: str):
        seen.append(path)
        return real(self, path)

    monkeypatch.setattr(GroundingContext, "_read", spy)
    fps(repo, [mk(4), mk(4)])
    assert set(seen) == {"app.py"} and seen.count("app.py") == 1
    assert fps(repo, [mk(4, path="../outside.py")]) == {}
    (repo.parent / "outside.py").write_text("x\n")
    assert fps(repo, [mk(4, path="../outside.py")]) == {}
