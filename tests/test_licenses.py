"""sbom-licences S2 (criteria 10-17): the `licenses` stage from recorded Trivy 0.74.0 output.

`tests/fixtures/licenses/trivy-0.74.0-license.json` is the real stdout of
`trivy fs --scanners license --format json` on a tree whose package-lock.json holds one package
(`x@1.0.0`) declared `GPL-3.0` (Trivy normalises it to `GPL-3.0-only`, category `restricted`)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from assay import docker_log, severity
from assay.config import OPT_IN_TOOLS, TOOLS, FileConfig, UsageError, default_tools, load_config
from assay.redact import Redactor
from assay.runner import Outcome
from assay.scan import BINARY_TOOLS, STATIC_TOOLS
from assay.tools import licenses
from assay.tools.base import ToolContext

REC = (Path(__file__).parent / "fixtures" / "licenses" / "trivy-0.74.0-license.json").read_text(
    encoding="utf-8"
)


def _doc(*entries: tuple[str, str, str, str]) -> str:
    """A trivy license result: (path, package, license, category)."""
    lic = [
        {"Severity": "X", "Category": c, "PkgName": p, "FilePath": f, "Name": n, "Confidence": 1}
        for f, p, n, c in entries
    ]
    return json.dumps({"Results": [{"Target": "l", "Class": "license", "Licenses": lic}]})


def test_c10_argv_is_closed_and_hardened_adds_neutral_config() -> None:
    argv = licenses.argv("/t")
    assert argv[:7] == ["trivy", "fs", "--scanners", "license", "--format", "json", "--skip-dirs"]
    assert argv[7] == ".assay"
    assert argv[-5:] == ["--skip-version-check", "--quiet", "--exit-code", "0", "/t"]
    assert "--ignorefile" not in argv
    hard = licenses.argv("/t", neutral=("e.ignore", "e.yaml"))
    assert hard[hard.index("--ignorefile") + 1] == "e.ignore"
    assert hard[hard.index("--config") + 1] == "e.yaml"


def test_c11_severity_table_is_closed() -> None:
    table = {
        "forbidden": "high",
        "restricted": "medium",
        "reciprocal": "low",
        "notice": "low",
        "permissive": "info",
        "unencumbered": "info",
        "unknown": "info",
    }
    for cat, sev in table.items():
        assert severity.license_category(cat) == sev
    assert severity.license_category("brand-new") == "info"
    assert severity.license_category(None) == "info"


def test_c11_recorded_output_gives_one_restricted_finding() -> None:
    found, allowed = licenses.parse(REC, licenses.Policy())
    assert allowed == 0 and len(found) == 1
    f = found[0]
    assert f.rule_id == "license-restricted" and f.severity == "medium"
    assert f.state == "confirmed" and f.kind == "license"  # was supply-chain (F6)
    assert f.location == {"path": "package-lock.json", "package": "x", "license": "GPL-3.0-only"}
    assert f.title == "x is licensed GPL-3.0-only (restricted)"
    assert f.sources[0].tool == "licenses"


def test_c11_state_is_confirmed_only_for_forbidden_and_restricted() -> None:
    text = _doc(
        ("l", "a", "AGPL-3.0", "forbidden"),
        ("l", "b", "LGPL-2.1", "reciprocal"),
        ("l", "c", "MIT", "notice"),
        ("l", "d", "Weird", "unknown"),
    )
    found, _ = licenses.parse(text, licenses.Policy())
    got = {f.location["package"]: (f.severity, f.state) for f in found}
    assert got == {
        "a": ("high", "confirmed"),
        "b": ("low", "needs_validation"),
        "c": ("low", "needs_validation"),
        "d": ("info", "needs_validation"),
    }


def test_c12_two_licences_on_one_package_are_two_findings() -> None:
    text = _doc(("l", "p", "GPL-2.0", "restricted"), ("l", "p", "MIT", "notice"))
    found, _ = licenses.parse(text, licenses.Policy())
    assert len(found) == 2 and len({f.id for f in found}) == 2


def test_c13_deny_beats_category_and_allow_drops() -> None:
    text = _doc(("l", "a", "MIT", "notice"), ("l", "b", "GPL-3.0-only", "restricted"))
    policy = licenses.Policy(allow=frozenset({"GPL-3.0-only"}), deny=frozenset({"MIT"}))
    found, allowed = licenses.parse(text, policy)
    assert allowed == 1
    assert [(f.rule_id, f.severity, f.state) for f in found] == [
        ("license-denied", "high", "confirmed")
    ]
    both = licenses.Policy(allow=frozenset({"MIT"}), deny=frozenset({"MIT"}))
    found, allowed = licenses.parse(text, both)
    assert allowed == 0 and {f.rule_id for f in found} == {"license-denied", "license-restricted"}


def test_c14_repository_policy_can_only_tighten() -> None:
    trusted = licenses.Layer(allow=("MIT",), deny=("GPL-3.0-only",))
    repo = licenses.Layer(allow=("AGPL-3.0",), deny=("LGPL-2.1",))
    policy, ignored = licenses.resolve(trusted, repo)
    assert policy.allow == {"MIT"} and policy.deny == {"GPL-3.0-only", "LGPL-2.1"}
    assert [i["key"] for i in ignored] == ["licenses.allow"]
    assert ignored[0]["value"] == "AGPL-3.0" and "tighten" in ignored[0]["reason"]
    policy, ignored = licenses.resolve(trusted, repo, untrusted=True)
    assert policy.deny == {"GPL-3.0-only"}
    assert sorted(i["key"] for i in ignored) == ["licenses.allow", "licenses.deny"]
    assert all("--untrusted-repo-config" in i["reason"] for i in ignored)


def test_c14_repository_file_block_is_read_from_assay_yaml(tmp_path: Path) -> None:
    cfg = tmp_path / "assay.yaml"
    cfg.write_text("licenses:\n  allow: [MIT]\n  deny: [GPL-3.0-only]\n", encoding="utf-8")
    loaded = load_config(cfg)
    assert isinstance(loaded, FileConfig)
    assert loaded.licenses is not None and loaded.licenses.deny == ["GPL-3.0-only"]


@pytest.mark.parametrize("bad", ["a b", "x" * 65, "", "MIT;rm", "$(x)"])
def test_c15_bad_spdx_id_is_a_config_error(bad: str, tmp_path: Path) -> None:
    cfg = tmp_path / "assay.yaml"
    cfg.write_text(json.dumps({"licenses": {"deny": [bad]}}), encoding="utf-8")
    with pytest.raises(UsageError):
        load_config(cfg)


def test_c15_more_than_200_entries_is_a_config_error(tmp_path: Path) -> None:
    cfg = tmp_path / "assay.yaml"
    cfg.write_text(json.dumps({"licenses": {"deny": [f"L{n}" for n in range(201)]}}))
    with pytest.raises(UsageError):
        load_config(cfg)


def test_c16_registered_everywhere() -> None:
    assert "licenses" in TOOLS and "licenses" in OPT_IN_TOOLS and "licenses" not in default_tools()
    assert "licenses" not in BINARY_TOOLS  # it runs trivy; doctor and --version list trivy
    row = next(r for r in STATIC_TOOLS if r[0] == "licenses")
    # changed from ["supply-chain"] (F6, PR 115 review): licences are their own kind
    assert row[1] == ["license"]
    from assay import runlog

    assert "licenses" in runlog.SOURCES
    assert docker_log.source_for(licenses.argv("/t")) == "licenses"
    assert docker_log.source_for(["trivy", "fs", "--scanners", "vuln,misconfig", "/t"]) == "trivy"
    js = (Path(__file__).parents[1] / "src/assay/web/static/live-view.js").read_text()
    assert "'licenses'" in js
    schema = (Path(__file__).parents[1] / "schema/findings.v1.json").read_text()
    assert '"licenses.allow"' in schema and '"licenses.deny"' in schema


def _ctx(tmp_path: Path, runner, **kw) -> ToolContext:
    work = tmp_path / "w"
    work.mkdir(exist_ok=True)
    return ToolContext(tmp_path, False, False, False, False, runner, Redactor(), work, **kw)


def test_c17_missing_trivy_is_failed_never_ran(tmp_path: Path) -> None:
    def missing(argv, **kw):
        return Outcome(127, "", "trivy: not installed", missing=True)

    run = licenses.run(_ctx(tmp_path, missing))
    assert run.status == "failed" and not run.findings


def test_c17_nonzero_without_output_is_failed(tmp_path: Path) -> None:
    def boom(argv, **kw):
        return Outcome(1, "", "db error")

    run = licenses.run(_ctx(tmp_path, boom))
    assert run.status == "failed"


def test_run_reports_findings_and_policy_note(tmp_path: Path) -> None:
    def ok(argv, **kw):
        if "--version" in argv:
            return Outcome(0, "Version: 0.74.0\n")
        return Outcome(0, REC)

    policy = licenses.Policy(allow=frozenset({"GPL-3.0-only"}))
    run = licenses.run(_ctx(tmp_path, ok, licenses=policy))
    assert run.status == "ran" and run.findings == []
    assert "licenses allowed by policy: 1" in run.notes
    run = licenses.run(_ctx(tmp_path, ok))
    assert run.status == "ran" and len(run.findings) == 1 and run.version == "0.74.0"


def test_hardened_run_writes_neutral_config(tmp_path: Path) -> None:
    seen: list[list[str]] = []

    def ok(argv, **kw):
        seen.append(list(argv))
        return Outcome(0, "{}")

    licenses.run(_ctx(tmp_path, ok, harden_tool_config=True))
    first = seen[0]
    assert Path(first[first.index("--ignorefile") + 1]).read_text() == ""
    assert Path(first[first.index("--config") + 1]).read_text().strip() == "{}"


def test_c18_docs_name_the_command_and_the_block() -> None:
    root = Path(__file__).parents[1]
    ref = (root / "docs" / "reference.md").read_text(encoding="utf-8")
    assert "`assay sbom [PATH|RUN]" in ref and "license-denied" in ref and "licenses.deny" in ref
    assert "### SBOM and licences" in (root / "docs" / "getting-started.md").read_text()
    assert "assay sbom" in (root / "README.md").read_text()


# F6 of the PR 115 review: licences are their own kind, and a stage that read no licence data
# says so


def test_f6_findings_are_the_license_kind_with_their_own_id() -> None:
    from assay.model import KINDS, finding_id

    findings, _ = licenses.parse(REC, licenses.Policy())
    assert findings[0].kind == "license" and "license" in KINDS
    assert findings[0].id == finding_id("license", ["package-lock.json", "x", "GPL-3.0-only"])
    assert finding_id("license", ["a"]) != finding_id("supply-chain", ["a"])
    assert licenses.KINDS == ["license"]


def test_f6_license_is_not_a_dependency_or_advisory_finding() -> None:
    from assay.alerts import snapshot
    from assay.insight import priority

    findings, _ = licenses.parse(REC, licenses.Policy())
    doc = findings[0].to_json()
    assert not priority.is_dependency(doc)
    assert "license" not in snapshot.ADVISORY_KINDS and "license" not in priority._DEPENDENCY_KINDS


def test_f6_schema_and_closed_lists_hold_the_kind() -> None:
    from assay import attack, model
    from assay.report import groups

    root = Path(__file__).parents[1]
    schema = json.loads((root / "schema/findings.v1.json").read_text(encoding="utf-8"))
    assert "license" in schema["$defs"]["kind"]["enum"]
    assert (
        "license" in model.KINDS and "license" in groups.KINDS and "license" in attack.rules.KINDS
    )
    for js in ("router.js", "overview-model.js"):
        assert "'license'" in (root / "src/assay/web/static" / js).read_text(encoding="utf-8")
    assert "'license'" in (root / "src/assay/web/static/shell-model.js").read_text()


def test_f6_report_and_sarif_handle_a_license_finding() -> None:
    from assay.report import groups

    findings, _ = licenses.parse(REC, licenses.Policy())
    f = findings[0].to_json()
    assert groups.group_key(f) == "license|license-restricted"
    assert groups.where(f) == "x (GPL-3.0-only): package-lock.json"


def test_f6_no_licence_data_is_a_note_never_silent() -> None:
    by_eco = {"Go": {"go.mod"}, "PyPI": {"requirements.txt"}, "npm": {"package-lock.json"}}
    note = licenses.coverage_note(by_eco, {"package-lock.json"})
    assert note is not None and note.startswith("licenses: no licence data in Go, PyPI; ")
    assert "Trivy reads licences only from" in note and "npm" not in note.split(";")[0]
    assert licenses.coverage_note({"npm": {"package-lock.json"}}, {"package-lock.json"}) is None
    nothing = licenses.coverage_note({}, set())
    assert nothing is not None and "no lockfile or installed packages" in nothing
    assert licenses.coverage_note({}, {"Node.js"}) is None  # installed packages gave data
    assert licenses.coverage_note({"npm": {"p.json"}}, {"Node.js"}) is None
    assert licenses.coverage_note({"GitHub Actions": {"w.yml"}}, {"x"}) is None


def test_f6_run_adds_the_note_for_a_go_repo(tmp_path: Path) -> None:
    (tmp_path / "go.mod").write_text("module x\n\ngo 1.22\n\nrequire github.com/a/b v1.0.0\n")
    (tmp_path / "go.sum").write_text("github.com/a/b v1.0.0 h1:abc=\n")

    def ok(argv, **kw):
        return Outcome(0, "{}")

    run = licenses.run(_ctx(tmp_path, ok))
    assert run.status == "ran" and run.findings == []
    assert any(n.startswith("licenses: no licence data in Go") for n in run.notes), run.notes
