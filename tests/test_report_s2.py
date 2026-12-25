"""html-report S2: `assay scan --html` and `--lang` (checks C13-C15)."""

from __future__ import annotations

import io
from pathlib import Path
from typing import Any

from typer.testing import CliRunner

from assay.cli import app, run_scan
from assay.config import ScanOptions
from assay.hunt.run import HuntFlags
from assay.scan import Deps
from assay.tools.base import ToolRun
from tests.conftest import FakeRunner
from tests.test_report_s1 import data_of, doc, finding, write
from tests.test_sc_s5 import Env, deps_with, load, sc_finding, verdict_script


def scan(env: Env, html_lang: str | None, triage_deps: Any = None, severity: str = "medium"):
    findings = [sc_finding(severity=severity)]

    def fake(_ctx: Any) -> ToolRun:
        return ToolRun("supply-chain", ["supply-chain"], findings=list(findings))

    opts = ScanOptions(target=str(env.target), out=env.out, tools=["supply-chain"])
    out, err = io.StringIO(), io.StringIO()
    deps = Deps(
        runner=FakeRunner(),
        static_tools=[("supply-chain", ["supply-chain"], fake)],
        cache_dir=env.cache,
    )
    code = run_scan(
        opts,
        {"tools"},
        deps,
        stdout=out,
        stderr=err,
        triage=HuntFlags() if triage_deps is not None else None,
        triage_deps=triage_deps,
        html_lang=html_lang,
    )
    return code, out.getvalue(), err.getvalue()


def test_c13_scan_html_writes_report_and_keeps_the_exit_code(tmp_path: Path) -> None:
    env = Env(tmp_path)
    code_plain, _, _ = scan(env, None, severity="high")
    assert not (env.out.parent / "report.html").exists()
    code, out, _ = scan(env, "en", severity="high")
    assert code == code_plain == 1
    assert (env.out.parent / "report.html").is_file()
    assert "report:" in out


def test_c13_report_comes_after_triage(tmp_path: Path) -> None:
    env = Env(tmp_path)
    code, _, _ = scan(env, "en", deps_with(verdict_script))
    html = (env.out.parent / "report.html").read_text()
    verdicts = [
        o["triage"]["verdict"]
        for g in data_of(html)["groups"]
        for o in g["occurrences"]
        if "triage" in o
    ]
    assert verdicts == ["likely_malicious"]
    assert load(env.out)["findings"][0]["triage"]["verdict"] == "likely_malicious"
    assert code == 0


def test_c13_default_run_folder(tmp_path: Path) -> None:
    target = tmp_path / "t"
    target.mkdir()
    (target / "a.py").write_text("x = 1\n")
    opts = ScanOptions(target=str(target), tools=["supply-chain"])

    def empty(_ctx: Any) -> ToolRun:
        return ToolRun("supply-chain", ["supply-chain"])

    deps = Deps(runner=FakeRunner(), static_tools=[("supply-chain", ["supply-chain"], empty)])
    run_scan(opts, {"tools"}, deps, stdout=io.StringIO(), stderr=io.StringIO(), html_lang="en")
    runs = list((target / ".assay" / "runs").iterdir())
    assert len(runs) == 1 and (runs[0] / "report.html").is_file()
    assert (runs[0] / "findings.json").is_file()


def fixed_text_findings() -> dict[str, Any]:
    sca = finding(
        1,
        "sca",
        location={"path": "l", "package": "lodash", "installed_version": "1", "fixed_version": "2"},
    )
    return doc(
        [
            sca,
            finding(2, "secret"),
            finding(3, "iac"),
            finding(4, "sast"),
            finding(5, "supply-chain", references={"cve": None, "cwe": [], "advisory": "MAL-1"}),
            finding(
                6,
                "supply-chain",
                rule_id="sig",
                references={"cve": None, "cwe": [], "signal": "sig"},
            ),
        ]
    )


def fixes(lang: str, tmp_path: Path) -> tuple[dict[str, str], dict[str, str]]:
    path = write(tmp_path, fixed_text_findings())
    result = CliRunner().invoke(app, ["report", str(path), "--lang", lang])
    assert result.exit_code == 0
    d = data_of((tmp_path / "report.html").read_text(encoding="utf-8"))
    return {g["key"]: g["fix"]["text"] for g in d["groups"]}, d["ui"]


def test_c14_pt_br_fixed_texts_and_fixes(tmp_path: Path) -> None:
    en, ui_en = fixes("en", tmp_path)
    pt, ui_pt = fixes("pt-BR", tmp_path)
    assert en["sca|lodash|1|2"] == "upgrade lodash from 1 to 2"
    assert pt["sca|lodash|1|2"] == "atualize lodash de 1 para 2"
    assert pt["secret|rule.x"] == "revogue e troque a credencial, depois remova-a do histórico"
    assert len(en) == len(pt) == 6
    assert all(en[k] != pt[k] for k in en)
    assert ui_en["title"] == "Security report" and ui_pt["title"] == "Relatório de segurança"
    assert set(ui_en) == set(ui_pt) and all(ui_en[k] != ui_pt[k] for k in ("title", "fix", "poc"))
    html = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert '<html lang="pt-BR">' in html
    default = CliRunner().invoke(app, ["report", str(tmp_path / "findings.json")])
    assert default.exit_code == 0
    assert '<html lang="en">' in (tmp_path / "report.html").read_text(encoding="utf-8")


def test_c15_bad_lang_exits_2_listing_the_values(tmp_path: Path) -> None:
    path = write(tmp_path, doc([finding(1)]))
    result = CliRunner().invoke(app, ["report", str(path), "--lang", "fr"])
    assert result.exit_code == 2
    assert "en" in result.output and "pt-BR" in result.output
    assert not (tmp_path / "report.html").exists()
    err = io.StringIO()
    (tmp_path / "s").mkdir()
    env = Env(tmp_path / "s")
    opts = ScanOptions(target=str(env.target), out=env.out, tools=["supply-chain"])
    code = run_scan(opts, {"tools"}, Deps(runner=FakeRunner()), stderr=err, html_lang="fr")
    assert code == 2 and "en" in err.getvalue() and "pt-BR" in err.getvalue()
    assert not env.out.exists()
    assert CliRunner().invoke(app, ["scan", str(env.target), "--lang", "pt-BR"]).exit_code == 2
