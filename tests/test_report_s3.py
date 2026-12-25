# ruff: noqa: F811
"""html-report S3: `--fix-guide` (checks C16-C23). A fake driver, or the real API driver against a
fake server, stands in for the model; no provider is ever called."""

from __future__ import annotations

import io
import json
import re
from pathlib import Path
from typing import Any

import pytest

from assay.cli import run_scan
from assay.config import ScanOptions
from assay.hunt.driver import DriverFailed, DriverResult, Progress
from assay.hunt.run import HuntFlags
from assay.redact import Redactor
from assay.report.guide import GuideDeps, GuideTools, cache_dir_for, cache_name
from assay.report.markdown import parse_guide, truncate_guide
from assay.report.run import run_report
from assay.scan import Deps
from tests.conftest import FakeRunner, gitleaks_handler
from tests.test_h7_hunt_drivers import api_factory, oa_calls, oa_text  # noqa: F401
from tests.test_report_s1 import data_of, doc, fid, finding
from tests.test_sc_s5 import HUNT_BLOCK, FakeEndpoint

AWS = "AKIAIOSFODNN7EXAMPLE"
GUIDE = "1. Do the thing.\n2. Then the other.\n\n```python\nprint('fixed')\n```"


class FakeDriver:
    def __init__(self, script, cost: float | None = 0.05) -> None:
        self.script, self.cost, self.brief = script, cost, ""

    def start(self, brief: str, endpoint: Any) -> None:
        self.brief = brief
        self.script(endpoint.tools, self)

    def progress(self) -> Progress:
        return Progress(True, self.cost)

    def stop(self) -> DriverResult:
        return DriverResult("completed", None, self.cost, ["record_guide"])


def record_all(text: str = GUIDE):
    def script(tools: Any, drv: Any) -> None:
        for gid in list(tools.allowed):
            tools.record_guide(gid, text)

    return script


class Setup:
    def __init__(self, tmp: Path, hunt_block: str | None = HUNT_BLOCK) -> None:
        self.tmp = tmp
        self.target = tmp / "target"
        (self.target / "src").mkdir(parents=True)
        if hunt_block is not None:
            (self.target / "assay.yaml").write_text(hunt_block)
        self.findings_path = tmp / "findings.json"
        self.cache = tmp / "cache"
        self.drivers: list[FakeDriver] = []

    def write(self, findings: list[dict[str, Any]]) -> None:
        document = doc(findings)
        document["target"]["source"] = str(self.target)
        self.findings_path.write_text(json.dumps(document))

    def deps(self, script=None, runner=None, cost: float | None = 0.05) -> GuideDeps:
        def factory(settings: Any, sink: Any) -> FakeDriver:
            d = FakeDriver(script or record_all(), cost)
            self.drivers.append(d)
            return d

        return GuideDeps(
            env={},
            which=lambda b: f"/bin/{b}",
            runner=runner or FakeRunner(),
            driver_factory=factory,
            endpoint_factory=FakeEndpoint,
            cache_root=self.cache,
        )

    def run(self, deps: GuideDeps, lang: str = "en", refresh: bool = False, **flags: Any):
        out, err = io.StringIO(), io.StringIO()
        code = run_report(
            self.findings_path,
            None,
            lang,
            out,
            err,
            fix_guide=HuntFlags(**flags),
            refresh=refresh,
            guide_deps=deps,
        )
        html_path = self.tmp / "report.html"
        html = html_path.read_text(encoding="utf-8") if html_path.exists() else ""
        return code, out.getvalue(), err.getvalue(), html

    def brief(self) -> str:
        return "\n".join(d.brief for d in self.drivers)


def three_groups() -> list[dict[str, Any]]:
    return [
        finding(1, "sast", "low", rule_id="r.low", title="low one"),
        finding(2, "sast", "critical", rule_id="r.crit", title="critical one"),
        finding(3, "sast", "high", rule_id="r.high", title="high one"),
    ]


def guides_in(html: str) -> dict[str, Any]:
    return {g["rule_id"]: g.get("guide") for g in data_of(html)["groups"]}


def test_c16_every_group_gets_a_guide_most_severe_first(tmp_path: Path) -> None:
    s = Setup(tmp_path)
    s.write(three_groups())
    code, out, _, html = s.run(s.deps())
    assert code == 0
    got = guides_in(html)
    assert all(g is not None for g in got.values()) and len(got) == 3
    assert got["r.crit"][0]["t"] == "ol"
    brief = s.brief()
    pos = [brief.index(t) for t in ("critical one", "high one", "low one")]
    assert pos == sorted(pos)
    assert "3 generated, 0 cached, 0 not generated" in out


def test_c17_request_holds_door_4_fields_and_masked_excerpts(tmp_path: Path) -> None:
    s = Setup(tmp_path)
    for i in range(1, 6):
        lines = [f"line {n}" for n in range(1, 41)]
        lines[24] = f"aws_key = '{AWS}'"
        (s.target / "src" / f"f{i}.py").write_text("\n".join(lines))
    (s.target / "README.md").write_text("UNRELATED-FILE-CONTENT")
    findings = [
        finding(
            i,
            "sast",
            "high",
            title="sql injection",
            location={"path": f"src/f{i}.py", "line": 25},
            references={"cve": None, "cwe": ["CWE-89"]},
            evidence="tool description text",
        )
        for i in range(1, 6)
    ]
    s.write(findings)
    leak = json.dumps([{"Secret": AWS, "File": "x"}])
    runner = FakeRunner({"gitleaks": gitleaks_handler(leak)})
    code, _, _, html = s.run(s.deps(runner=runner))
    brief = s.brief()
    assert code == 0
    assert AWS not in brief and AWS not in html
    assert brief.count("- excerpt ") == 3
    for block in re.findall(r"- excerpt [^\n]*\n```\n(.*?)\n```", brief, re.S):
        assert len(block.splitlines()) <= 20
    assert "[REDACTED]" in brief
    for field in (
        "kind: sast",
        "rule_id: rule.x",
        "tools: semgrep",
        "cwe: CWE-89",
        "title: sql injection",
        "description: tool description text",
        "cve_or_advisory:",
        "package_and_versions:",
    ):
        assert field in brief
    assert "UNRELATED-FILE-CONTENT" not in brief and str(s.target) not in brief
    # no Gitleaks, no code leaves the machine
    (tmp_path / "b").mkdir()
    s2 = Setup(tmp_path / "b")
    s2.write(findings)
    for p in (s.target / "src").iterdir():
        (s2.target / "src" / p.name).write_text(p.read_text())
    code, _, err, _ = s2.run(s2.deps(runner=FakeRunner()))
    assert "- excerpt " not in s2.brief() and AWS not in s2.brief()
    assert "excerpts not sent" in err


def test_c17_secret_groups_send_no_code(tmp_path: Path) -> None:
    s = Setup(tmp_path)
    (s.target / "src" / "f1.py").write_text(f"key = '{AWS}'\n")
    s.write([finding(1, "secret", "high", location={"path": "src/f1.py", "line": 1})])
    s.run(s.deps())
    assert "- excerpt " not in s.brief() and AWS not in s.brief()


def test_c18_caps_are_enforced() -> None:
    steps = "\n".join(f"{i}. step {i}" for i in range(1, 9))
    cut = truncate_guide(steps)
    assert len(re.findall(r"^\d\. step", cut, re.M)) == 5 and cut.endswith("(truncated)")
    words = " ".join(f"w{i}" for i in range(300))
    cut = truncate_guide(words)
    assert len(cut.replace("(truncated)", "").split()) == 250 and cut.endswith("(truncated)")
    two = "text\n```\na\n```\nmore\n```\nb\n```"
    cut = truncate_guide(two)
    assert cut.count("```") == 2 and "b" not in cut.splitlines() and cut.endswith("(truncated)")
    unclosed = truncate_guide("```\ncode\n1. a\n2. b\n3. c\n4. d\n5. e\n6. f")
    assert unclosed.count("```") == 2 and "(truncated)" not in unclosed  # list items in code
    assert truncate_guide(GUIDE) == GUIDE and "(truncated)" not in truncate_guide(GUIDE)
    # through the tool
    tools = GuideTools({"g": "key"}, "m", Redactor())
    tools.record_guide("g", steps)
    assert tools.guides["key"].endswith("(truncated)")


def test_c19_cache_is_reused_and_refresh_regenerates(tmp_path: Path) -> None:
    s = Setup(tmp_path)
    s.write(three_groups())
    s.run(s.deps())
    assert len(s.drivers) == 1
    files = sorted(s.cache.glob("*.json"))
    assert len(files) == 3
    record = json.loads(files[0].read_text())
    assert set(record) == {"group_key", "lang", "model", "guide", "created_at"}
    assert record["lang"] == "en" and record["model"] == "tiny"
    code, out, _, html = s.run(s.deps())
    assert code == 0 and len(s.drivers) == 1
    assert "0 generated, 3 cached" in out and all(guides_in(html).values())
    s.run(s.deps(), refresh=True)
    assert len(s.drivers) == 2
    s.run(s.deps(), model="other")  # another model is another key
    assert len(s.drivers) == 3
    # AD-090: the cache moved to ~/.assay/cache/fix-guides/ (see tests/test_gc_s2.py)
    assert cache_dir_for(Path("/p/.assay/runs/2026/findings.json")).name == "fix-guides"


def test_c20_no_hunt_block_exits_2_before_any_driver(tmp_path: Path) -> None:
    # AD-091 supersedes the old rule: with `claude` on PATH the default driver is used
    # (tests/test_cr_s1.py); with no `claude` there is still no driver and the exit is 2
    s = Setup(tmp_path, hunt_block=None)
    s.write(three_groups())
    no_claude = s.deps()
    no_claude.which = lambda b: None
    code, _, err, html = s.run(no_claude)
    assert code == 2 and "hunt" in err and html == ""
    assert s.drivers == []
    # the scan refuses before it runs
    out, errs = io.StringIO(), io.StringIO()
    opts = ScanOptions(target=str(s.target), out=tmp_path / "o" / "findings.json")
    scan_code = run_scan(
        opts,
        set(),
        Deps(runner=FakeRunner()),
        stdout=out,
        stderr=errs,
        html_lang="en",
        fix_guide=HuntFlags(),
        guide_deps=no_claude,
    )
    assert scan_code == 2 and not opts.out.exists() and s.drivers == []


def test_c21_driver_failure_keeps_finished_guides_and_exits_3(tmp_path: Path) -> None:
    s = Setup(tmp_path)
    s.write([finding(i, "sast", "high", rule_id=f"r{i:02d}") for i in range(1, 11)])
    calls = []

    def script(tools: Any, drv: Any) -> None:
        calls.append(1)
        if len(calls) == 2:
            raise DriverFailed("boom")
        record_all()(tools, drv)

    code, _, _, html = s.run(s.deps(script))
    assert code == 3
    groups = data_of(html)["groups"]
    assert sum(1 for g in groups if g.get("guide")) == 8
    errors = [g["guide_error"] for g in groups if "guide_error" in g]
    assert len(errors) == 2 and all("driver failed: boom" in e for e in errors)
    assert data_of(html)["ui"]["no_guide"] == "fix guide not generated: {reason}"
    assert len(list(s.cache.glob("*.json"))) == 8


@pytest.mark.parametrize(
    ("flags", "reason"),
    [
        ({"max_steps": 1}, "step limit reached"),
        ({"max_usd": 0.01}, "budget reached"),
        ({"max_minutes": 1e-9}, "time limit reached"),
    ],
)
def test_c21_ceilings_mark_the_rest(tmp_path: Path, flags: dict, reason: str) -> None:
    s = Setup(tmp_path)
    s.write(three_groups())
    code, _, _, html = s.run(s.deps(), **flags)
    assert code == 3
    errors = [g["guide_error"] for g in data_of(html)["groups"] if "guide_error" in g]
    assert errors and all(e == reason for e in errors)
    if "max_steps" in flags:
        assert len(errors) == 2  # one guide written, two refused
        done = [g for g in data_of(html)["groups"] if g.get("guide")]
        assert [g["rule_id"] for g in done] == ["r.crit"]


def test_c22_guide_is_restricted_markdown_never_html(tmp_path: Path) -> None:
    evil = (
        "<script>alert(1)</script> and [click](javascript:alert(2)) and **bold** `code`\n\n"
        "1. step <img src=x onerror=alert(3)>\n\n```\n</script><b>x</b>\n```"
    )
    blocks = parse_guide(evil)
    assert {b["t"] for b in blocks} <= {"p", "ul", "ol", "code"}
    spans = [s for b in blocks if b["t"] == "p" for s in b["i"]]
    assert {s["t"] for s in spans} <= {"text", "strong", "em", "code"}
    text = "".join(s["v"] for s in spans)
    assert "<script>alert(1)</script>" in text and "[click](javascript:alert(2))" in text
    assert [s["v"] for s in spans if s["t"] == "strong"] == ["bold"]
    s = Setup(tmp_path)
    s.write([finding(1, "sast", "high")])
    code, _, _, html = s.run(s.deps(record_all(evil)))
    assert code == 0
    assert "<script>alert" not in html and "<img" not in html and "<b>" not in html
    assert "\\u003cscript\\u003ealert(1)" in html


def test_c23_language_reaches_the_model_and_the_cache_key(tmp_path: Path) -> None:
    s = Setup(tmp_path)
    s.write(three_groups())
    s.run(s.deps(), lang="pt-BR")
    assert "Brazilian Portuguese" in s.brief() and "English" not in s.brief()
    assert len(s.drivers) == 1
    s.run(s.deps(), lang="en")  # the pt-BR cache is not reused
    assert len(s.drivers) == 2 and "in English" in s.drivers[1].brief
    assert cache_name("k", "en", "m") != cache_name("k", "pt-BR", "m")
    assert cache_name("k", "en", "m") != cache_name("k", "en", "n")
    assert cache_name("k", "en", "m") != cache_name("j", "en", "m")
    assert len(list(s.cache.glob("*.json"))) == 6
    assert fid(1)


def test_c16_end_to_end_with_the_openai_driver_and_a_fake_server(
    tmp_path: Path, api_factory
) -> None:
    from assay.report.groups import group_key
    from assay.report.guide import group_id

    one = finding(1, "sast", "high", rule_id="r.one")
    api = api_factory(
        [
            oa_calls(("record_guide", {"group_id": group_id(group_key(one)), "guide": GUIDE})),
            oa_calls(("bash", {"command": "id"})),  # outside the one tool: an error, no effect
            oa_text("done"),
        ]
    )
    s = Setup(tmp_path, hunt_block=HUNT_BLOCK.replace("http://localhost:1", api.url))
    s.write([one])
    deps = GuideDeps(env={}, which=lambda b: b, endpoint_factory=FakeEndpoint, cache_root=s.cache)
    code, _, err, html = s.run(deps)
    assert code == 0, err
    assert guides_in(html)["r.one"][0]["t"] == "ol"
    sent = [t["function"]["name"] for t in api.requests[0]["json"]["tools"]]
    assert sent == ["record_guide"]
    assert "unknown tool" in json.dumps(api.requests[2]["json"]["messages"])
