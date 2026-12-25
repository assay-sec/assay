"""html-report review fix pass, `--fix-guide` side (P1, P2, P3, P6, P7). Written from criteria 10,
17, 19 and door 4: what leaves the machine is masked at every layer. A fake driver stands in for
the model; no provider is called."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from assay.hunt.settings import HuntSettings
from assay.redact import Redactor
from assay.report.data import build_report_data
from assay.report.data import make_redactor as data_redactor
from assay.report.groups import build_groups
from assay.report.guide import (
    GuideTools,
    cache_key,
    cache_name,
    describe_group,
    group_id,
    load_cached,
    mask_excerpts,
)
from assay.report.guide import (
    make_redactor as guide_redactor,
)
from assay.runner import Outcome
from tests.conftest import FakeRunner, gitleaks_handler
from tests.test_report_s1 import doc, finding
from tests.test_report_s3 import AWS, Setup

NO_LEAKS = gitleaks_handler("[]", rc=0)


def test_p6_description_is_swept_and_only_the_tools_own_text_is_sent(tmp_path: Path) -> None:
    s = Setup(tmp_path)  # the target has no files: only the description could leak
    s.write(
        [
            finding(1, "sast", "high", rule_id="r.sast", evidence=f"matched token {AWS} here"),
            finding(
                2,
                "dast",
                "high",
                rule_id="r.dast",
                location={"method": "GET", "url": "http://t/a"},
                evidence="HTTP/1.1 200 body-from-the-target-xyz",
            ),
            finding(3, "sast", "low", rule_id="r.plain", evidence="plain tool text"),
        ]
    )
    leak = json.dumps([{"Secret": AWS, "File": "x"}])
    s.run(s.deps(runner=FakeRunner({"gitleaks": gitleaks_handler(leak)})))
    brief = s.brief()
    assert AWS not in brief and "matched token [REDACTED] here" in brief
    assert "description: plain tool text" in brief
    assert "body-from-the-target-xyz" not in brief  # a target response is not the tool's text
    # with no Gitleaks the description is not sent either
    (tmp_path / "b").mkdir()
    s2 = Setup(tmp_path / "b")
    s2.write([finding(1, "sast", "high", evidence=f"matched token {AWS} here")])
    s2.run(s2.deps(runner=FakeRunner()))
    assert AWS not in s2.brief() and "matched token" not in s2.brief()


def test_p7_cached_guide_is_cut_and_masked_on_load(tmp_path: Path) -> None:
    key, lang, model = "sast|r.x", "en", "tiny"
    steps = "\n".join(f"{i}. step {i} {AWS}" for i in range(1, 9))
    (tmp_path / cache_name(key, lang, model)).write_text(
        json.dumps({"group_key": key, "lang": lang, "model": model, "guide": steps})
    )
    got = load_cached(tmp_path, key, lang, model, Redactor([AWS]))
    assert got is not None and AWS not in got
    assert "step 5" in got and "step 6" not in got and got.endswith("(truncated)")
    # through the whole run: the HTML never carries the edited-in secret
    s = Setup(tmp_path / "run")
    s.write([finding(1, "sast", "high", rule_id="r.x")])
    group = build_groups([finding(1, "sast", "high", rule_id="r.x")])[0]
    (s.cache).mkdir(parents=True)
    ckey = cache_key(group, str(s.target.resolve()))  # sast: keyed per repository (AD-090)
    (s.cache / cache_name(ckey, "en", "tiny")).write_text(
        json.dumps({"group_key": ckey, "lang": "en", "model": "tiny", "guide": steps})
    )
    deps = s.deps()
    deps.env = {"ANTHROPIC_API_KEY": AWS}
    code, _, err, html = s.run(deps)
    assert code == 0, err
    assert s.drivers == [] and "step 6" not in html and AWS not in html


def settings(api_key_env: str | None = None) -> HuntSettings:
    return HuntSettings("openai", "m", 1.0, 5, 1.0, api_key_env=api_key_env)


def test_p2_environment_keys_are_registered_in_both_redactors() -> None:
    env = {
        "ANTHROPIC_API_KEY": "sk-ant-envvalue-1234567890",
        "GITHUB_TOKEN": "ghp_envvalue1234567890abcdef",
        "MY_PROVIDER_KEY": "provider-envvalue-9876543210",
    }
    red = guide_redactor(settings("MY_PROVIDER_KEY"), env)
    for value in env.values():
        assert value not in red.text(f"x {value} y")
    assert "sk-ant-envvalue-1234567890" not in data_redactor(env).text("sk-ant-envvalue-1234567890")
    # end to end: a title and a model answer carrying the key never reach the data or the guide
    key = env["ANTHROPIC_API_KEY"]
    document = doc([finding(1, "sast", "high", title=f"leaks {key}", evidence=f"ev {key}")])
    data = build_report_data(document, Path("/nope/findings.json"), redactor=data_redactor(env))
    assert key not in json.dumps(data)
    tools = GuideTools({"g": "k"}, "m", red)
    tools.record_guide("g", f"1. use {key}")
    assert key not in tools.guides["k"]


def test_p3_describe_group_masks_on_its_own() -> None:
    group = build_groups([finding(1, "sast", "high", title=f"title {AWS}")])[0]
    out = describe_group(group, [("src/a.py:1", f"code {AWS}")], Redactor([AWS]), f"desc {AWS}")
    assert AWS not in out and out.count("[REDACTED]") == 3


def test_p3_mask_excerpts_masks_before_the_scan_and_after_it(tmp_path: Path) -> None:
    seen: list[str] = []

    def handler(argv: list[str]) -> Outcome:
        if argv[1] == "version":
            return Outcome(0, "8.30.1\n")
        root = Path(argv[argv.index("--source") + 1]) if "--source" in argv else None
        for arg in argv:
            p = Path(arg)
            if p.is_dir() and p.name.startswith("assay-guide-"):
                root = p
        if root is not None:
            seen.extend(f.read_text() for f in root.glob("*.txt"))
        Path(argv[argv.index("--report-path") + 1]).write_text("[]")
        return Outcome(0, "")

    # the key is known to the redactor from the start: the files the scanner reads are masked
    runner = FakeRunner({"gitleaks": handler})
    masked, notes = mask_excerpts({"g": [("a.py:1", f"k = {AWS}")]}, runner, Redactor([AWS]))
    assert notes == [] and seen and all(AWS not in t for t in seen)
    assert masked["g"] == [("a.py:1", "k = [REDACTED]")]
    # a secret the scanner reveals is registered, and the final pass masks the returned text
    leak = json.dumps([{"Secret": "zz-found-by-gitleaks-zz", "File": "x"}])
    masked, _ = mask_excerpts(
        {"g": [("a.py:1", "k = zz-found-by-gitleaks-zz")]},
        FakeRunner({"gitleaks": gitleaks_handler(leak)}),
        Redactor(),
    )
    assert "zz-found-by-gitleaks-zz" not in masked["g"][0][1]


def test_p3_record_guide_masks_on_its_own() -> None:
    tools = GuideTools({group_id("k"): "k"}, "m", Redactor([AWS]))
    tools.record_guide(group_id("k"), f"1. rotate {AWS}\n2. done")
    assert AWS not in tools.guides["k"] and "[REDACTED]" in tools.guides["k"]


def loc(path: str) -> dict[str, Any]:
    return {"path": path, "line": 1}


def test_p1_secret_groups_send_no_code_even_when_excerpts_are_sent(tmp_path: Path) -> None:
    s = Setup(tmp_path)
    (s.target / "src" / "f1.py").write_text("key = 'not-a-pattern-gitleaks-knows'\n")
    (s.target / "src" / "f2.py").write_text("password = 'hunter2-hunter2'\n")
    s.write(
        [
            finding(
                1, "secret", "high", rule_id="generic", location={"path": "src/f1.py", "line": 1}
            ),
            finding(2, "sast", "high", rule_id="r.sast", location={"path": "src/f2.py", "line": 1}),
        ]
    )
    s.run(s.deps(runner=FakeRunner({"gitleaks": NO_LEAKS})))
    brief = s.brief()
    # the control: with Gitleaks working, a sast group does send its excerpt
    assert "- excerpt src/f2.py:1" in brief and "hunter2-hunter2" in brief
    # a secret group never sends a code line, with or without Gitleaks
    assert "not-a-pattern-gitleaks-knows" not in brief and "src/f1.py" not in brief
