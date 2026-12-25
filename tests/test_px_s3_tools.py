"""param-xss S3 (criteria 24-33, 35, 36, 44): argv, parser, findings, verdict, grouping, install.
Pure; fixtures in tests/fixtures/dalfox (constructed from the v3.3.0 source, see its README)."""

from __future__ import annotations

import hashlib
import io
import json
import re
import tarfile
from pathlib import Path

import pytest

from assay import params as rules
from assay.config import DalfoxConfig
from assay.installer import InstallDeps, Manifest, load_manifest, run_install
from assay.merge import link_xss, merge_by_id
from assay.model import Finding, Source, finding_id
from assay.tools import dalfox as dx
from assay.tools.locate import tools_dir
from tests.conftest import fixture

BASE = "http://juice-shop:3000"
TARGET = dx.Target(f"{BASE}/search?q=1", ("q",))
CFG = DalfoxConfig(target_seconds=120)


def test_c24_flags_file_covers_every_flag_the_argv_can_hold() -> None:
    text = (Path(__file__).parent / "fixtures/dalfox/flags.txt").read_text()
    for flag in dx.ALLOWED_FLAGS | set(dx.FORBIDDEN_FLAGS) - {"--config"}:
        assert flag in text, flag
    assert "args.rs" in text and "NOT the output" in text


def test_c26_exact_argv_without_and_with_session() -> None:
    assert dx.build_argv(TARGET, CFG) == [
        "scan", "-i", "url", "-f", "json", "-S", "--no-color", "-p", "q:query", "--skip-mining",
        "--skip-waf-probe", "--skip-ast-analysis", "--timeout", "10", "--scan-timeout", "120",
        "--workers", "5", "--delay", "100", "--retries", "0", f"{BASE}/search?q=1",
    ]  # fmt: skip
    withs = dx.build_argv(TARGET, CFG, session=True)
    assert withs[2] == "raw-http" and withs[-1] == "/opt/assay-request.txt"
    assert not any("Bearer" in a or a == "-H" for a in withs)


@pytest.mark.parametrize("flag", dx.FORBIDDEN_FLAGS)
def test_c27_each_forbidden_flag_is_refused_by_name(flag: str) -> None:
    argv = dx.build_argv(TARGET, CFG)
    argv.insert(1, flag)
    with pytest.raises(dx.ArgvRefused, match=re.escape(flag)):
        dx.check_argv(argv, BASE)


def test_c27_abbreviations_other_words_and_equals_forms() -> None:
    ok = dx.build_argv(TARGET, CFG)
    dx.check_argv(ok, BASE)
    for bad in (["--blind-o"], ["--timeout=10"]):
        with pytest.raises(dx.ArgvRefused):
            dx.check_argv([ok[0], *bad, *ok[1:]], BASE)
    for word in ("server", "mcp", "payload"):
        with pytest.raises(dx.ArgvRefused, match=word):
            dx.check_argv([word, *ok[1:]], BASE)


def test_c28_allowlist_equals_what_build_argv_emits() -> None:
    flags = {t for t in dx.build_argv(TARGET, CFG) + dx.build_argv(TARGET, CFG, session=True)
             if t.startswith("-") and not t.startswith("--timeout=")}  # fmt: skip
    assert flags == dx.ALLOWED_FLAGS
    with pytest.raises(dx.ArgvRefused):
        dx.check_argv([*dx.build_argv(TARGET, CFG)[:-1], "--zzz", f"{BASE}/x?a=1"], BASE)
    for url in (
        "http://juice-shop:3001/x?a=1",
        "http://juice-shop.evil:3000/x?a=1",
        "https://juice-shop:3000/x?a=1",
        "http://127.0.0.1:3000/x?a=1",
    ):
        with pytest.raises(dx.ArgvRefused):
            dx.check_argv(dx.build_argv(dx.Target(url, ("a",)), CFG), BASE)
    dx.check_argv(dx.build_argv(TARGET, CFG, session=True), BASE, target_url=TARGET.url)
    with pytest.raises(dx.ArgvRefused):
        dx.check_argv(dx.build_argv(TARGET, CFG, session=True), BASE, target_url=None)


def test_c29_same_pairs_as_sqlmap_cut_and_named() -> None:
    urls = "\n".join(f"{BASE}/p{i:02d}?a=1" for i in range(12))
    sel = dx.select_targets(urls, BASE, 10)
    assert len(sel.targets) == 10 and len(sel.skipped) == 2
    assert sel == dx.sm.select_targets(urls, BASE, 10)
    odd = dx.select_targets(f"{BASE}/s?-x=1&ok=2", BASE, 10)
    assert [t.params for t in odd.targets] == [("ok",)] and odd.unsafe == [("/s", "-x")]


def test_c30_parse_reflected_clean_and_exit_codes() -> None:
    got = dx.parse_output(fixture("dalfox", "reflected.json"), 1)
    assert got.verdict == "vulnerable" and len(got.points) == 1
    point = got.points[0]
    assert point.parameter == "q" and point.level == "V"
    assert point.payload == '"><img src=x onerror=alert(1)>' and "search?q=" in point.url
    clean = dx.parse_output(fixture("dalfox", "clean.json"), 0)
    assert clean.verdict == "clean" and clean.points == ()
    assert dx.parse_output(fixture("dalfox", "clean.json"), 2).verdict == "incomplete"
    meta = json.loads(fixture("dalfox", "clean.json"))
    meta["meta"]["incomplete"] = True
    assert dx.parse_output(json.dumps(meta), 0).verdict == "incomplete"


def test_c30_exit_one_with_no_point_is_never_clean() -> None:
    text = fixture("dalfox", "clean.json")
    for code in (1, 3, 137):
        got = dx.parse_output(text, code)
        assert got.verdict == "incomplete" and got.points == () and got.problems
    info_only = json.loads(text)
    info_only["findings"] = [{"type": "I", "data": "http://x/", "param": "q"}]
    assert dx.parse_output(json.dumps(info_only), 1).verdict == "incomplete"


def test_c31_another_major_version_is_unreadable() -> None:
    for version in ("2.9.0", "4.0.1", "", None):
        doc = json.loads(fixture("dalfox", "clean.json"))
        doc["meta"]["dalfox_version"] = version
        with pytest.raises(ValueError, match="unrecognised dalfox output"):
            dx.parse_output(json.dumps(doc), 0)
    doc = json.loads(fixture("dalfox", "clean.json"))
    doc["meta"]["dalfox_version"] = "3.9.1"  # same major: still read
    assert dx.parse_output(json.dumps(doc), 0).verdict == "clean"


@pytest.mark.parametrize(
    "text", ["", "   ", '{"meta": {}, "findings": [', "ERROR: no result", '{"results": []}', "[]"]
)
def test_c31_unreadable_output_raises(text: str) -> None:
    with pytest.raises(ValueError, match="unrecognised dalfox output"):
        dx.parse_output(text, 0)


def test_c32_finding_shape_and_id() -> None:
    parsed = dx.parse_output(fixture("dalfox", "reflected.json"), 1)
    target = dx.Target(f"{BASE}/search?q=1", ("q",))
    (f,), arts = dx.to_findings(parsed, target)
    assert f.kind == "dast" and f.rule_id == "dalfox-xss" and f.cwe == ["CWE-79"]
    assert f.severity == "medium" and f.state == "needs_validation"
    assert f.location == {"method": "GET", "url": f"{BASE}/search?q=1", "param": "q"}
    assert f.id == finding_id("dast", ["GET", "/search", "q", "dalfox-xss"])
    assert len(f.evidence) <= 500 and f.evidence.startswith("param q (GET); ")
    assert 'payload: "><img src=x onerror=alert(1)>' in f.evidence
    assert f.sources == [Source("dalfox", "dalfox-xss")]
    assert f.poc == {"path": f"dast/dalfox/poc-{f.id}.sh", "replayed": False}
    assert set(arts) == {f"dast/dalfox/poc-{f.id}.sh"}


def test_c44_id_is_identical_across_runs() -> None:
    parsed = dx.parse_output(fixture("dalfox", "reflected.json"), 1)
    a = dx.to_findings(parsed, dx.Target(f"{BASE}/search?q=1", ("q",)))[0][0].id
    b = dx.to_findings(parsed, dx.Target(f"{BASE}/search?q=2", ("q",)))[0][0].id
    assert a == b


PAYLOAD = "<img src=x onerror=alert(1)>"


def verdict(body: str, payload: str = PAYLOAD, **kw) -> str:
    resp = {"status": 200, "content_type": "text/html; charset=utf-8", "body": body, **kw}
    return rules.replay_verdict(payload, resp)


def test_c33_first_occurrence_decides() -> None:
    first_in_title = f"<title>{PAYLOAD}</title><div>{PAYLOAD}</div>"
    first_in_div = f"<div>{PAYLOAD}</div><title>{PAYLOAD}</title>"
    assert verdict(first_in_title) == "needs_validation"
    assert verdict(first_in_div) == "confirmed"


def test_c33_replay_verdict_values() -> None:
    assert verdict(f"<div>{PAYLOAD}</div>") == "confirmed"
    assert verdict("<div>&lt;img src=x onerror=alert(1)&gt;</div>") == "needs_validation"
    assert verdict(f"<textarea>{PAYLOAD}</textarea>") == "needs_validation"
    assert verdict(f"<div>{PAYLOAD}</div>", content_type="application/json") == "needs_validation"
    assert verdict(f"<div>{PAYLOAD}</div>", status=500) == "needs_validation"
    assert verdict(f'<script>var s = "x{PAYLOAD}y";</script>') == "needs_validation"
    for tag in ("title", "noscript", "style"):
        assert verdict(f"<{tag}>{PAYLOAD}</{tag}>") == "needs_validation"
    assert verdict(f"<!-- {PAYLOAD} -->") == "needs_validation"
    assert verdict(f"<textarea>a</textarea><p>{PAYLOAD}</p>") == "confirmed"  # closed before


def test_c33_script_string_that_the_payload_closes_is_executable() -> None:
    breaker = '";alert(1)//'
    assert verdict(f'<script>var s = "{breaker}";</script>', breaker) == "confirmed"
    assert verdict(f'<input value="{PAYLOAD}">') == "confirmed"  # the payload closes the tag
    assert verdict('<input value="x onfocus=alert(1)">', "x onfocus=alert(1)") == "needs_validation"
    assert verdict("<p>nothing</p>") == "needs_validation"


def test_c35_poc_is_a_sh_file_with_one_curl_and_no_session_value() -> None:
    text = dx.poc_text(f"{BASE}/search?q=1", "q", PAYLOAD, session=True)
    lines = text.splitlines()
    assert lines[0] == "#!/bin/sh" and sum(1 for ln in lines if ln.startswith("curl ")) == 1
    assert "internal network" in text and "$ASSAY_SESSION_HEADER" in text
    comments = [ln for ln in lines[1:] if ln.startswith("#")]
    assert len(comments) == 1 and "internal network" in comments[0]
    plain = dx.poc_text(f"{BASE}/s?q=1", "q", PAYLOAD, session=False).splitlines()
    assert len([ln for ln in plain[1:] if ln.startswith("#")]) == 1
    assert "%3Cimg" in text and PAYLOAD not in text
    assert "Bearer" not in text
    assert "ASSAY_SESSION_HEADER" not in dx.poc_text(f"{BASE}/s?q=1", "q", PAYLOAD, session=False)


def test_c38_session_header_that_cannot_travel_in_a_request_file() -> None:
    assert dx.session_problem("Authorization: Bearer abc") is None
    assert dx.session_problem("Cookie: sid=1; a=b") is None
    for bad in ("", "no colon", "Name:", ": v", "A B: v", "Name: a\r\nX: y"):
        assert dx.session_problem(bad)


def dast(tool: str, rid: str, url: str, param: str | None, cwe: str, state="needs_validation",
         sev="medium", poc=None) -> Finding:  # fmt: skip
    loc = {"method": "GET", "url": url}
    if param is not None:
        loc["param"] = param
    return Finding(
        id=finding_id("dast", ["GET", url, param or "", rid]), kind="dast", severity=sev,
        state=state, title="x", rule_id=rid, sources=[Source(tool, rid)], location=loc,
        cwe=[cwe], evidence=f"{tool} saw it", poc=poc,
    )  # fmt: skip


def test_c36_link_xss_groups_with_zap_by_method_path_param() -> None:
    zapf = dast("zap", "40012", f"{BASE}/search?q=a", "q", "CWE-79", sev="low")
    d = dast("dalfox", "dalfox-xss", f"{BASE}/search?q=1", "q", "CWE-79", "confirmed",
             poc={"path": "p.sh", "replayed": True})  # fmt: skip
    (one,) = merge_by_id(link_xss([zapf, d]))
    assert one.id == zapf.id and [s.tool for s in one.sources] == ["zap", "dalfox"]
    assert one.state == "confirmed" and one.severity == "medium" and one.poc["path"] == "p.sh"
    assert "dalfox saw it" in one.evidence and "zap saw it" in one.evidence

    for other in (
        dast("zap", "40012", f"{BASE}/other?q=a", "q", "CWE-79"),
        dast("zap", "40012", f"{BASE}/search?q=a", "p", "CWE-79"),
        dast("zap", "90022", f"{BASE}/search?q=a", "q", "CWE-89"),
    ):
        assert (
            len(
                merge_by_id(
                    link_xss([other, dast("dalfox", "dalfox-xss", f"{BASE}/search", "q", "CWE-79")])
                )
            )
            == 2
        )


def test_c36_a_zap_alert_without_param_is_taken_by_the_first_dalfox_finding_only() -> None:
    loose = dast("zap", "40012", f"{BASE}/search", None, "CWE-79")
    a = dast("dalfox", "dalfox-xss", f"{BASE}/search?a=1", "a", "CWE-79")
    b = dast("dalfox", "dalfox-xss", f"{BASE}/search?b=1", "b", "CWE-79")
    merged = merge_by_id(link_xss([loose, a, b]))
    assert len(merged) == 2 and merged[0].id == loose.id


# -- criterion 25: install -------------------------------------------------------------------


def test_manifest_pin_matches_the_release_checksums() -> None:
    spec = load_manifest().tools["dalfox"]
    assert spec["version"] == dx.PINNED_VERSION == "3.3.0" and spec["optional"] is True
    assert spec["assets"]["linux-amd64"]["sha256"] == (
        "26e979d0f681d280fcf5121b7e59396c5c495c161ffddf411e4baec9fae8bcb4"
    )
    assert spec["assets"]["linux-arm64"]["sha256"] == (
        "f63b98296b56f0575df5a4539ce1806f07218100d18d87d8db512648b6c5c6cb"
    )
    assert "dalfox" not in load_manifest().default_names()
    assert "MIT" in spec["notice"] and "container" in spec["notice"]


def _deps(bad: bool = False) -> InstallDeps:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        data = b"\x7fELF fake\n"
        info = tarfile.TarInfo("dalfox-v3.3.0-linux-x86_64-musl/dalfox")
        info.size, info.mode = len(data), 0o755
        tar.addfile(info, io.BytesIO(data))
    blob = buf.getvalue()
    spec = dict(load_manifest().tools["dalfox"])
    asset = dict(spec["assets"]["linux-amd64"])
    asset.update(url="https://example.test/d.tgz",
                 sha256=hashlib.sha256(b"other" if bad else blob).hexdigest())  # fmt: skip
    spec["assets"] = {"linux-amd64": asset}
    from assay import installer

    return InstallDeps(
        manifest=Manifest({"schema": 1, "tools": {"dalfox": spec}}, installer.MANIFEST_PATH.parent),
        downloader=lambda url, dest: dest.write_bytes(blob),
        machine=lambda: "linux-amd64",
    )


def test_c25_install_verifies_then_puts_the_binary_in_place() -> None:
    lines: list[str] = []
    assert (
        run_install(["dalfox"], with_images=False, force=False, deps=_deps(), say=lines.append) == 0
    )
    assert (tools_dir() / "dalfox" / "3.3.0" / "dalfox").is_file()
    assert any(ln.startswith("notice: dalfox is MIT") for ln in lines)


def test_c25_one_byte_different_installs_nothing() -> None:
    lines: list[str] = []
    code = run_install(["dalfox"], with_images=False, force=False, deps=_deps(bad=True),
                       say=lines.append)  # fmt: skip
    assert code == 3 and any("sha256 mismatch" in ln for ln in lines)
    assert not (tools_dir() / "dalfox").exists() or not list((tools_dir() / "dalfox").iterdir())
