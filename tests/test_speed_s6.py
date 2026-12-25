"""scan-speed S6: the supply-chain code rules skip files they cannot match, and the Semgrep cache
stores masked output when replaying it gives the same findings (criteria 10, 11, 13;
AD-534..536)."""

from __future__ import annotations

import json
import os
from dataclasses import asdict
from pathlib import Path

import pytest

from assay.redact import Redactor
from assay.speed.cache import CachingRunner, replay_same
from assay.speed.store import stats
from assay.supply_chain.code import rules
from assay.tools import semgrep
from tests.test_speed_s2 import SECRET, Counting, make_cache

# -- rule prefilters: same hits as the per-line loops, files with no candidate skipped ----------


def _unicode(kind: str, text: str) -> list[tuple[int | None, str]]:
    hits = rules.check_unicode(kind)("a.js", text.encode(), False)
    return [(h.line, h.message) for h in hits]


def test_bidi_control_on_line_2_is_one_hit_and_clean_text_is_none():
    assert _unicode("bidi", "ok\nx = 1 ‮ y\nz\n") == [
        (2, "bidirectional control Unicode in code (U+202E)")
    ]
    assert _unicode("bidi", "plain ascii\nand é accents 中文\n") == []


def test_invisible_rules_keep_the_bom_exception_and_the_run_of_four():
    assert _unicode("invisible", "﻿x = 1\n") == []  # a BOM at the very start is normal
    assert _unicode("invisible", "x\n﻿y\n") == [(2, "invisible Unicode in code (U+FEFF)")]
    assert _unicode("invisible", "a​b\n") == [(1, "invisible Unicode in code (U+200B)")]
    assert _unicode("invisible", "smile ☺️ ok\n") == []  # one selector: an emoji
    assert _unicode("invisible", "a︀︁︂b\n") == []  # three in a row: fine
    assert _unicode("invisible", "a︀︁︂︃b\n") == [(1, "invisible Unicode in code (U+FE03)")]


@pytest.mark.parametrize(
    ("check", "text", "line"),
    [
        (rules.check_raw_ip, "a\nfetch('http://8.8.8.8/x')\n", 2),
        (rules.check_raw_ip, "fetch('http://10.0.0.1/x')\n", None),
        (rules.check_eval_decoded, "x\neval(atob(s))\n", 2),
        (rules.check_eval_decoded, "eval(\nx)\natob(y)\n", None),
        (rules.check_hex_escapes, "a\n" + "\\x41" * 40 + "\n", 2),
        (rules.check_hex_escapes, "\\x41" * 39 + "\n", None),
    ],
)
def test_pattern_rules_give_the_same_line_with_the_text_prefilter(check, text, line):
    hits = check("a.js", text.encode(), False)
    assert [h.line for h in hits] == ([] if line is None else [line])


def test_literal_prefilters_keep_case_insensitive_and_non_ascii_matches():
    blob = "A" * 220
    for text in (
        "EVAL(ATOB(s))\n",  # upper case still matches (the regex is case-insensitive)
        "# caf\u00e9\neval(b64decode(s))\n",  # non-ASCII text goes to the regex itself
    ):
        assert [h.line for h in rules.check_eval_decoded("a.js", text.encode(), False)] == [
            len(text.splitlines())
        ]
    ok = f"import base64\nx = '{blob}'\nexec(base64.b64decode(x))\n"
    assert [h.line for h in rules.check_encoded_blob_exec("a.py", ok.encode(), False)] == [2]
    assert rules.check_encoded_blob_exec("a.py", f"x = '{blob}'\n".encode(), False) == []
    assert rules.check_hex_escapes("a.py", b"plain text only\n", False) == []


def test_exfil_pattern_still_reports_the_first_matching_line():
    name, pattern, message = rules.EXFIL_PATTERNS[0]
    text = "a\nb\nhttps://discord.com/api/webhooks/123/abc-def\nhttps://discordapp.com/api/webhooks/9/z\n"
    hits = rules.check_exfil(name, pattern, message)("a.js", text.encode(), False)
    assert [(h.line, h.message) for h in hits] == [(3, message)]


# -- the Semgrep cache stores masked output only when the replay is the same ---------------------

RULE = "python.lang.security.hardcoded-token"


def semgrep_json(message: str, lines: str) -> str:
    return json.dumps(
        {
            "results": [
                {
                    "check_id": RULE,
                    "path": "a.py",
                    "start": {"line": 3},
                    "extra": {
                        "message": message,
                        "severity": "ERROR",
                        "lines": lines,
                        "metadata": {"category": "security", "cwe": ["CWE-798: secret"]},
                    },
                }
            ],
            "errors": [],
            "paths": {"scanned": ["a.py"], "skipped": []},
        }
    )


def rule_file(tmp_path: Path) -> list[str]:
    path = tmp_path / "rules.yml"
    path.write_text("rules: []\n")
    return ["semgrep", "--config", str(path), "--json", "."]


def test_semgrep_output_with_a_registered_secret_is_stored_masked_and_replays_the_same(
    tmp_path: Path,
):
    redactor = Redactor([SECRET])
    cache = make_cache(tmp_path, redactor)
    live = semgrep_json(f"hardcoded token {SECRET} found", f'token = "{SECRET}"')
    inner = Counting(live)
    argv = rule_file(tmp_path)
    first = CachingRunner(inner, cache, "semgrep")(argv, cwd=cache.target)
    assert first.stdout == live  # the live run is untouched
    cache.flush(True)
    assert stats(tmp_path / "tools")["semgrep"]["entries"] == 1
    for path in (tmp_path / "tools").rglob("*"):
        if path.is_file():
            assert SECRET not in path.read_text()  # no secret value on disk
    second = CachingRunner(inner, cache, "semgrep")(argv, cwd=cache.target)
    assert len([c for c in inner.calls if "--json" in c]) == 1  # the second was a hit
    assert cache.events["semgrep"][-1]["cache"] == "hit"
    assert SECRET not in second.stdout and "[REDACTED]" in second.stdout
    live_findings = [asdict(f) for f in semgrep.parse(first.stdout)]
    replay_findings = [asdict(f) for f in semgrep.parse(second.stdout)]
    assert redactor.walk(live_findings) == redactor.walk(replay_findings)
    got = replay_findings[0]
    assert (got["severity"], got["state"], got["title"]) == (
        live_findings[0]["severity"],
        "needs_validation",
        "hardcoded token [REDACTED] found",
    )
    assert got["id"] == live_findings[0]["id"]


def test_semgrep_output_whose_replay_would_differ_is_still_refused(tmp_path: Path):
    # the message is cut at 200 characters: live cuts inside the value, the masked text does not
    redactor = Redactor([SECRET])
    cache = make_cache(tmp_path, redactor)
    live = semgrep_json("x" * 190 + SECRET, "")
    assert not replay_same("semgrep", live, live.replace(SECRET, "[REDACTED]"), redactor)
    inner = Counting(live)
    CachingRunner(inner, cache, "semgrep")(rule_file(tmp_path), cwd=cache.target)
    assert stats(tmp_path / "tools")["semgrep"]["entries"] == 0
    assert "would not replay" in cache.events["semgrep"][-1]["reason"]


def test_semgrep_text_that_is_not_json_is_refused_and_zizmor_keeps_refusing(tmp_path: Path):
    redactor = Redactor([SECRET])
    cache = make_cache(tmp_path, redactor)
    CachingRunner(Counting(f"oops {SECRET}"), cache, "semgrep")(
        rule_file(tmp_path), cwd=cache.target
    )
    assert "not JSON" in cache.events["semgrep"][-1]["reason"]
    CachingRunner(Counting(semgrep_json("m", SECRET)), cache, "zizmor")(
        ["zizmor", "."], cwd=cache.target
    )
    cache.flush(True)
    assert "registered secret" in cache.events["zizmor"][-1]["reason"]
    assert stats(tmp_path / "tools")["zizmor"]["entries"] == 0


# -- extraction checks each folder once, not each file --------------------------------------------


def test_extraction_resolves_each_folder_once_not_each_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    import io
    import tarfile

    from assay.supply_chain.code import extract

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for i in range(200):
            body = f"x = {i}\n".encode()
            info = tarfile.TarInfo(f"pkg/{'a' if i % 2 else 'b'}/f{i}.py")
            info.size = len(body)
            tar.addfile(info, io.BytesIO(body))
    calls: list[str] = []
    real = os.path.realpath
    monkeypatch.setattr(os.path, "realpath", lambda p, **k: (calls.append(str(p)), real(p, **k))[1])
    dest = tmp_path / "out"
    extract.extract_tar(buf.getvalue(), dest)
    assert len(list(dest.rglob("*.py"))) == 200
    assert len(calls) <= 1 + 2 * 2  # the root, then two checks for each of the two folders


# -- a version too large to download is remembered, not downloaded again --------------------------


def test_a_version_over_the_size_cap_is_downloaded_once_and_stays_a_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from assay.supply_chain.code import api, stage
    from assay.tools import supply_chain
    from tests.test_sc_s3 import PACKAGE_JSON, Registry, ctx, npm_target, npm_url, sri, tgz

    big = tgz(
        {
            "package.json": PACKAGE_JSON,
            "big.bin": bytes(range(256)) * 20 + os.urandom(4000),
        }
    )
    monkeypatch.setattr(api, "MAX_BODY", 1000)
    monkeypatch.setattr(stage, "MAX_BODY", 1000)
    reg = Registry({npm_url("bigpkg", "2.0.0"): big})
    target = npm_target(tmp_path, {"bigpkg": ("2.0.0", sri(big))})
    first = supply_chain.run(ctx(target, reg, tmp_path))
    assert len(reg.downloads()) == 1
    second = supply_chain.run(ctx(target, reg, tmp_path))
    assert len(reg.downloads()) == 1  # not fetched again
    for run in (first, second):  # still said, never hidden
        assert run.status == "failed"
        assert (
            run.reason
            == "analysis failed for 1 of 1 packages (registry unreachable or archives refused)"
        )
    monkeypatch.setattr(api, "MAX_BODY", 10_000_000)  # a larger cap checks again
    monkeypatch.setattr(stage, "MAX_BODY", 10_000_000)
    supply_chain.run(ctx(target, reg, tmp_path))
    assert len(reg.downloads()) == 2
