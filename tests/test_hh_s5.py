"""hunt-hardening S5 (criteria 44-56): evidence quotes checked against the recorder."""

from __future__ import annotations

import gzip
import io
import json
import zlib
from typing import Any

import pytest

from assay.hunt import quotes as q
from assay.hunt import recorder
from assay.hunt.candidate import Candidate, merge_reproduced, validate
from assay.hunt.hardening_report import quote_counts, run_quotes
from assay.hunt.replay import ReplayResult, RunRecord
from assay.hunt.run import Outcome
from assay.hunt.tools import HuntLog, HuntTools
from assay.insight.priority import priority
from assay.redact import Redactor
from assay.sarif import to_sarif
from tests.test_hh_s1 import Sess
from tests.test_hh_s4 import CANDIDATE

BASE = "http://web:80"
GOOD = {"method": "GET", "path": "/search", "quote": "You have an error in your SQL syntax"}


def args(**more: Any) -> dict[str, Any]:
    return {**CANDIDATE, **more}


# -- criterion 44 -------------------------------------------------------------------------------


def test_c44_five_items_valid_six_rejected() -> None:
    assert isinstance(validate(args(evidence=[GOOD] * 5), BASE), Candidate)
    assert validate(args(evidence=[GOOD] * 6), BASE) == "evidence"


@pytest.mark.parametrize(
    "bad",
    [
        {**GOOD, "quote": "abc"},
        {**GOOD, "quote": "   a  b   c   "},
        {**GOOD, "quote": "x" * 501},
        {**GOOD, "path": "search"},
        {**GOOD, "path": "/" + "a" * 500},
        {**GOOD, "method": "TRACE"},
        {**GOOD, "method": "get"},
        "text",
    ],
)
def test_c44_malformed_items_are_rejected(bad: Any) -> None:
    assert validate(args(evidence=[bad]), BASE) == "evidence"
    assert validate(args(evidence="x"), BASE) == "evidence"


def test_c44_omitted_is_valid_and_boundaries_hold() -> None:
    c = validate(args(), BASE)
    assert isinstance(c, Candidate) and c.evidence == []
    ok = [{**GOOD, "quote": "12345678"}, {**GOOD, "quote": "x" * 500}]
    assert isinstance(validate(args(evidence=ok), BASE), Candidate)


def test_c44_the_tool_refuses_with_the_rule_and_the_code(tmp_path: Any) -> None:
    t = HuntTools(Sess(), HuntLog(tmp_path, Redactor()), 50, base_url=BASE)
    r = t.report_finding(**args(evidence=[{**GOOD, "quote": "abc"}]))
    assert r == {
        "rejected": "evidence",
        "rule": (
            "evidence is at most 5 items of {method, path, quote}; quote is 8 to 500 characters"
        ),
    }
    assert t.rejections[0].code == "invalid_candidate" and t.rejections[0].detail == "evidence"
    ok = t.report_finding(**args(evidence=[GOOD]))
    assert "accepted" in ok
    assert t.candidates[0].evidence == [GOOD]


# -- criteria 45-48: the recorder ---------------------------------------------------------------


def exch(body: bytes, encoding: str | None = None, **more: Any) -> dict[str, Any]:
    headers = [("Content-Encoding", encoding)] if encoding else []
    return recorder.build_exchange("L", "GET", "/p", 200, headers, body, [], b"")


HTML = b"<p>admin@example.test</p>"


def test_c46_gzip_deflate_zlib_and_raw_are_decoded() -> None:
    e = exch(gzip.compress(HTML), "gzip")
    assert e["resp_body_decoded"] == HTML.decode() and e["resp_body_state"] == "readable"
    assert exch(gzip.compress(HTML), "x-gzip")["resp_body_decoded"] == HTML.decode()
    assert exch(zlib.compress(HTML), "deflate")["resp_body_decoded"] == HTML.decode()
    raw = zlib.compressobj(wbits=-15)
    rawdata = raw.compress(HTML) + raw.flush()
    assert exch(rawdata, "deflate")["resp_body_decoded"] == HTML.decode()


def test_c46_no_header_has_no_decoded_field() -> None:
    e = exch(HTML)
    assert "resp_body_decoded" not in e and e["resp_body_head"] == HTML.decode()
    assert e["resp_body_state"] == "readable" and e["resp_body_len"] == len(HTML)
    assert e["resp_body_truncated"] is False
    assert exch(HTML, "identity")["resp_body_state"] == "readable"


@pytest.mark.parametrize("enc", ["gzip, gzip", "gzip, br", "deflate, gzip"])
def test_c47_stacked(enc: str) -> None:
    e = exch(gzip.compress(HTML), enc)
    assert e["resp_body_state"] == "encoding_stacked" and "resp_body_decoded" not in e


@pytest.mark.parametrize("enc", ["br", "zstd", "compress", "weird"])
def test_c47_unsupported(enc: str) -> None:
    assert exch(b"xx", enc)["resp_body_state"] == "encoding_unsupported"


def test_c48_bomb_binary_and_a_cut_stream() -> None:
    bomb = gzip.compress(b"A" * (10 * 1024 * 1024))
    assert exch(bomb, "gzip")["resp_body_state"] == "unreadable"
    assert exch(b"\x89PNG\r\n\x1a\n\x00\x00\x00").get("resp_body_state") == "binary"
    assert exch(b"ab\xff\xfecd")["resp_body_state"] == "binary"
    assert exch(b"not gzip at all", "gzip")["resp_body_state"] == "unreadable"
    assert exch(gzip.compress(b"\x00\x01\x02" * 10), "gzip")["resp_body_state"] == "binary"
    data = gzip.compress(bytes(range(32, 120)) * 5000)  # decoded well above 65536 raw
    big = gzip.compress(io.BytesIO(b"".join(str(i).encode() + b" " for i in range(60000))).read())
    e = exch(big, "gzip")
    assert e["resp_body_state"] == "readable" and e["resp_body_truncated"] is True
    assert len(e["resp_body_decoded"].encode()) <= recorder.RESP_BODY_MAX
    assert data  # keeps the module honest about unused names


def test_c48_a_character_cut_at_the_limit_is_not_binary() -> None:
    body = b"a" * (recorder.RESP_BODY_MAX - 1) + "é".encode() + b"tail"
    e = exch(body)
    assert e["resp_body_state"] == "readable" and e["resp_body_truncated"] is True


def test_c45_oracles_still_read_the_head_unchanged() -> None:
    e = exch(HTML)
    assert e["resp_body_head"] == HTML.decode()
    g = exch(gzip.compress(HTML), "gzip")
    assert g["resp_body_head"] == gzip.compress(HTML).decode("utf-8", errors="replace")


# -- criteria 49-51: one quote in one run ------------------------------------------------------


def ex(body: str = "", state: str = "readable", cut: bool = False, **more: Any) -> dict[str, Any]:
    e = {"method": "GET", "path": "/search", "resp_body_head": body, "resp_body_state": state}
    return {**e, "resp_body_truncated": cut, **more}


def one(quote: str, exchanges: Any, mask: Any = lambda t: t) -> tuple[str, str | None]:
    return q.check_run(quote, "GET", "/search", exchanges, mask)


def test_c49_whitespace_is_normalised_and_case_is_kept() -> None:
    body = "x You have an error\n   in your SQL syntax y"
    assert one("You have an error  in your SQL syntax", [ex(body)]) == ("found", None)
    assert one("YOU HAVE an error in your SQL syntax", [ex(body)]) == ("not_found", None)


def test_c49_decoded_text_wins_over_the_head_and_the_query_is_ignored() -> None:
    e = ex("junk", resp_body_decoded="the quoted text is here")
    assert one("the quoted text", [e]) == ("found", None)
    assert q.check_run("the quoted text", "GET", "/search?x=1", [e], lambda t: t)[0] == "found"


def test_c49_the_quote_is_masked_like_the_body() -> None:
    mask = Redactor()
    mask.add("sekrit-value-123")
    body = "token sekrit-value-123 here"
    assert one("token sekrit-value-123", [ex(mask.text(body))], mask.text) == ("found", None)


def test_c50_states() -> None:
    long = "a" * 70000 + " NEEDLE-in-the-tail"
    cut = ex(long[:65536], cut=True)
    assert one("NEEDLE-in-the-tail", [cut]) == ("not_assessed", "body_truncated")
    assert one("a" * 40, [cut]) == ("found", None)  # found even in a truncated body
    assert one("absent text here", [ex("x" * 2048)]) == ("not_found", None)
    assert one("absent text here", [ex("", "binary")]) == ("not_assessed", "body_binary")
    assert one("absent text here", [ex("", "encoding_stacked")]) == (
        "not_assessed",
        "encoding_stacked",
    )
    assert one("absent text here", [ex("", "encoding_unsupported")])[1] == "encoding_unsupported"
    assert one("absent text here", [ex("", "unreadable")])[1] == "body_unreadable"
    assert one("absent text here", []) == ("not_assessed", "no_exchange_at_location")
    other = {**ex("absent text here"), "method": "POST"}
    assert one("absent text here", [other]) == ("not_assessed", "no_exchange_at_location")
    assert one("absent text here", None) == ("not_assessed", "not_recorded")


def test_c50_one_exchange_holding_the_quote_beats_an_unreadable_one() -> None:
    assert one("needle here ok", [ex("", "binary"), ex("a needle here ok b")]) == ("found", None)


def test_c51_run_precedence_is_fail_closed() -> None:
    f, n, a = ("found", None), ("not_found", None), ("not_assessed", "body_truncated")
    assert q.combine([f, f, n]) == n
    assert q.combine([f, f, a]) == a
    assert q.combine([a, n]) == n
    assert q.combine([f, f, f]) == f


def test_c51_candidate_result_shape_and_no_quote_text() -> None:
    runs = [[ex("You have an error in your SQL syntax")]] * 2
    ev = [GOOD, {**GOOD, "quote": "totally absent quote"}]
    got = q.check_candidate(ev, runs, lambda t: t)
    assert got["result"] == "not_found" and got["checked"] == 2
    assert (got["found"], got["not_found"], got["not_assessed"]) == (1, 1, 0)
    assert got["items"][0] == {"method": "GET", "path": "/search", "state": "found", "detail": None}
    assert "SQL" not in json.dumps(got) and "absent" not in json.dumps(got)
    assert q.check_candidate([GOOD, ev[1]], [[ex("")], None], lambda t: t)["result"] == "not_found"
    mixed = q.check_candidate(
        [GOOD, GOOD], [[ex("You have an error in your SQL syntax")], [ex("", "binary")]], str
    )
    assert mixed["result"] == "not_assessed"
    assert q.check_candidate([], runs, str)["result"] == "none_given"


# -- criteria 52-56: through the hunt -----------------------------------------------------------


def cand(evidence: list[dict[str, str]]) -> Candidate:
    c = validate(args(evidence=evidence), BASE)
    assert isinstance(c, Candidate)
    return c


def outcome_for(c: Candidate, recording: Any, marked: bool = True, rcs: tuple[int, ...] = (0, 0)):
    records = [RunRecord(i + 1, rc, False, "n", marked) for i, rc in enumerate(rcs)]
    replay = ReplayResult(reproduced=[(c, "p.sh")], records={c.id: records})
    return Outcome("ran", replay=replay, recording=recording)


def rec(c: Candidate, body: str, rounds: tuple[int, ...] = (1, 2)) -> list[dict[str, Any]]:
    return [{**ex(body), "label": f"{c.id}:{r}"} for r in rounds]


def test_c49_only_passing_runs_and_only_their_labels_are_read() -> None:
    c = cand([GOOD])
    out = outcome_for(c, rec(c, "You have an error in your SQL syntax"), rcs=(0, 1))
    assert run_quotes(out, str)[c.id]["result"] == "found"
    stray = [{**ex("other"), "label": "live"}, *rec(c, "You have an error in your SQL syntax")]
    assert run_quotes(outcome_for(c, stray), str)[c.id]["result"] == "found"
    live_only = [{**ex("You have an error in your SQL syntax"), "label": "live"}]
    assert run_quotes(outcome_for(c, live_only), str)[c.id]["result"] == "not_assessed"


def test_c51_a_candidate_with_no_quote_gets_none_given() -> None:
    c = cand([])
    got = run_quotes(outcome_for(c, rec(c, "x")), str)[c.id]
    assert got["result"] == "none_given" and got["checked"] == 0 and got["items"] == []


def test_c54_not_recorded_is_never_not_found() -> None:
    c = cand([GOOD])
    for out in (outcome_for(c, None), outcome_for(c, rec(c, "x"), marked=False)):
        got = run_quotes(out, str)[c.id]
        assert got["result"] == "not_assessed" and got["items"][0]["detail"] == "not_recorded"


def test_c55_counts_over_reproduced_candidates() -> None:
    a, b = cand([GOOD]), validate(args(title="u", cwe="CWE-79"), BASE)
    assert isinstance(b, Candidate)
    out = outcome_for(a, rec(a, "You have an error in your SQL syntax"))
    out.replay.reproduced.append((b, "q.sh"))  # type: ignore[union-attr]
    out.replay.records[b.id] = [RunRecord(1, 0, False, "n", True)]  # type: ignore[union-attr]
    out.quotes = run_quotes(out, str)
    assert quote_counts(out) == {"found": 1, "not_found": 0, "not_assessed": 0, "none_given": 1}


def test_c52_labels() -> None:
    f = {"result": "found", "checked": 2, "found": 2}
    assert q.label(f) == "quotes: 2/2 found"
    assert (
        q.label({"result": "not_found", "not_found": 1}) == "quotes: 1 not found in the recording"
    )
    na = {"result": "not_assessed", "items": [{"detail": "body_binary"}]}
    assert q.label(na) == "quotes: not assessed (body_binary)"
    assert q.label({"result": "none_given"}) == "" and q.label(None) == ""


def document(quotes: dict[str, Any] | None) -> dict[str, Any]:
    c = cand([GOOD])
    findings = merge_reproduced([], [(c, "p.sh")], quotes={c.id: quotes} if quotes else None)
    return {
        "findings": findings,
        "coverage": [],
        "tools": [],
        "target": {},
        "run": {"exit_code": 0},
    }


def test_c52_the_label_changes_nothing_else() -> None:
    plain = document(None)
    for result in ("found", "not_found", "not_assessed"):
        marked = document({"result": result, "checked": 1, "found": 0, "not_found": 0,
                           "not_assessed": 0, "items": []})  # fmt: skip
        pf, mf = plain["findings"][0], marked["findings"][0]
        assert {k: v for k, v in mf.items() if k != "poc"} == {
            k: v for k, v in pf.items() if k != "poc"
        }
        assert {k: v for k, v in mf["poc"].items() if k != "quotes"} == pf["poc"]
        assert json.dumps(to_sarif(marked), sort_keys=True) == json.dumps(
            to_sarif(plain), sort_keys=True
        )
        assert priority(mf) == priority(pf)


def test_c52_the_summary_note_and_the_report_view_carry_the_label() -> None:
    from assay.hunt.run import _flaky_note
    from assay.report.groups import QUOTES_PROVES

    c = cand([GOOD])
    out = outcome_for(c, rec(c, "You have an error in your SQL syntax"))
    out.quotes = run_quotes(out, str)
    assert "quotes: 1/1 found" in _flaky_note(out, c.id)
    assert "not that the exploit works" in QUOTES_PROVES  # criterion 53


def test_c56_the_check_reads_only_the_recorder() -> None:
    import inspect

    src = inspect.getsource(q) + inspect.getsource(run_quotes)
    for word in ("commands.log", "stdout", "anthropic", "openai", "complete("):
        assert word not in src
