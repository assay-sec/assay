"""sqlmap-dast S1 (criteria 1-16): the pure core. Written from the plan's criteria; the parser
reads REAL sqlmap 1.10.11 output recorded against the juice-shop container
(tests/fixtures/sqlmap)."""

from __future__ import annotations

import pytest

from assay import severity
from assay.config import OPT_IN_TOOLS, TOOLS, SqlmapConfig, UsageError, default_tools, parse_tools
from assay.merge import link_sqli, merge_by_id
from assay.model import Finding, Source, finding_id
from assay.tools import sqlmap as sm
from tests.conftest import fixture

BASE = "http://juice-shop:3000"
SEARCH = "http://juice-shop:3000/rest/products/search?q=apple"
INJECTABLE = fixture("sqlmap", "juice-shop-search-injectable.txt")
CLEAN = fixture("sqlmap", "juice-shop-search-clean.txt")
ZAP_URLS = fixture("sqlmap", "zap-urls-juice-shop.txt")


def _target(url: str = SEARCH, params: tuple[str, ...] = ("q",)) -> sm.Target:
    return sm.Target(url, params)


# -- criteria 1-5: the argv ---------------------------------------------------------------------


def test_c1_exact_argv() -> None:
    assert sm.build_argv(_target(), sm.Limits(1, 1)) == [
        "-u", SEARCH, "-p", "q", "--batch", "--level", "1", "--risk", "1", "--threads", "1",
        "--flush-session", "--ignore-redirects", "--disable-coloring", "--time-sec", "5",
        "--timeout", "10", "--retries", "1", "--output-dir=/tmp/assay-sqlmap",
    ]  # fmt: skip


def test_c1_session_uses_a_request_file_and_no_url() -> None:
    argv = sm.build_argv(_target(), sm.Limits(1, 1), session=True)
    assert argv[:2] == ["-r", "/tmp/assay-request.txt"]
    assert SEARCH not in argv and "-u" not in argv
    sm.check_argv(argv, BASE, target_url=SEARCH)


FORBIDDEN_22 = [
    "--dump", "--dump-all", "--os-shell", "--os-cmd", "--os-pwn", "--file-read", "--file-write",
    "--passwords", "--sql-shell", "--priv-esc", "--tables", "--columns", "--search", "--dbs",
    "--users", "--tamper", "--random-agent", "--crawl", "--forms", "--proxy", "-m", "-g",
]  # fmt: skip


def test_c2_the_22_forbidden_flags_are_the_module_list() -> None:
    assert sorted(sm.FORBIDDEN_FLAGS) == sorted(FORBIDDEN_22)


@pytest.mark.parametrize("flag", [*FORBIDDEN_22, "--dump-a", "--os-s", "--batch=1"])
def test_c2_forbidden_and_abbreviated_flags_are_refused(flag: str) -> None:
    argv = sm.build_argv(_target(), sm.Limits(1, 1))
    with pytest.raises(sm.ArgvRefused) as refused:
        sm.check_argv([*argv, flag], BASE)
    assert flag in str(refused.value)


def test_c2_a_good_argv_with_level_accepted() -> None:
    sm.check_argv(sm.build_argv(_target(), sm.Limits(3, 3)), BASE)


def test_c3_allowlist_is_closed_and_matches_the_builder() -> None:
    # 13 of the plan + --output-dir + --force-ssl (AD-195) + --data (AD-316)
    assert len(sm.ALLOWED_FLAGS) == 16
    emitted: set[str] = set()
    for session in (False, True):
        argv = sm.build_argv(_target(), sm.Limits(2, 2), session=session)
        sm.check_argv(argv, BASE, target_url=SEARCH)
        emitted |= {a.split("=")[0] for a in argv if a.startswith("-")}
    https = sm.Target("https://juice-shop:3000/x?a=1", ("a",))
    argv = sm.build_argv(https, sm.Limits(), session=True)
    sm.check_argv(argv, "https://juice-shop:3000", target_url=https.url)
    emitted |= {a.split("=")[0] for a in argv if a.startswith("-")}
    body = sm.Target(BASE + "/x", ("a",), body='{"a": "1"}')  # AD-316
    emitted |= {a.split("=")[0] for a in sm.build_argv(body, sm.Limits()) if a[:1] == "-"}
    assert emitted == set(sm.ALLOWED_FLAGS)
    with pytest.raises(sm.ArgvRefused):
        sm.check_argv([*sm.build_argv(_target(), sm.Limits()), "--zzz"], BASE)


def test_p5_force_ssl_only_for_an_https_target_with_a_session() -> None:
    https = sm.Target("https://juice-shop:3000/x?a=1", ("a",))
    assert "--force-ssl" in sm.build_argv(https, sm.Limits(), session=True)
    assert "--force-ssl" not in sm.build_argv(https, sm.Limits())  # -u keeps the scheme itself
    assert "--force-ssl" not in sm.build_argv(_target(), sm.Limits(), session=True)  # http
    assert "--force-ssl" not in sm.build_argv(https, sm.Limits(), session=True, poc=True)
    with pytest.raises(sm.ArgvRefused):  # a https url under an http base is still refused
        sm.check_argv(sm.build_argv(https, sm.Limits()), BASE)


def test_c3_values_are_fixed_or_in_range() -> None:
    good = sm.build_argv(_target(), sm.Limits())
    for flag, bad in (("--threads", "2"), ("--time-sec", "30"), ("--level", "6"), ("--risk", "4")):
        argv = list(good)
        argv[argv.index(flag) + 1] = bad
        with pytest.raises(sm.ArgvRefused):
            sm.check_argv(argv, BASE)


@pytest.mark.parametrize(
    "url,ok",
    [
        ("http://juice-shop:3000/x?a=1", True),
        ("http://juice-shop:3001/x?a=1", False),
        ("http://juice-shop.evil:3000/x?a=1", False),
        ("https://juice-shop:3000/x?a=1", False),
        ("http://127.0.0.1:3000/x?a=1", False),
        ("http://user@juice-shop:3000/x?a=1", False),
    ],
)
def test_c4_url_must_be_under_base_url(url: str, ok: bool) -> None:
    argv = sm.build_argv(sm.Target(url, ("a",)), sm.Limits())
    if ok:
        sm.check_argv(argv, BASE)
    else:
        with pytest.raises(sm.ArgvRefused):
            sm.check_argv(argv, BASE)


def test_p7_r_is_fixed_to_the_request_file_and_p_takes_only_plain_names() -> None:
    good = sm.build_argv(_target(), sm.Limits(), session=True)
    other = list(good)
    other[1] = "/etc/passwd"
    with pytest.raises(sm.ArgvRefused, match="-r is fixed"):
        sm.check_argv(other, BASE, target_url=SEARCH)
    base = sm.build_argv(_target(), sm.Limits())
    for bad in ("q;id", "q p", "$(id)", "q,", "", "a|b", "--dump", "-x", "q`id`"):
        argv = list(base)
        argv[argv.index("-p") + 1] = bad
        with pytest.raises(sm.ArgvRefused):
            sm.check_argv(argv, BASE)
    argv = list(base)
    argv[argv.index("-p") + 1] = "a.b,c[0],d_e-f"
    sm.check_argv(argv, BASE)


def test_c4_request_file_url_is_checked_too() -> None:
    argv = sm.build_argv(_target(), sm.Limits(), session=True)
    with pytest.raises(sm.ArgvRefused):
        sm.check_argv(argv, BASE, target_url="http://other:3000/x?a=1")
    with pytest.raises(sm.ArgvRefused):
        sm.check_argv(argv, BASE)


@pytest.mark.parametrize("field,value", [("level", 0), ("level", 6), ("risk", 0), ("risk", 4)])
def test_c5_config_rejects_out_of_range(field: str, value: int) -> None:
    with pytest.raises(ValueError):
        SqlmapConfig(**{field: value})


def test_c5_level_3_risk_3_accepted_and_the_default_risk_is_low() -> None:
    assert SqlmapConfig(level=3, risk=3).level == 3
    d = SqlmapConfig()
    # level 2 since AD-194: level 1 missed the juice-shop search injection, risk is always 1
    assert (d.level, d.risk, d.max_targets, d.target_seconds, d.total_seconds) == (
        2,
        1,
        10,
        300,
        1800,
    )


def test_opt_in_is_never_in_the_default_tools() -> None:
    assert (
        OPT_IN_TOOLS
        == (
            "codeql",
            "sqlmap",
            "params",
            "dalfox",
            "opengrep",
            "checkov",
            "kube-linter",
            "controls",
            "licenses",
            "canary",
        )
        and "sqlmap" in TOOLS
    )
    assert (
        "sqlmap" not in default_tools() and len(default_tools()) == 10
    )  # codeql moved to opt-in; agent-config, zizmor and osv are defaults
    assert parse_tools("sqlmap") == ["sqlmap"]
    with pytest.raises(UsageError, match="bogus"):
        parse_tools("sqlmap,bogus")


# -- criteria 6-7: targets ----------------------------------------------------------------------


def test_c6_targets_from_the_recorded_zap_list() -> None:
    sel = sm.select_targets(ZAP_URLS, BASE, 10)
    keys = [(t.path, t.params) for t in sel.targets]
    assert ("/rest/products/search", ("q",)) in keys
    assert ("/api/Challenges/", ("name",)) in keys
    # one target per (path, parameter): the 43 socket.io URLs give EIO, sid, t and transport
    sockets = [k for k in keys if k[0] == "/socket.io/"]
    assert sockets == [("/socket.io/", (n,)) for n in ("EIO", "sid", "t", "transport")]
    assert len(keys) == 6 and all(len(p) == 1 for _, p in keys)
    assert all("?" in t.url for t in sel.targets)
    assert keys == sorted(keys)
    assert sel.skipped == [] and sel.unsafe == []


def test_c6_off_origin_ignored_and_cap_names_the_skipped() -> None:
    text = (
        "http://other:3000/a?b=1\nhttp://juice-shop:3000/a?b=1\nhttp://juice-shop:3000/c?d=1\n"
        "http://juice-shop:3000/e?f=1\nhttp://juice-shop:3000/plain\nhttp://juice-shop:3000/g?h=1#frag\n"
        "http://u@juice-shop:3000/i?j=1\n"
    )
    sel = sm.select_targets(text, BASE, 1)
    assert [t.path for t in sel.targets] == ["/a"]
    assert [t.path for t in sel.skipped] == ["/c", "/e"]
    assert sel.off_origin == 1
    assert sel.ignored >= 2  # no query, a fragment, user info (also counted as off origin)


def test_c7_empty_value_is_sent_as_1() -> None:
    assert (
        sm.select_targets("http://juice-shop:3000/s?q=\n", BASE, 5).targets[0].url.endswith("?q=1")
    )


def test_p3_every_parameter_is_its_own_target_so_none_is_left_untested() -> None:
    many = "&".join(f"p{i:02d}=x" for i in range(10))
    sel = sm.select_targets(f"http://juice-shop:3000/m?{many}\n", BASE, 20)
    assert [t.params for t in sel.targets] == [(f"p{i:02d}",) for i in range(10)]
    for t in sel.targets:  # -p holds exactly one name, the other parameters stay in the URL
        argv = sm.build_argv(t, sm.Limits())
        assert argv[argv.index("-p") + 1] == t.params[0] and "," not in t.params[0]
        assert t.url.count("=x") == 10
    capped = sm.select_targets(f"http://juice-shop:3000/m?{many}\n", BASE, 4)
    assert len(capped.targets) == 4
    assert [t.params for t in capped.skipped] == [(f"p{i:02d}",) for i in range(4, 10)]


def test_p4_an_unsafe_parameter_name_is_skipped_and_named_the_others_are_still_targets() -> None:
    sel = sm.select_targets("http://juice-shop:3000/a?--dump=1&q=2&-x=3&ok=4\n", BASE, 5)
    assert [t.params for t in sel.targets] == [("ok",), ("q",)]
    assert sel.unsafe == [("/a", "--dump"), ("/a", "-x")]
    for t in sel.targets:
        sm.check_argv(sm.build_argv(t, sm.Limits()), BASE)
    only = sm.select_targets("http://juice-shop:3000/a?--dump=1\n", BASE, 5)
    assert only.targets == [] and only.unsafe == [("/a", "--dump")]


# -- criteria 8-10: the parser on real output ---------------------------------------------------


def test_c8_parses_the_real_injectable_output() -> None:
    parsed = sm.parse_output(INJECTABLE)
    assert parsed.verdict == "injectable" and parsed.dbms == "SQLite"
    assert parsed.version == "1.10.11" and parsed.requests == 186
    (point,) = parsed.points
    assert (point.parameter, point.place) == ("q", "GET")
    assert [t.type for t in point.techniques] == ["boolean-based blind", "error-based"]
    assert point.techniques[0].title == "AND boolean-based blind - WHERE or HAVING clause"
    assert point.techniques[0].payload.startswith("q=1%' AND ")


def test_c9_parses_the_real_clean_output() -> None:
    parsed = sm.parse_output(CLEAN)
    assert parsed.verdict == "not_injectable" and parsed.points == ()


def test_c8_the_injectable_run_with_mid_run_timeouts_stays_injectable_and_names_them() -> None:
    parsed = sm.parse_output(INJECTABLE)  # the real run has [CRITICAL] connection timed out
    assert parsed.verdict == "injectable" and len(parsed.points) == 1
    assert "connection timed out to the target URL (x2)" in parsed.problems
    assert "target or WAF/IPS dropping requests" in parsed.problems


def test_p1_the_real_clean_run_has_only_500s_and_stays_clean() -> None:
    parsed = sm.parse_output(CLEAN)  # `HTTP error codes: 500 ... 39 times` and nothing else
    assert parsed.verdict == "not_injectable" and parsed.problems == ()


STARVED = CLEAN.replace(
    "[13:15:14] [WARNING] GET parameter 'q' does not seem to be injectable",
    "[13:15:13] [CRITICAL] connection timed out to the target URL. sqlmap is going to retry\n\n"
    "[13:15:13] [CRITICAL] connection timed out to the target URL\n\n"
    "[13:15:14] [WARNING] GET parameter 'q' does not seem to be injectable",
)


def test_p1_a_clean_verdict_after_connection_errors_is_incomplete_not_clean() -> None:
    assert STARVED != CLEAN
    parsed = sm.parse_output(STARVED)
    assert parsed.verdict == "incomplete" and parsed.points == ()
    assert parsed.problems == ("connection timed out to the target URL (x2)",)


@pytest.mark.parametrize(
    "line,label",
    [
        ("[13:15:13] [CRITICAL] unable to connect to the target URL", "unable to connect"),
        ("[13:15:13] [ERROR] something broke", "something broke"),
        (
            "[13:15:13] [WARNING] there is a possibility that the target (or WAF/IPS) is dropping "
            "'suspicious' requests",
            "WAF/IPS",
        ),
        ("[13:15:13] [CRITICAL] WAF/IPS identified as 'X'", "WAF/IPS identified"),
    ],
)
def test_p1_each_kind_of_starved_run_is_incomplete(line: str, label: str) -> None:
    text = CLEAN.replace(
        "[13:15:14] [WARNING] GET parameter", f"{line}\n\n[13:15:14] [WARNING] GET"
    )
    parsed = sm.parse_output(text)
    assert parsed.verdict == "incomplete" and label in parsed.problems[0]


@pytest.mark.parametrize("code,flagged", [(429, True), (403, True), (503, True), (502, True),
                                          (500, False), (404, False)])  # fmt: skip
def test_p1_http_error_codes_that_mean_throttling_or_an_unavailable_server(
    code: int, flagged: bool
) -> None:
    text = CLEAN.replace("500 (Internal Server Error) - 39 times", f"{code} (Some Text) - 7 times")
    parsed = sm.parse_output(text)
    assert (parsed.verdict == "incomplete") is flagged
    if flagged:
        assert parsed.problems == (f"HTTP {code} (x7)",)


def _without(text: str, needle: str) -> str:
    return "\n".join(line for line in text.splitlines() if needle not in line)


@pytest.mark.parametrize(
    "text",
    [
        "",
        INJECTABLE.replace("{1.10.11#pip}", "{1.11.0#pip}"),
        _without(INJECTABLE, "identified the following injection point(s)"),
        _without(CLEAN, "do not appear to be injectable"),
        "{1.10.11#pip}\n[*] starting @ 1\n[CRITICAL] unable to connect to the target URL\n"
        "[*] ending @ 2\n",
        INJECTABLE.split("[*] ending")[0],  # a truncated run
    ],
)
def test_c10_unknown_output_is_a_loud_error(text: str) -> None:
    with pytest.raises(ValueError, match="unrecognised sqlmap output"):
        sm.parse_output(text)


# -- criteria 11-14: findings and PoC -----------------------------------------------------------


def _findings(text: str = INJECTABLE, session: bool = False):
    return sm.to_findings(sm.parse_output(text), _target(), sm.Limits(), session=session)


def test_c11_the_finding() -> None:
    (f,), _ = _findings()
    assert (f.kind, f.rule_id, f.cwe, f.severity) == ("dast", "sqlmap-sqli", ["CWE-89"], "high")
    assert f.sources == [Source("sqlmap", "sqlmap-sqli")]
    assert f.location == {"method": "GET", "url": SEARCH, "param": "q"}
    assert f.id == finding_id("dast", ["GET", "/rest/products/search", "q", "sqlmap-sqli"])
    assert severity.sqlmap() == "high"


def test_c12_state_rule() -> None:
    (f,), _ = _findings()
    assert f.state == "confirmed"
    only_boolean = sm.Point("q", "GET", (sm.Technique("boolean-based blind", "t", "p"),))
    assert sm.is_confirmed(only_boolean) is False
    for kind in ("error-based", "UNION query"):
        assert sm.is_confirmed(sm.Point("q", "GET", (sm.Technique(kind, "t", "p"),)))
    # AD-193: time-based blind alone can be a slow or loaded target; it supersedes AD-189
    time_only = sm.Point("q", "GET", (sm.Technique("time-based blind", "t", "p"),))
    assert sm.is_confirmed(time_only) is False
    assert sm.is_confirmed(
        sm.Point("q", "GET", (*time_only.techniques, sm.Technique("boolean-based blind", "t", "p")))
    )
    two = sm.Point("q", "GET", (sm.Technique("boolean-based blind", "t", "p"),
                                sm.Technique("stacked queries", "t", "p")))  # fmt: skip
    assert sm.is_confirmed(two)


def test_p7_to_findings_state_follows_the_points() -> None:
    def state(*kinds: str) -> str:
        point = sm.Point("q", "GET", tuple(sm.Technique(k, "t", "p") for k in kinds))
        parsed = sm.Parsed("injectable", (point,), "SQLite", 5, "1.10.11")
        return sm.to_findings(parsed, _target(), sm.Limits())[0][0].state

    assert state("boolean-based blind") == "needs_validation"
    assert state("time-based blind") == "needs_validation"
    assert state("error-based") == "confirmed"
    assert state("UNION query") == "confirmed"
    assert state("time-based blind", "boolean-based blind") == "confirmed"


def test_c13_evidence() -> None:
    (f,), _ = _findings()
    assert f.evidence.startswith("param q (GET); DBMS SQLite; boolean-based blind: q=1%' AND ")
    assert "; error-based: " in f.evidence and len(f.evidence) <= 500
    long = sm.Point("q", "GET", (sm.Technique("error-based", "t", "x" * 900),))
    assert len(sm.evidence_text(long, "SQLite")) == 500


def test_c14_poc() -> None:
    (f,), files = _findings()
    assert f.poc == {"path": f"dast/sqlmap/poc-{f.id}.sh", "replayed": False}
    text = files[f.poc["path"]]
    lines = text.splitlines()
    assert lines[0] == "#!/bin/sh" and "attack box" in lines[1]
    assert lines[-1].startswith(
        "sqlmap -u 'http://juice-shop:3000/rest/products/search?q=apple' -p q --batch"
    )
    assert lines[-1].endswith("--output-dir=/work/sqlmap-poc")
    sm.check_argv(sm.build_argv(_target(), sm.Limits(), poc=True), BASE)


def test_c14_poc_with_a_session_holds_a_placeholder_not_the_value() -> None:
    (f,), files = _findings(session=True)
    text = files[f.poc["path"]]
    assert '-H "$ASSAY_SESSION_HEADER"' in text and "Bearer" not in text
    sm.check_argv(sm.build_argv(_target(), sm.Limits(), session=True, poc=True), BASE)
    with pytest.raises(sm.ArgvRefused):
        sm.check_argv([*sm.build_argv(_target(), sm.Limits()), "-H", "Authorization: x"], BASE)


# -- criteria 15-16: merge with ZAP and Nuclei --------------------------------------------------


def _zap(param: str | None = "q", path: str = "/rest/products/search", cwe: str = "CWE-89"):
    url = f"http://juice-shop:3000{path}?q=a"
    return Finding(
        id=finding_id("dast", ["GET", path, param or "", "40018"]),
        kind="dast", severity="high", state="needs_validation", title="SQL Injection",
        rule_id="40018", sources=[Source("zap", "40018")],
        location={"method": "GET", "url": url, "param": param}, cwe=[cwe], evidence="zap evidence",
    )  # fmt: skip


def _nuclei(path: str = "/rest/products/search"):
    f = _zap(None, path)
    f.id, f.rule_id, f.severity = "n" * 16, "sqli-t", "medium"
    f.sources = [Source("nuclei", "sqli-t")]
    return f


def test_c15_same_point_is_one_finding_with_two_sources() -> None:
    zap = _zap()
    (mine,), _ = _findings()
    merged = merge_by_id(link_sqli([zap, mine]))
    assert len(merged) == 1
    (m,) = merged
    assert m.id == zap.id  # the ZAP id is the one that survives; the formula is untouched
    assert [s.tool for s in m.sources] == ["zap", "sqlmap"]
    assert m.state == "confirmed" and m.severity == "high"
    assert m.poc is not None and m.poc["replayed"] is False
    assert m.evidence.startswith("param q (GET); DBMS SQLite;") and "| zap evidence" in m.evidence


def test_c15_nuclei_without_a_param_matches_by_path() -> None:
    nuclei = _nuclei()
    (mine,), _ = _findings()
    merged = merge_by_id(link_sqli([nuclei, mine]))
    assert len(merged) == 1 and {s.tool for s in merged[0].sources} == {"nuclei", "sqlmap"}


@pytest.mark.parametrize(
    "other",
    [_zap(path="/other"), _zap(param="x"), _zap(cwe="CWE-79")],
)
def test_c15_other_place_param_or_cwe_stays_two_findings(other: Finding) -> None:
    (mine,), _ = _findings()
    assert len(merge_by_id(link_sqli([other, mine]))) == 2


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE"])
def test_p7_a_finding_that_differs_only_in_the_method_is_not_merged(method: str) -> None:
    other = _zap()  # same path, same param, same CWE: only the method differs
    other.location = {**other.location, "method": method}
    (mine,), _ = _findings()
    mine_id = mine.id
    linked = link_sqli([other, mine])
    assert mine.id == mine_id != other.id and len(merge_by_id(linked)) == 2
    paramless = _nuclei()
    paramless.location = {**paramless.location, "method": method}
    (mine2,), _ = _findings()
    assert len(merge_by_id(link_sqli([paramless, mine2]))) == 2
    same = _zap()
    same.location = {**same.location, "method": "get"}  # case does not matter
    (mine3,), _ = _findings()
    assert len(merge_by_id(link_sqli([same, mine3]))) == 1


def test_c15_a_paramless_finding_is_adopted_once_so_no_param_is_lost() -> None:
    nuclei = _nuclei()
    a, b = (
        Finding(
            **{
                **_findings()[0][0].__dict__,
                "location": {"method": "GET", "url": SEARCH, "param": p},
            }
        )
        for p in ("a", "b")
    )
    merged = merge_by_id(link_sqli([nuclei, a, b]))
    assert len(merged) == 2


def test_c16_poc_is_kept_from_the_second_finding_and_the_first_wins() -> None:
    one, two = _zap(), _zap()
    two.poc = {"path": "p2", "replayed": False}
    assert merge_by_id([one, two])[0].poc == {"path": "p2", "replayed": False}
    one, two = _zap(), _zap()
    one.poc, two.poc = {"path": "p1", "replayed": True}, {"path": "p2", "replayed": False}
    assert merge_by_id([one, two])[0].poc == {"path": "p1", "replayed": True}
