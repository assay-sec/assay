"""oob-canary S2 (criteria 13-27): one request per URL-like parameter, replayed once. The pure rules
(`assay.tools.canary`) are tested from the plan's values; the stage runs against the fake Docker of
tests/test_oc_s1.py (Docker is not usable on the build machine)."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from assay.config import CanaryConfig, RunRecipe
from assay.dynamic import canary_stage
from assay.dynamic.canary_stage import Clock
from assay.dynamic.login import Session
from assay.dynamic.recipe import Compose
from assay.dynamic.target import TargetStack
from assay.model import finding_id
from assay.redact import Redactor
from assay.runner import Outcome
from assay.tools import canary as cy
from assay.tools.base import ToolRun
from tests.test_oc_s1 import PROBE_IP, CanaryDocker, _scan
from tests.test_s5_dynamic import FakeClock, entry

BASE = "http://web:80"
WEB = "172.20.0.3"


def _select(urls: str, cap: int = 30) -> cy.Selection:
    return cy.select_params(urls, BASE, cap)


def _kept(urls: str) -> list[tuple[str, str]]:
    return [(c.path, c.name) for c in _select(urls).candidates]


# -- criterion 13: which parameters --------------------------------------------------------------


@pytest.mark.parametrize(
    ("query", "kept"),
    [
        ("redirect_to=/home", True),
        ("imageUrl=x", True),
        ("q=http%3A%2F%2Fa.example%2Fx", True),
        ("q=http://a.example", True),
        ("q=apple", False),
        ("curly=1", False),
        ("urlencoded=1", False),
        ("path=../x", False),
        ("returnURL=1", True),
        ("callback-url=1", True),
        ("file.src=1", True),
        ("q=ftp://a.example", False),
        ("q=http://", False),
    ],
)
def test_c13_name_words_and_url_values(query: str, kept: bool) -> None:
    assert bool(_kept(f"{BASE}/p?{query}")) is kept


def test_c13_name_words_split_on_separators_and_camel_case() -> None:
    assert cy.name_words("imageUrl") == ["image", "url"]
    assert cy.name_words("redirect_to") == ["redirect", "to"]
    assert cy.name_words("a-b.cD") == ["a", "b", "c", "d"]
    assert cy.name_words("urlencoded") == ["urlencoded"]


def test_c13_an_empty_value_is_not_a_reason_to_skip() -> None:
    assert _kept(f"{BASE}/p?url=") == [("/p", "url")]


def test_c13_one_candidate_per_path_and_name_sorted() -> None:
    urls = f"{BASE}/b?url=2&x=1\n{BASE}/a?url=1\n{BASE}/a?url=9&link=3\n{BASE}/nothing\n"
    assert _kept(urls) == [("/a", "link"), ("/a", "url"), ("/b", "url")]


# -- criterion 14: skips by reason ---------------------------------------------------------------


def test_c14_off_origin_and_unsafe_names_are_counted_and_the_rest_stay() -> None:
    urls = "http://other:3000/p?url=1\n" + f"{BASE}/p?%0aurl=1&link=2\n"
    sel = _select(urls)
    assert sel.skipped == {"off_origin": 1, "unsafe_name": 1}
    assert [(c.path, c.name) for c in sel.candidates] == [("/p", "link")]
    assert sel.unsafe == [("/p", "%0aurl")]


def test_c14_a_fragment_or_user_info_skips_the_url() -> None:
    sel = _select(f"{BASE}/p?url=1#frag\nhttp://u:p@web:80/q?url=1\n")
    assert sel.candidates == []
    assert sel.skipped == {"fragment_or_userinfo": 2}


def test_c14_a_name_that_starts_with_a_dash_is_unsafe() -> None:
    assert _select(f"{BASE}/p?-url=1").skipped == {"unsafe_name": 1}


# -- criterion 15: the cap -----------------------------------------------------------------------


def test_c15_45_candidates_30_tested_15_named() -> None:
    urls = "\n".join(f"{BASE}/p{i:02d}?url=1" for i in range(45))
    sel = _select(urls, 30)
    assert len(sel.candidates) == 30 and len(sel.skipped_cap) == 15
    assert sel.candidates[0].path == "/p00" and sel.skipped_cap[0].path == "/p30"


# -- criterion 16: the request -------------------------------------------------------------------


def test_c16_the_request_path_replaces_exactly_one_value_and_keeps_the_rest() -> None:
    (cand,) = _select(f"{BASE}/proxy?url=example.com&x=1").candidates
    path = cy.request_path(cand, "TOKEN")
    assert path == "/proxy?url=http%3A%2F%2Fassay-canary%3A8080%2Fc%2FTOKEN&x=1"
    assert parse_qs(urlsplit(path).query)["url"] == ["http://assay-canary:8080/c/TOKEN"]


def test_c16_a_repeated_name_replaces_the_first_pair_only() -> None:
    (cand,) = _select(f"{BASE}/p?url=a&url=b").candidates
    assert cy.request_path(cand, "T").count("assay-canary") == 1


def test_c16_the_token_is_22_url_safe_characters_never_repeated() -> None:
    tokens = {cy.mint_token() for _ in range(200)}
    assert len(tokens) == 200
    assert all(
        len(t) == 22
        and set(t) <= set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")
        for t in tokens
    )


# -- the stage, against the fake -----------------------------------------------------------------

FETCH = f"{BASE}/fetch?url=example.com&x=1\n"


def _stack(docker: CanaryDocker, tmp_path: Path, clock: FakeClock, **cfg: int) -> tuple:
    recipe = RunRecipe(compose="c.yaml", base_url=BASE, canary=CanaryConfig(**cfg))
    compose = Compose(tmp_path / "c.yaml", tmp_path, {"services": {"web": {"image": "x"}}})
    stack = TargetStack(docker, compose, recipe, "assay-r1", "net", tmp_path / "c.yaml", clock)
    return recipe, stack


def _run(
    docker: CanaryDocker,
    tmp_path: Path,
    urls: str = FETCH,
    clock: FakeClock | None = None,
    session: Session | None = None,
    mask=lambda t: t,
    **cfg: int,
) -> ToolRun:
    clock = clock or FakeClock()
    recipe, stack = _stack(docker, tmp_path, clock, **cfg)
    tool = ToolRun("canary", ["dast"])
    canary_stage.run(
        docker, stack, recipe, "net", "assay-r1", "r1", tool, urls, session,
        Clock(lambda: clock.t, clock._sleep), mask,
    )  # fmt: skip
    return tool


def test_c16_exactly_one_get_with_a_fresh_token_per_parameter(tmp_path: Path) -> None:
    docker = CanaryDocker()
    docker.ssrf = {"/fetch": [WEB, WEB]}
    _run(docker, tmp_path)
    paths = [r[0] for r in docker.requests]
    assert len(paths) == 2  # the probe and its one replay
    tokens = [p.rsplit("%2Fc%2F", 1)[1].split("&")[0] for p in paths]
    assert tokens[0] != tokens[1]
    assert paths[0].startswith("/fetch?url=http%3A%2F%2Fassay-canary%3A8080%2Fc%2F")
    assert paths[0].endswith("&x=1")


def test_c16_the_session_header_goes_by_file_never_in_argv_or_output(tmp_path: Path) -> None:
    docker = CanaryDocker()
    docker.ssrf = {"/fetch": [WEB, WEB]}
    session = Session("user", "Authorization: Bearer SECRETTOKEN12345", "SECRETTOKEN12345")
    mask = Redactor(["SECRETTOKEN12345"]).text
    tool = _run(docker, tmp_path, session=session, mask=mask)
    assert all(h == "Authorization: Bearer SECRETTOKEN12345" for _, h in docker.requests)
    assert not any("SECRETTOKEN" in a for call in docker.calls for a in call)
    blob = json.dumps([tool.raw_out, tool.notes, [f.evidence for f in tool.findings]])
    assert "SECRETTOKEN" not in blob and "SECRETTOKEN" not in "".join(tool.artifacts.values())


# -- criterion 17: a hit from a target service is a finding --------------------------------------


def test_c17_a_callback_from_a_target_service_is_a_finding(tmp_path: Path) -> None:
    docker = CanaryDocker()
    docker.ssrf = {"/fetch": [WEB, None]}
    tool = _run(docker, tmp_path)
    (f,) = tool.findings
    assert f.kind == "dast" and f.rule_id == "canary-ssrf" and f.cwe == ["CWE-918"]
    assert f.severity == "medium" and f.state == "needs_validation"
    assert f.sources[0].tool == "canary" and f.sources[0].rule_id == "canary-ssrf"
    assert f.location == {
        "method": "GET",
        "url": f"{BASE}/fetch?url=example.com&x=1",
        "param": "url",
    }
    assert f.id == finding_id("dast", ["GET", "/fetch", "url", "canary-ssrf"])
    assert f.evidence.startswith(f"param url (GET); callback from {WEB} (service web): GET /c/")
    assert f.evidence.endswith("user-agent: target-ua; replay: no hit")


def test_c17_the_stages_own_probe_container_is_never_a_finding(tmp_path: Path) -> None:
    docker = CanaryDocker()
    docker.ssrf = {"/fetch": [PROBE_IP, PROBE_IP]}
    tool = _run(docker, tmp_path)
    assert tool.findings == []


# -- criterion 18: attribution -------------------------------------------------------------------


def test_c18_a_hit_from_another_address_is_foreign_and_noted(tmp_path: Path) -> None:
    docker = CanaryDocker()
    docker.ssrf = {"/fetch": ["172.20.0.77"]}
    tool = _run(docker, tmp_path)
    assert tool.findings == []
    assert "canary: hit for url came from an address that is not a target service" in tool.notes
    assert tool.status == "ran"


def test_c18_a_hit_with_the_token_of_another_check_is_ignored(tmp_path: Path) -> None:
    docker = CanaryDocker()
    docker.hit(WEB, "/c/some-other-token-xxxxxx")
    tool = _run(docker, tmp_path)
    assert tool.findings == []
    assert "canary: no callback: /fetch (url)" in tool.notes


def test_c18_attribute_is_pure_path_and_source() -> None:
    web = {WEB: "web"}
    ok = cy.Hit(1.0, WEB, "GET", "/c/TOK", {})
    below = cy.Hit(1.0, WEB, "GET", "/c/TOK/deeper", {})
    prefix = cy.Hit(1.0, WEB, "GET", "/c/TOKEN", {})
    other = cy.Hit(1.0, "172.20.0.9", "GET", "/c/TOK", {})
    assert cy.attribute([ok], "TOK", web).service == "web"
    assert cy.attribute([below], "TOK", web).verdict == "target"
    assert cy.attribute([prefix], "TOK", web).verdict == "none"  # a token that merely starts alike
    assert cy.attribute([other], "TOK", web).verdict == "foreign"
    assert cy.attribute([other, ok], "TOK", web).verdict == "target"
    assert cy.attribute([], "TOK", web).verdict == "none"


def test_a_callback_with_a_query_string_still_carries_the_token() -> None:
    web = {WEB: "web"}
    query = cy.Hit(1.0, WEB, "GET", "/c/TOK?x=1", {})
    deeper = cy.Hit(1.0, WEB, "GET", "/c/TOK/a?x=1", {})
    prefix = cy.Hit(1.0, WEB, "GET", "/c/TOKEN?x=1", {})
    elsewhere = cy.Hit(1.0, WEB, "GET", "/other?u=/c/TOK", {})
    assert cy.attribute([query], "TOK", web).verdict == "target"
    assert cy.attribute([deeper], "TOK", web).verdict == "target"
    assert cy.attribute([prefix], "TOK", web).verdict == "none"
    assert cy.attribute([elsewhere], "TOK", web).verdict == "none"
    assert cy.hit_while_stopped([query], "TOK")


def test_c18_the_source_addresses_come_from_labelled_target_services_only() -> None:
    raw = json.dumps(
        {
            "a": {"Name": "myweb", "IPv4Address": "172.20.0.3/16"},
            "b": {"Name": "proj_worker_1", "IPv4Address": "172.20.0.4/16", "IPv6Address": ""},
            "c": {"Name": "assay-r1-canary", "IPv4Address": "172.20.0.5/16"},
            "d": {"Name": "assay-r1-web-1", "IPv4Address": "172.20.0.6/16"},
            "e": {"Name": "x", "IPv4Address": "172.20.0.7/16"},
        }
    )
    labels = "a\tweb\nb\tworker\nc\t\nd\tother-service\ne\tweb\n"
    # the name is irrelevant (container_name, compose v1); a labelled container that is not one
    # of the listed services (d) and an unlabelled one (c) never count
    assert cy.parse_addresses(raw, labels, ["web", "worker"]) == {
        "172.20.0.3": "web",
        "172.20.0.4": "worker",
        "172.20.0.7": "web",
    }
    assert cy.parse_addresses(raw, labels, ["web"]) == {"172.20.0.3": "web", "172.20.0.7": "web"}
    assert cy.parse_addresses("not json", labels, ["web"]) == {}
    assert cy.parse_addresses(raw, "", ["web"]) == {}


def test_c18_a_hit_from_a_labelled_but_unlisted_container_is_foreign(tmp_path: Path) -> None:
    docker = CanaryDocker()
    docker.ssrf = {"/fetch": [docker.lookalike_ip]}
    tool = _run(docker, tmp_path)
    assert not tool.findings
    assert any("not a target service" in n for n in tool.notes)


def test_c18_a_target_with_container_name_is_attributed(tmp_path: Path) -> None:
    docker = CanaryDocker()
    docker.ssrf = {"/fetch": [WEB, WEB]}
    (f,) = _run(docker, tmp_path).findings
    assert f.state == "confirmed"


def test_c18_unreadable_target_addresses_fail_the_entry_never_foreign(tmp_path: Path) -> None:
    docker = CanaryDocker()
    docker.inspect_rc = 1
    docker.ssrf = {"/fetch": [WEB, WEB]}
    tool = _run(docker, tmp_path)
    assert tool.status == "failed" and "target's addresses" in (tool.reason or "")
    assert not tool.findings
    assert not any("not a target service" in n for n in tool.notes)


def test_c18_addresses_lost_after_the_start_make_it_incomplete_never_foreign(
    tmp_path: Path,
) -> None:
    docker = CanaryDocker()
    docker.ssrf = {"/fetch": [WEB, WEB]}
    original = docker.network_containers
    calls = {"n": 0}

    def flaky(name: str):
        calls["n"] += 1
        return original(name) if calls["n"] == 1 else Outcome(1, "", "gone")

    docker.network_containers = flaky  # type: ignore[method-assign]
    tool = _run(docker, tmp_path)
    assert tool.status == "failed" and "could not be read" in (tool.reason or "")
    assert not any("not a target service" in n for n in tool.notes)


def test_c24_a_receiver_that_is_dead_before_a_probe_gets_no_request(tmp_path: Path) -> None:
    docker = CanaryDocker()
    docker.ssrf = {"/fetch": [WEB, WEB]}
    original = docker.is_running
    state = {"selftest_done": False}

    def alive(name: str) -> bool:
        # alive through the self-test, dead from the first pre-probe check on
        if docker.requests or not state["selftest_done"]:
            return original(name)
        return False

    docker.is_running = alive  # type: ignore[method-assign]
    orig_net = docker.network_containers

    def mark(name: str):
        state["selftest_done"] = True  # the preflight address read follows the self-test
        return orig_net(name)

    docker.network_containers = mark  # type: ignore[method-assign]
    tool = _run(docker, tmp_path)
    assert docker.requests == []  # the dead receiver was not sent a request
    assert tool.status == "failed" and "receiver died mid-run" in (tool.reason or "")


def test_c18_the_addresses_are_read_through_docker_when_a_hit_arrives(tmp_path: Path) -> None:
    docker = CanaryDocker()
    docker.ssrf = {"/fetch": [WEB, WEB]}
    _run(docker, tmp_path)
    assert (
        docker.inspected >= 3
    )  # the start, then once per attributed check, never from the hit's own claim
    quiet = CanaryDocker()
    _run(quiet, tmp_path)
    assert quiet.inspected == 1  # only the start read: no token in the log, nothing to attribute


# -- criterion 19: the replay --------------------------------------------------------------------


def test_c19_hit_then_hit_is_confirmed_with_a_different_token(tmp_path: Path) -> None:
    docker = CanaryDocker()
    docker.ssrf = {"/fetch": [WEB, WEB]}
    tool = _run(docker, tmp_path)
    (f,) = tool.findings
    assert f.state == "confirmed"
    assert "replay" not in f.evidence
    tokens = [r[0].rsplit("%2Fc%2F", 1)[1].split("&")[0] for r in docker.requests]
    assert len(tokens) == 2 and tokens[0] != tokens[1]


def test_c19_hit_then_none_is_needs_validation_and_says_so(tmp_path: Path) -> None:
    docker = CanaryDocker()
    docker.ssrf = {"/fetch": [WEB, None]}
    (f,) = _run(docker, tmp_path).findings
    assert f.state == "needs_validation" and f.evidence.endswith("replay: no hit")


def test_c19_a_replay_hit_from_a_foreign_address_does_not_confirm(tmp_path: Path) -> None:
    docker = CanaryDocker()
    docker.ssrf = {"/fetch": [WEB, "172.20.0.77"]}
    (f,) = _run(docker, tmp_path).findings
    assert f.state == "needs_validation"


# -- criteria 20 and 21 --------------------------------------------------------------------------


def test_c20_no_callback_is_a_note_and_no_finding(tmp_path: Path) -> None:
    docker = CanaryDocker()
    tool = _run(docker, tmp_path)
    assert tool.findings == [] and tool.status == "ran"
    assert "canary: no callback: /fetch (url)" in tool.notes


def test_c21_a_full_log_is_not_tested_never_no_callback(tmp_path: Path) -> None:
    docker = CanaryDocker()
    docker.log_lines.append('{"dropped": 12}')
    tool = _run(docker, tmp_path)
    assert tool.status == "failed" and "not tested: canary log full: /fetch (url)" in tool.reason
    assert not any("no callback" in n for n in tool.notes)


# -- criterion 22: the total time ----------------------------------------------------------------


def test_c22_the_budget_gives_each_parameter_what_is_left_and_names_the_rest(
    tmp_path: Path,
) -> None:
    docker = CanaryDocker()
    urls = f"{BASE}/a?url=1\n{BASE}/b?url=1\n{BASE}/c?url=1\n"
    clock = FakeClock()
    # the self-test wait never advances the clock (the hit is there at once); each check waits
    # its full window when no callback comes: 30 s, then 30 s, then the budget is spent
    tool = _run(docker, tmp_path, urls=urls, clock=clock, total_seconds=60, wait_seconds=30)
    assert [r[0].split("?")[0] for r in docker.requests] == ["/a", "/b"]
    assert tool.status == "failed"
    assert "skipped by the total time cap: /c (url)" in tool.reason
    assert tool.reason.startswith("incomplete: tested 2 of 3 parameters")


# -- criteria 23 to 25: the ledger ---------------------------------------------------------------


def test_c23_everything_tested_is_ran_with_the_two_notes(tmp_path: Path) -> None:
    docker = CanaryDocker()
    tool = _run(docker, tmp_path)
    assert tool.status == "ran" and tool.reason is None
    assert (
        "canary: tested 1 of 1 parameters (GET query parameters only; "
        "request bodies and headers are not tested)"
    ) in tool.notes
    assert "canary: HTTP callbacks only; DNS-only callbacks are not seen" in tool.notes


def test_c24_a_cap_a_failed_send_or_a_dead_receiver_is_failed_never_ran(tmp_path: Path) -> None:
    docker = CanaryDocker()
    urls = f"{BASE}/a?url=1\n{BASE}/b?url=1\n"
    tool = _run(docker, tmp_path, urls=urls, max_params=1)
    assert tool.status == "failed" and tool.keep_findings
    assert tool.reason == ("incomplete: tested 1 of 2 parameters; skipped by cap: /b (url)")
    assert "canary: skipped by cap: /b (url)" in tool.notes

    docker = CanaryDocker()
    docker.fail_send = {"/fetch"}
    tool = _run(docker, tmp_path)
    assert tool.status == "failed" and "request failed to send: /fetch (url)" in tool.reason

    class Dies(CanaryDocker):
        def is_running(self, name: str) -> bool:
            return not any(r[0].startswith("/a") for r in self.requests)

    docker = Dies()
    tool = _run(docker, tmp_path, urls=urls)
    assert tool.status == "failed" and "receiver died mid-run" in tool.reason
    assert "/b (url)" in tool.reason


def test_c24_a_callback_after_a_slow_target_still_counts_even_if_curl_timed_out(
    tmp_path: Path,
) -> None:
    docker = CanaryDocker()
    docker.fail_send = {"/fetch"}
    docker.ssrf = {"/fetch": [WEB, WEB]}
    tool = _run(docker, tmp_path)
    (f,) = tool.findings
    assert f.state == "confirmed"
    assert tool.status == "ran"


def test_a_full_scan_carries_the_finding_and_the_ledger_row(
    sq_recipe: Path, tmp_path: Path
) -> None:
    docker = CanaryDocker(urls=f"{BASE}/fetch?url=1\n{BASE}/a?url=1\n")
    docker.ssrf = {"/fetch": [WEB, WEB]}
    doc, _ = _scan(sq_recipe, tmp_path, docker)
    row = entry(doc, "canary", "dast")
    assert row["status"] == "ran"
    (f,) = [x for x in doc["findings"] if x["sources"][0]["tool"] == "canary"]
    assert f["state"] == "confirmed" and f["references"]["cwe"] == ["CWE-918"]


def test_c25_no_zap_list_fails_and_no_candidate_skips(tmp_path: Path) -> None:
    docker = CanaryDocker()
    tool = _run(docker, tmp_path, urls=None)
    assert tool.status == "failed" and tool.reason == "no endpoints: zap produced no URL list"
    assert not docker.receivers
    tool = _run(docker, tmp_path, urls=f"{BASE}/search?q=apple\n")
    assert tool.status == "skipped"
    assert tool.reason == (
        "no URL parameter that looks like a URL or host in the ZAP list (0 parameters)"
    )
    assert not docker.receivers


# -- criterion 26: stable id ---------------------------------------------------------------------


def test_c26_the_id_is_the_same_in_two_runs_and_holds_no_token(tmp_path: Path) -> None:
    ids = []
    for _ in range(2):
        docker = CanaryDocker()
        docker.ssrf = {"/fetch": [WEB, WEB]}
        (f,) = _run(docker, tmp_path).findings
        ids.append(f.id)
    assert ids[0] == ids[1]


# -- criterion 27: evidence ----------------------------------------------------------------------


def test_c27_evidence_has_no_referer_or_forwarded_for_and_is_capped() -> None:
    (cand,) = _select(f"{BASE}/fetch?url=1").candidates
    hit = cy.Hit(
        1.0, WEB, "GET", "/c/TOK",
        {"user-agent": "u" * 300, "referer": "http://leak/", "x-forwarded-for": "9.9.9.9"},
    )  # fmt: skip
    text = cy.evidence_text(cand, hit, "web")
    assert "leak" not in text and "9.9.9.9" not in text
    assert text.endswith("user-agent: " + "u" * 80) and len(text) <= 500
    assert cy.evidence_text(cand, hit, "web", replay_missed=True).endswith("; replay: no hit")


def test_c27_a_long_path_and_control_characters_stay_inside_500_characters() -> None:
    (cand,) = _select(f"{BASE}/fetch?url=1").candidates
    hit = cy.Hit(1.0, "::1", "GET", "/c/" + "p" * 190, {"user-agent": "a\nb" * 100})
    text = cy.evidence_text(cand, hit, "w" * 300, replay_missed=True)
    assert len(text) <= 500 and "\n" not in text and text.endswith("replay: no hit")


def test_c27_the_full_masked_record_stays_in_hits_jsonl(tmp_path: Path) -> None:
    docker = CanaryDocker()
    docker.ssrf = {"/fetch": [WEB, WEB]}
    tool = _run(docker, tmp_path)
    lines = [json.loads(x) for x in tool.artifacts[canary_stage.HITS_ARTIFACT].splitlines()]
    assert [x["ip"] for x in lines].count(WEB) == 2
