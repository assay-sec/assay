"""app-controls S3b, criteria 31 to 38: the dynamic probes.

The pure rules run on records; the end-to-end tests run the real probe program over real HTTP
against the three fixture apps in tests/fixtures/controls_probes/ (started in-process on
127.0.0.1: no Docker). The Docker version of the same runs is in test_controls_probes_docker.py."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import threading
from pathlib import Path

import pytest

from assay.controls.probes import agent, discover, judge, merge, replay, runner
from assay.controls.probes import shapes as S
from assay.model import Finding, Source
from assay.redact import Redactor

FIX = Path(__file__).parent / "fixtures" / "controls_probes"
BLOCK = {
    "standard": "ASVS 5.0.0",
    "level": 1,
    "gate": False,
    "gate_ids": [],
    "counts": {"passed": 0, "failed": 0, "unknown": 7, "accepted": 0},
    "results": [
        {
            "id": cid,
            "asvs": cid[5:-2],
            "level": 1,
            "title": cid,
            "status": "unknown",
            "evidence": [],
            "reason": "x",
            "accepted": None,
        }
        for cid in (
            "CTRL-V6.3.1-1",
            "CTRL-V6.2.1-1",
            "CTRL-V3.4.1-1",
            "CTRL-V7.4.1-1",
            "CTRL-V13.4.1-1",
            "CTRL-V3.3.1-1",
            "CTRL-V3.3.2-1",
        )
    ],
}


class Fixture:
    """One fixture app served on 127.0.0.1; `restart` is a fresh process state (new server)."""

    def __init__(self, name: str) -> None:
        spec = importlib.util.spec_from_file_location(f"fx_{name}", FIX / name / "app.py")
        self.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.mod)
        self.server = None
        self.start()

    def start(self) -> None:
        self.mod.USERS.clear()
        self.mod.SESSIONS.clear()
        self.mod.FAILS.clear()
        self.server = self.mod.serve(0, "127.0.0.1")
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self) -> None:
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None

    def execute(self, plan: dict, timeout_s: int) -> dict:
        return agent.run({**plan, "base_url": self.url})


@pytest.fixture
def apps():
    made: list[Fixture] = []

    def make(name: str) -> Fixture:
        fx = Fixture(name)
        made.append(fx)
        return fx

    yield make
    for fx in made:
        fx.stop()


def probe(fx: Fixture, **kw) -> runner.ProbeOutcome:
    clock = iter(range(0, 10_000)).__next__
    return runner.run_probes(
        fx.execute,
        kw.get("base_url", "http://web:8080"),
        runner.new_creds(),
        lambda: float(clock()),
        kw.get("zap_urls", "GET http://web:8080/login\nPOST http://web:8080/register\n"),
    )


def by_control(out: runner.ProbeOutcome, cid: str) -> judge.ProbeResult:
    return next(r for r in out.results if r.control == cid and not r.extra.get("finding_only"))


# ---- criterion 31: endpoint discovery and the bounded burst ---------------------------------


def test_discovery_prefers_openapi_then_zap_then_static():
    doc = {"paths": {"/api/login": {"post": {}}, "/api/items": {"get": {}}}}
    zap = "GET http://web:8080/session/login\nGET http://web:8080/signup?x=1\n"
    static = ["auth route POST /auth/login at app.py:3", "auth route POST /auth/register at a.py:9"]
    eps = discover.discover(doc, zap, static)
    assert [(e.role, e.path, e.source) for e in eps] == [
        ("login", "/api/login", "openapi"),
        ("register", "/signup", "zap"),
    ]
    only_static = discover.discover(None, None, static)
    assert [(e.role, e.path, e.source) for e in only_static] == [
        ("login", "/auth/login", "static"),
        ("register", "/auth/register", "static"),
    ]


def test_discovery_drops_a_host_and_unsafe_paths():
    assert discover.clean_path("http://evil.example/login?x=1") == "/login"
    assert discover.clean_path("login") is None
    assert discover.clean_path("/users/{id}/login") is None
    assert discover.from_zap("GET http://other.example:9/login") == [
        discover.Endpoint("login", "/login", "zap")
    ]  # only the path survives: the probe still sends to base_url alone


def test_burst_is_30_attempts_in_10_seconds_and_recorded(apps):
    fx = apps("norate")
    out = probe(fx)
    assert S.MAX_LOGIN_ATTEMPTS == 30 and S.LOGIN_WINDOW_S == 10.0
    burst = [r for r in out.ledger if r["op"] == "rate"]
    shape = [r for r in out.ledger if r["op"].startswith("shape")]
    assert len(burst) + len(shape) == 30
    for rec in out.ledger:
        assert set(rec) == set(runner.LEDGER_KEYS)
        assert len(rec["snippet"]) <= 200
    first = burst[0]
    assert first["method"] == "POST" and first["body_template"] == (
        '{"username":"<user>","password":"<password>"}'
    )


# ---- criterion 32: the verdicts of the three fixtures ---------------------------------------


def test_no_rate_limit_app_fails_with_30_responses_of_401(apps):
    out = probe(apps("norate"))
    res = by_control(out, "CTRL-V6.3.1-1")
    assert res.status == "failed" and res.rule == "controls-no-rate-limit"
    assert res.expected == [401] * 30 and res.needs_replay and res.severity == "medium"


def test_limited_app_passes_and_the_response_number_is_recorded(apps):
    out = probe(apps("limited"))
    res = by_control(out, "CTRL-V6.3.1-1")
    assert res.status == "passed"
    # the enumeration probe now runs first (F4) and spends 10 of the 11 attempts the app allows,
    # so the first burst request is the one the limiter answers: response 2 (1 shape probe + 1)
    assert res.extra["response_number"] == 2
    assert "login attempt 2 was limited" in res.reason and "429" in res.reason


def test_lockout_text_with_retry_after_is_a_limit(apps):
    out = probe(apps("lockout"))
    res = by_control(out, "CTRL-V6.3.1-1")
    # the enumeration (first, F4) stops on the limiter at request 6; the burst then sees it at once
    assert res.status == "passed" and res.extra["response_number"] == 2


def test_rate_judge_closed_signals():
    def rec(status=401, **kw):
        return {"status": status, "retry_after": False, "lockout": False, **kw}

    for odd in (rec(423), rec(200, retry_after=True), rec(200, lockout=True)):
        res = judge.rate_limit("/login", "json-username", [rec(), rec(), odd])
        assert res.status == "passed" and res.extra["response_number"] == 3
    # fewer than 30 sent and none limited: unknown, never a finding
    res = judge.rate_limit("/login", "json-username", [rec()] * 12)
    assert res.status == "unknown" and "12 of 30" in res.reason
    assert judge.rate_limit("/login", "json-username", [rec(None)] * 3).reason == (
        "target not reachable"
    )
    for text in ("muitas tentativas", "demasiados intentos", "too many requests"):
        assert any(t in text for t in S.LOCKOUT_TEXTS)


# ---- criterion 33: weak passwords -----------------------------------------------------------


def test_weak_password_list_is_closed():
    assert S.WEAK_PASSWORDS == ("123456", "password", "qwerty123", "11111111", "abc12345")


def test_register_without_validation_accepts_every_weak_password(apps):
    out = probe(apps("norate"))
    res = by_control(out, "CTRL-V6.2.1-1")
    assert res.status == "failed" and res.rule == "controls-weak-password-accepted"
    assert res.extra["accepted"] == list(S.WEAK_PASSWORDS)
    assert "123456" in res.detail and res.endpoint == "/register"


def test_min_length_8_app_accepts_only_the_8_character_ones(apps):
    out = probe(apps("limited"))
    res = by_control(out, "CTRL-V6.2.1-1")
    assert res.status == "failed"
    assert res.extra["accepted"] == ["password", "qwerty123", "11111111", "abc12345"]


def rec(status, snippet="", label="x"):
    return {"status": status, "snippet": snippet, "label": label}


def test_password_outcome_is_conservative():
    assert judge.password_outcome(rec(200, '{"error":"password too short"}')) == "rejected"
    assert judge.password_outcome(rec(200, '{"success":false}')) == "rejected"
    assert judge.password_outcome(rec(200, "Senha muito curta")) == "rejected"
    assert judge.password_outcome(rec(422, "")) == "rejected"
    assert judge.password_outcome(rec(201, '{"id":1,"created":true}')) == "accepted"
    assert judge.password_outcome(rec(200, "")) == "accepted"
    assert judge.password_outcome(rec(302, "")) == "ambiguous"
    assert judge.password_outcome(rec(200, "<html>something</html>")) == "ambiguous"
    assert judge.password_outcome(rec(None)) == "ambiguous"


def test_ambiguous_response_is_unknown_never_failed():
    strong = rec(201, '{"id":1}')
    weak = [rec(200, "<html>ok?</html>", w) for w in S.WEAK_PASSWORDS]
    res = judge.weak_password("/register", strong, weak)
    assert res.status == "unknown" and res.reason == "ambiguous response"
    odd_strong = rec(200, "<html></html>")
    res = judge.weak_password("/register", odd_strong, weak)
    assert res.status == "unknown" and "ambiguous response" in res.reason


def test_all_weak_rejected_with_a_strong_accepted_is_passed():
    strong = rec(201, '{"id":1}')
    weak = [rec(400, '{"error":"password too short"}', w) for w in S.WEAK_PASSWORDS]
    assert judge.weak_password("/register", strong, weak).status == "passed"


# ---- criterion 35: user enumeration ---------------------------------------------------------


def group(status=401, h="aa", ms=(10, 11, 12, 10, 11)):
    return [{"status": status, "hash": h, "ms": m} for m in ms]


def test_enumeration_status_hash_and_time_rules():
    same = judge.enumeration("/login", group(), group())
    assert same is None
    by_status = judge.enumeration("/login", group(401), group(404))
    assert by_status and by_status.rule == "controls-user-enumeration"
    assert judge.enumeration("/login", group(h="a"), group(h="b")) is not None
    # 5 samples each, medians 12 and 211: more than 200 ms apart
    slow = judge.enumeration(
        "/login", group(ms=(10, 12, 12, 12, 13)), group(ms=(250, 260, 270, 5, 300))
    )
    assert slow is not None and "median time" in slow.reason
    # 199 ms apart is NOT reported, 201 is
    assert judge.enumeration("/login", group(ms=(1,) * 5), group(ms=(200,) * 5)) is None
    assert judge.enumeration("/login", group(ms=(1,) * 5), group(ms=(202,) * 5)) is not None
    # an unstable body inside one group says nothing about the user
    noisy = group()
    noisy[0]["hash"] = "zz"
    assert judge.enumeration("/login", noisy, group(h="bb")) is None


def test_enumeration_needs_an_existing_user_that_is_never_invented(apps):
    fx = apps("norate")
    # the register probe creates the account: the two groups answer alike -> no finding
    out = probe(fx)
    assert not [r for r in out.results if r.rule == "controls-user-enumeration"]
    # no register endpoint and no recipe user: not run, said in the notes
    fx2 = apps("norate")
    out2 = runner.run_probes(
        fx2.execute,
        "http://web:8080",
        runner.new_creds(),
        iter(range(999)).__next__,
        "GET http://web:8080/login\n",
    )
    assert any("user enumeration not run" in n for n in out2.notes)


# ---- HSTS, logout, .git ----------------------------------------------------------------------


def test_hsts_header_rule():
    ok = [{"status": 200, "hsts": "max-age=31536000; includeSubDomains"}]
    assert judge.hsts(ok).status == "passed"
    short = [{"status": 200, "hsts": "max-age=100", "method": "GET", "path": "/"}]
    res = judge.hsts(short, https=True)
    assert res.status == "failed" and res.severity == "low"
    assert judge.hsts([]).reason == "target not reachable"
    mixed = [*ok, {"status": 404, "hsts": None, "method": "GET", "path": "/x"}]
    assert judge.hsts(mixed, https=True).status == "failed"  # on every response, not just one
    # F5: a plain-http target never fails this control (browsers ignore HSTS over http)
    for plain in (short, mixed):
        res = judge.hsts(plain)
        assert res.status == "unknown" and res.rule is None
        assert res.reason == (
            "target is plain http (HSTS only applies over https); check the production TLS endpoint"
        )
    assert judge.hsts(ok).status == "passed"  # present everywhere: still a pass over http


def test_git_folder_probe():
    git = {"status": 200, "snippet": "ref: refs/heads/main"}
    res = judge.git_folder(git)
    assert (
        res.status == "failed"
        and res.severity == "high"
        and res.rule == "controls-git-folder-exposed"
    )
    spa = {"status": 200, "snippet": "<!doctype html><html>"}
    assert judge.git_folder(spa).status == "passed"
    assert judge.git_folder({"status": 404, "snippet": ""}).status == "passed"
    assert judge.git_folder(None).status == "unknown"


def test_logout_needs_endpoint_cookie_and_a_discriminating_path():
    assert judge.logout(None, [], None, None, None, None).reason == "no logout endpoint detected"
    assert (
        judge.logout("/logout", [], None, None, None, None).reason == "no session cookie observed"
    )
    assert "no path" in judge.logout("/logout", ["sid"], None, None, None, None).reason
    ok = {"status": 200}
    anon = {"status": 401}
    assert judge.logout("/logout", ["sid"], "/me", ok, anon, {"status": 401}).status == "passed"
    assert judge.logout("/logout", ["sid"], "/me", ok, anon, {"status": 200}).status == "failed"


def test_fixture_runs_fill_the_three_probe_controls(apps):
    out = probe(apps("norate"))
    assert by_control(out, "CTRL-V13.4.1-1").status == "passed"
    # the recipe's base URL is plain http: HSTS is `unknown`, never a finding (F5)
    hsts = by_control(out, "CTRL-V3.4.1-1")
    assert hsts.status == "unknown" and "plain http" in hsts.reason and hsts.rule is None
    tls = by_control(probe(apps("norate"), base_url="https://web:8080"), "CTRL-V3.4.1-1")
    assert tls.status == "failed" and tls.rule == "controls-hsts-missing"
    assert by_control(out, "CTRL-V7.4.1-1").status == "passed"  # the session died at /logout


# ---- criterion 34: replay without a model ----------------------------------------------------


class LocalReplay:
    """The hunter's ReplaySession over a fixture: stop = server down, restart = fresh state; the
    PoC `sh` text runs for real with TARGET_URL."""

    def __init__(self, fx: Fixture) -> None:
        self.fx = fx
        self.broken = False

    def stop_target(self) -> None:
        self.fx.stop()

    def restart(self) -> str:
        if self.broken:
            return "not_ready"
        self.fx.start()
        return "ready"

    def run_poc(self, script, timeout_s, name, nonce=None):
        url = self.fx.url if self.fx.server is not None else "http://127.0.0.1:9"
        done = subprocess.run(
            ["sh", "-c", script],
            env={"PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin", "TARGET_URL": url},
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
        return done.returncode, done.stdout + done.stderr, False


def items_of(out):
    return [
        (merge.fid_of(r), r, r.severity or "medium")
        for r in out.results
        if r.status == "failed" and r.rule and r.needs_replay
    ]


def test_replay_confirms_only_when_the_status_sequence_repeats(apps, tmp_path):
    fx = apps("norate")
    out = probe(fx)
    session = LocalReplay(fx)
    got = replay.replay_findings(session, items_of(out), tmp_path, Redactor())
    rate = next(r for r in out.results if r.rule == "controls-no-rate-limit")
    assert got.notes[merge.fid_of(rate)].confirmed
    m = merge.apply(BLOCK, out, got)
    f = next(x for x in m.findings if x.rule_id == "controls-no-rate-limit")
    assert f.state == "confirmed" and f.poc == {
        "path": f"controls/probes/poc-{f.id}.sh",
        "replayed": True,
    }
    assert f.kind == "dast" and f.severity == "medium"
    assert f.references["control"] == "CTRL-V6.3.1-1"
    assert f"controls/probes/poc-{f.id}.sh" in m.artifacts


def test_replay_that_differs_is_needs_validation(apps, tmp_path):
    fx = apps("norate")
    out = probe(fx)
    rate = next(r for r in out.results if r.rule == "controls-no-rate-limit")
    rate.expected = [429] * 30  # what the replay will not see
    got = replay.replay_findings(LocalReplay(fx), items_of(out), tmp_path, Redactor())
    m = merge.apply(BLOCK, out, got)
    f = next(x for x in m.findings if x.rule_id == "controls-no-rate-limit")
    assert f.state == "needs_validation" and "replay differed" in f.evidence


def test_replay_that_cannot_run_is_needs_validation_with_a_note(apps, tmp_path):
    fx = apps("norate")
    out = probe(fx)
    session = LocalReplay(fx)
    session.broken = True
    got = replay.replay_findings(session, items_of(out), tmp_path, Redactor())
    m = merge.apply(BLOCK, out, got)
    f = next(x for x in m.findings if x.rule_id == "controls-no-rate-limit")
    assert f.state == "needs_validation" and "replay could not run: target not ready" in f.evidence


def test_a_finding_is_never_confirmed_before_any_replay(apps):
    out = probe(apps("norate"))
    m = merge.apply(BLOCK, out, None)
    f = next(x for x in m.findings if x.rule_id == "controls-no-rate-limit")
    assert f.state == "needs_validation" and "replay did not run" in f.evidence


def test_poc_has_no_model_and_no_secret(apps):
    fx = apps("norate")
    out = probe(fx)
    text = replay.poc_script(next(r for r in out.results if r.rule == "controls-no-rate-limit"))
    assert "<password>" in text and "anthropic" not in text.lower()
    creds = runner.new_creds()
    assert creds.password not in text and creds.user not in text
    import assay.controls.probes as pkg

    for mod in Path(pkg.__file__).parent.glob("*.py"):
        src = mod.read_text()
        assert "assay.hunt.driver" not in src and "anthropic" not in src.lower()


# ---- criterion 36: ZAP evidence, no second finding ------------------------------------------


def zap_finding(rule: str) -> Finding:
    return Finding(
        id=f"z{rule}",
        kind="dast",
        severity="low",
        state="needs_validation",
        title="t",
        rule_id=rule,
        sources=[Source("zap", rule)],
        location={"method": "GET", "url": "http://web:8080/", "param": None},
    )


def test_zap_alerts_become_evidence_for_the_matching_controls():
    zap = [zap_finding("10011"), zap_finding("10054"), zap_finding("10035"), zap_finding("10020")]
    m = merge.apply(BLOCK, None, None, zap)
    rows = {r["id"]: r for r in m.block["results"]}
    assert rows["CTRL-V3.3.1-1"]["status"] == "failed"
    assert rows["CTRL-V3.3.1-1"]["evidence"][0]["tool"] == "zap"
    assert rows["CTRL-V3.3.1-1"]["evidence"][0]["finding_id"] == "z10011"
    assert rows["CTRL-V3.3.2-1"]["status"] == "failed"
    assert rows["CTRL-V3.4.1-1"]["status"] == "failed"
    assert m.findings == []  # no second finding for what ZAP already reports
    assert judge.ZAP_CONTROL["10010"] == "CTRL-V3.3.4-1"


def test_hsts_seen_by_zap_and_by_the_probe_is_one_finding_not_two(apps):
    out = probe(apps("norate"), base_url="https://web:8080")  # HSTS is judged over https only
    m = merge.apply(BLOCK, out, None, [zap_finding("10035")])
    assert not [f for f in m.findings if f.rule_id == "controls-hsts-missing"]
    m2 = merge.apply(BLOCK, out, None, [])
    assert [f for f in m2.findings if f.rule_id == "controls-hsts-missing"]


# ---- criteria 37 and 38: safety and unknown with the exact reason ---------------------------


def test_the_target_must_be_a_compose_service():
    assert runner.check_target("http://web:8080", ["web", "db"]) is None
    assert "not a service" in runner.check_target("http://example.com", ["web"])
    assert "not a service" in runner.check_target("http://169.254.169.254", ["web"])
    assert runner.check_target("ftp://web", ["web"]) is not None
    sent = []
    out = runner.run_probes(
        lambda p, t: sent.append(p) or {},
        "http://example.com",
        runner.new_creds(),
        lambda: 0.0,
        services=["web"],
    )
    assert sent == [] and out.skipped.startswith("refused:")


def test_no_flag_accepts_a_url():
    from typer.testing import CliRunner

    from assay.cli import app

    res = CliRunner().invoke(app, ["scan", "--help"])
    assert "--probe-url" not in res.output and "--probes-url" not in res.output


def test_untrusted_recipe_skips_and_leaves_the_probe_controls_unknown():
    m = merge.apply(BLOCK, None, None, (), skipped="untrusted recipe")
    rows = {r["id"]: r for r in m.block["results"]}
    assert m.block["probes"] == {"ran": False, "skipped": "untrusted recipe", "requests": 0}
    from assay.controls.catalogue import BY_ID, PROBE

    for cid, row in rows.items():
        if BY_ID[cid].kind == PROBE:
            assert row["status"] == "unknown" and row["reason"] == "skipped: untrusted recipe"


def test_container_down_gives_unknown_with_the_exact_reason():
    def down(plan, timeout_s):
        return {"error": "target not reachable"}

    out = runner.run_probes(
        down, "http://web:8080", runner.new_creds(), lambda: 0.0, "GET http://web:8080/login\n"
    )
    rate = by_control(out, "CTRL-V6.3.1-1")
    assert rate.status == "unknown" and rate.reason in (
        "target not reachable",
        "no login endpoint detected",
    )
    assert all(r.status == "unknown" for r in out.results)
    assert not [r for r in out.results if r.status == "passed"]


def test_empty_endpoint_list_is_no_login_endpoint_detected(apps):
    fx = apps("norate")
    out = runner.run_probes(
        fx.execute, "http://web:8080", runner.new_creds(), iter(range(999)).__next__
    )
    assert by_control(out, "CTRL-V6.3.1-1").reason == "no login endpoint detected"
    assert by_control(out, "CTRL-V6.3.1-1").status == "unknown"


def test_a_probe_timeout_is_unknown_probe_timed_out():
    def slow(plan, timeout_s):
        return {"error": "probe timed out"}

    out = runner.run_probes(
        slow, "http://web:8080", runner.new_creds(), lambda: 0.0, "GET http://web:8080/login\n"
    )
    assert "probe timed out" in {r.reason for r in out.results}
    assert not [r for r in out.results if r.status == "passed"]


def test_the_total_budget_is_3_minutes_and_each_probe_60_seconds():
    assert S.PROBE_TIMEOUT_S == 60 and S.TOTAL_BUDGET_S == 180
    ticks = iter([0.0] + [200.0] * 500)
    seen = []
    out = runner.run_probes(
        lambda p, t: seen.append(t) or {"results": []},
        "http://web:8080",
        runner.new_creds(),
        lambda: next(ticks),
        "GET http://web:8080/login\n",
    )
    assert seen == []  # the budget was spent before the first request
    assert any("budget" in r.reason or "timed out" in r.reason for r in out.results)


def test_a_probe_that_crashes_is_unknown_plus_an_incomplete_line():
    state = {"n": 0}

    def boom(plan, timeout_s):
        state["n"] += 1
        if state["n"] == 2:  # the git probe
            raise RuntimeError("secret-looking detail")
        return {"results": []}

    out = runner.run_probes(boom, "http://web:8080", runner.new_creds(), lambda: 0.0)
    git = by_control(out, "CTRL-V13.4.1-1")
    assert git.status == "unknown" and "crashed: RuntimeError" in git.reason
    assert out.incomplete and "secret-looking detail" not in " ".join(out.incomplete)


def test_throwaway_values_never_leave_the_probe_program(apps):
    fx = apps("norate")
    creds = runner.new_creds()
    clock = iter(range(9999)).__next__
    out = runner.run_probes(
        fx.execute,
        "http://web:8080",
        creds,
        lambda: float(clock()),
        "GET http://web:8080/login\nPOST http://web:8080/register\n",
    )
    m = merge.apply(BLOCK, out, None)
    blob = json.dumps(
        [
            out.ledger,
            [r.records for r in out.results],
            m.block,
            [f.to_json() for f in m.findings],
            out.notes,
            m.artifacts,
        ]
    )
    for value in creds.values():
        assert value not in blob
    assert "<user>" in blob and "<password>" in blob


def test_response_echoing_the_user_is_scrubbed():
    plan = {
        "base_url": "http://127.0.0.1:1",
        "vars": {"user": "assay_aaaa", "password": "Aa1!zzzz"},
        "ops": [],
        "lockout_texts": [],
    }
    s = agent.Session(plan)
    assert agent._normalise(
        "hello assay_aaaa Aa1!zzzz", [("assay_aaaa", "user"), ("Aa1!zzzz", "password")]
    ) == ("hello <user> <password>")
    assert s.vars["user"] == "assay_aaaa"


# ---- criterion 6 of the brief: config, gate, additive fields --------------------------------


def test_probe_findings_are_advisory_unless_gated():
    from assay.controls.advisory import advisory

    assert advisory(["controls"], "CTRL-V6.3.1-1", False, []) is True
    assert advisory(["controls"], "CTRL-V6.3.1-1", True, ["CTRL-V6.3.1-1"]) is False


def test_repository_may_not_turn_the_probes_off():
    from assay.controls import trust

    on, ign = trust.resolve(trust.Layer(), trust.Layer(probes=False), None, None)
    assert on.probes is None and ign[0]["key"] == "controls.probes"
    on, ign = trust.resolve(trust.Layer(), trust.Layer(probes=True), None, None)
    assert on.probes is True and not ign
    off, _ = trust.resolve(trust.Layer(probes=False), None, None, None)
    assert off.probes is False
    _, ign = trust.resolve(trust.Layer(), trust.Layer(probes=True), None, None, untrusted=True)
    assert ign[0]["reason"] == "--untrusted-repo-config"


def test_rows_get_a_method_and_counts_follow():
    static_pass = json.loads(json.dumps(BLOCK))
    static_pass["results"][0]["status"] = "passed"
    out = runner.ProbeOutcome(results=[judge.ProbeResult("CTRL-V6.3.1-1", "passed", "limited")])
    m = merge.apply(static_pass, out)
    rows = {r["id"]: r for r in m.block["results"]}
    assert rows["CTRL-V6.3.1-1"]["method"] == "both"
    assert rows["CTRL-V13.4.1-1"]["method"] == "probe"
    assert rows["CTRL-V6.2.1-1"]["method"] == "static"
    assert sum(m.block["counts"].values()) == len(m.block["results"])


def test_a_static_failure_is_never_overridden_by_a_probe_pass():
    block = json.loads(json.dumps(BLOCK))
    block["results"][0]["status"] = "failed"
    out = runner.ProbeOutcome(results=[judge.ProbeResult("CTRL-V6.3.1-1", "passed", "limited")])
    m = merge.apply(block, out)
    assert m.block["results"][0]["status"] == "failed"
    assert any("gateway" in n for n in m.notes)


def test_a_probe_failure_contradicts_a_static_pass():
    block = json.loads(json.dumps(BLOCK))
    block["results"][0]["status"] = "passed"
    res = judge.ProbeResult(
        "CTRL-V6.3.1-1",
        "failed",
        "x",
        rule="controls-no-rate-limit",
        severity="medium",
        detail="d",
        endpoint="/login",
        needs_replay=True,
        expected=[401],
    )
    m = merge.apply(block, runner.ProbeOutcome(results=[res]))
    assert m.block["results"][0]["status"] == "failed"
    assert m.findings and m.findings[0].severity == "medium"


def test_schema_accepts_method_and_probes():
    import jsonschema

    schema = json.loads((Path(__file__).parent.parent / "schema" / "findings.v1.json").read_text())
    sub = schema["properties"]["controls"]
    m = merge.apply(BLOCK, runner.ProbeOutcome(), None)
    jsonschema.validate(m.block, {**sub, "$defs": schema.get("$defs", {})})


# ---- the container call and the scan glue -----------------------------------------------------


class OpsFake:
    """Records `docker` calls; `cp` reads the files the stage copies in."""

    def __init__(self, stdout='{"results": []}', rc=0, timed_out=False):
        self.calls, self.files = [], {}
        self.out = (stdout, rc, timed_out)

    def container(self, *args, timeout=0):
        from assay.runner import Outcome

        self.calls.append(args)
        if args[0] == "cp":
            src = Path(args[1].removesuffix("/."))
            self.files = {p.name: p.read_text() for p in src.iterdir()}
            self.modes = {p.stat().st_mode & 0o777 for p in src.iterdir()}
            self.folder_mode = src.stat().st_mode & 0o777
        if args[0] == "start":
            return Outcome(self.out[1], self.out[0], "", timed_out=self.out[2])
        return Outcome(0)


def test_container_runs_on_the_internal_network_and_keeps_the_plan_out_of_argv():
    from assay.dynamic import probes_stage

    ops = OpsFake()
    redactor = Redactor()
    execute = probes_stage.container_execute(ops, "assay-x-net", redactor)
    plan = {"base_url": "http://web:8080", "vars": {"password": "Aa1!secretvalue"}, "ops": []}
    assert execute(plan, 60) == {"results": []}
    create = next(c for c in ops.calls if c[0] == "create")
    assert "--network" in create and create[create.index("--network") + 1] == "assay-x-net"
    assert "-p" not in create and "--publish" not in create
    assert "Aa1!secretvalue" not in " ".join(" ".join(c) for c in ops.calls)
    assert "Aa1!secretvalue" in ops.files["plan.json"]
    assert "def run(" in ops.files["agent.py"]
    assert any(c[0] == "rm" for c in ops.calls)


def test_container_failure_and_timeout_become_exact_reasons():
    from assay.dynamic import probes_stage

    down = probes_stage.container_execute(OpsFake("", 1), "n", Redactor())({"ops": []}, 60)
    assert down == {"error": "target not reachable"}
    late = probes_stage.container_execute(OpsFake("", 124), "n", Redactor())({"ops": []}, 60)
    assert late == {"error": "probe timed out"}
    broken = probes_stage.container_execute(OpsFake("", 2), "n", Redactor())({"ops": []}, 60)
    assert broken == {"error": "the probe program did not run (exit 2)"}

    class NoContainer(OpsFake):
        """`docker create` fails: exit 1, and docker says why."""

        def container(self, *args, timeout=0):
            from assay.runner import Outcome

            if args[0] == "create":
                return Outcome(1, "", "Error response from daemon: no such image")
            return super().container(*args, timeout=timeout)

    refused = probes_stage.container_execute(NoContainer(), "n", Redactor())({"ops": []}, 60)
    assert refused == {"error": "the probe program did not run (exit 1)"}


def test_the_program_is_readable_without_capabilities_and_private_on_the_host():
    """`docker cp` keeps the owner of the host, and the container has no capability: a 0600 file
    cannot be read there."""
    from assay.dynamic import probes_stage

    ops = OpsFake()
    before = os.umask(0o077)
    try:
        probes_stage.container_execute(ops, "n", Redactor())({"ops": []}, 60)
    finally:
        os.umask(before)
    assert ops.modes == {0o644} and ops.folder_mode == 0o700


def test_probes_are_wanted_when_controls_ran_and_not_turned_off():
    from types import SimpleNamespace

    from assay.controls import trust
    from assay.dynamic import probes_stage

    ran = SimpleNamespace(tool="controls", status="ran", controls={"results": []}, notes=["n"])
    ctx = SimpleNamespace(controls=trust.Settings(), prior_runs=[ran])
    assert probes_stage.wanted(ctx) == (True, ["n"])
    ctx.controls = trust.Settings(probes=False)
    assert probes_stage.wanted(ctx)[0] is False
    ctx = SimpleNamespace(controls=trust.Settings(), prior_runs=[])
    assert probes_stage.wanted(ctx)[0] is False


def test_merge_probes_updates_the_controls_run_in_place(apps):
    from types import SimpleNamespace

    from assay.controls.probes.apply import merge_probes
    from assay.dynamic.probes_stage import ProbesResult
    from assay.tools.base import ToolRun

    ctl = ToolRun("controls", ["sast"])
    ctl.controls = json.loads(json.dumps(BLOCK))
    ctl.notes.append("controls: 0 passed, 0 failed, 7 unknown")
    out = probe(apps("norate"))
    dyn = SimpleNamespace(runs=[ToolRun("zap", ["dast"])], probes=ProbesResult(outcome=out))
    merge_probes([ctl], dyn)
    assert ctl.controls["probes"]["ran"] is True and ctl.controls["probes"]["requests"] > 30
    assert ctl.notes[0].startswith("controls: ") and "0 failed" not in ctl.notes[0]
    assert any(f.rule_id == "controls-no-rate-limit" for f in ctl.unfiltered)
    assert "controls/probes/ledger.json" in ctl.artifacts
    # a skipped (untrusted) recipe: the probe controls say why
    ctl2 = ToolRun("controls", ["sast"])
    ctl2.controls = json.loads(json.dumps(BLOCK))
    dyn2 = SimpleNamespace(runs=[], probes=ProbesResult(skipped="untrusted recipe"))
    merge_probes([ctl2], dyn2)
    row = next(r for r in ctl2.controls["results"] if r["id"] == "CTRL-V13.4.1-1")
    assert row["reason"] == "skipped: untrusted recipe"


def test_the_reference_prints_the_closed_lists_and_budgets():
    text = (Path(__file__).parent.parent / "docs" / "reference.md").read_text()
    for weak in S.WEAK_PASSWORDS:
        assert f"`{weak}`" in text
    for word in ("30 login attempts within 10 seconds", "60 seconds per", "3 minutes",
                 "more than 200 ms", "31536000", "10035", "10054", "10011", "10010"):  # fmt: skip
        assert word in text
    for rule in ("controls-no-rate-limit", "controls-weak-password-accepted",
                 "controls-user-enumeration", "controls-hsts-missing",
                 "controls-git-folder-exposed", "controls-logout-session-valid"):  # fmt: skip
        assert rule in text


# ---- fix pass F1: accepting V6.3.1 keeps the enumeration finding -----------------------------


def test_accepting_the_rate_control_keeps_the_enumeration_finding(apps):
    out = probe(apps("norate"))
    enum = judge.enumeration("/login", group(401), group(404))
    assert enum is not None
    block = json.loads(json.dumps(BLOCK))
    for row in block["results"]:
        if row["id"] == "CTRL-V6.3.1-1":
            row["accepted"] = {"reason": "gateway limits", "until": "2099-01-01"}
            row["status"] = "accepted"
    out.results = [enum]
    m = merge.apply(block, out, None)
    assert [f.rule_id for f in m.findings] == ["controls-user-enumeration"]
    row = next(r for r in m.block["results"] if r["id"] == "CTRL-V6.3.1-1")
    assert row["accepted"] and "controls-user-enumeration" not in json.dumps(row["evidence"])


# ---- fix pass F2 and F3: what counts as accepted and as rejected -----------------------------


@pytest.mark.parametrize("status", [401, 403, 404, 409, 429, 500, 502, 503])
def test_only_validation_statuses_are_a_rejection(status):
    assert judge.password_outcome(rec(status, '{"error":"x"}')) == "ambiguous"


@pytest.mark.parametrize("status", [400, 422])
def test_400_and_422_are_a_rejection(status):
    assert judge.password_outcome(rec(status, "")) == "rejected"


@pytest.mark.parametrize("status", [429, 500])
def test_weak_registrations_that_were_limited_or_crashed_are_unknown_not_passed(status):
    strong = rec(201, '{"id":1}')
    weak = [rec(status, "", w) for w in S.WEAK_PASSWORDS]
    res = judge.weak_password("/register", strong, weak)
    assert res.status == "unknown" and "ambiguous response" in res.reason


def test_one_weak_answer_of_429_among_rejections_is_not_a_pass():
    strong = rec(201, '{"id":1}')
    weak = [rec(400, "", w) for w in S.WEAK_PASSWORDS]
    weak[2] = rec(429, "", "qwerty123")
    assert judge.weak_password("/register", strong, weak).status == "unknown"


def test_a_welcome_form_that_says_failed_is_not_accepted():
    page = "<html><body><h1>Welcome, guest</h1><form>Registration failed. Try again</form>"
    assert judge.password_outcome(rec(200, page)) != "accepted"
    weak = [rec(200, page, w) for w in S.WEAK_PASSWORDS]
    res = judge.weak_password("/register", rec(201, '{"id":1}'), weak)
    assert res.status == "unknown" and res.rule is None


@pytest.mark.parametrize(
    "page",
    [
        "<html>Welcome! Your account was created</html>",
        "<html>Success</html>",
        "<html><p>Welcome back</p></html>",
    ],
)
def test_an_html_200_with_no_clear_signal_is_ambiguous(page):
    assert judge.password_outcome(rec(200, page)) == "ambiguous"


@pytest.mark.parametrize(
    "page",
    [
        "<html>Welcome. Password must be longer</html>",
        "<html>Invalid input, welcome</html>",
        "<html>Erro: bem-vindo</html>",
        "<html>Contraseña inválida</html>",
    ],
)
def test_an_html_200_with_a_failure_marker_is_never_accepted(page):
    assert judge.password_outcome(rec(200, page)) in ("rejected", "ambiguous")


def test_acceptance_needs_a_strong_signal():
    assert judge.password_outcome(rec(201, "")) == "accepted"
    assert judge.password_outcome(rec(200, '{"token":"t"}')) == "accepted"
    assert judge.password_outcome(rec(200, '{"id":3,"error":null}')) == "ambiguous"
    assert judge.password_outcome(rec(200, '{"message":"invalid password format"}')) != "accepted"
    redirect = {"status": 302, "snippet": "", "cookies": ["sid"], "location": "/home"}
    assert judge.password_outcome(redirect) == "accepted"
    assert judge.password_outcome({**redirect, "cookies": []}) == "ambiguous"
    page = {"status": 200, "snippet": "<html>hi</html>", "cookies": ["csrf"]}
    assert judge.password_outcome(page) == "ambiguous"
    assert judge.password_outcome(rec(200, "User created")) == "accepted"


def test_replay_of_a_weak_password_finding_judges_acceptance_again(apps, tmp_path):
    fx = apps("norate")
    out = probe(fx)
    weak = by_control(out, "CTRL-V6.2.1-1")
    assert weak.rule == "controls-weak-password-accepted" and len(weak.extra["outcomes"]) == 6
    got = replay.replay_findings(LocalReplay(fx), items_of(out), tmp_path / "a", Redactor())
    assert got.notes[merge.fid_of(weak)].confirmed  # same statuses and the same verdicts
    assert replay.RECORDS_MARK in got.logs[merge.fid_of(weak)]
    # a finding whose recorded verdicts the replayed responses do not give is not confirmed,
    # although the status sequence repeats
    weak.extra["outcomes"] = [*weak.extra["outcomes"][:-1], "rejected"]
    got = replay.replay_findings(LocalReplay(fx), items_of(out), tmp_path / "b", Redactor())
    note = got.notes[merge.fid_of(weak)]
    assert not note.confirmed and "acceptance verdict differed" in note.note


def test_recheck_needs_the_same_discriminator_again():
    ex = [{"label": "existing", "status": 401, "hash": "a", "ms": 400 + i} for i in range(5)]
    gh = [{"label": "ghost", "status": 401, "hash": "a", "ms": 10 + i} for i in range(5)]
    res = judge.enumeration("/login", ex, gh)
    assert res.extra["discriminators"] == ["timing"]  # same statuses, only the time differs
    mark = replay.RECORDS_MARK

    def log(records):
        return "target clean\n" + mark + json.dumps(records) + "\n"

    assert replay.recheck(res, log(ex + gh)) is None
    fast = [{**r, "ms": 12} for r in ex]
    assert "alike" in replay.recheck(res, log(fast + gh))
    assert "did not report" in replay.recheck(res, "target clean\n")
    by_hash = judge.enumeration("/login", group(401, "a"), group(401, "b"))
    assert by_hash.extra["discriminators"] == ["body"]
    same = [{**r, "label": "existing"} for r in group(401, "a")]
    other = [{**r, "label": "ghost"} for r in group(401, "a")]
    assert "alike" in replay.recheck(by_hash, log(same + other))  # the bodies match again
    other = [{**r, "label": "ghost", "hash": "c"} for r in group(401, "a")]
    assert replay.recheck(by_hash, log(same + other)) is None  # both groups stable and differ


def test_enumeration_is_not_judged_when_a_limiter_answered():
    ex = [{"status": 401, "hash": "a", "ms": 10}] * 3 + [{"status": 429, "hash": "b", "ms": 10}]
    assert judge.enumeration("/login", [*ex, ex[0]], group(401)) is None


# ---- fix pass F4, F6, F7, F12: order, no replay for the recipe user, more endpoints ----------


def distinguish_unknown_users(fx: Fixture) -> None:
    """The fixture login answers 403 for a user it does not know and 401 for one it does."""
    handler = fx.mod.Handler
    orig_login, orig_send = handler.login, handler.send

    def login(self, user, password):
        self._u = user
        return orig_login(self, user, password)

    def send(self, status, body="", headers=()):
        if status == 401 and getattr(self, "_u", None) not in fx.mod.USERS:
            status = 403
        return orig_send(self, status, body, headers)

    handler.login, handler.send = login, send


def test_enumeration_runs_before_the_burst_and_logout_after(apps):
    out = probe(apps("norate"))
    ops = [r["op"] for r in out.ledger]
    first = {op: ops.index(op) for op in ("enum", "rate", "li")}
    assert first["enum"] < first["rate"] < first["li"]
    assert len([r for r in out.ledger if r["op"] == "enum"]) == 2 * S.TIMING_SAMPLES


def test_a_well_built_app_with_a_limiter_still_gets_the_enumeration_probe(apps):
    fx = apps("limited")
    distinguish_unknown_users(fx)
    out = probe(fx)
    assert by_control(out, "CTRL-V6.3.1-1").status == "passed"
    enum = [r for r in out.results if r.rule == "controls-user-enumeration"]
    assert len(enum) == 1 and enum[0].extra["discriminators"] == ["status"]
    assert enum[0].reason == "status 401 against 403"


def test_the_burst_uses_a_fresh_ghost_user_of_its_own():
    creds = runner.new_creds()
    assert creds.burst and creds.burst not in (creds.ghost, creds.user)
    assert creds.plan_vars()["burst"] == creds.burst and creds.burst in creds.values()


def test_a_limiter_inside_the_enumeration_is_noted_not_judged(apps):
    out = probe(apps("lockout"))
    assert not [r for r in out.results if r.rule == "controls-user-enumeration"]
    assert any("enumeration" in n and "not judged: a limiter answered" in n for n in out.notes)


def test_the_recipe_user_enumeration_is_not_replayed(apps, tmp_path):
    fx = apps("norate")
    distinguish_unknown_users(fx)
    fx.mod.USERS["admin"] = "from-the-recipe"
    clock = iter(range(9999)).__next__
    out = runner.run_probes(
        fx.execute,
        "http://web:8080",
        runner.new_creds("admin"),
        lambda: float(clock()),
        "GET http://web:8080/login\n",  # no register endpoint: the recipe user is the account
    )
    enum = next(r for r in out.results if r.rule == "controls-user-enumeration")
    assert not enum.needs_replay and enum.extra["no_replay"] == (
        "the existing user comes from the recipe; not replayable"
    )
    assert enum not in [res for _fid, res, _sev in items_of(out)]
    got = replay.replay_findings(LocalReplay(fx), items_of(out), tmp_path, Redactor())
    m = merge.apply(BLOCK, out, got)
    f = next(x for x in m.findings if x.rule_id == "controls-user-enumeration")
    assert f.state == "needs_validation" and f.poc is None
    assert "the existing user comes from the recipe; not replayable" in f.evidence
    assert "KeyError" not in json.dumps(got.logs)


def test_a_probe_with_a_register_account_replays_the_enumeration(apps, tmp_path):
    fx = apps("norate")
    distinguish_unknown_users(fx)
    out = probe(fx)
    enum = next(r for r in out.results if r.rule == "controls-user-enumeration")
    assert enum.needs_replay and enum.records[0]["op"].startswith("register")
    got = replay.replay_findings(LocalReplay(fx), items_of(out), tmp_path, Redactor())
    assert got.notes[merge.fid_of(enum)].confirmed


def test_register_endpoints_are_all_probed_up_to_three(apps):
    zap = "".join(
        f"POST http://web:8080{p}\n"
        for p in ("/login", "/register", "/signup", "/api/register", "/api/signup")
    )
    out = probe(apps("norate"), zap_urls=zap)
    weak = [r for r in out.results if r.control == "CTRL-V6.2.1-1"]
    assert [r.endpoint for r in weak] == ["/register", "/signup", "/api/register"]
    assert [r.status for r in weak] == ["failed", "unknown", "unknown"]
    m = merge.apply(BLOCK, out, None)
    row = next(r for r in m.block["results"] if r["id"] == "CTRL-V6.2.1-1")
    assert row["status"] == "failed"


def test_one_undecided_endpoint_keeps_the_control_unknown():
    out = runner.ProbeOutcome(
        results=[
            judge.ProbeResult("CTRL-V6.2.1-1", "passed", "all 5 rejected", endpoint="/register"),
            judge.ProbeResult("CTRL-V6.2.1-1", "unknown", "ambiguous response", endpoint="/signup"),
        ]
    )
    m = merge.apply(BLOCK, out, None)
    row = next(r for r in m.block["results"] if r["id"] == "CTRL-V6.2.1-1")
    assert row["status"] == "unknown" and row["reason"] == "ambiguous response"


def register_with_email_and_reset(fx: Fixture) -> None:
    """/register wants an e-mail; /forgot answers 200 for an e-mail with an account, else 202."""
    handler = fx.mod.Handler
    orig_fields, orig_post = handler.fields, handler.do_POST

    def fields(self):
        body = orig_fields(self)
        if self.path == "/register" and isinstance(body, dict) and "email" not in body:
            return {}
        return body

    def do_POST(self):
        if self.path == "/forgot":
            body = orig_fields(self)
            email = str(body.get("email", "")) if isinstance(body, dict) else ""
            known = any(email == f"{u}@assay.invalid" for u in fx.mod.USERS)
            return self.send(200 if known else 202, '{"sent":true}')
        return orig_post(self)

    handler.fields, handler.do_POST = fields, do_POST


def test_reset_endpoint_enumeration_is_probed_and_replayed(apps, tmp_path):
    fx = apps("norate")
    register_with_email_and_reset(fx)
    out = probe(
        fx,
        zap_urls="POST http://web:8080/login\nPOST http://web:8080/register\n"
        "POST http://web:8080/forgot\n",
    )
    enum = [r for r in out.results if r.rule == "controls-user-enumeration"]
    assert [r.endpoint for r in enum] == ["/forgot"]
    assert enum[0].reason == "status 200 against 202"
    assert any("/forgot: unknown: reset flow needs a token" in n for n in out.notes)
    got = replay.replay_findings(LocalReplay(fx), items_of(out), tmp_path, Redactor())
    m = merge.apply(BLOCK, out, got)
    f = next(x for x in m.findings if x.rule_id == "controls-user-enumeration")
    assert f.state == "confirmed" and f.location["url"] == "/forgot"


def test_reset_without_an_account_with_an_email_says_so(apps):
    out = probe(
        apps("norate"),
        zap_urls="POST http://web:8080/login\nPOST http://web:8080/register\n"
        "POST http://web:8080/forgot\n",
    )
    assert any("/forgot: unknown: reset flow needs a token" in n for n in out.notes)
    assert any(
        "enumeration on /forgot not run: no registered account with an e-mail" in n
        for n in out.notes
    )


def test_a_lockout_text_is_a_limiter_only_off_the_form_help_text():
    def r(status, lockout, n=0):
        return {"status": status, "retry_after": False, "lockout": lockout, "i": n}

    help_text = [r(200, True)] * 30  # "you may be locked out" on every 200 form
    assert judge.limiter_at(help_text) is None
    assert judge.limiter_at([r(401, False), r(401, False), r(200, True)]) == (3, "lockout text")
    assert judge.limiter_at([r(403, True)]) == (1, "lockout text")
    res = judge.rate_limit("/login", "json-username", help_text)
    assert res.status == "failed"


def test_the_probe_program_ignores_help_text_when_it_stops_on_a_limit():
    first = {"status": 200, "lockout": True}
    assert not agent.limited({"status": 200, "lockout": True}, first)
    assert agent.limited({"status": 429, "lockout": False}, first)
    assert agent.limited({"status": 403, "lockout": True}, first)
    clean = {"status": 200, "lockout": False}
    assert agent.limited({"status": 200, "lockout": True}, clean)


def test_the_reference_documents_the_fix_pass_rules():
    root = Path(__file__).parent.parent
    text = (root / "docs" / "reference.md").read_text()
    for word in ("User-Agent: assay-probe", "without `--read-only`", "plain http",
                 "not replayable", "reset flow needs a token", "help text",
                 "shape probes count as attempts", "probes one user"):  # fmt: skip
        assert word in text
    state = (root / ".specs" / "STATE.md").read_text()
    for n in range(306, 311):
        assert state.count(f"| AD-{n} |") == 1
