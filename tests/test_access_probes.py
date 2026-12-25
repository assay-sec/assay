"""access-probes S1 (criteria 1 to 18): BOLA/IDOR across two accounts.

The rules are tested as pure functions on the plan's concrete values; the end-to-end tests run the
real probe program over real HTTP against tests/fixtures/access_probes/app.py (started in-process
on 127.0.0.1, no Docker)."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import threading
import urllib.request
from pathlib import Path

import pytest

from assay.config import UsageError, parse_recipe
from assay.controls.catalogue import BY_ID
from assay.controls.probes import access, accesslib, agent, discover, merge, replay
from assay.dynamic import probes_stage
from assay.redact import Redactor

FIX = Path(__file__).parent / "fixtures" / "access_probes" / "app.py"
LOGIN_WORDS = ("login", "signin", "sign-in", "authenticate")
PASSWORDS = {"ana": "ana-password-1", "bob": "bob-password-2"}


class App:
    """The fixture app on 127.0.0.1; `restart` brings it back on the same port."""

    def __init__(self) -> None:
        spec = importlib.util.spec_from_file_location("fx_access", FIX)
        self.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.mod)
        self.server = None
        self.port = 0
        self.start()

    def start(self) -> None:
        self.server = self.mod.serve(self.port, "127.0.0.1")
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self) -> None:
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def execute(self, plan: dict, timeout_s: int) -> dict:
        return agent.run({**plan, "base_url": self.url})

    def token(self, who: str) -> str:
        req = urllib.request.Request(
            f"{self.url}/login",
            data=json.dumps({"username": who, "password": PASSWORDS[who]}).encode(),
            headers={"Content-Type": "application/json"},
        )
        return json.load(urllib.request.urlopen(req))["token"]

    def headers(self) -> dict[str, str]:
        return {w: f"Authorization: Bearer {self.token(w)}" for w in ("ana", "bob")} | {}

    def sessions(self) -> dict[str, str]:
        h = self.headers()
        return {"user": h["ana"], "other": h["bob"]}

    def crawl(self, *paths: str) -> str:
        return "\n".join(f"GET {self.url}{p}" for p in paths)


@pytest.fixture
def app():
    made = App()
    yield made
    made.stop()


def run_bola(app: App, *paths: str, sessions: dict | None = None):
    prober = access.AccessProber(
        app.execute, app.url, sessions or app.sessions(), app.crawl(*paths)
    )
    return prober.run(bola=True, jwt_cors=False)


# ---- criterion 1: the ASVS id ----


def test_bola_control_is_asvs_5_0_0_v8_2_2_level_1():
    entry = BY_ID["CTRL-V8.2.2-1"]
    assert (entry.asvs, entry.level, entry.kind, entry.rule) == (
        "V8.2.2",
        1,
        "probe",
        "controls-bola",
    )


# ---- criteria 2 and 3: users.other ----

LOGIN = {
    "method": "login",
    "url": "/login",
    "format": "json",
    "fields": {"username": "username", "password": "password"},
    "token_from": "json:token",
    "users": {
        "user": {"username": "ana", "password": "ana-password-1"},
        "other": {"username": "bob", "password": "bob-password-2"},
    },
}
HEADER = {
    "method": "header",
    "users": {"user": {"header_env": "A_HDR"}, "other": {"header_env": "B_HDR"}},
}


OTHER_ANA = {"username": "ana", "password": "x" * 12}
SAME_NAME = {**LOGIN, "users": {**LOGIN["users"], "other": OTHER_ANA}}
SAME_ENV = {**HEADER, "users": {"user": {"header_env": "A_HDR"}, "other": {"header_env": "A_HDR"}}}


def recipe(auth: dict):
    return parse_recipe({"compose": "c", "base_url": "http://web", "auth": auth}, "f")


def test_other_is_accepted_for_login_and_header():
    assert recipe(LOGIN).auth.users.other.username == "bob"
    assert recipe(HEADER).auth.users.other.header_env == "B_HDR"


@pytest.mark.parametrize(
    ("auth", "named"),
    [
        (SAME_NAME, "users.other"),
        (SAME_ENV, "users.other"),
        ({"method": "log_token", "service": "web", "token_regex": "t=(.+)",
          "users": {"other": {"username": "bob", "password": "x" * 12}}}, "users.other"),
    ],
)  # fmt: skip
def test_invalid_other_exits_2_naming_the_key(auth, named):
    with pytest.raises(UsageError) as exc:
        recipe(auth)
    assert "run.auth" in str(exc.value) and named in str(exc.value)


def test_other_is_not_an_identity_of_zap_or_the_hunter():
    from assay.config import AUTH_IDENTITIES

    assert "other" not in AUTH_IDENTITIES


# ---- criteria 5 and 6: skip reasons ----


@pytest.mark.parametrize(
    ("kw", "bola", "rest", "note"),
    [
        (dict(declares_other=False), False, True, "access-probes: skipped: one identity only"),
        (dict(access_on=False), False, False, "access-probes: skipped: controls.access false"),
        (dict(other_failure="other: status 401"), False, False,
         "access-probes: skipped: other: status 401"),
        (dict(same_session=True), False, False,
         "access-probes: skipped: both identities got the same session"),
        ({}, True, True, None),
    ],
)  # fmt: skip
def test_skip_reasons(kw, bola, rest, note):
    base = dict(access_on=True, has_user=True, declares_other=True, other_failure=None,
                same_session=False)  # fmt: skip
    got_bola, got_rest, notes = access.skip_notes(**{**base, **kw})
    assert (got_bola, got_rest) == (bola, rest)
    assert (note in notes) if note else notes == []


# ---- criteria 7 to 9: which URLs ----

BASE = "http://web:8080"


def crawl_of(*targets: str) -> str:
    return "\n".join(f"GET {BASE}{t}" for t in targets)


@pytest.mark.parametrize(
    ("target", "kind"),
    [
        ("/api/orders/7", "id"),
        ("/page/2", "id"),
        ("/search?user_id=9", "id"),
        ("/items?uuid=123e4567-e89b-12d3-a456-426614174000", "id"),
        ("/items?page=2", "none"),
        ("/api/v1/items", "none"),
        ("/api/orders/" + "1a2b3c4d" * 5, "opaque"),
        ("/api/orders/1234567890123456789", "none"),  # 19 digits is not an identifier (1 to 18)
    ],
)
def test_identifier_detection(target, kind):
    assert discover._classify(target)[0] == kind


def test_only_the_recipes_own_origin_is_taken():
    text = "\n".join(
        [
            f"GET {BASE}/api/orders/7",
            "GET http://evil.example/api/orders/8",
            "GET https://web:8080/api/orders/9",
            "GET http://web:9999/api/orders/10",
        ]
    )
    assert discover.object_urls(text, BASE).selected == ["/api/orders/7"]


def test_a_long_opaque_token_is_counted_and_not_requested():
    token = "1a2b3c4d" * 5
    got = discover.object_urls(crawl_of(f"/share/{token}", "/api/orders/7"), BASE)
    assert got.selected == ["/api/orders/7"]
    assert got.not_tested["opaque token"] == 1 and got.candidates == 2
    assert token not in json.dumps(got.__dict__)


def test_cap_80_urls_in_4_shapes_tests_20_and_counts_60():
    urls = [f"/s{s}/{i}" for s in range(4) for i in range(1, 21)]
    got = discover.object_urls(crawl_of(*urls), BASE)
    assert len(got.selected) == 20 and got.not_tested["cap"] == 60 and got.candidates == 80
    assert all(sum(u.startswith(f"/s{s}/") for u in got.selected) == 5 for s in range(4))


def test_cap_52_urls_in_52_shapes_tests_50_and_counts_2():
    got = discover.object_urls(crawl_of(*[f"/s{s}/1" for s in range(52)]), BASE)
    assert len(got.selected) == 50 and got.not_tested["cap"] == 2


def test_first_url_of_each_shape_comes_before_any_second():
    got = discover.object_urls(crawl_of("/a/1", "/a/2", "/a/3", "/b/1"), BASE, max_urls=2)
    assert got.selected == ["/a/1", "/b/1"]


def test_a_logout_path_is_never_requested():
    got = discover.object_urls(crawl_of("/logout/7", "/api/orders/7"), BASE)
    assert got.selected == ["/api/orders/7"] and got.not_tested["unsafe path"] == 1


# ---- criterion 13: similarity ----


def test_similarity_values():
    body = '{"id":7,"name":"Ana"}'
    assert accesslib.similarity(body, body) == 1.0
    a = '{"id":7,"csrf":"Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MA12","at":"2026-11-29T10:00:00Z","n":"Ana"}'
    b = '{"id":7,"csrf":"QWxvbmdlclRva2VuOTg3NjU0MzIxMDk4","at":"2026-11-29T11:30:12Z","n":"Ana"}'
    assert accesslib.similarity(a, b) == 1.0
    assert accesslib.similarity('{"epoch":1732874000,"id":7}', '{"epoch":1732879999,"id":7}') == 1.0
    assert accesslib.similarity(body, '{"error":"forbidden"}') < 0.90
    # a run of 24 characters or more goes whether or not it holds a digit (criterion 13)
    letters_a = '{"id":7,"csrf":"abcdefghijklmnopqrstuvwxyz","n":"Ana"}'
    letters_b = '{"id":7,"csrf":"zyxwvutsrqponmlkjihgfedcba","n":"Ana"}'
    assert accesslib.similarity(letters_a, letters_b) == 1.0
    assert "abcdefghijklmnopqrstuvwxyz" not in accesslib.normalise(letters_a)
    short = "abcdefghijklmnopqrstuvw"  # 23 characters stay
    assert short in accesslib.normalise(f'{{"k":"{short}"}}')
    assert accesslib.normalise("{}") == "{}" and len(accesslib.normalise("{}")) < accesslib.MIN_BODY


# ---- criteria 14 and 15: the verdict ----


def rec(status, sim=None, location=None, norm_len=40):
    return {"status": status, "similarity": sim, "location": location, "norm_len": norm_len}


@pytest.mark.parametrize(
    ("other", "anon", "state"),
    [
        (rec(200, 1.0), rec(401, 0.0), "finding"),
        (rec(200, 1.0), rec(403), "finding"),
        (rec(200, 0.89), rec(401), "none"),
        (rec(403), rec(401), "none"),
        (rec(200, 1.0), rec(302, location="/user/login"), "finding"),
        (rec(200, 1.0), rec(200, 0.1), "finding"),  # a 200 with a login page
        (rec(200, 1.0), rec(200, 1.0), "public"),
        (rec(200, 1.0), rec(404), "undecided"),
        (rec(200, 1.0), rec(500), "undecided"),
        (rec(200, 1.0), rec(None), "undecided"),
        (rec(200, 1.0), rec(302, location="/elsewhere"), "undecided"),
    ],
)
def test_bola_verdict(other, anon, state):
    assert accesslib.bola_state(rec(200, None), other, anon, LOGIN_WORDS) == state


# ---- criteria 12 and 16: counted, never silent ----


def test_baseline_that_is_not_usable_is_counted_with_its_reason():
    records = [
        {"path": "/a/1", "label": "user", "status": 404, "norm_len": 5},
        {"path": "/a/2", "label": "user", "status": 200, "norm_len": 4},
        {"path": "/a/3", "label": "user", "status": 200, "norm_len": 50},
        {"path": "/a/3", "label": "other", "status": 200, "similarity": 1.0},
        {"path": "/a/3", "label": "anon", "status": 401},
    ]
    found, counts, not_tested = access.judge_bola(["/a/1", "/a/2", "/a/3", "/a/4"], records, True)
    assert len(found) == 1 and counts["tested"] == 1
    assert not_tested == {"baseline 404": 1, "baseline empty": 1, "time cap": 1}


def test_the_note_adds_up_to_n():
    line = access.bola_line(3, 10, 1, 1, 0, {"opaque token": 2, "cap": 4, "time cap": 1})
    assert line == (
        "access-probes: bola tested 3 of 10 URLs, findings 1, public 1, not decided 0, "
        "not tested: opaque token 2, cap 4, time cap 1"
    )
    assert 3 + 2 + 4 + 1 == 10


# ---- criteria 10, 14, 18: end to end over HTTP ----


def test_bola_app_gets_one_finding_per_object_and_only_get_is_sent(app):
    out = run_bola(app, "/api/orders/7", "/api/orders/8")
    found = [r for r in out.results if r.rule == "controls-bola"]
    assert [r.endpoint for r in found] == ["/api/orders/7", "/api/orders/8"]
    one = found[0]
    assert (one.severity, one.control, one.needs_replay) == ("high", "CTRL-V8.2.2-1", True)
    assert "<identity-user>" in one.detail and "<identity-other>" in one.detail
    assert {r["method"] for r in out.ledger} == {"GET"}
    assert len(out.ledger) == 6  # three requests per URL
    assert [r["label"] for r in out.ledger[:3]] == ["user", "other", "anon"]
    assert any("tested 2 of 2 URLs, findings 2" in n for n in out.notes)


def test_a_well_built_app_has_no_finding_and_says_so(app):
    app.mod.BOLA = False
    out = run_bola(app, "/api/orders/7", "/api/orders/8")
    assert [r for r in out.results if r.rule] == []
    assert any("findings 0" in n for n in out.notes)
    assert out.results[-1].status == "unknown"  # nothing found is not a proof


def test_public_data_is_counted_and_not_reported(app):
    app.mod.PUBLIC = True
    out = run_bola(app, "/api/orders/7")
    assert [r for r in out.results if r.rule] == []
    assert any("findings 0, public 1" in n for n in out.notes)


def test_object_gone_is_a_counted_baseline_and_no_secret_is_written(app):
    app.mod.OBJECT_HIDDEN = True
    sessions = app.sessions()
    out = run_bola(app, "/api/orders/7", "/api/orders/8", sessions=sessions)
    assert any("not tested: baseline 404 1" in n for n in out.notes)
    blob = json.dumps([out.ledger, out.notes, [r.__dict__ for r in out.results]])
    for header in sessions.values():
        assert header.split()[-1] not in blob
    assert "items" not in blob and "widget" not in blob  # no body, no snippet


def test_a_paths_that_is_not_a_path_is_not_sent(app):
    doc = agent.run(
        {"base_url": app.url, "sessions": app.sessions(),
         "ops": [{"op": "access", "id": "x", "paths": ["http://evil.example/api/orders/7"]}]}
    )  # fmt: skip
    assert doc["results"][0]["records"][0]["status"] is None
    assert app.mod.HITS == []


def test_an_unusable_baseline_skips_the_other_and_anonymous_requests():
    sent: list[tuple[str, str | None]] = []

    def fake(s, path, header=None, origin=None):
        sent.append((path, header))
        status, text = (404, "") if path == "/gone/1" else (200, "x" * 60)
        return {"path": path, "method": "GET", "status": status, "_text": text,
                "norm_len": len(text), "length": len(text)}  # fmt: skip

    real = agent._fetch
    agent._fetch = fake
    try:
        res = agent.op_access(
            agent.Session({"base_url": "http://127.0.0.1:1"}),
            {"id": "x", "paths": ["/gone/1", "/ok/2"]},
            {"sessions": {"user": "H: u", "other": "H: o"}},
        )
    finally:
        agent._fetch = real
    assert [(r["path"], r["label"]) for r in res["records"]] == [
        ("/gone/1", "user"), ("/ok/2", "user"), ("/ok/2", "other"), ("/ok/2", "anon"),
    ]  # fmt: skip
    assert sent == [("/gone/1", "H: u"), ("/ok/2", "H: u"), ("/ok/2", "H: o"), ("/ok/2", None)]


def test_the_cap_is_checked_before_every_request_and_the_rest_is_counted():
    ticks = {"now": 0.0, "sent": 0}

    def fake(s, path, header=None, origin=None):
        ticks["sent"] += 1
        ticks["now"] += 40.0  # each request costs 40 s on the injected clock
        text = "y" * 60
        return {"path": path, "method": "GET", "status": 200, "_text": text,
                "norm_len": 60, "length": 60}  # fmt: skip

    real = agent._fetch
    agent._fetch = fake
    try:
        res = agent.op_access(
            agent.Session({"base_url": "http://127.0.0.1:1"}),
            {"id": "x", "paths": ["/a/1", "/a/2"], "budget_s": 90},
            {"sessions": {"user": "H: u", "other": "H: o"}},
            clock=lambda: ticks["now"],
        )
    finally:
        agent._fetch = real
    # 40 s, 80 s, then the third request would start at 120 s: stopped, not sent
    assert ticks["sent"] == 3 and res["truncated"] is True
    assert [r["label"] for r in res["records"]] == ["user", "other", "anon"]
    _found, counts, not_tested = access.judge_bola(["/a/1", "/a/2"], res["records"], True)
    assert counts["tested"] == 1 and not_tested == {"time cap": 1}


def test_a_url_cut_between_its_three_requests_is_counted_as_time_cap():
    records = [
        {"path": "/a/1", "label": "user", "status": 200, "norm_len": 50},
        {"path": "/a/1", "label": "other", "status": 200, "similarity": 1.0},
    ]
    _found, counts, not_tested = access.judge_bola(["/a/1"], records, True)
    assert counts["tested"] == 0 and not_tested == {"time cap": 1}


def test_the_time_cap_counts_the_urls_it_did_not_reach(app):
    doc = agent.run(
        {"base_url": app.url, "sessions": app.sessions(),
         "ops": [{"op": "access", "id": "x", "paths": ["/api/orders/7"], "budget_s": -1}]}
    )  # fmt: skip
    res = doc["results"][0]
    assert res["truncated"] is True and res["records"] == []
    _found, counts, not_tested = access.judge_bola(["/api/orders/7"], res["records"], True)
    assert counts["tested"] == 0 and not_tested == {"time cap": 1}


# ---- criterion 17: replay on the clean target ----


class LocalAccessReplay:
    """The hunter's ReplaySession over the fixture: stop = server down, restart = fresh state; an
    access PoC runs for real with its program, rule file and plan in a temp folder."""

    def __init__(self, app: App, plans: dict, tmp: Path, after_restart=lambda: None) -> None:
        self.app, self.plans, self.tmp, self.after = app, plans, tmp, after_restart

    def stop_target(self) -> None:
        self.app.stop()

    def restart(self) -> str:
        self.app.stop()  # a fresh process per PoC, as the real stack restarts per candidate
        self.app.start()
        self.after()
        return "ready"

    def run_poc(self, script, timeout_s, name, nonce=None):
        mark = replay.ACCESS_PLAN_MARK
        lines = [ln for ln in script.splitlines() if ln.startswith(mark)]
        key = lines[0][len(mark) :].strip()
        work = self.tmp / name
        work.mkdir()
        (work / "agent.py").write_text(probes_stage.program_text())
        (work / "accesslib.py").write_text(probes_stage.lib_text())
        (work / "plan.json").write_text(json.dumps(self.plans[key]))
        text = script.replace("/tmp/", f"{work}/").replace("python -B", f"{sys.executable} -B")
        done = subprocess.run(["sh", "-c", text], capture_output=True, text=True, timeout=timeout_s)
        return done.returncode, done.stdout + done.stderr, False


def finding_items(out):
    return [
        (merge.fid_of(r), r, r.severity or "medium")
        for r in out.results
        if r.status == "failed" and r.rule and r.needs_replay
    ]


def plans_for(app: App, out) -> dict:
    setup = probes_stage.AccessSetup(
        {}, True, True, [],
        {"url": "/login", "format": "json", "username_field": "username",
         "password_field": "password", "token_from": "json:token",
         "send": "Authorization: Bearer {token}",
         "users": {"user": ["ana", PASSWORDS["ana"]], "other": ["bob", PASSWORDS["bob"]]}},
    )  # fmt: skip
    return {
        merge.fid_of(r): probes_stage.replay_plan(app.url, setup, r.extra["access_replay"])
        for r in out.results
        if r.rule
    }


def test_replay_confirms_when_the_same_verdict_holds_after_a_restart(app, tmp_path):
    out = run_bola(app, "/api/orders/7")
    session = LocalAccessReplay(app, plans_for(app, out), tmp_path)
    got = replay.replay_findings(session, finding_items(out), tmp_path / "w", Redactor())
    fid = merge.fid_of(out.results[0])
    assert got.notes[fid].confirmed is True
    script = got.pocs[fid]
    assert "ana-password-1" not in script and "bob-password-2" not in script
    assert "<identity-user>" in script


def test_replay_differs_when_the_object_is_absent_after_the_restart(app, tmp_path):
    out = run_bola(app, "/api/orders/7")
    session = LocalAccessReplay(
        app, plans_for(app, out), tmp_path, lambda: setattr(app.mod, "OBJECT_HIDDEN", True)
    )
    got = replay.replay_findings(session, finding_items(out), tmp_path / "w", Redactor())
    note = got.notes[merge.fid_of(out.results[0])]
    assert note.confirmed is False and note.note == "replay differed (baseline 404)"


def test_replay_differs_when_the_app_is_fixed_after_the_restart(app, tmp_path):
    out = run_bola(app, "/api/orders/7")
    session = LocalAccessReplay(
        app, plans_for(app, out), tmp_path, lambda: setattr(app.mod, "BOLA", False)
    )
    got = replay.replay_findings(session, finding_items(out), tmp_path / "w", Redactor())
    assert got.notes[merge.fid_of(out.results[0])].note == "replay differed"


def test_the_container_copies_the_program_the_rules_and_the_plan_and_keeps_secrets_out_of_argv():
    from tests.test_controls_probes import OpsFake

    ops = OpsFake()
    plan = {"base_url": "http://web:8080", "login": {"users": {"user": ["ana", "ana-password-1"]}}}
    stack = type("S", (), {})()
    session = probes_stage.StackReplay(stack, ops, "assay-x-net", "http://web:8080", {"k": plan})
    script = replay.access_poc(type("R", (), {"rule": "controls-bola", "endpoint": "/a/1"})(), "k")
    session.run_poc(script, 30, "k-on")
    assert {"agent.py", "accesslib.py", "plan.json"} <= set(ops.files)
    assert "ana-password-1" in ops.files["plan.json"]
    assert "ana-password-1" not in " ".join(" ".join(c) for c in ops.calls)
    create = next(c for c in ops.calls if c[0] == "create")
    assert create[create.index("--network") + 1] == "assay-x-net" and "-p" not in create


# ---- criteria 4 and 5: the login of `other` ----


class FakeStack:
    """`post` answers by account; `request` accepts a session whose header holds a known token."""

    def __init__(self, tokens: dict[str, str], status: int = 200) -> None:
        self.tokens, self.status = tokens, status
        self.posted: list[str] = []

    def post(self, path, form, body):
        from assay.dynamic.target import Reply

        who = json.loads(body)["username"]
        self.posted.append(who)
        if who not in self.tokens or self.status != 200:
            return Reply(self.status if self.status != 200 else 401, [], "{}")
        return Reply(200, [], json.dumps({"token": self.tokens[who]}))

    def request(self, header=None, path="/"):
        ok = any(t in (header or "") for t in self.tokens.values())
        return (200 if ok else 401), ""


def test_other_logs_in_after_user_is_redacted_and_verified():
    from assay.dynamic import login

    auth = recipe(LOGIN).auth
    stack = FakeStack({"ana": "tok-ana-0123456789", "bob": "tok-bob-9876543210"})
    redactor = Redactor()
    got = login.log_in_other(stack, auth, redactor)
    assert got.ok and set(got.sessions) == {"other"} and stack.posted == ["bob"]
    assert got.sessions["other"].header == "Authorization: Bearer tok-bob-9876543210"
    text = redactor.text(
        "tok-bob-9876543210 bob-password-2 Authorization: Bearer tok-bob-9876543210"
    )
    assert "tok-bob" not in text and "bob-password-2" not in text


def test_other_with_a_wrong_password_names_it_and_a_short_password_is_refused():
    from assay.dynamic import login

    auth = recipe(LOGIN).auth
    got = login.log_in_other(FakeStack({"ana": "tok-ana-0123456789"}), auth, Redactor())
    assert got.failure == "other: status 401"
    short = recipe(
        {**LOGIN, "users": {**LOGIN["users"], "other": {"username": "bob", "password": "short"}}}
    )
    got = login.log_in_other(FakeStack({"bob": "tok-bob-9876543210"}), short.auth, Redactor())
    assert got.failure == "other: password too short to be masked in the outputs"


def test_declares_other_only_for_login_and_header_with_the_key():
    from assay.dynamic import login

    assert login.declares_other(recipe(LOGIN).auth) and login.declares_other(recipe(HEADER).auth)
    one = {**LOGIN, "users": {"user": LOGIN["users"]["user"]}}
    assert not login.declares_other(recipe(one).auth) and not login.declares_other(None)


def test_log_in_for_user_and_admin_is_unchanged_by_other():
    from assay.dynamic import login

    auth = recipe(LOGIN).auth
    stack = FakeStack({"ana": "tok-ana-0123456789", "bob": "tok-bob-9876543210"})
    got = login.log_in(stack, auth, Redactor())
    assert set(got.sessions) == {"user"} and stack.posted == ["ana"]
    assert login.ledger_note(auth) == "auth: login, identities: user"


# ---- criterion 34 (key switch): controls.access ----


def test_a_repository_may_only_turn_access_off():
    from assay.controls import trust

    off, _ = trust.resolve(None, trust.Layer(access=False), None, None)
    assert off.access is False
    default, ignored = trust.resolve(None, trust.Layer(access=True), None, None)
    assert default.access is True and ignored == []
    over, ignored = trust.resolve(trust.Layer(access=False), trust.Layer(access=True), None, None)
    assert over.access is False
    assert [i["key"] for i in ignored] == ["controls.access"] and ignored[0]["effective"] == "false"
    both, _ = trust.resolve(
        trust.Layer(access=False), trust.Layer(access=True), None, None, untrusted=True
    )
    assert both.access is False
    flagged, _ = trust.resolve(None, trust.Layer(access=False), None, None, untrusted=True)
    assert flagged.access is False


# ====
# S2: the JWT tamper probe (criteria 19 to 24)
# ====


registered: list[str] = []


def run_jwt(app: App, sessions: dict | None = None, crawl: tuple[str, ...] = ()):
    registered.clear()
    prober = access.AccessProber(
        app.execute,
        app.url,
        sessions or app.sessions(),
        app.crawl(*crawl),
        lambda *v: registered.extend(v),
    )
    prober.jwt()
    return prober.out


def b64d(part: str) -> bytes:
    import base64

    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def test_a_jwt_has_three_base64url_parts_and_a_json_header_with_alg(app):
    token = app.token("ana")
    assert accesslib.find_jwt(f"Authorization: Bearer {token}") == token
    assert accesslib.find_jwt("Authorization: Bearer abcdefgh.ijklmnop.qrstuvwx") is None  # no JSON
    assert accesslib.find_jwt("Cookie: sid=0123456789abcdef") is None
    assert accesslib.find_jwt("Authorization: Bearer aaaa.bbbb") is None


def test_the_tampered_tokens_are_alg_none_three_ways_and_one_changed_signature(app):
    token = app.token("ana")
    head, payload, sig = token.split(".")
    got = accesslib.tamper_variants(f"Authorization: Bearer {token}")
    assert [label for label, _h, _t in got] == ["none", "None", "NONE", "signature"]
    for label, header, tampered in got[:3]:
        h, p, s = tampered.split(".")
        assert json.loads(b64d(h))["alg"] == label and p == payload and s == ""
        assert header == f"Authorization: Bearer {tampered}"
    h, p, s = got[3][2].split(".")
    assert h == head and p == payload
    assert b64d(s)[0] == b64d(sig)[0] ^ 0x01 and b64d(s)[1:] == b64d(sig)[1:]


def test_no_jwt_session_is_skipped_with_its_note_and_nothing_is_sent(app):
    out = run_jwt(app, {"user": "Authorization: Bearer opaque-session-value", "other": ""})
    assert out.notes == ["access-probes: jwt skipped: no JWT session"] and out.results == []
    assert app.mod.HITS == [] and out.ledger == []


def test_the_endpoint_is_whoami_first_and_needs_401_without_the_token(app):
    out = run_jwt(app, crawl=("/api/profile",))
    assert out.ledger[0]["path"] == "/me" and out.ledger[0]["label"] == "token"
    assert any("tested /whoami" in n for n in out.notes)
    assert "/api/profile" not in app.mod.HITS  # /whoami was enough
    anon = [r for r in out.ledger if r["label"] == "anon" and r["path"] == "/whoami"]
    assert anon and anon[0]["status"] == 401


def test_the_crawl_is_tried_after_the_closed_paths(app):
    from assay.controls.probes import shapes as S

    plans = []

    def execute(plan, timeout_s):
        plans.append(plan)
        return {"results": [{"id": "jwt", "op": "jwt", "records": [], "endpoint": None}]}

    prober = access.AccessProber(execute, app.url, app.sessions(), app.crawl("/api/profile"))
    prober.jwt()
    assert plans[0]["ops"][0]["paths"] == [*S.WHOAMI_PATHS, "/api/profile"]


def test_no_endpoint_that_refuses_anonymous_is_a_skip(app):
    sessions = app.sessions()
    out = run_jwt(app, sessions, crawl=())
    assert out.results  # sanity: the strict app has an endpoint
    app.mod.reset()
    prober = access.AccessProber(
        lambda plan, t: {"results": [{"id": "jwt", "op": "jwt", "records": [], "endpoint": None}]},
        app.url,
        sessions,
        "",
    )
    prober.jwt()
    assert prober.out.notes == ["access-probes: jwt skipped: no endpoint refused anonymous"]


def test_at_most_four_tampered_requests_are_sent(app):
    run_jwt(app)
    assert len([p for p in app.mod.HITS if p == "/whoami"]) == 2 + 4  # token, anon, 3 none, 1 sig


def test_alg_none_accepted_is_a_finding_on_the_none_control(app):
    app.mod.JWT_NONE = True
    out = run_jwt(app)
    found = [r for r in out.results if r.rule]
    assert [(r.rule, r.control, r.severity) for r in found] == [
        ("controls-jwt-none-accepted", "CTRL-V9.1.2-1", "high")
    ]
    assert found[0].needs_replay and found[0].endpoint == "/whoami"
    passed = [r for r in out.results if r.status == "passed"]
    assert [r.control for r in passed] == ["CTRL-V9.1.1-1"]  # the signature was checked


def test_the_second_none_spelling_is_not_sent_once_one_is_accepted(app):
    app.mod.JWT_NONE = True
    run_jwt(app)
    assert len([p for p in app.mod.HITS if p == "/whoami"]) == 2 + 1 + 1  # token, anon, none, sig


def test_a_changed_signature_accepted_is_a_finding_on_the_signature_control(app):
    app.mod.JWT_SIGNATURE = True
    out = run_jwt(app)
    found = [r for r in out.results if r.rule]
    assert [(r.rule, r.control) for r in found] == [
        ("controls-jwt-signature-unchecked", "CTRL-V9.1.1-1")
    ]


def test_both_refused_records_a_pass_for_the_two_controls(app):
    out = run_jwt(app)
    assert [(r.control, r.status) for r in out.results] == [
        ("CTRL-V9.1.2-1", "passed"),
        ("CTRL-V9.1.1-1", "passed"),
    ]
    assert not any(r.rule for r in out.results)


def _tampered_answers(monkeypatch, sessions, status, sim=None, location=None):
    """Every tampered request gets this answer; the untampered ones keep the app's."""
    real = agent._fetch
    known = set(sessions.values())

    def fetch(s, path, header=None, origin=None):
        got = real(s, path, header, origin)
        if header and header not in known:
            text = "totally different text " * 5 if sim is not None else ""
            got = {**got, "status": status, "location": location, "_text": text, "error": None}
        return got

    monkeypatch.setattr(agent, "_fetch", fetch)


@pytest.mark.parametrize(
    ("status", "sim", "passed"),
    [(401, None, True), (403, None, True), (200, 0.1, True), (500, None, False),
     (404, None, False), (302, None, False)],
)  # fmt: skip
def test_a_pass_is_recorded_only_for_what_criterion_15_calls_refused(
    app, monkeypatch, status, sim, passed
):
    sessions = app.sessions()
    _tampered_answers(monkeypatch, sessions, status, sim)
    out = run_jwt(app, sessions)
    got = [(r.control, r.status) for r in out.results]
    if passed:
        assert got == [("CTRL-V9.1.2-1", "passed"), ("CTRL-V9.1.1-1", "passed")]
    else:
        assert got == []


def test_a_login_redirect_counts_as_refused_for_the_jwt_pass(app, monkeypatch):
    sessions = app.sessions()
    _tampered_answers(monkeypatch, sessions, 302, None, location="/user/login")
    assert [r.status for r in run_jwt(app, sessions).results] == ["passed", "passed"]


@pytest.mark.parametrize(
    ("label", "status", "sim", "rules"),
    [
        ("none", 200, 1.0, ["controls-jwt-none-accepted"]),
        ("signature", 200, 1.0, ["controls-jwt-signature-unchecked"]),
        ("none", 200, 0.2, []),  # 200 with a login page
        ("signature", 401, None, []),
        ("NONE", 200, 0.9, ["controls-jwt-none-accepted"]),
        ("None", 200, 0.89, []),
    ],
)
def test_jwt_verdict(label, status, sim, rules):
    assert accesslib.jwt_rules([{"label": label, "status": status, "similarity": sim}]) == rules


def test_derived_tokens_are_registered_before_the_first_request(app):
    token = app.token("ana")
    seen_at_first_request: list[list[str]] = []

    def execute(plan, timeout_s):
        seen_at_first_request.append(list(registered))
        return app.execute(plan, timeout_s)

    registered.clear()
    prober = access.AccessProber(
        execute, app.url, {"user": f"Authorization: Bearer {token}", "other": ""}, "",
        lambda *v: registered.extend(v),
    )  # fmt: skip
    prober.jwt()
    derived = [t for _l, _h, t in accesslib.tamper_variants(f"Authorization: Bearer {token}")]
    assert all(t in seen_at_first_request[0] for t in derived)
    blob = json.dumps([prober.out.ledger, prober.out.notes])
    assert all(t not in blob for t in derived) and token not in blob


def test_the_jwt_probe_has_no_key_wordlist_or_claim_edit():
    names = [n for n in dir(accesslib) if "secret" in n.lower() or "wordlist" in n.lower()]
    assert names == []
    token = "e30." + "eyJzdWIiOiJhIn0" + ".c2ln"
    assert accesslib.tamper_variants(f"Authorization: Bearer {token}") == []  # `e30` has no alg


def test_jwt_replay_confirms_on_the_clean_target(app, tmp_path):
    app.mod.JWT_SIGNATURE = True
    out = run_jwt(app)
    session = LocalAccessReplay(app, plans_for(app, out), tmp_path)
    got = replay.replay_findings(session, finding_items(out), tmp_path / "w", Redactor())
    assert [n.confirmed for n in got.notes.values()] == [True]


def test_a_failed_jwt_probe_attaches_to_the_controls_and_a_pass_never_overrides_a_static_fail(app):
    app.mod.JWT_NONE = True
    out = run_jwt(app)
    from assay.controls.probes.runner import ProbeOutcome

    def row(cid, status):
        return {"id": cid, "asvs": cid[5:-2], "level": 1, "title": cid, "status": status,
                "evidence": [], "reason": "x", "accepted": None}  # fmt: skip

    block = {
        "standard": "ASVS 5.0.0", "level": 1, "gate": False, "gate_ids": [],
        "counts": {"passed": 0, "failed": 1, "unknown": 1, "accepted": 0},
        "results": [row("CTRL-V9.1.2-1", "unknown"), row("CTRL-V9.1.1-1", "failed")],
    }  # fmt: skip
    merged = merge.apply(block, ProbeOutcome(results=out.results, ledger=out.ledger))
    by = {r["id"]: r for r in merged.block["results"]}
    assert by["CTRL-V9.1.2-1"]["status"] == "failed"  # the probe fails it
    assert by["CTRL-V9.1.1-1"]["status"] == "failed"  # the static fail stays (AD-308)
    assert any("static check failed it" in n for n in merged.notes)
    finding = merged.findings[0]
    assert (finding.rule_id, finding.severity, finding.state) == (
        "controls-jwt-none-accepted",
        "high",
        "needs_validation",
    )
    assert finding.location["method"] == "GET" and finding.references["control"] == "CTRL-V9.1.2-1"


# ====
# S3: the CORS credentials probe (criteria 25 to 28)
# ====

FOREIGN = "https://assay-probe.invalid"


def run_cors(app: App, *paths: str):
    prober = access.AccessProber(app.execute, app.url, app.sessions(), app.crawl(*paths))
    prober.cors()
    return prober.out


def test_a_reflected_origin_with_credentials_is_a_medium_finding_per_origin(app):
    app.mod.CORS = "reflect"
    out = run_cors(app, "/whoami")
    got = sorted((r.rule, r.severity, r.control, r.endpoint) for r in out.results)
    assert got == [
        ("controls-cors-null-credentials", "medium", "CTRL-V3.4.2-1", "/whoami"),
        ("controls-cors-reflected-credentials", "medium", "CTRL-V3.4.2-1", "/whoami"),
    ]
    assert all(r.needs_replay for r in out.results)


def test_both_origins_are_sent_with_the_session_and_only_get(app):
    app.mod.CORS = "reflect"
    out = run_cors(app, "/whoami")
    assert app.mod.ORIGINS == [None, FOREIGN, "null"]  # the session probe, then the two origins
    assert {r["method"] for r in out.ledger} == {"GET"}
    assert [r["label"] for r in out.ledger] == ["session", "foreign", "null"]


def test_wildcard_with_credentials_is_counted_and_is_no_finding(app):
    app.mod.CORS = "wildcard"
    out = run_cors(app, "/whoami")
    assert out.results == []
    assert any("wildcard with credentials (not a finding) 2" in n for n in out.notes)


def test_a_reflected_origin_without_credentials_is_no_finding(app):
    app.mod.CORS = "reflect-no-credentials"
    assert run_cors(app, "/whoami").results == []


def test_no_cors_headers_is_no_finding(app):
    assert run_cors(app, "/whoami", "/api/profile").results == []


@pytest.mark.parametrize(
    ("label", "sent", "acao", "acac", "rule"),
    [
        ("foreign", FOREIGN, FOREIGN, "true", "controls-cors-reflected-credentials"),
        ("foreign", FOREIGN, FOREIGN, "TRUE", "controls-cors-reflected-credentials"),
        ("null", "null", "null", "True", "controls-cors-null-credentials"),
        ("foreign", FOREIGN, "*", "true", None),
        ("foreign", FOREIGN, FOREIGN, "false", None),
        ("foreign", FOREIGN, FOREIGN, "", None),
        ("foreign", FOREIGN, "https://other.example", "true", None),
    ],
)
def test_cors_verdict(label, sent, acao, acac, rule):
    rec = {"status": 200, "acao": acao, "acac": acac}
    assert accesslib.cors_rule(label, sent, rec) == rule


def test_at_most_10_urls_are_tested(app):
    app.mod.CORS = "reflect"
    out = run_cors(app, *[f"/open/{c}" for c in "abcdefghijklmno"])
    assert any("cors tested 10 URLs, findings 20" in n for n in out.notes)
    assert len({r.endpoint for r in out.results}) == 10


def test_fewer_than_10_are_tested_and_counted(app):
    out = run_cors(app, "/whoami", "/api/profile", "/open/x")
    assert any("cors tested 3 URLs" in n for n in out.notes)


def test_none_that_qualifies_is_a_skip(app):
    for crawl in ((), ("/missing/a", "/missing/b")):
        assert run_cors(app, *crawl).notes == [
            "access-probes: cors skipped: no authenticated endpoint"
        ]


def test_an_object_url_is_not_a_cors_candidate(app):
    app.mod.CORS = "reflect"
    run_cors(app, "/api/orders/7", "/whoami")
    assert "/api/orders/7" not in app.mod.HITS


def test_cors_replay_confirms_and_a_fixed_app_differs(app, tmp_path):
    app.mod.CORS = "reflect"
    out = run_cors(app, "/whoami")
    session = LocalAccessReplay(app, plans_for(app, out), tmp_path)
    got = replay.replay_findings(session, finding_items(out), tmp_path / "w", Redactor())
    assert [n.confirmed for n in got.notes.values()] == [True, True]
    out = run_cors(app, "/whoami")
    session = LocalAccessReplay(
        app, plans_for(app, out), tmp_path / "b", lambda: setattr(app.mod, "CORS", "off")
    )
    (tmp_path / "b").mkdir()
    got = replay.replay_findings(session, finding_items(out), tmp_path / "w2", Redactor())
    assert [n.note for n in got.notes.values()] == ["replay differed"] * 2


def test_the_cors_finding_text_holds_no_token_and_attaches_to_v3_4_2(app):
    app.mod.CORS = "reflect"
    sessions = app.sessions()
    prober = access.AccessProber(app.execute, app.url, sessions, app.crawl("/whoami"))
    prober.cors()
    blob = json.dumps(
        [prober.out.ledger, prober.out.notes, [r.__dict__ for r in prober.out.results]]
    )
    assert sessions["user"].split()[-1] not in blob and "ana@example.test" not in blob
    assert {r.control for r in prober.out.results} == {"CTRL-V3.4.2-1"}


# ====
# S4: surfaces and gate (criteria 29 to 35)
# ====


def access_finding(rule="controls-bola", state="confirmed", url="/api/orders/7"):
    return {
        "id": f"f-{rule}-{state}",
        "kind": "dast",
        "severity": "high",
        "state": state,
        "title": "Broken object level authorization",
        "rule_id": rule,
        "sources": [{"tool": "controls", "rule_id": rule}],
        "location": {"method": "GET", "url": url, "param": None},
        "references": {"cve": None, "cwe": [], "control": "CTRL-V8.2.2-1", "asvs": "V8.2.2"},
        "poc": {"path": "controls/probes/poc-x.sh", "replayed": state == "confirmed"},
    }


def access_doc(*findings):
    from tests.test_controls_s3c import block, doc, res

    d = doc(block([res("CTRL-V8.2.2-1", "V8.2.2", "failed", reason="x")]))
    d["findings"] = list(findings)
    d["coverage"][0]["notes"] = [
        "controls: 0 passed, 1 failed, 0 unknown",
        "access-probes: bola tested 3 of 10 URLs, findings 1, public 1, not decided 0, "
        "not tested: opaque token 2, cap 4, time cap 1",
    ]
    return d


def test_the_report_lists_the_access_finding_with_rule_path_state_replay_and_counts(tmp_path):
    from assay.report.data import build_report_data
    from assay.report.render import render_html

    document = access_doc(
        access_finding(),
        access_finding("controls-jwt-none-accepted", "needs_validation", "/whoami"),
    )
    got = build_report_data(document, tmp_path / "findings.json")["access"]
    assert [(i["rule"], i["path"], i["state"], i["replay"]) for i in got["items"]] == [
        ("controls-bola", "/api/orders/7", "confirmed", "controls/probes/poc-x.sh"),
        ("controls-jwt-none-accepted", "/whoami", "needs_validation", "controls/probes/poc-x.sh"),
    ]
    assert any("tested 3 of 10 URLs" in n and "cap 4" in n for n in got["notes"])
    html = render_html(build_report_data(document, tmp_path / "findings.json"))
    assert "Access probes" in html and "controls-bola" in html and "accessSection" in html


def test_a_run_without_access_findings_or_notes_has_no_access_section(tmp_path):
    from assay.report.data import build_report_data
    from tests.test_controls_s3c import block, doc

    assert "access" not in build_report_data(doc(block()), tmp_path / "findings.json")


def test_the_pr_comment_has_one_access_line():
    from tests.test_controls_s3c import comment

    text = comment(
        access_doc(
            access_finding(),
            access_finding("controls-cors-null-credentials", "needs_validation"),
            access_finding("controls-jwt-signature-unchecked", "needs_validation"),
        )
    )
    assert text.count("access probes: 1 confirmed, 2 needs validation (see report)") == 1
    from tests.test_controls_s3c import block, doc

    assert "access probes" not in comment(doc(block()))


def test_the_pr_line_counts_only_the_states_the_criterion_names():
    from tests.test_controls_s3c import comment

    text = comment(
        access_doc(
            access_finding("controls-bola", "confirmed"),
            access_finding("controls-cors-null-credentials", "rejected"),
        )
    )
    assert "access probes: 1 confirmed, 0 needs validation (see report)" in text
    only = comment(access_doc(access_finding("controls-bola", "needs_validation")))
    assert "access probes: 0 confirmed, 1 needs validation (see report)" in only


def test_controls_show_prints_the_evidence_ids_and_json_is_the_block_as_written(tmp_path):
    from tests.test_controls_s3c import RUN, block, ev, make_repo, res, run_cli

    row = res(
        "CTRL-V8.2.2-1",
        "V8.2.2",
        "failed",
        reason="a second account read the first account's object",
        evidence=[ev(path=None, line=None, url_path="/api/orders/7", rule="controls-bola",
                     finding_id="f-1")],
    )  # fmt: skip
    repo = make_repo(tmp_path, block([row]))
    shown = run_cli("show", "CTRL-V8.2.2-1", RUN, "--repo", str(repo))
    assert shown.exit_code == 0, shown.output
    assert "controls-bola" in shown.output and "/api/orders/7" in shown.output
    raw = json.loads(run_cli("show", "V8.2.2", "--repo", str(repo), "--json").output)
    assert raw["results"][0]["evidence"][0]["finding_id"] == "f-1"


@pytest.mark.parametrize(
    ("rule", "state", "gate", "ids", "advisory"),
    [
        ("controls-bola", "confirmed", True, (), False),
        ("controls-bola", "needs_validation", True, (), True),
        ("controls-jwt-none-accepted", "confirmed", True, (), False),
        ("controls-jwt-signature-unchecked", "confirmed", True, (), False),
        ("controls-cors-reflected-credentials", "confirmed", True, (), True),
        ("controls-cors-null-credentials", "confirmed", True, ("CTRL-V3.4.2-1",), False),
        ("controls-bola", "confirmed", False, (), True),
        ("controls-bola", "confirmed", False, ("CTRL-V8.2.2-1",), True),
        ("controls-bola", "needs_validation", True, ("CTRL-V8.2.2-1",), False),
    ],
)
def test_the_gate_predicate_takes_the_rule_and_the_state(rule, state, gate, ids, advisory):
    from assay.controls.advisory import advisory as predicate
    from assay.controls.advisory import is_advisory

    control = "CTRL-V3.4.2-1" if "cors" in rule else "CTRL-V8.2.2-1"
    assert predicate(["controls"], control, gate, ids, rule, state) is advisory
    finding = {**access_finding(rule, state), "references": {"control": control}}
    block = {"gate": gate, "gate_ids": list(ids)}
    assert is_advisory(finding, block) is advisory


def test_a_finding_of_another_tool_is_never_advisory_and_old_calls_still_work():
    from assay.controls.advisory import advisory

    assert advisory(["zap"], "", True, (), "controls-bola", "confirmed") is False
    assert advisory(["controls"], "CTRL-V6.3.1-1", True, ["CTRL-V6.3.1-1"]) is False
    assert advisory(["controls"], "CTRL-V6.3.1-1", False, []) is True


def test_scan_gate_counts_a_confirmed_bola_only_with_gate_true():
    from assay import scan
    from assay.controls import trust
    from assay.model import Finding, Source

    f = Finding(
        "i", "dast", "high", "confirmed", "t", "controls-bola",
        [Source("controls", "controls-bola")],
        {"method": "GET", "url": "/a/1", "param": None},
        references={"control": "CTRL-V8.2.2-1"},
    )  # fmt: skip
    assert scan._control_advisory(f, trust.Settings(gate=True)) is False
    assert scan._control_advisory(f, trust.Settings(gate=False)) is True
    f.state = "needs_validation"
    assert scan._control_advisory(f, trust.Settings(gate=True)) is True


def test_the_docs_describe_the_key_the_limits_the_false_positives_and_the_attribution():
    root = Path(__file__).parent.parent / "docs"
    ref = (root / "reference.md").read_text()
    ctl = (root / "controls.md").read_text()
    for text in (ref, ctl):
        assert ("controls.access" in text and "50 object URLs" in text) or "50 URLs" in text
    for word in ("50 URLs", "5 per path shape", "90 seconds", "GET only", "shared by design",
                 "users.other", "CC BY-SA 4.0", "CTRL-V8.2.2-1", "controls-cors-null-credentials",
                 "controls-jwt-signature-unchecked", "confirmed"):  # fmt: skip
        assert word in ref, word
    for word in ("50 URLs", "5 per path shape", "90 seconds", "GET only"):
        assert word in ctl, word
    assert "shared by design" in ctl and "CC BY-SA 4.0" in ctl
