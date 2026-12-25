"""app-controls S3a, criteria 21 to 30: the static `controls` stage.

Written from the plan's criteria and values; fixtures are small realistic repositories in
tests/fixtures/controls/."""

from __future__ import annotations

import io
import json
import re
import time
from datetime import date
from pathlib import Path

import jsonschema
import pytest

from assay import controls as controls_pkg
from assay.cli import run_scan
from assay.config import OPT_IN_TOOLS, ScanOptions, default_tools
from assay.controls import trust
from assay.controls.catalogue import BY_ID, CATALOGUE, PROBE
from assay.controls.detect import detect
from assay.controls.model import Repo
from assay.controls.stage import analyze, build_repo
from assay.controls.verdict import Accept, tool_evidence
from assay.gate import Baseline
from assay.globalconfig import GlobalConfig
from assay.model import Finding, Source
from assay.scan import Deps
from assay.tools import controls as controls_tool
from tests.conftest import FakeRunner

FIX = Path(__file__).parent / "fixtures" / "controls"
SCHEMA = Path(__file__).parent.parent / "schema" / "findings.v1.json"
TODAY = date(2026, 11, 23)
RAN = {"codeql": True, "semgrep": True}


def fixture_repo(name: str) -> Repo:
    d = FIX / name
    files = [p.relative_to(d).as_posix() for p in d.rglob("*") if p.is_file()]
    return Repo(files, lambda rel: (d / rel).read_text(encoding="utf-8"))


def run_fixture(name: str, **kw):
    kw.setdefault("tools_ran", RAN)
    kw.setdefault("settings", trust.Settings())
    return analyze(fixture_repo(name), kw.pop("findings", []), today=TODAY, **kw)


def result(analysis, control_id: str):
    return next(r for r in analysis.results if r.id == control_id)


def mem(files: dict[str, str]) -> Repo:
    return Repo.of(files)


def run_mem(files: dict[str, str], **kw):
    kw.setdefault("tools_ran", RAN)
    kw.setdefault("settings", trust.Settings())
    return analyze(mem(files), kw.pop("findings", []), today=TODAY, **kw)


# -- criterion 21: the closed catalogue, one result per entry --------------------------------------


def test_c21_one_result_per_catalogue_entry_even_for_an_empty_repository() -> None:
    a = run_mem({"README.md": "hello"})
    assert [r.id for r in a.results] == [e.id for e in CATALOGUE]
    assert len(a.results) == len(CATALOGUE) == 15
    assert a.block["counts"] == {"passed": 0, "failed": 0, "unknown": 15, "accepted": 0}


def test_c21_catalogue_ids_follow_the_door_2_scheme_and_never_repeat() -> None:
    ids = [e.id for e in CATALOGUE]
    assert len(set(ids)) == len(ids)
    for e in CATALOGUE:
        assert re.fullmatch(r"CTRL-V\d+\.\d+\.\d+-\d+", e.id)
        assert e.id == f"CTRL-{e.asvs}-1"
        assert e.level in (1, 2)
        assert e.gate is False
        assert e.severity in ("medium", "low")
        assert e.rule.startswith("controls-")
    assert BY_ID["CTRL-V6.3.1-1"].level == 1
    assert BY_ID["CTRL-V11.4.2-1"].level == 2
    assert BY_ID["CTRL-V3.3.2-1"].level == 2 and BY_ID["CTRL-V3.3.4-1"].level == 2
    assert BY_ID["CTRL-V12.3.2-1"].level == 2
    assert "CTRL-V14.1.2-1" not in BY_ID and "CTRL-V12.2.2-1" not in BY_ID


def test_c21_entries_carry_the_fields_of_the_plan() -> None:
    for e in CATALOGUE:
        assert e.title and e.kind in ("static", "probe", "iac")
        assert isinstance(e.detectors, tuple)


def test_c21_probe_controls_are_unknown_with_a_reason_not_missing() -> None:
    a = run_mem({"a.js": "x"})
    probes = [e for e in CATALOGUE if e.kind == PROBE]
    assert probes
    for e in probes:
        r = result(a, e.id)
        assert r.status == "unknown" and "dynamic probe" in (r.reason or "")


def test_c21_the_stage_is_opt_in() -> None:
    assert "controls" in OPT_IN_TOOLS
    assert "controls" not in default_tools()


# -- criterion 22: framework detection and auth routes ---------------------------------------------


@pytest.mark.parametrize(
    ("files", "expected"),
    [
        ({"package.json": '{"dependencies": {"express": "^4.0.0"}}'}, ["express"]),
        ({"package.json": '{"dependencies": {"fastify": "^4.0.0"}}'}, ["fastify"]),
        ({"package.json": '{"dependencies": {"@nestjs/core": "^10"}}'}, ["nestjs"]),
        ({"requirements.txt": "Flask==3.0.3\n"}, ["flask"]),
        ({"requirements.txt": "fastapi>=0.110\nuvicorn\n"}, ["fastapi"]),
        ({"requirements.txt": "Django==5.0\ndjangorestframework==3.15\n"}, ["django", "drf"]),
        ({"Gemfile": "gem 'rails', '~> 7.1'\n"}, ["rails"]),
        ({"pom.xml": "<artifactId>spring-boot-starter-web</artifactId>"}, ["spring"]),
        ({"composer.json": '{"require": {"laravel/framework": "^11.0"}}'}, ["laravel"]),
        ({"go.mod": "module x\nrequire github.com/gin-gonic/gin v1.9.1\n"}, ["gin"]),
        ({"main.go": 'package main\nimport (\n\t"net/http"\n)\n'}, ["go-net-http"]),
        ({"pyproject.toml": '[project]\ndependencies = ["flask>=3"]\n'}, ["flask"]),
    ],
)
def test_c22_each_framework_is_detected_from_its_manifest_or_imports(files, expected) -> None:
    assert detect(mem(files)).frameworks == expected


def test_c22_a_library_of_a_framework_is_not_the_framework() -> None:
    assert detect(mem({"requirements.txt": "Flask-Limiter==3.5.0\n"})).frameworks == []
    assert (
        detect(mem({"package.json": '{"dependencies": {"express-rate-limit": "7"}}'})).frameworks
        == []
    )


def test_c22_imports_detect_a_framework_when_there_is_no_manifest() -> None:
    d = detect(
        mem({"app.py": "from flask import Flask\n", "x.js": "const e = require('express');"})
    )
    assert d.frameworks == ["express", "flask"]


def test_c22_other_frameworks_are_named_for_the_unknown_reason() -> None:
    d = detect(mem({"package.json": '{"dependencies": {"koa": "2"}}'}))
    assert d.frameworks == [] and d.other == ["koa"]


def test_c22_notes_name_the_frameworks_and_list_the_auth_routes_with_file_line_method() -> None:
    a = run_fixture("spring_bucket4j")
    assert "frameworks: spring" in a.notes
    assert "auth route POST /auth/login at src/main/java/com/acme/AuthController.java:13" in a.notes


def test_c22_no_auth_route_makes_the_rate_limit_control_unknown_with_that_reason() -> None:
    a = run_fixture("password_good")
    r = result(a, "CTRL-V6.3.1-1")
    assert r.status == "unknown" and r.reason == "no auth route detected"


def test_c22_auth_routes_cover_login_register_reset_otp_verify_forgot_signin_signup() -> None:
    src = "\n".join(
        f"app.post('/{w}', h);"
        for w in ("login", "signin", "register", "signup", "reset", "forgot", "otp", "verify")
    )
    a = run_mem({"package.json": '{"dependencies": {"express": "4"}}', "app.js": src})
    r = result(a, "CTRL-V6.3.1-1")
    assert r.status == "failed"
    assert sorted(e.url_path for e in r.evidence) == sorted(
        ["/login", "/signin", "/register", "/signup", "/reset", "/forgot", "/otp", "/verify"]
    )


def test_c22_a_client_call_to_an_absolute_url_is_not_an_auth_route() -> None:
    a = run_mem({"client.js": "axios.post('https://idp.example.com/login', body);\n"})
    assert result(a, "CTRL-V6.3.1-1").status == "unknown"


# -- criterion 23: rate limiting ----------------------------------------------------------------


def test_c23_express_with_a_limiter_mounted_on_the_auth_prefix_passes_with_evidence() -> None:
    r = result(run_fixture("express_limited"), "CTRL-V6.3.1-1")
    assert r.status == "passed"
    assert [(e.path, e.line) for e in r.evidence] == [("src/app.js", 11)]


def test_c23_limiter_imported_but_not_applied_to_login_is_failed() -> None:
    r = result(run_fixture("express_unlimited"), "CTRL-V6.3.1-1")
    assert r.status == "failed" and r.rule == "controls-no-rate-limit"
    assert [(e.path, e.line, e.url_path) for e in r.evidence] == [
        ("src/app.js", 12, "/login"),
        ("src/app.js", 13, "/register"),
    ]
    assert "may be enforced outside the repository (gateway/WAF): accept with a reason if so" in (
        r.detail or ""
    )


def test_c23_express_without_any_limiter_fails() -> None:
    r = result(run_fixture("express_nolimiter"), "CTRL-V6.3.1-1")
    assert r.status == "failed"
    assert [e.url_path for e in r.evidence] == [
        "/api/v1/auth/login",
        "/api/v1/auth/forgot-password",
    ]


def test_c23_a_limiter_only_in_an_ingress_file_of_the_repository_passes_with_that_file() -> None:
    r = result(run_fixture("express_ingress_limit"), "CTRL-V6.3.1-1")
    assert r.status == "passed"
    assert [(e.path, e.line) for e in r.evidence] == [("deploy/ingress.yaml", 6)]


def test_c23_flask_limiter_on_the_route_passes_and_a_limiter_on_another_route_does_not() -> None:
    assert result(run_fixture("flask_limited"), "CTRL-V6.3.1-1").status == "passed"
    r = result(run_fixture("flask_unlimited"), "CTRL-V6.3.1-1")
    assert r.status == "failed"
    assert [(e.path, e.line, e.url_path) for e in r.evidence] == [("app.py", 15, "/login")]


def test_c23_drf_default_throttle_classes_in_settings_pass() -> None:
    r = result(run_fixture("django_drf"), "CTRL-V6.3.1-1")
    assert r.status == "passed" and r.evidence[0].path == "shop/settings.py"
    plain = result(run_fixture("django_plain"), "CTRL-V6.3.1-1")
    assert plain.status == "failed"


def test_c23_rack_attack_throttle_rules_pass_and_the_gem_alone_does_not() -> None:
    ok = result(run_fixture("rails_rackattack"), "CTRL-V6.3.1-1")
    assert ok.status == "passed"
    assert ok.evidence[0].path == "config/initializers/rack_attack.rb"
    bad = result(run_fixture("rails_norate"), "CTRL-V6.3.1-1")
    assert bad.status == "failed"
    assert [e.url_path for e in bad.evidence] == ["login", "users/register", "passwords/reset"]


def test_c23_bucket4j_passes_and_a_controller_without_it_fails() -> None:
    ok = result(run_fixture("spring_bucket4j"), "CTRL-V6.3.1-1")
    assert ok.status == "passed"
    assert ok.evidence[0].path.endswith("LoginThrottle.java")
    bad = result(run_fixture("spring_nolimit"), "CTRL-V6.3.1-1")
    assert bad.status == "failed" and bad.evidence[0].url_path == "/auth/login"


def test_c23_fastify_register_and_nest_throttler_and_laravel_throttle_and_go() -> None:
    fastify = {
        "package.json": '{"dependencies": {"fastify": "4", "@fastify/rate-limit": "9"}}',
        "app.js": "await fastify.register(require('@fastify/rate-limit'), { max: 5 });\n"
        "fastify.post('/login', handler);\n",
    }
    assert result(run_mem(fastify), "CTRL-V6.3.1-1").status == "passed"
    nest = {
        "package.json": '{"dependencies": {"@nestjs/core": "10", "@nestjs/throttler": "5"}}',
        "auth.controller.ts": "@Controller('auth')\nexport class A {\n  @Throttle(5, 60)\n"
        "  @Post('login')\n  login() {}\n}\n",
    }
    assert result(run_mem(nest), "CTRL-V6.3.1-1").status == "passed"
    nest_bad = {
        **nest,
        "auth.controller.ts": nest["auth.controller.ts"].replace("@Throttle(5, 60)\n", ""),
    }
    r = result(run_mem(nest_bad), "CTRL-V6.3.1-1")
    assert r.status == "failed" and r.evidence[0].url_path == "auth/login"
    laravel = {
        "composer.json": '{"require": {"laravel/framework": "11"}}',
        "routes/web.php": "Route::middleware('throttle:6,1')->group(function () {\n"
        "    Route::post('/login', [A::class, 'login']);\n});\n",
    }
    assert result(run_mem(laravel), "CTRL-V6.3.1-1").status == "passed"
    laravel_bad = {**laravel, "routes/web.php": "Route::post('/login', [A::class, 'login']);\n"}
    assert result(run_mem(laravel_bad), "CTRL-V6.3.1-1").status == "failed"
    go = {
        "go.mod": "require github.com/gin-gonic/gin v1.9.1\n",
        "main.go": 'r.POST("/login", login)\n',
    }
    r = result(run_mem(go), "CTRL-V6.3.1-1")
    assert r.status == "failed" and r.evidence[0].url_path == "/login"
    mux = {"main.go": 'import "net/http"\nmux.HandleFunc("POST /register", h)\n'}
    assert result(run_mem(mux), "CTRL-V6.3.1-1").status == "failed"


def test_c23_nginx_traefik_envoy_kong_gateways_in_the_repository_count_as_limiters() -> None:
    base = {
        "package.json": '{"dependencies": {"express": "4"}}',
        "app.js": "app.post('/login', h);\n",
    }
    for name, text in {
        "nginx.conf": "limit_req_zone $binary_remote_addr zone=login:10m rate=5r/s;\n",
        "mw.yaml": "http:\n  middlewares:\n    rl:\n      rateLimit:\n        average: 5\n",
        "envoy.yaml": "- name: envoy.filters.http.local_ratelimit\n",
        "kong.yaml": "plugins:\n  - name: rate-limiting\n    config:\n      minute: 5\n",
    }.items():
        r = result(run_mem({**base, name: text}), "CTRL-V6.3.1-1")
        assert r.status == "passed", name
        assert r.evidence[0].path == name


def test_c23_a_framework_with_no_detector_is_unknown_with_its_name() -> None:
    a = run_mem({"package.json": '{"dependencies": {"koa": "2"}}', "index.js": "// koa app\n"})
    r = result(a, "CTRL-V6.3.1-1")
    assert r.status == "unknown" and r.reason == "no detector for koa"


# -- criterion 24: password storage --------------------------------------------------------------


def test_c24_slow_hashes_in_three_languages_pass_with_the_line() -> None:
    r = result(run_fixture("password_good"), "CTRL-V11.4.2-1")
    assert r.status == "passed" and r.level == 2
    paths = {e.path for e in r.evidence}
    assert paths == {"user.js", "accounts.py", "UserService.java"}


def test_c24_md5_sha256_without_kdf_and_md5_in_java_fail_with_lines() -> None:
    r = result(run_fixture("password_bad"), "CTRL-V11.4.2-1")
    assert r.status == "failed" and r.rule == "controls-password-hash-weak"
    assert sorted((e.path, e.line) for e in r.evidence) == [
        ("UserService.java", 7),
        ("accounts.py", 5),
        ("user.js", 4),
    ]


def test_c24_a_password_stored_with_no_hash_fails_with_the_plaintext_rule() -> None:
    r = result(run_fixture("password_plain"), "CTRL-V11.4.2-1")
    assert r.status == "failed" and r.rule == "controls-password-plaintext"
    assert [(e.path, e.line) for e in r.evidence] == [("accounts.py", 2)]


def test_c24_sha256_inside_pbkdf2_is_a_kdf_not_a_failure() -> None:
    src = "import hashlib\nk = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 600000)\n"
    r = result(run_mem({"a.py": src}), "CTRL-V11.4.2-1")
    assert r.status != "failed"


def test_c24_no_password_code_is_unknown() -> None:
    r = result(run_mem({"a.py": "print(1)\n"}), "CTRL-V11.4.2-1")
    assert r.status == "unknown" and r.reason == "no password storage code found"


def test_c24_django_weak_hashers_setting_fails() -> None:
    src = "PASSWORD_HASHERS = ['django.contrib.auth.hashers.MD5PasswordHasher']\n"
    assert result(run_mem({"settings.py": src}), "CTRL-V11.4.2-1").status == "failed"


# -- criterion 25: password length -------------------------------------------------------------


def test_c25_a_minimum_of_10_passes_and_6_fails() -> None:
    ok = result(run_fixture("django_drf"), "CTRL-V6.2.1-1")
    assert ok.status == "passed"
    bad = result(run_fixture("django_plain"), "CTRL-V6.2.1-1")
    assert bad.status == "failed" and bad.rule == "controls-weak-password-policy"
    assert bad.evidence[0].path == "shop/settings.py"


def test_c25_exactly_8_passes() -> None:
    src = "const schema = z.object({ password: z.string().min(8) });\n"
    assert result(run_mem({"schema.ts": src}), "CTRL-V6.2.1-1").status == "passed"


def test_c25_a_comparison_below_8_fails_and_the_boundary_is_respected() -> None:
    assert (
        result(
            run_mem({"a.js": "if (password.length < 6) throw new Error('short');\n"}),
            "CTRL-V6.2.1-1",
        ).status
        == "failed"
    )
    assert (
        result(
            run_mem({"a.js": "if (password.length < 8) throw new Error('short');\n"}),
            "CTRL-V6.2.1-1",
        ).status
        == "passed"
    )


def test_c25_no_rule_is_unknown_not_failed() -> None:
    r = result(run_mem({"a.js": "const x = 1;\n"}), "CTRL-V6.2.1-1")
    assert r.status == "unknown" and r.reason == "no password length rule found"


def test_c25_a_login_form_that_only_requires_input_is_not_a_policy() -> None:
    src = "const loginSchema = z.object({ password: z.string().min(1) });\n"
    assert result(run_mem({"login.ts": src}), "CTRL-V6.2.1-1").status == "unknown"


# -- criterion 26: cookies, CORS, TLS, JWT ------------------------------------------------------


def test_c26_cookie_flags_from_readable_configuration() -> None:
    bad = run_mem(
        {
            "app.js": "app.use(session({ cookie: { secure: false, httpOnly: false, "
            "sameSite: 'none' } }));\n"
        }
    )
    for cid in ("CTRL-V3.3.1-1", "CTRL-V3.3.4-1", "CTRL-V3.3.2-1"):
        assert result(bad, cid).status == "failed", cid
    good = run_mem(
        {
            "settings.py": "SESSION_COOKIE_SECURE = True\nSESSION_COOKIE_HTTPONLY = True\n"
            "SESSION_COOKIE_SAMESITE = 'Lax'\n"
        }
    )
    for cid in ("CTRL-V3.3.1-1", "CTRL-V3.3.4-1", "CTRL-V3.3.2-1"):
        assert result(good, cid).status == "passed", cid
    none = run_mem({"a.js": "x = 1\n"})
    assert result(none, "CTRL-V3.3.1-1").status == "unknown"


def test_c26_cors_wildcard_with_credentials_fails_and_a_fixed_origin_passes() -> None:
    bad = run_mem({"app.js": "app.use(cors({ origin: '*', credentials: true }));\n"})
    r = result(bad, "CTRL-V3.4.2-1")
    assert r.status == "failed" and r.evidence[0].line == 1
    django = run_mem(
        {"settings.py": "CORS_ALLOW_ALL_ORIGINS = True\nCORS_ALLOW_CREDENTIALS = True\n"}
    )
    assert result(django, "CTRL-V3.4.2-1").status == "failed"
    good = run_mem(
        {"app.js": "app.use(cors({ origin: 'https://app.example.com', credentials: true }));\n"}
    )
    assert result(good, "CTRL-V3.4.2-1").status == "passed"
    wildcard_only = run_mem({"app.js": "app.use(cors({ origin: '*' }));\n"})
    assert result(wildcard_only, "CTRL-V3.4.2-1").status == "passed"
    assert result(run_mem({"a.js": "x"}), "CTRL-V3.4.2-1").status == "unknown"


@pytest.mark.parametrize(
    ("name", "line"),
    [
        ("a.js", "const agent = new https.Agent({ rejectUnauthorized: false });"),
        ("a.py", "requests.get(url, verify=False)"),
        ("a.go", "tr := &tls.Config{InsecureSkipVerify: true}"),
        ("a.rb", "http.verify_mode = OpenSSL::SSL::VERIFY_NONE"),
        ("a.php", "curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);"),
    ],
)
def test_c26_tls_verification_disabled_is_failed_with_the_line(name: str, line: str) -> None:
    r = result(run_mem({name: f"x = 1\n{line}\n"}), "CTRL-V12.3.2-1")
    assert r.status == "failed" and r.evidence[0].line == 2
    assert line not in (r.detail or "")


def test_c26_jwt_alg_none_and_verify_off_and_short_secret_and_long_lifetime() -> None:
    none = run_mem(
        {
            "a.js": "const jwt = require('jsonwebtoken');\n"
            "jwt.verify(t, k, { algorithms: ['none'] });\n"
        }
    )
    assert result(none, "CTRL-V9.1.2-1").status == "failed"
    off = run_mem({"a.py": "import jwt\njwt.decode(t, options={'verify_signature': False})\n"})
    assert result(off, "CTRL-V9.1.1-1").status == "failed"
    # a short literal secret is a hard-coded credential (secret tools): only a note, not a failure
    weak = run_mem({"a.js": "const jwt = require('jsonwebtoken');\njwt.sign(payload, 'secret');\n"})
    r = result(weak, "CTRL-V9.1.1-1")
    assert r.status == "passed"
    assert any("short literal signing secret" in n and "secret'" not in n for n in weak.notes)
    # V9.2.1 is about enforcing exp/nbf: a long literal lifetime is a note, not a failure
    long = run_mem(
        {"a.js": "const jwt = require('jsonwebtoken');\njwt.sign(p, key, { expiresIn: '90d' });\n"}
    )
    assert result(long, "CTRL-V9.2.1-1").status == "passed"
    assert any("lifetime above 30 days" in n and "not an ASVS" in n for n in long.notes)
    for line in (
        "jwt.verify(t, k, { ignoreExpiration: true });",
        "jwt.decode(t, k, options={'verify_exp': False})",
        "jwt.decode(t, k, verify_exp=False)",
    ):
        name = "a.js" if "ignoreExp" in line else "a.py"
        off = run_mem({name: f"import jwt\n{line}\n"})
        r = result(off, "CTRL-V9.2.1-1")
        assert r.status == "failed" and r.rule == "controls-jwt-expiry-ignored", line
    short = run_mem(
        {"a.js": "const jwt = require('jsonwebtoken');\njwt.sign(p, key, { expiresIn: '15m' });\n"}
    )
    assert result(short, "CTRL-V9.2.1-1").status == "passed"
    assert result(run_mem({"a.js": "x"}), "CTRL-V9.1.2-1").status == "unknown"


def _tool_finding(tool: str, rule: str, path: str = "src/a.js", line: int = 3) -> Finding:
    return Finding(
        id="aaaabbbbccccdddd",
        kind="sast",
        severity="medium",
        state="needs_validation",
        title="t",
        rule_id=rule,
        sources=[Source(tool, rule)],
        location={"path": path, "line": line},
    )


def test_c26_a_codeql_finding_becomes_the_failed_control_citing_its_id() -> None:
    f = _tool_finding("codeql", "js/disabling-certificate-validation")
    a = run_mem({"src/a.js": "x = 1\n"}, findings=[f])
    r = result(a, "CTRL-V12.3.2-1")
    assert r.status == "failed"
    ev = r.evidence[0]
    assert (ev.tool, ev.rule, ev.finding_id, ev.path, ev.line) == (
        "codeql",
        "js/disabling-certificate-validation",
        "aaaabbbbccccdddd",
        "src/a.js",
        3,
    )
    assert a.findings == []  # single source of truth: the tool's own finding stands


def test_c26_a_semgrep_weak_hash_finding_fails_the_password_control() -> None:
    f = _tool_finding(
        "semgrep", "python.lang.security.audit.md5-used-as-password.md5-used-as-password"
    )
    r = result(run_mem({"a.py": "x = 1\n"}, findings=[f]), "CTRL-V11.4.2-1")
    assert r.status == "failed" and r.evidence[0].finding_id == "aaaabbbbccccdddd"


def test_c26_when_the_tools_did_not_run_an_absence_pass_is_unknown_naming_them() -> None:
    a = run_mem({"a.py": "x = 1\n"}, tools_ran={"codeql": False, "semgrep": False})
    r = result(a, "CTRL-V12.3.2-1")
    assert r.status == "unknown" and r.reason == "codeql and semgrep did not run"
    ran = run_mem({"a.py": "x = 1\n"}, tools_ran={"codeql": False, "semgrep": True})
    assert result(ran, "CTRL-V12.3.2-1").status == "passed"
    assert "codeql did not run" in (result(ran, "CTRL-V12.3.2-1").reason or "")


def test_c26_tool_evidence_ignores_other_tools_and_unrelated_rules() -> None:
    entry = BY_ID["CTRL-V12.3.2-1"]
    findings = [
        _tool_finding("trivy", "js/disabling-certificate-validation"),
        _tool_finding("codeql", "js/sql-injection"),
    ]
    assert tool_evidence(entry, findings) == []


# -- criterion 27: encryption at rest is deliberately not an ASVS control -------------------------


def test_c27_encryption_at_rest_is_not_claimed_as_an_asvs_control() -> None:
    """ASVS 5.0.0 has no requirement that says storage is encrypted at rest (V14.1.2 asks for a
    documented set of protection requirements). The IaC engines cover it (Trivy, Checkov)."""
    for fixture in ("terraform_unencrypted", "terraform_encrypted", "terraform_silent"):
        a = run_fixture(fixture)
        assert len(a.results) == len(CATALOGUE)
        assert not any("V14" in r.id or "storage" in (r.rule or "") for r in a.results)
        assert all(r.kind != "iac" for r in a.results)
        assert a.findings == []


# -- criterion 28: unknown, never omitted ----------------------------------------------------------


def test_c28_every_unknown_has_a_reason_and_is_counted() -> None:
    a = run_fixture("express_nolimiter")
    unknown = [r for r in a.results if r.status == "unknown"]
    assert unknown and all(r.reason for r in unknown)
    assert a.block["counts"]["unknown"] == len(unknown)
    counts = a.block["counts"]
    assert sum(counts.values()) == len(CATALOGUE)


def test_c28_a_crashing_check_is_unknown_and_marks_the_analysis_incomplete(monkeypatch) -> None:
    from assay.controls import registry

    def boom(repo, fw):
        raise RuntimeError("boom")

    monkeypatch.setitem(registry.DETECTORS, "rate_limit", boom)
    a = run_mem({"a.js": "x"})
    r = result(a, "CTRL-V6.3.1-1")
    assert r.status == "unknown" and r.reason == "check error: RuntimeError"
    assert len(a.results) == len(CATALOGUE)
    assert any("CTRL-V6.3.1-1: RuntimeError" in x for x in a.incomplete)


def test_c28_unreadable_input_is_reported_and_the_control_stays(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"dependencies": {"express": "4"}}')
    (tmp_path / "big.js").write_text("a" * (1_048_576 + 10))
    (tmp_path / "ok.js").write_text("app.post('/login', h);\n")
    (tmp_path / "link.js").symlink_to(tmp_path / "ok.js")
    from assay.scope import Scope

    repo = build_repo(tmp_path, Scope())
    a = analyze(repo, [], RAN, trust.Settings(), TODAY)
    assert len(a.results) == len(CATALOGUE)
    assert any("over the 1024 KiB limit" in x for x in a.incomplete)
    assert not any(
        "symbolic" in x for x in a.incomplete
    )  # a link is refused, not an incomplete read
    assert result(a, "CTRL-V6.3.1-1").status == "failed"  # ok.js was still read


def test_c28_a_control_that_is_not_enabled_is_unknown_with_the_reason() -> None:
    settings = trust.Settings(enabled=frozenset({"CTRL-V6.3.1-1"}))
    a = run_fixture("express_unlimited", settings=settings)
    r = result(a, "CTRL-V9.1.2-1")
    assert r.status == "unknown" and r.reason.startswith("not enabled")


# -- criterion 29: findings and the gate -------------------------------------------------------


def test_c29_a_failed_control_writes_one_needs_validation_sast_finding() -> None:
    a = run_fixture("express_unlimited")
    f = next(x for x in a.findings if x.rule_id == "controls-no-rate-limit")
    assert (f.kind, f.state, f.severity) == ("sast", "needs_validation", "medium")
    assert (f.location["path"], f.location["line"]) == ("src/app.js", 12)
    assert f.references["control"] == "CTRL-V6.3.1-1"
    assert f.sources[0].tool == "controls"
    assert [x.rule_id for x in a.findings].count("controls-no-rate-limit") == 1
    # id formula of door 3
    import hashlib

    key = "sast\ncontrols-no-rate-limit\nCTRL-V6.3.1-1\nsrc/app.js\n12"
    assert f.id == hashlib.sha256(key.encode()).hexdigest()[:16]


def test_c29_low_severity_controls_use_the_catalogue_severity() -> None:
    a = run_mem({"a.js": "app.use(session({ cookie: { sameSite: 'none' } }));\n"})
    f = next(x for x in a.findings if x.rule_id == "controls-cookie-samesite")
    assert f.severity == "low"


def _scan(tmp: Path, repo: Path, *, fail_on: str, global_cfg=None, baseline=None, repo_cfg=""):
    if repo_cfg:
        (repo / "assay.yaml").write_text(repo_cfg)
    out = tmp / "run" / "findings.json"
    opts = ScanOptions(
        target=str(repo),
        out=out,
        tools=["controls"],
        fail_on=fail_on,
        baseline=baseline,
        history=False,
    )
    deps = Deps(
        runner=FakeRunner(),
        static_tools=[("controls", ["sast"], controls_tool.run)],
        global_config=global_cfg or GlobalConfig(),
        now=lambda: __import__("datetime").datetime(
            2026, 11, 23, tzinfo=__import__("datetime").UTC
        ),
    )
    err = io.StringIO()
    code = run_scan(
        opts, {"tools", "fail_on"}, deps, stdout=io.StringIO(), stderr=err, html_lang="en"
    )
    return code, json.loads(out.read_text()), err.getvalue()


def express_repo(tmp: Path) -> Path:
    repo = tmp / "repo"
    repo.mkdir(parents=True)
    for src in (FIX / "express_unlimited").rglob("*"):
        if src.is_file():
            dst = repo / src.relative_to(FIX / "express_unlimited")
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(src.read_text())
    return repo


def test_c29_gate_off_by_default_leaves_the_exit_code_unchanged(tmp_path: Path) -> None:
    repo = express_repo(tmp_path)
    code, doc, _ = _scan(tmp_path, repo, fail_on="medium")
    assert code == 0
    assert any(f["rule_id"] == "controls-no-rate-limit" for f in doc["findings"])
    assert doc["controls"]["counts"]["failed"] >= 1
    assert doc["controls"]["standard"] == "ASVS 5.0.0" and doc["controls"]["level"] == 1


def test_c29_gate_true_with_the_id_counts_and_true_with_no_ids_counts_nothing(
    tmp_path: Path,
) -> None:
    repo = express_repo(tmp_path)
    cfg = GlobalConfig.model_validate({"controls": {"gate": True, "gate_ids": ["CTRL-V6.3.1-1"]}})
    code, _doc, _ = _scan(tmp_path, repo, fail_on="medium", global_cfg=cfg)
    assert code == 1
    cfg_none = GlobalConfig.model_validate({"controls": {"gate": True}})
    code, _doc, _ = _scan(
        tmp_path / "two", express_repo(tmp_path / "two"), fail_on="medium", global_cfg=cfg_none
    )
    assert code == 0
    other = GlobalConfig.model_validate({"controls": {"gate": True, "gate_ids": ["CTRL-V9.1.2-1"]}})
    code, _doc, _ = _scan(
        tmp_path / "three", express_repo(tmp_path / "three"), fail_on="medium", global_cfg=other
    )
    assert code == 0


def test_c29_the_document_validates_against_the_schema_and_rejects_a_bad_status(
    tmp_path: Path,
) -> None:
    repo = express_repo(tmp_path)
    _code, doc, _ = _scan(tmp_path, repo, fail_on="high")
    schema = json.loads(SCHEMA.read_text())
    jsonschema.validate(doc, schema)
    assert len(doc["controls"]["results"]) == len(CATALOGUE)
    doc["controls"]["results"][0]["status"] = "maybe"
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(doc, schema)


# -- criterion 30: head-config-trust ------------------------------------------------------------


def test_c30_accepted_from_the_global_config_is_honoured_and_always_printed(tmp_path: Path) -> None:
    repo = express_repo(tmp_path)
    cfg = GlobalConfig.model_validate(
        {
            "controls": {
                "accepted": [
                    {"id": "CTRL-V6.3.1-1", "reason": "WAF in front", "expires": "2026-12-01"}
                ]
            }
        }
    )
    _code, doc, _ = _scan(tmp_path, repo, fail_on="medium", global_cfg=cfg)
    r = next(x for x in doc["controls"]["results"] if x["id"] == "CTRL-V6.3.1-1")
    assert r["status"] == "failed"
    assert r["accepted"] == {"reason": "WAF in front", "expires": "2026-12-01", "source": "global"}
    assert doc["controls"]["counts"]["accepted"] == 1
    notes = next(c for c in doc["coverage"] if c["tool"] == "controls")["notes"]
    assert any(
        "controls accepted: CTRL-V6.3.1-1 reason: WAF in front expires: 2026-12-01 source: global"
        in n
        for n in notes
    )
    assert not any(f["rule_id"] == "controls-no-rate-limit" for f in doc["findings"])


def test_c30_an_entry_expiring_2026_12_01_is_failed_again_on_2026_12_02() -> None:
    entry = Accept("CTRL-V6.3.1-1", "WAF", date(2026, 12, 1), "global")
    s = trust.Settings(accepted=[entry])
    on = analyze(fixture_repo("express_unlimited"), [], RAN, s, date(2026, 12, 1))
    after = analyze(fixture_repo("express_unlimited"), [], RAN, s, date(2026, 12, 2))
    assert result(on, "CTRL-V6.3.1-1").accepted is not None
    r = result(after, "CTRL-V6.3.1-1")
    assert r.status == "failed" and r.accepted is None
    assert any(f.rule_id == "controls-no-rate-limit" for f in after.findings)
    assert any("controls accept expired: CTRL-V6.3.1-1" in n for n in after.notes)


def test_c30_a_repository_accept_entry_is_ignored_with_a_ledger_line(tmp_path: Path) -> None:
    repo = express_repo(tmp_path)
    yaml = (
        "controls:\n  accepted:\n    - id: CTRL-V6.3.1-1\n      reason: trust me\n"
        "      expires: 2027-01-01\n"
    )
    _code, doc, err = _scan(tmp_path, repo, fail_on="high", repo_cfg=yaml)
    r = next(x for x in doc["controls"]["results"] if x["id"] == "CTRL-V6.3.1-1")
    assert r["status"] == "failed" and r["accepted"] is None
    ignored = doc["run"]["repo_config"]["ignored"]
    assert any(i["key"] == "controls.accepted" and i["value"] == "CTRL-V6.3.1-1" for i in ignored)
    assert "controls.accepted" in err and "CTRL-V6.3.1-1" in err


def test_c30_a_baseline_run_carries_the_base_accepted_and_ignores_the_head(tmp_path: Path) -> None:
    base_repo = express_repo(tmp_path / "base")
    cfg = GlobalConfig.model_validate(
        {
            "controls": {
                "accepted": [{"id": "CTRL-V6.3.1-1", "reason": "gateway", "expires": "2026-12-31"}]
            }
        }
    )
    _c, base_doc, _ = _scan(tmp_path / "base", base_repo, fail_on="high", global_cfg=cfg)
    head_repo = express_repo(tmp_path / "head")
    yaml = (
        "controls:\n  accepted:\n    - id: CTRL-V12.3.2-1\n      reason: head says so\n"
        "      expires: 2027-01-01\n"
    )
    _c, doc, _ = _scan(
        tmp_path / "head",
        head_repo,
        fail_on="high",
        baseline=Baseline("base", base_doc),
        repo_cfg=yaml,
    )
    by_id = {x["id"]: x for x in doc["controls"]["results"]}
    assert by_id["CTRL-V6.3.1-1"]["accepted"]["source"] == "base"
    assert by_id["CTRL-V12.3.2-1"]["accepted"] is None
    ignored = doc["run"]["repo_config"]["ignored"]
    assert any(i["key"] == "controls.accepted" and i["value"] == "CTRL-V12.3.2-1" for i in ignored)


def test_c30_the_repository_may_enable_more_controls_and_turn_the_gate_on_never_off() -> None:
    glob = trust.Layer(gate=True, gate_ids=("CTRL-V6.3.1-1",))
    repo = trust.Layer(gate=False, gate_ids=("CTRL-V9.1.2-1",), enabled=("CTRL-V9.1.2-1",))
    s, ignored = trust.resolve(glob, repo, None, None)
    assert s.gate is True and s.gate_ids == {"CTRL-V6.3.1-1", "CTRL-V9.1.2-1"}
    assert [(i["key"], i["value"]) for i in ignored] == [("controls.gate", "false")]
    s2, ign2 = trust.resolve(None, trust.Layer(gate=True, gate_ids=("CTRL-V9.1.2-1",)), None, None)
    assert s2.gated("CTRL-V9.1.2-1") and not ign2


def test_c30_untrusted_repo_config_drops_every_repository_controls_key() -> None:
    repo = trust.Layer(gate=True, gate_ids=("CTRL-V9.1.2-1",))
    s, ignored = trust.resolve(None, repo, [{"id": "CTRL-V6.3.1-1"}], None, untrusted=True)
    assert s.gate is False and s.gate_ids == frozenset() and s.accepted == []
    assert {i["key"] for i in ignored} == {
        "controls.accepted",
        "controls.gate_ids",
        "controls.gate",
    }


def test_c30_bad_accepted_entries_are_rejected_by_the_loader() -> None:
    for bad in (
        {"id": "CTRL-NOPE-1", "reason": "x", "expires": "2026-12-01"},
        {"id": "CTRL-V6.3.1-1", "reason": "", "expires": "2026-12-01"},
        {"id": "CTRL-V6.3.1-1", "reason": "x", "expires": "tomorrow"},
    ):
        with pytest.raises(Exception, match="entry 1"):
            GlobalConfig.model_validate({"controls": {"accepted": [bad]}})


# -- summary (criterion 5 of the task) and bounded input -----------------------------------------


def test_summary_notes_count_unknown_reasons_group_and_level_2_is_listed_apart() -> None:
    a = run_fixture("password_bad")
    assert "controls: 1 passed, 1 failed, 13 unknown" in a.notes
    grouped = next(n for n in a.notes if n.startswith("controls unknown:"))
    assert "no auth route detected (1)" in grouped
    assert any(
        n.startswith("controls ASVS level 2 (listed apart): CTRL-V11.4.2-1 failed") for n in a.notes
    )


def test_incomplete_analysis_finding_when_the_stage_could_not_read_a_file(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"dependencies": {"express": "4"}}')
    (tmp_path / "big.js").write_text("b" * (1_048_576 + 1))
    repo = tmp_path
    code, doc, _ = _scan(tmp_path / "w", repo, fail_on="high")
    assert any(f["rule_id"] == "controls-incomplete-analysis" for f in doc["findings"])
    assert code == 0  # advisory


def test_the_stage_is_registered_after_codeql_and_semgrep() -> None:
    from assay.scan import STATIC_TOOLS

    names = [n for n, _k, _f in STATIC_TOOLS]
    assert names[-1] == "controls" and names.index("controls") > names.index("codeql")
    assert controls_pkg.KIND == "sast"


HOSTILE = {
    "quotes": "app.post('" + "'" * 1_048_000,
    "parens": "app.use(" * 130_000,
    "login_lines": "app.post('/login'\n" * 60_000,
    "password_lines": "password = hashlib.md5(password) # md5 sha1 sha256 pass\n" * 20_000,
    "spaces": "limit_req" + " " * 1_048_000,
    "nested": "{" * 500_000 + "}" * 500_000,
    "alternations": ("a" * 60 + "\n") * 17_000 + "password min_length " * 2000,
}


HOSTILE_FILES = ("app.js", "a.py", "r.rb", "A.java", "x.php", "m.go", "i.yaml", "m.tf")


@pytest.mark.speed
@pytest.mark.parametrize("filename", HOSTILE_FILES)
@pytest.mark.parametrize("name", sorted(HOSTILE))
def test_hostile_one_mebibyte_input_stays_under_1_5_seconds_of_cpu(
    name: str, filename: str
) -> None:
    repo = mem({filename: HOSTILE[name][:1_048_576]})
    start = time.process_time()
    a = analyze(repo, [], RAN, trust.Settings(), TODAY)
    assert len(a.results) == len(CATALOGUE)
    assert time.process_time() - start < 1.5


# -- docs -----------------------------------------------------------------------------------------

DOCS = Path(__file__).parent.parent / "docs"


def test_docs_reference_table_equals_the_catalogue() -> None:
    from assay.controls.catalogue import TABLE_BEGIN, TABLE_END, docs_table

    text = (DOCS / "reference.md").read_text(encoding="utf-8")
    start, end = text.index(TABLE_BEGIN), text.index(TABLE_END) + len(TABLE_END)
    assert text[start:end] == docs_table()
    for e in CATALOGUE:
        assert f"`{e.id}`" in text[start:end]


def test_docs_name_the_stage_the_trust_rule_the_attribution_and_the_readme_row() -> None:
    notice = (DOCS / "NOTICE").read_text(encoding="utf-8")
    assert "OWASP Application Security Verification Standard 5.0.0, CC BY-SA 4.0" in notice
    assert "https://github.com/OWASP/ASVS" in notice
    ref = (DOCS / "reference.md").read_text(encoding="utf-8")
    assert "controls.accepted" in ref and "global config or the base run" in ref
    assert "`controls-incomplete-analysis`" in ref
    arch = (DOCS / "architecture.md").read_text(encoding="utf-8")
    assert "assay/controls/" in arch
    assert "controls" in (DOCS / "getting-started.md").read_text(encoding="utf-8")
    assert "`controls`" in (DOCS / "scanners.md").read_text(encoding="utf-8")


# -- the catalogue ids against the committed ASVS 5.0.0 subset (no renumbering) ----


def _asvs_subset() -> dict[str, tuple[int, str]]:
    import csv

    path = FIX / "asvs-5.0.0-subset.csv"
    with path.open(newline="", encoding="utf-8") as fh:
        return {r["id"]: (int(r["level"]), r["description"].lower()) for r in csv.DictReader(fh)}


_KEYWORDS = {
    "V6.3.1": ("attempts",),
    "V6.2.1": ("length", "minimum"),
    "V11.4.2": ("hash",),
    "V3.3.1": ("secure",),
    "V3.3.2": ("samesite",),
    "V3.3.4": ("httponly",),
    "V3.4.2": ("cors",),
    "V12.3.2": ("tls", "certificate"),
    "V9.1.1": ("signature",),
    "V9.1.2": ("algorithm",),
    "V9.2.1": ("expiry",),
    "V3.4.1": ("hsts",),
    "V7.4.1": ("session",),
    "V13.4.1": (".git",),
    "V8.2.2": ("data access",),
}
_SUBSET_KEYWORDS = {
    "V6.3.1": ("brute force", "credential stuffing"),
    "V6.2.1": ("minimum length",),
    "V11.4.2": ("key derivation",),
    "V3.3.1": ("secure",),
    "V3.3.2": ("samesite",),
    "V3.3.4": ("httponly",),
    "V3.4.2": ("cors",),
    "V12.3.2": ("tls clients validate",),
    "V9.1.1": ("signature",),
    "V9.1.2": ("algorithms",),
    "V9.2.1": ("validity time span",),
    "V3.4.1": ("strict-transport-security",),
    "V7.4.1": ("session termination",),
    "V13.4.1": ("source control",),
    "V8.2.2": ("idor", "bola"),
}


def test_every_catalogue_entry_matches_the_committed_asvs_subset() -> None:
    subset = _asvs_subset()
    assert {e.asvs for e in CATALOGUE} == set(subset)  # no id outside the table, none unused
    for e in CATALOGUE:
        level, desc = subset[e.asvs]
        assert e.level == level, f"{e.id}: ASVS 5.0.0 says level {level}"
        assert any(k in desc for k in _SUBSET_KEYWORDS[e.asvs]), e.asvs
        assert any(k in e.title.lower() for k in _KEYWORDS[e.asvs]), f"{e.id} title: {e.title}"


# -- test, spec and fixture files are out of scope for every check ---------------------------------


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("src/login.test.ts", True),
        ("src/login.spec.js", True),
        ("pkg/auth_test.go", True),
        ("src/main/UserTest.java", True),
        ("conftest.py", True),
        ("tests/helpers.py", True),
        ("spec/models/user_spec.rb", True),
        ("web/__tests__/a.js", True),
        ("cypress/e2e/a.js", True),
        ("e2e/login.js", True),
        ("test/app.js", True),
        ("src/latest.js", False),
        ("src/contest.py", False),
        ("src/attestation.py", False),
        ("src/app.js", False),
        ("src/Protest.java", False),
    ],
)
def test_is_test_path(path: str, expected: bool) -> None:
    from assay.controls.model import is_test_path

    assert is_test_path(path) is expected


def test_test_files_change_no_verdict_and_are_counted() -> None:
    files = {
        "src/a.test.js": "https.request({ rejectUnauthorized: false });\n",
        "tests/test_pw.py": "h = md5(b'password')\n",
        "src/app.spec.ts": "app.use(rateLimit());\napp.post('/login', h);\n",
    }
    a = run_mem(files)
    base = run_mem({"README.md": "x"})
    assert [(r.id, r.status) for r in a.results] == [(r.id, r.status) for r in base.results]
    assert a.findings == []
    assert any("3 test, spec or fixture file(s) excluded" in n for n in a.notes)
    # the same content in a real source file does change the verdict
    real = run_mem({"src/a.js": "https.request({ rejectUnauthorized: false });\n"})
    assert result(real, "CTRL-V12.3.2-1").status == "failed"


# -- F7: password storage rules --------------------------------------------------------------------


def test_f7_plaintext_assignment_saved_on_a_later_line_fails() -> None:
    js = (
        "app.post('/signup', async (req, res) => {\n"
        "  const user = new User();\n"
        "  user.password = req.body.password;\n"
        "  user.email = req.body.email;\n"
        "  await user.save();\n"
        "});\n"
    )
    r = result(run_mem({"src/signup.js": js}), "CTRL-V11.4.2-1")
    assert r.status == "failed" and r.rule == "controls-password-plaintext"
    assert r.evidence[0].line == 3
    hashed = js.replace(
        "user.password = req.body.password;",
        "user.password = req.body.password;\n"
        "  user.password = await bcrypt.hash(user.password, 12);",
    )
    assert result(run_mem({"src/signup.js": hashed}), "CTRL-V11.4.2-1").status != "failed"
    other_block = (
        "function a(req) {\n  user.password = req.body.password;\n}\n"
        "function b(u) {\n  u.save();\n}\n"
    )
    assert result(run_mem({"src/x.js": other_block}), "CTRL-V11.4.2-1").status != "failed"


def test_f7_pass_inside_other_words_is_not_a_password_variable() -> None:
    js = (
        "// bypass the cache, passport session\n"
        "const crypto = require('crypto');\n"
        "const sum = crypto.createHash('sha1').update(fileBytes).digest('hex');\n"
        "passport.use(strategy);\n"
    )
    assert result(run_mem({"src/files.js": js}), "CTRL-V11.4.2-1").status != "failed"
    real = "const h = crypto.createHash('sha1').update(user_password).digest('hex');\n"
    assert result(run_mem({"src/a.js": real}), "CTRL-V11.4.2-1").status == "failed"
    camel = "const h = crypto.createHash('sha256').update(userPassword).digest('hex');\n"
    assert result(run_mem({"src/b.js": camel}), "CTRL-V11.4.2-1").status == "failed"


def test_f7_a_bare_bcrypt_import_is_not_evidence_of_hashing() -> None:
    only_import = "const bcrypt = require('bcrypt');\nimport bcrypt from 'bcrypt';\n"
    assert result(run_mem({"src/a.js": only_import}), "CTRL-V11.4.2-1").status == "unknown"
    assert result(run_mem({"a.py": "import bcrypt\n"}), "CTRL-V11.4.2-1").status == "unknown"
    for name, code in {
        "a.js": "const h = await bcrypt.hash(pw, 12);\n",
        "b.py": "h = bcrypt.hashpw(pw, bcrypt.gensalt())\n",
        "c.py": "p = make_password(pw)\n",
        "D.java": "PasswordEncoder e = new BCryptPasswordEncoder();\n",
        "e.py": "ph = argon2.PasswordHasher()\n",
    }.items():
        assert result(run_mem({name: code}), "CTRL-V11.4.2-1").status == "passed", name


# -- F5: rate-limit coverage is per route and needs an application -----------------------

_EXPRESS = {"package.json": '{"dependencies": {"express": "4"}}'}
_AUTH_ROUTER = (
    "const router = require('express').Router();\n"
    "router.post('/login', login);\nrouter.post('/register', register);\n"
    "module.exports = router;\n"
)


def _rl(files: dict[str, str]):
    return result(run_mem(files), "CTRL-V6.3.1-1")


def test_f5_a_limiter_on_a_parent_path_covers_a_router_from_another_file() -> None:
    app = (
        "const express = require('express');\nconst rateLimit = require('express-rate-limit');\n"
        "const authRouter = require('./routes/auth');\nconst app = express();\n"
        "const limiter = rateLimit({ max: 5 });\n"
        "app.use('/api', limiter);\napp.use('/api/auth', authRouter);\n"
    )
    r = _rl({**_EXPRESS, "src/app.js": app, "src/routes/auth.js": _AUTH_ROUTER})
    assert r.status == "passed", r.detail
    assert [(e.path, e.line) for e in r.evidence] == [("src/app.js", 6)]
    # the same router mounted elsewhere than the limited prefix is not covered
    other = app.replace("app.use('/api', limiter);", "app.use('/search', limiter);")
    r = _rl({**_EXPRESS, "src/app.js": other, "src/routes/auth.js": _AUTH_ROUTER})
    assert r.status == "failed"
    assert sorted(e.url_path for e in r.evidence) == ["/api/auth/login", "/api/auth/register"]


def test_f5_a_limiter_on_an_unrelated_router_or_route_covers_no_auth_route() -> None:
    app = (
        "const express = require('express');\nconst rateLimit = require('express-rate-limit');\n"
        "const authRouter = require('./routes/auth');\nconst searchRouter = express.Router();\n"
        "const app = express();\nconst limiter = rateLimit({ max: 5 });\n"
        "searchRouter.use(limiter);\napp.use('/search', searchRouter);\n"
        "app.use('/auth', authRouter);\n"
    )
    r = _rl({**_EXPRESS, "src/app.js": app, "src/routes/auth.js": _AUTH_ROUTER})
    assert r.status == "failed"
    on_router = (
        "const router = require('express').Router();\n"
        "const rateLimit = require('express-rate-limit');\nrouter.use(rateLimit({ max: 5 }));\n"
        "router.post('/login', login);\nmodule.exports = router;\n"
    )
    app2 = (
        "const express = require('express');\nconst a = require('./a');\nconst app = express();\n"
        "app.use('/auth', a);\n"
    )
    assert _rl({**_EXPRESS, "app.js": app2, "a.js": on_router}).status == "passed"


def test_f5_a_limiter_in_another_file_near_a_login_comment_does_not_count() -> None:
    files = {
        **_EXPRESS,
        "src/app.js": "const app = require('express')();\napp.post('/login', login);\n",
        "src/util/limits.js": "// protect the login form from bots\n"
        "const rateLimit = require('express-rate-limit');\n"
        "module.exports = rateLimit({ max: 5 });\n",
    }
    r = _rl(files)
    assert r.status == "failed" and r.evidence[0].url_path == "/login"
    java = {
        "pom.xml": "<artifactId>spring-boot-starter-web</artifactId>",
        "A.java": '@RestController\n@RequestMapping("/auth")\nclass A {\n  @PostMapping("/login")\n'
        '  String login() { return ""; }\n}\n',
        "Other.java": "// login throttle idea\n"
        "class Other { Bucket b = Bucket.builder().build(); }\n",
    }
    assert _rl(java).status == "failed"


def test_f5_nest_throttle_must_cover_every_auth_route() -> None:
    nest = {
        "package.json": '{"dependencies": {"@nestjs/core": "10", "@nestjs/throttler": "5"}}',
        "auth.controller.ts": "@Controller('auth')\nexport class AuthController {\n"
        "  @Throttle({ default: { limit: 5, ttl: 60000 } })\n  @Post('login')\n  login() {}\n\n"
        "  @Post('register')\n  register() {}\n}\n",
    }
    r = _rl(nest)
    assert r.status == "failed" and [e.url_path for e in r.evidence] == ["auth/register"]
    on_class = {
        **nest,
        "auth.controller.ts": "@UseGuards(ThrottlerGuard)\n@Controller('auth')\nexport class A {\n"
        "  @Post('login')\n  login() {}\n  @Post('register')\n  register() {}\n}\n",
    }
    assert _rl(on_class).status == "passed"
    global_guard = {
        **nest,
        "auth.controller.ts": "@Controller('auth')\nexport class A {\n  @Post('login')\n"
        "  login() {}\n  @Post('register')\n  register() {}\n}\n",
        "app.module.ts": "providers: [{ provide: APP_GUARD, useClass: ThrottlerGuard }]\n",
    }
    assert _rl(global_guard).status == "passed"
    skipped = {
        **global_guard,
        "auth.controller.ts": global_guard["auth.controller.ts"].replace(
            "  @Post('register')", "  @SkipThrottle()\n  @Post('register')"
        ),
    }
    r = _rl(skipped)
    assert r.status == "failed" and [e.url_path for e in r.evidence] == ["auth/register"]


_DJANGO_URLS = (
    "from django.urls import include, path\n"
    "urlpatterns = [path('accounts/', include('django.contrib.auth.urls'))]\n"
)


def test_f5_django_contrib_auth_urls_are_separate_auth_routes() -> None:
    files = {"requirements.txt": "Django==5.0\n", "proj/urls.py": _DJANGO_URLS}
    r = _rl(files)
    assert r.status == "failed"
    assert sorted(e.url_path for e in r.evidence) == [
        "accounts/login/",
        "accounts/password_reset/",
        "accounts/reset/<uidb64>/<token>/",
    ]
    # a DRF default throttle does not reach the contrib views
    drf = {**files, "settings.py": "REST_FRAMEWORK = {'DEFAULT_THROTTLE_CLASSES': ['x.Y']}\n"}
    assert _rl(drf).status == "failed"


def test_f5_an_nginx_location_covers_only_the_paths_it_matches() -> None:
    nginx = (
        "http {\n  limit_req_zone $binary_remote_addr zone=login:10m rate=5r/s;\n"
        "  server {\n    location /accounts/login/ {\n      limit_req zone=login burst=5;\n"
        "      proxy_pass http://app;\n    }\n    location / {\n      proxy_pass http://app;\n"
        "    }\n  }\n}\n"
    )
    files = {"requirements.txt": "Django==5.0\n", "proj/urls.py": _DJANGO_URLS, "nginx.conf": nginx}
    r = _rl(files)
    assert r.status == "failed"
    assert sorted(e.url_path for e in r.evidence) == [
        "accounts/password_reset/",
        "accounts/reset/<uidb64>/<token>/",
    ]
    whole = nginx.replace("location /accounts/login/ {", "location /accounts/ {")
    assert _rl({**files, "nginx.conf": whole}).status == "passed"
    server_wide = nginx.replace(
        "    location /accounts/login/ {\n      limit_req zone=login burst=5;\n",
        "    limit_req zone=login;\n    location /accounts/login/ {\n",
    )
    assert _rl({**files, "nginx.conf": server_wide}).status == "passed"


def test_f5_rack_attack_covers_the_paths_it_names() -> None:
    rails = {
        "Gemfile": "gem 'rails'\n",
        "config/routes.rb": "Rails.application.routes.draw do\n  post '/login', to: 's#c'\n"
        "  post '/passwords/reset', to: 'p#c'\nend\n",
        "config/initializers/rack_attack.rb": "class Rack::Attack\n"
        "  throttle('logins', limit: 5, period: 60) do |req|\n"
        "    req.ip if req.path == '/login'\n  end\nend\n",
    }
    r = _rl(rails)
    assert r.status == "failed" and [e.url_path for e in r.evidence] == ["passwords/reset"]


# -- F4: mapped rule ids are real ids, exact or a dotted prefix --------

_JUDGE_IDS = {
    "py/request-without-cert-validation": ("codeql", "CTRL-V12.3.2-1"),
    "go/disabled-certificate-check": ("codeql", "CTRL-V12.3.2-1"),
    "python.requests.security.disabled-cert-validation": ("semgrep", "CTRL-V12.3.2-1"),
    "java/missing-jwt-signature-check": ("codeql", "CTRL-V9.1.1-1"),
    "js/decode-jwt-without-verification": ("codeql", "CTRL-V9.1.1-1"),
    "py/jwt-empty-secret-or-algorithm": ("codeql", "CTRL-V9.1.1-1"),
    "go/cookie-secure-not-set": ("codeql", "CTRL-V3.3.1-1"),
    "js/cors-permissive-configuration": ("codeql", "CTRL-V3.4.2-1"),
    "js/disabling-certificate-validation": ("codeql", "CTRL-V12.3.2-1"),
    "javascript.express.security.cors-misconfiguration.cors-misconfiguration": (
        "semgrep",
        "CTRL-V3.4.2-1",
    ),
}


@pytest.mark.parametrize(("rule", "expected"), list(_JUDGE_IDS.items()))
def test_f4_real_rule_ids_map_to_their_control(rule: str, expected: tuple[str, str]) -> None:
    tool, control = expected
    hits = tool_evidence(BY_ID[control], [_tool_finding(tool, rule)])
    assert [h.rule for h in hits] == [rule]


def test_f4_no_substring_matches_and_the_typo_id_is_gone() -> None:
    entry = BY_ID["CTRL-V12.3.2-1"]
    for rule in ("js/disabling-certificate-validation-extra", "x/bypass-tls-verification-y"):
        assert tool_evidence(entry, [_tool_finding("codeql", rule)]) == []
    from assay.controls.mapped_rules import MAPPED

    assert all("request-with-no-cert-validation" not in i for ids in MAPPED.values() for i in ids)


def test_f4_a_presence_pass_does_not_claim_the_tools_did_not_run() -> None:
    a = run_mem(
        {"a.js": "app.use(session({ cookie: { secure: true } }));\n"},
        tools_ran={"codeql": False, "semgrep": False},
    )
    r = result(a, "CTRL-V3.3.1-1")
    assert r.status == "passed" and "did not run" not in (r.reason or "")
    absent = run_mem({"a.py": "x = 1\n"}, tools_ran={"codeql": False, "semgrep": False})
    assert result(absent, "CTRL-V12.3.2-1").reason == "codeql and semgrep did not run"


# -- re-gate: one predicate for every path that gates or counts a stored document ----


def _stored(gate: bool, gate_ids: list[str], severity: str = "medium") -> dict:
    finding = {
        "id": "a" * 16,
        "kind": "sast",
        "severity": severity,
        "state": "needs_validation",
        "title": "Login and credential endpoints limit repeated attempts: not met (V6.3.1)",
        "rule_id": "controls-no-rate-limit",
        "sources": [{"tool": "controls", "rule_id": "controls-no-rate-limit"}],
        "location": {"path": "src/app.js", "line": 12},
        "references": {"control": "CTRL-V6.3.1-1", "asvs": "V6.3.1"},
    }
    return {
        "findings": [finding],
        "coverage": [{"tool": "controls", "kind": "sast", "status": "ran", "reason": None}],
        "run": {},
        "target": {"commit": "abc"},
        "controls": {
            "standard": "ASVS 5.0.0",
            "level": 1,
            "gate": gate,
            "gate_ids": gate_ids,
            "counts": {"passed": 2, "failed": 1, "unknown": 11, "accepted": 0},
            "results": [
                {"id": f"CTRL-V1.0.{i}-1", "asvs": f"V1.0.{i}", "level": 1, "title": "t"}
                | {"status": s, "evidence": [], "reason": None, "accepted": None}
                for i, s in enumerate(["passed"] * 2 + ["failed"] + ["unknown"] * 11)
            ],
        },
    }


def test_regate_the_hunt_gate_counts_a_controls_finding_only_when_gated() -> None:
    from assay.hunt.run import gate_verdict

    advisory = gate_verdict(_stored(False, []), "medium")
    assert advisory.code == 0
    gate_true_without_id = gate_verdict(_stored(True, []), "medium")
    assert gate_true_without_id.code == 0
    other_id = gate_verdict(_stored(True, ["CTRL-V9.1.2-1"]), "medium")
    assert other_id.code == 0
    gated = gate_verdict(_stored(True, ["CTRL-V6.3.1-1"]), "medium")
    assert gated.code == 1
    # a document with no controls block records nothing: the controls finding stays advisory
    bare = _stored(True, ["CTRL-V6.3.1-1"])
    del bare["controls"]
    assert gate_verdict(bare, "medium").code == 0


def test_regate_the_shared_predicate_matches_the_scan_setting() -> None:
    from assay.controls.advisory import advisory, counted, is_advisory

    doc = _stored(False, [])
    assert counted(doc["findings"], doc) == []
    assert is_advisory(doc["findings"][0], doc["controls"]) is True
    gated = _stored(True, ["CTRL-V6.3.1-1"])
    assert counted(gated["findings"], gated) == gated["findings"]
    assert advisory(["semgrep"], "", False, []) is False  # another tool's finding always counts
    assert advisory(["controls"], "CTRL-V6.3.1-1", True, ["CTRL-V6.3.1-1"]) is False
    # junk in a stored block is read defensively
    junk = _stored(True, ["CTRL-V6.3.1-1"])
    junk["controls"]["gate_ids"] = "CTRL-V6.3.1-1"
    assert is_advisory(junk["findings"][0], junk["controls"]) is True


def test_regate_the_block_records_gate_and_ids_and_validates() -> None:
    settings = trust.Settings(gate=True, gate_ids=frozenset({"CTRL-V6.3.1-1"}))
    a = run_mem({"a.js": "x"}, settings=settings)
    assert a.block["gate"] is True and a.block["gate_ids"] == ["CTRL-V6.3.1-1"]
    plain = run_mem({"a.js": "x"})
    assert plain.block["gate"] is False and plain.block["gate_ids"] == []


def test_pr_comment_lists_the_controls_line_and_marks_advisory_findings() -> None:
    from assay import pr_comment

    document = {**_stored(False, []), "run": {"exit_code": 0, "exit_reason": "gate passed"}}
    text = pr_comment.render(pr_comment.build("r", document))
    assert "controls: 1 failed, 11 unknown (see report)" in text
    assert "(advisory, not gating)" in text
    gated = {**_stored(True, ["CTRL-V6.3.1-1"]), "run": {"exit_code": 1, "exit_reason": "x"}}
    text = pr_comment.render(pr_comment.build("r", gated))
    assert "controls: 1 failed, 11 unknown (see report)" in text
    assert "(advisory, not gating)" not in text


def test_pr_check_and_overview_read_the_gate_the_scan_recorded() -> None:
    from assay import pr_check
    from assay.insight import overview

    document = {**_stored(False, []), "run": {"exit_code": 0, "exit_reason": "gate passed"}}
    model = pr_check.build(document, None)
    assert model["output"]["title"].startswith("Assay: passed")
    assert model["output"]["annotations"][0]["annotation_level"] == "warning"  # never a failure
    assert overview.GATE_NAMES.get(0) == "passed"


# -- F8: the cookie check reads the cookie or session configuration, not a line window --


def test_f8_a_mail_transport_next_to_a_secure_session_is_not_a_cookie_setting() -> None:
    js = (
        "const nodemailer = require('nodemailer');\n"
        "const mail = nodemailer.createTransport({ host: 'smtp', port: 25, secure: false });\n"
        "app.use(session({\n  secret: key,\n  cookie: { secure: true, httpOnly: true },\n}));\n"
    )
    r = result(run_mem({"src/app.js": js}), "CTRL-V3.3.1-1")
    assert r.status == "passed"
    assert [(e.path, e.line) for e in r.evidence] == [("src/app.js", 5)]
    only_mail = "const t = nodemailer.createTransport({ port: 25, secure: false });\n"
    assert result(run_mem({"a.js": only_mail}), "CTRL-V3.3.1-1").status == "unknown"


def test_f8_secure_false_in_each_cookie_configuration_style_fails() -> None:
    cases = {
        "a.js": "app.use(session({ secret: k, cookie: { secure: false } }));\n",
        "b.js": "res.cookie('sid', token, { httpOnly: true, secure: false });\n",
        "c.js": "app.use(cookieSession({\n  name: 's',\n  secure: false,\n}));\n",
        "settings.py": "SESSION_COOKIE_SECURE = False\n",
        "config/initializers/session_store.rb": (
            "Rails.application.config.session_store :cookie_store,\n"
            "  key: '_app',\n  secure: false\n"
        ),
        "application.properties": "server.servlet.session.cookie.secure=false\n",
        "C.java": 'Cookie c = new Cookie("a", "b");\nc.setSecure(false);\n',
    }
    for name, text in cases.items():
        assert result(run_mem({name: text}), "CTRL-V3.3.1-1").status == "failed", name


def test_base_accepts_reads_a_baseline_defensively_and_says_what_it_ignored() -> None:
    good = {"id": "CTRL-V6.3.1-1", "accepted": {"reason": "gateway", "expires": "2027-01-01"}}
    junk = [
        {"id": "CTRL-V6.3.1-1", "accepted": "yes"},
        {"id": "nope", "accepted": {"reason": "x", "expires": "2027-01-01"}},
        {"id": "CTRL-V3.3.1-1", "accepted": {"reason": 5, "expires": "2027-01-01"}},
        {"id": "CTRL-V3.3.1-1", "accepted": {"reason": "x" * 501, "expires": "2027-01-01"}},
        {"id": "CTRL-V3.3.1-1", "accepted": {"reason": "ok", "expires": "not a date"}},
        "text",
        None,
    ]
    dropped: list[int] = []
    out = trust.base_accepts({"controls": {"results": [good, *junk]}}, dropped)
    assert [a.id for a in out] == ["CTRL-V6.3.1-1"] and dropped == [5]
    assert trust.base_accepts({"controls": {"results": "x"}}) == []
    assert trust.base_accepts({"controls": []}) == []
    settings, ignored = trust.resolve(None, None, None, {"controls": {"results": [junk[0]]}})
    assert settings.accepted == []
    assert any(i["reason"] == trust.BASE_INVALID for i in ignored)


# -- the judge's six realistic apps (a) to (f) with their expected verdicts -----------

_SIX_APPS = [
    ("judge_a_express_mount", "CTRL-V6.3.1-1", "passed", ["src/app.js:7"]),
    ("judge_b_nest_partial", "CTRL-V6.3.1-1", "failed", ["src/auth.controller.ts:7"]),
    ("judge_c_unrelated_router", "CTRL-V6.3.1-1", "failed", ["src/routes/auth.js:2"]),
    ("judge_d_comment_limiter", "CTRL-V6.3.1-1", "failed", ["src/app.js:2"]),
    (
        "judge_e_django_contrib_nginx",
        "CTRL-V6.3.1-1",
        "failed",
        ["proj/urls.py:3", "proj/urls.py:3"],
    ),
    ("judge_f_nodemailer_cookie", "CTRL-V3.3.1-1", "passed", ["src/app.js:7"]),
]


@pytest.mark.parametrize(("app", "control", "status", "where"), _SIX_APPS)
def test_the_judges_six_apps_get_the_expected_verdict(app, control, status, where) -> None:
    r = result(run_fixture(app), control)
    assert r.status == status, r.detail
    assert [f"{e.path}:{e.line}" for e in r.evidence] == where
    if app == "judge_e_django_contrib_nginx":  # login is covered by its location, resets are not
        assert sorted(e.url_path for e in r.evidence) == [
            "accounts/password_reset/",
            "accounts/reset/<uidb64>/<token>/",
        ]
