"""recorded-noise S3 (criteria 15-20): an account lockout is a mitigation for CTRL-V6.3.1-1."""

from __future__ import annotations

from datetime import date
from pathlib import Path

from assay.controls import checks_ratelimit as rl
from assay.controls import trust
from assay.controls.detect import detect
from assay.controls.model import Repo
from assay.controls.stage import analyze

FIX = Path(__file__).parent / "fixtures" / "controls"
ONLY = "account lockout, no per-client limiter"

LOCKOUT_SQL = (
    "def record_failure(db, uid, now):\n"
    '    db.execute("UPDATE accounts SET failed_logins = failed_logins + 1 WHERE id = ?", (uid,))\n'
    '    db.execute("UPDATE accounts SET locked_until = ? WHERE id = ?", (now + 900, uid))\n'
    "\n"
    "def is_locked(row, now):\n"
    "    if row.locked_until and row.locked_until > now:\n"
    "        return True\n"
    "    return False\n"
)


def routes_file(n: int, imports: str = "") -> str:
    out = [imports, "from flask import Flask", "app = Flask(__name__)", ""]
    for i in range(n):
        out += [
            f'@app.route("/login{i}", methods=["POST"])',
            f"def login{i}():",
            "    return 'ok'",
            "",
        ]
    return "\n".join(out) + "\n"


def run(files: dict[str, str]):
    repo = Repo.of(files)
    return rl.check(repo, detect(repo))


# -- criterion 15 ---------------------------------------------------------------------------------


def test_counter_lock_time_and_comparison_in_one_file_is_a_lockout() -> None:
    found = rl.lockout_for(Repo.of({"auth.py": LOCKOUT_SQL}))
    assert list(found) == ["auth.py"]
    assert (found["auth.py"].counter, found["auth.py"].lock) == (("auth.py", 2), ("auth.py", 3))


def test_a_counter_only_is_not_a_lockout() -> None:
    src = 'db.execute("UPDATE accounts SET failed_logins = failed_logins + 1")\n'
    assert rl.lockout_for(Repo.of({"auth.py": src})) == {}


def test_a_lock_time_written_but_never_compared_is_not_a_lockout() -> None:
    src = (
        'db.execute("UPDATE accounts SET failed_logins = failed_logins + 1")\n'
        'db.execute("UPDATE accounts SET locked_until = ?")\n'
    )
    assert rl.lockout_for(Repo.of({"auth.py": src})) == {}


def test_the_three_words_in_a_comment_or_a_message_string_are_not_a_lockout() -> None:
    src = (
        "# failed_logins += 1; locked_until = now(); if locked_until > now: stop\n"
        'log("failed_logins locked_until now")\n'
    )
    assert rl.lockout_for(Repo.of({"auth.py": src})) == {}


def test_camel_case_javascript_lockout() -> None:
    src = (
        "user.failedAttempts += 1;\n"
        "if (user.failedAttempts >= 5) user.lockedUntil = Date.now() + 900000;\n"
        "if (user.lockedUntil && user.lockedUntil > Date.now()) return deny();\n"
    )
    assert list(rl.lockout_for(Repo.of({"auth.js": src}))) == ["auth.js"]


# -- criterion 16 ---------------------------------------------------------------------------------


def test_a_route_file_that_imports_the_lockout_file_is_covered() -> None:
    r = run({"auth_store.py": LOCKOUT_SQL, "login_routes.py": routes_file(2, "import auth_store")})
    assert r.status == "passed" and r.reason == ONLY


def test_a_lockout_file_nobody_imports_covers_nothing() -> None:
    r = run({"auth_store.py": LOCKOUT_SQL, "login_routes.py": routes_file(2)})
    assert r.status == "failed" and r.rule == "controls-no-rate-limit"


def test_two_import_hops_do_not_cover() -> None:
    files = {
        "auth_store.py": LOCKOUT_SQL,
        "helpers.py": "import auth_store\n",
        "login_routes.py": routes_file(2, "import helpers"),
    }
    assert run(files).status == "failed"


def test_the_routes_own_file_can_hold_the_lockout() -> None:
    assert run({"login_routes.py": routes_file(1) + LOCKOUT_SQL}).status == "passed"


def test_a_relative_javascript_require_reaches_the_lockout() -> None:
    store = (
        "user.failedAttempts += 1;\n"
        "user.lockedUntil = Date.now() + 900000;\n"
        "if (user.lockedUntil > Date.now()) deny();\n"
    )
    routes = "const store = require('./store');\napp.post('/login', handler);\n"
    pkg = '{"dependencies": {"express": "4"}}'
    r = run({"store.js": store, "routes.js": routes, "package.json": pkg})
    assert r.status == "passed" and r.reason == ONLY


# -- criterion 17 ---------------------------------------------------------------------------------


def test_nine_lockout_routes_pass_with_the_distinct_reason_and_evidence_lines() -> None:
    r = run({"auth_store.py": LOCKOUT_SQL, "login_routes.py": routes_file(9, "import auth_store")})
    assert r.status == "passed" and r.reason == ONLY
    assert [(e.path, e.line) for e in r.evidence] == [("auth_store.py", 2), ("auth_store.py", 3)]
    assert len(r.notes) == 9 and all("account lockout" in n for n in r.notes)


def test_two_limited_and_seven_lockout_routes_say_both() -> None:
    limited = (
        "from flask import Flask\n"
        "app = Flask(__name__)\n"
        "import auth_store\n"
        '@app.route("/login", methods=["POST"])\n'
        '@limiter.limit("5 per minute")\n'
        "def a():\n    pass\n"
        '@app.route("/register", methods=["POST"])\n'
        '@limiter.limit("5 per minute")\n'
        "def b():\n    pass\n"
    )
    files = {
        "auth_store.py": LOCKOUT_SQL,
        "limited.py": limited,
        "login_routes.py": routes_file(7, "import auth_store"),
    }
    r = run(files)
    assert r.status == "passed"
    assert r.reason == "limiter found: rate limit decorator; account lockout on 7 route(s)"
    assert sum("account lockout" in n for n in r.notes) == 7 and len(r.notes) == 9


# -- criterion 18 ---------------------------------------------------------------------------------


def test_one_route_with_nothing_fails_and_names_the_lockout_covered_ones_by_count() -> None:
    files = {
        "auth_store.py": LOCKOUT_SQL,
        "login_routes.py": routes_file(3, "import auth_store"),
        "other.py": routes_file(1).replace("/login0", "/signup"),
    }
    r = run(files)
    assert r.status == "failed" and r.rule == "controls-no-rate-limit"
    assert [(e.path, e.url_path) for e in r.evidence] == [("other.py", "/signup")]
    assert "1 auth route(s) without a limiter" in r.detail
    assert "3 other route(s) covered by account lockout only" in r.detail


# -- criterion 19 ---------------------------------------------------------------------------------


def test_the_reason_reaches_the_control_result_and_counts_as_passed() -> None:
    repo = Repo.of(
        {"auth_store.py": LOCKOUT_SQL, "login_routes.py": routes_file(2, "import auth_store")}
    )
    a = analyze(repo, [], {"codeql": True, "semgrep": True}, trust.Settings(), date(2026, 11, 30))
    res = next(x for x in a.results if x.id == "CTRL-V6.3.1-1")
    assert res.status == "passed" and res.reason == ONLY
    assert a.block["counts"]["passed"] >= 1


# -- criterion 20 ---------------------------------------------------------------------------------


def fixture(name: str):
    d = FIX / name
    files = [p.relative_to(d).as_posix() for p in d.rglob("*") if p.is_file()]
    repo = Repo(files, lambda rel: (d / rel).read_text(encoding="utf-8"))
    return rl.check(repo, detect(repo))


def test_no_limiter_and_no_lockout_still_fails_and_limited_fixtures_keep_their_reason() -> None:
    for name in ("flask_unlimited", "express_nolimiter", "django_plain"):
        assert fixture(name).status == "failed", name
    assert fixture("flask_limited").reason == "limiter found: rate limit decorator"
    assert fixture("express_limited").status == "passed"
    assert "account lockout" not in (fixture("express_limited").reason or "")


# -- review fix pass (findings 3, 4 and 7) ----

MODEL_DEFAULTS = (
    "class User:\n"
    "    failed_logins = 0\n"
    "    locked_until = None\n"
    "\n"
    "    def ok(self, now):\n"
    "        return self.locked_until < now\n"
)

LOGIN_FUNCTION = (
    "def login(user, ok, now):\n"
    "    if user.locked_until and user.locked_until > now:\n"
    "        return False\n"
    "    if not ok:\n"
    "        user.failed_attempts += 1\n"
    "        if user.failed_attempts >= 5:\n"
    "            user.locked_until = now + timedelta(minutes=15)\n"
    "        return False\n"
    "    return True\n"
)


def test_model_defaults_and_a_comparison_are_not_a_lockout() -> None:
    r = run({"models.py": MODEL_DEFAULTS, "login_routes.py": routes_file(2, "import models")})
    assert r.status == "failed" and r.rule == "controls-no-rate-limit"


def test_the_login_function_shape_is_a_lockout() -> None:
    r = run({"auth.py": LOGIN_FUNCTION, "login_routes.py": routes_file(2, "import auth")})
    assert r.status == "passed" and r.reason == ONLY


def test_a_ternary_on_the_lock_write_is_not_the_comparison() -> None:
    src = (
        "def fail(u):\n"
        "    u.failed_attempts += 1\n"
        "    u.locked_until = datetime.utcnow() + timedelta(minutes=5)"
        " if u.failed_attempts > 5 else None\n"
    )
    r = run({"auth.py": src, "login_routes.py": routes_file(2, "import auth")})
    assert r.status == "failed"


def test_counter_lock_and_comparison_far_apart_are_not_connected() -> None:
    src = (
        "def a(u):\n    u.failed_attempts += 1\n\n"
        + "x = 1\n" * 80
        + "def b(u, now):\n    u.locked_until = now + 900\n"
        + "y = 1\n" * 80
        + "def c(u, now):\n    return u.locked_until > now\n"
    )
    r = run({"auth.py": src, "login_routes.py": routes_file(2, "import auth")})
    assert r.status == "failed"


def test_a_typed_python_lock_assignment_in_a_function_counts_as_the_lock_write() -> None:
    src = (
        "def fail(u, now):\n"
        "    u.failed_attempts += 1\n"
        "    locked_until: datetime = now + timedelta(minutes=15)\n"
        "    return locked_until > now\n"
    )
    r = run({"auth.py": src, "login_routes.py": routes_file(2, "import auth")})
    assert r.status == "passed"


def test_a_bare_filename_import_does_not_pick_an_unrelated_file() -> None:
    files = {"x/y/utils.py": LOCKOUT_SQL, "login_routes.py": routes_file(2, "import utils")}
    assert run(files).status == "failed"


def test_a_dotted_import_resolves_from_the_root_and_from_src() -> None:
    root = {"app/auth.py": LOCKOUT_SQL, "login_routes.py": routes_file(2, "from app.auth import x")}
    assert run(root).status == "passed"
    src = {"src/app/auth.py": LOCKOUT_SQL, "login_routes.py": routes_file(2, "import app.auth")}
    assert run(src).status == "passed"
    pkg = {
        "app/auth/__init__.py": LOCKOUT_SQL,
        "login_routes.py": routes_file(2, "import app.auth"),
    }
    assert run(pkg).status == "passed"
