"""recorded-noise S2 (criteria 9-14): a plain hash counts only on password-like input."""

from __future__ import annotations

from pathlib import Path

import pytest

from assay.controls import checks_password
from assay.controls.checks_password import storage
from assay.controls.model import Repo

FIX = Path(__file__).parent / "fixtures" / "controls"


def run(files: dict[str, str]):
    return storage(Repo.of(files))


def fixture(name: str):
    d = FIX / name
    files = [p.relative_to(d).as_posix() for p in d.rglob("*") if p.is_file()]
    return storage(Repo(files, lambda rel: (d / rel).read_text(encoding="utf-8")))


# -- criterion 9 ----------------------------------------------------------------------------------


def test_a_hash_of_an_email_next_to_a_password_comment_is_not_weak() -> None:
    src = (
        "import hashlib\n"
        "# a password reset was requested, do not log the address\n"
        "tag = hashlib.sha256(email.encode()).hexdigest()[:12]\n"
    )
    assert run({"a.py": src}).status == "unknown"


def test_sha256_of_a_password_is_weak() -> None:
    r = run({"a.py": "import hashlib\nh = hashlib.sha256(password.encode()).hexdigest()\n"})
    assert r.status == "failed" and r.rule == "controls-password-hash-weak"


def test_md5_of_a_salted_user_password_is_weak() -> None:
    src = "import hashlib\nh = hashlib.md5((salt + user_password).encode()).hexdigest()\n"
    assert run({"a.py": src}).status == "failed"


def test_a_variable_assigned_from_a_password_three_lines_above_is_weak() -> None:
    src = (
        "import hashlib\n"
        "def f(form):\n"
        '    raw = form["password"]\n'
        "    x = 1\n"
        "    y = 2\n"
        "    h = hashlib.sha1(raw)\n"
    )
    r = run({"a.py": src})
    assert r.status == "failed" and [(e.path, e.line) for e in r.evidence] == [("a.py", 6)]


def test_a_variable_assigned_more_than_six_lines_above_is_not_followed() -> None:
    src = "raw = form['password']\n" + "x = 1\n" * 6 + "h = hashlib.sha1(raw)\n"
    assert run({"a.py": src}).status == "unknown"


def test_password_two_lines_below_does_not_make_the_input_a_password() -> None:
    src = "import hashlib\nd = hashlib.sha256(payload)\nif password:\n    pass\n"
    assert run({"a.py": src}).status == "unknown"


@pytest.mark.parametrize("name", ["passport", "bypass", "passThrough"])
def test_pass_inside_other_words_is_not_password_like(name: str) -> None:
    assert run({"a.py": f"import hashlib\nd = hashlib.sha256({name})\n"}).status == "unknown"


def test_a_passphrase_is_password_like() -> None:
    src = "import hashlib\nd = hashlib.sha256(passphrase.encode())\n"
    assert run({"a.py": src}).status == "failed"


def test_node_createhash_chain_reads_the_update_argument() -> None:
    weak = "crypto.createHash('sha1').update(userPassword).digest('hex');\n"
    ok = "crypto.createHash('sha1').update(fileBytes).digest('hex'); // password page\n"
    assert run({"a.js": weak}).status == "failed"
    assert run({"b.js": ok}).status == "unknown"


def test_the_pure_function_reads_the_call_not_the_line_tail() -> None:
    line = "tag = hashlib.sha256(email.encode()).hexdigest() if password else None"
    repo = Repo.of({"a.py": line + "\n"})
    m = checks_password._WEAK_HASH.search(line, line.lower())
    assert not checks_password.hashed_input_is_password_like(repo, "a.py", 1, line, m)


# -- criterion 10 ---------------------------------------------------------------------------------


def test_a_kdf_on_a_password_clears_the_plain_hash_of_the_same_file() -> None:
    src = (
        "import hashlib\n"
        "k = hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1)\n"
        "tag = hashlib.sha256(email.encode()).hexdigest()\n"
    )
    r = run({"a.py": src})
    assert r.status == "passed" and r.reason == "slow password hash in use"


def test_a_kdf_clears_even_a_plain_hash_of_a_password_in_that_file() -> None:
    src = (
        "import hashlib\n"
        "k = hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1)\n"
        "x = 1\n"
        "legacy = hashlib.sha256(password.encode())\n"
    )
    assert run({"a.py": src}).status == "passed"


def test_a_kdf_in_another_file_does_not_clear_a_weak_one() -> None:
    files = {
        "good.py": "import hashlib\nk = hashlib.scrypt(password.encode(), salt=s, n=2, r=8, p=1)\n",
        "bad.py": "import hashlib\nh = hashlib.sha256(password.encode())\n",
    }
    r = run(files)
    assert r.status == "failed" and [(e.path, e.line) for e in r.evidence] == [("bad.py", 2)]


def test_a_kdf_call_on_something_else_does_not_clear() -> None:
    src = (
        "import hashlib\n"
        "k = hashlib.scrypt(token.encode(), salt=s, n=2, r=8, p=1)\n"
        "x = 1\n"
        "h = hashlib.sha256(password.encode())\n"
    )
    assert run({"a.py": src}).status == "failed"


# -- criterion 11 ---------------------------------------------------------------------------------


def test_hmac_with_sha256_is_still_ignored() -> None:
    src = "import hmac, hashlib\nsig = hmac.new(key, password, hashlib.sha256)\n"
    assert run({"a.py": src}).status != "failed"


# -- criterion 12 ---------------------------------------------------------------------------------


def test_a_lone_md5_of_a_password_fails_with_the_path_and_line_only() -> None:
    r = run({"a.py": "import hashlib\nh = hashlib.md5(password.encode()).hexdigest()\n"})
    assert r.status == "failed" and r.rule == "controls-password-hash-weak"
    assert [(e.path, e.line) for e in r.evidence] == [("a.py", 2)]
    assert "a fast hash (md5, sha1 or sha256 without a key derivation function)" in r.reason
    assert "hashlib" not in repr(r.evidence)


def test_the_recorded_fixtures_keep_their_verdicts() -> None:
    bad = fixture("password_bad")
    assert bad.status == "failed"
    assert sorted((e.path, e.line) for e in bad.evidence) == [
        ("UserService.java", 7),
        ("accounts.py", 5),
        ("user.js", 4),
    ]
    assert fixture("password_good").status == "passed"


# -- criterion 13 ---------------------------------------------------------------------------------


def test_only_a_hash_of_an_email_is_unknown() -> None:
    r = run({"a.py": "import hashlib\nx = hashlib.sha256(email)\n"})
    assert r.status == "unknown" and r.reason == "no password storage code found"


# -- criterion 14 ---------------------------------------------------------------------------------


def test_the_other_password_rules_are_unchanged() -> None:
    plain = run(
        {"a.js": "function a(req) {\n  user.password = req.body.password;\n  user.save();\n}\n"}
    )
    assert plain.status == "failed" and plain.rule == "controls-password-plaintext"
    django = run({"s.py": "PASSWORD_HASHERS = ['django.contrib.auth.hashers.MD5PasswordHasher']\n"})
    assert django.status == "failed" and django.rule == "controls-password-hash-weak"
    short = checks_password.length(Repo.of({"a.js": "if (password.length < 6) throw 1;\n"}))
    assert short.status == "failed" and short.rule == "controls-weak-password-policy"


# -- review fix pass (blockers 1 and 2, AD-374) ----


def test_an_empty_hash_call_fed_by_update_with_a_password_is_weak() -> None:
    src = (
        "import hashlib\ndef f(password):\n    h = hashlib.sha256()\n"
        "    h.update(password.encode())\n    return h.hexdigest()\n"
    )
    r = run({"a.py": src})
    assert r.status == "failed" and r.rule == "controls-password-hash-weak"


def test_an_empty_hash_call_fed_by_update_with_an_email_is_not_weak() -> None:
    src = (
        "import hashlib\ndef f(email):\n    h = hashlib.sha256()\n"
        "    h.update(email.encode())\n    return h.hexdigest()\n"
    )
    assert run({"a.py": src}).status == "unknown"


def test_digest_with_a_password_on_the_assigned_variable_is_weak() -> None:
    src = "import hashlib\nh = hashlib.md5()\nout = h.digest(password)\n"
    assert run({"a.py": src}).status == "failed"


def test_an_import_of_bcrypt_does_not_clear_an_unrelated_md5_of_a_password() -> None:
    src = "import bcrypt\n\ndef f(password):\n    return hashlib.md5(password.encode())\n"
    assert run({"a.py": src}).status == "failed"


def test_a_comment_naming_bcrypt_does_not_clear_a_weak_hash() -> None:
    src = (
        "# TODO move to bcrypt\npassword = get()\nx = 1\ny = 2\nz = 3\nh = hashlib.md5(password)\n"
    )
    assert run({"a.py": src}).status == "failed"


def test_a_bare_kdf_name_does_not_clear_a_weak_hash() -> None:
    src = "bcrypt_rounds = 12\npassword = get()\nh = hashlib.md5(password)\n"
    assert run({"a.py": src}).status == "failed"


def test_a_real_kdf_call_on_a_password_still_clears_the_file() -> None:
    src = (
        "import bcrypt, hashlib\n"
        "hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt())\n"
        "tag = hashlib.sha256(password.encode()).hexdigest()\n"
    )
    assert run({"a.py": src}).status != "failed"


def test_a_kdf_call_on_an_email_does_not_clear_the_file() -> None:
    src = (
        "h = bcrypt.hashpw(email.encode(), salt)\n" + "a = 1\n" * 5 + "x = hashlib.md5(password)\n"
    )
    assert run({"a.py": src}).status == "failed"


def test_a_hash_name_inside_a_string_next_to_a_password_is_not_weak() -> None:
    # seen on a real scan: a Postgres auth method string, not a hash call
    src = (
        "def env_for(password):\n"
        '    env = [f"POSTGRES_PASSWORD={password}", "POSTGRES_HOST_AUTH_METHOD=scram-sha-256"]\n'
        "    command = [REQUIREPASS, password]\n"
        "    return env, command\n"
    )
    assert run({"a.py": src}).status == "unknown"


def test_a_called_hash_after_a_hash_name_in_a_string_still_counts() -> None:
    src = 'algo = "sha256"\nh = hashlib.sha256(password.encode()).hexdigest()\n'
    assert run({"a.py": src}).status == "failed"
