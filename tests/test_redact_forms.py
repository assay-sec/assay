"""T-35: the Redactor masks every encoding of a registered secret, not only the exact string.
The secrets here are made-up values with the shape of real ones; none is a real credential."""

from __future__ import annotations

import base64
import json
import random
import string
import time
from urllib.parse import quote, quote_plus

import pytest

from assay.redact import REPLACEMENT, Redactor, mask_secrets

FAKE_SECRETS = [
    "Sup3rS3cretValue!",
    "hunter2hunter2",
    "p@ss w0rd/with+odd=chars&more",
    "AKIAFAKEFAKEFAKE1234",
    "ghp_" + "a1B2c3D4" * 5,
    "café-Sup3rÜ-s3cret",
    'quote"and\\backslash-S3cret',
]
PEM = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n"
    "KUpRKfFLfRYC9AIKjbJTWit+CqvjWYzvQwECAwEAAQJAIJLixBy2qpFoS4DSmoEm\n"
    "-----END RSA PRIVATE KEY-----"
)


def forms(s: str) -> list[str]:
    raw = s.encode()
    return [
        s,
        base64.b64encode(raw).decode(),
        base64.b64encode(raw).decode().rstrip("="),
        base64.urlsafe_b64encode(raw).decode(),
        base64.urlsafe_b64encode(raw).decode().rstrip("="),
        quote(s, safe=""),
        quote_plus(s),
        json.dumps(s)[1:-1],
        json.dumps(s, ensure_ascii=False)[1:-1],
        raw.hex(),
        raw.hex().upper(),
    ]


@pytest.mark.parametrize("secret", FAKE_SECRETS)
def test_every_form_is_masked(secret: str) -> None:
    r = Redactor([secret])
    for f in forms(secret):
        out = r.text(f"before {f} after")
        assert f not in out, f
        assert secret not in out
        assert REPLACEMENT in out


@pytest.mark.parametrize("secret", FAKE_SECRETS)
def test_secret_inside_a_larger_base64_blob(secret: str) -> None:
    """`user:secret` or a longer text encoded as a whole: the secret starts at any of the three
    base64 alignments, and its encoded middle must not survive."""
    r = Redactor([secret])
    for prefix in ("", "u", "us", "user:"):
        raw = (prefix + secret + "tail-of-the-text").encode()
        blob = base64.b64encode(raw).decode()
        out = r.text(blob)
        k = len(prefix.encode()) % 3
        middle = base64.b64encode(b"\x01" * k + secret.encode()).decode().rstrip("=")
        middle = middle[{0: 0, 1: 2, 2: 3}[k] : -2]
        if len(middle) >= 8:
            assert middle in blob  # the premise: this is what the blob holds
            assert middle not in out, (prefix, out)


def test_every_line_of_a_multiline_secret_is_masked() -> None:
    r = Redactor([PEM])
    for line in PEM.split("\n")[1:-1]:
        assert line not in r.text(f"log: {line}\n")
    assert "MIIBOgIBAAJBAKj34Gkx" not in r.text(PEM)


def test_short_lines_of_a_multiline_secret_are_not_registered() -> None:
    r = Redactor([PEM])
    assert r.text("short") == "short"
    assert r.text("-----END") == "-----END"


def test_walk_masks_forms_in_nested_values() -> None:
    r = Redactor(["Sup3rS3cretValue!"])
    b64 = base64.b64encode(b"Sup3rS3cretValue!").decode()
    dumped = json.dumps(r.walk({"a": [f"x {b64}"], quote("Sup3rS3cretValue!"): 1}))
    assert b64 not in dumped
    assert quote("Sup3rS3cretValue!") not in dumped


def test_property_any_secret_any_form() -> None:
    rng = random.Random(35)
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()_+-=/\\\"' éü"
    checked = 0
    for _ in range(300):
        s = "".join(rng.choice(alphabet) for _ in range(rng.randint(8, 40))).strip()
        if len(s) < 8:
            continue
        r = Redactor([s])
        for f in forms(s):
            pre = "".join(rng.choice("xyz .,:;") for _ in range(rng.randint(0, 3)))
            suf = "".join(rng.choice("xyz .,:;") for _ in range(rng.randint(0, 3)))
            out = r.text(pre + f + suf)
            assert s not in out and f not in out, (s, f)
            checked += 1
    assert checked > 2000


def test_secret_count_cap_is_counted_never_silent() -> None:
    # changed with PR 113 review F2: a value past the cap is still registered and masked as itself;
    # the cap only stops its encoded forms, and the note says so
    r = Redactor()
    r.add(*(f"secret-value-{i:06d}" for i in range(Redactor.MAX_SECRETS + 25)))
    assert any("25 secrets exceeded the derived-form cap" in n for n in r.notes), r.notes
    assert len(r.values) == Redactor.MAX_SECRETS + 25


def test_a_late_secret_is_still_masked_after_the_cap_and_the_note_is_surfaced() -> None:
    r = Redactor(f"decoy-secret-{i:06d}" for i in range(Redactor.MAX_SECRETS))
    r.add("late-real-secret-value")
    assert r.text("log: late-real-secret-value end") == f"log: {REPLACEMENT} end"
    assert r.walk({"k": "late-real-secret-value"}) == {"k": REPLACEMENT}
    note = next(n for n in r.notes if "derived-form cap" in n)
    assert "1 secrets exceeded the derived-form cap" in note
    assert "encoded forms of 1 secrets are not masked" in note


def test_the_note_reaches_the_summary_the_pr_comment_and_the_document() -> None:
    from pathlib import Path

    from assay import output, pr_comment

    r = Redactor(f"decoy-secret-{i:06d}" for i in range(Redactor.MAX_SECRETS + 3))
    block = r.document_block()
    assert block is not None and block["secrets_over_cap"] == 3
    document = {
        "findings": [],
        "coverage": [],
        "run": {"redaction": block, "exit_code": 0, "exit_reason": "ok"},
    }
    assert "redaction: 3 secrets exceeded the derived-form cap" in output.summary(
        document, Path("f.json")
    )
    lines = pr_comment._coverage_notice(document)
    assert any("3 secrets exceeded the derived-form cap" in x for x in lines), lines
    assert Redactor(["short"]).document_block() is None


def test_overlapping_secrets_leave_no_tail() -> None:
    r = Redactor(["abcdefgh", "cdefghij"])
    assert r.text("abcdefghij") == REPLACEMENT
    r = Redactor(["secret-value-AAAA", "AAAA-secret-value-BBBB"])
    assert r.text("x secret-value-AAAA-secret-value-BBBB y") == f"x {REPLACEMENT} y"
    r = Redactor(["abcdefgh", "ijklmnop"])  # touching, not overlapping: two masks, as before
    assert r.text("abcdefghijklmnop") == REPLACEMENT * 2


def test_a_form_that_is_the_start_of_a_longer_one_masks_the_longer() -> None:
    r = Redactor(["abcdefgh", "abcdefghijkl"])
    assert r.text("x abcdefghijkl y") == f"x {REPLACEMENT} y"
    long = "k" * 5000 + "-tail-of-a-long-secret"
    r = Redactor([long, "kkkkkkkkkk"])
    assert r.text(f"a {long} b") == f"a {REPLACEMENT} b"


def _cpu(fn) -> float:  # type: ignore[no-untyped-def]
    start = time.process_time()
    fn()
    return time.process_time() - start


def _master_style(secrets: list[str], text: str) -> str:
    """What origin/master did: one `in` and `replace` per value, longest first."""
    for v in sorted(secrets, key=len, reverse=True):
        if v in text:
            text = text.replace(v, REPLACEMENT)
    return text


@pytest.mark.speed
def test_worst_case_repeated_run_is_bounded() -> None:
    secret = "a" * 4000 + "b"
    r = Redactor([secret])
    text = "a" * 5_000_000
    base = _cpu(lambda: _master_style([secret], text))
    took = _cpu(lambda: r.text(text))
    assert r.text(text) == text
    assert took < max(base * 400, 1.0) + 8.0, (took, base)
    assert r.text("x" + secret + "y") == f"x{REPLACEMENT}y"


@pytest.mark.speed
def test_worst_case_many_long_secrets_is_bounded() -> None:
    rng = random.Random(11)
    alphabet = string.ascii_letters + string.digits
    secrets = ["".join(rng.choices(alphabet, k=1024)) for _ in range(2000)]
    r = Redactor(secrets)
    text = "".join(rng.choices(alphabet + " \n", k=5_000_000))
    base = _cpu(lambda: _master_style(secrets, text))
    took = _cpu(lambda: r.text(text))
    assert took < base * 12 + 1.0, (took, base)
    assert r.text(f"a {secrets[1999]} b") == f"a {REPLACEMENT} b"


@pytest.mark.speed
def test_typical_5mb_x_200_secrets_ratio_is_stable_under_load() -> None:
    rng = random.Random(7)
    secrets = ["".join(rng.choices(string.ascii_letters + string.digits, k=24)) for _ in range(200)]
    filler = "".join(rng.choices(string.ascii_letters + string.digits + " \n", k=50_000))
    parts: list[str] = []
    for i in range(100):
        parts.append(filler)
        parts.append(base64.b64encode(secrets[i].encode()).decode())
    log = "\n".join(parts)
    log = (log + "\n") * (5_000_000 // len(log) + 1)
    assert len(log) >= 5_000_000
    one = Redactor(secrets[:1])
    many = Redactor(secrets)
    base = _cpu(lambda: one.text(log))  # measured here, so a loaded machine scales both
    took = _cpu(lambda: many.text(log))
    assert base64.b64encode(secrets[0].encode()).decode() not in many.text(log)
    assert took < max(base * 30, 0.2), (took, base)


@pytest.mark.speed
def test_delta_masker_costs_at_most_3x_the_master_style_per_delta() -> None:
    from assay.chat.stream import DeltaMasker

    rng = random.Random(3)
    secrets = ["".join(rng.choices(string.ascii_letters, k=30)) for _ in range(200)]
    r = Redactor(secrets)
    words = ["".join(rng.choices(string.ascii_lowercase, k=rng.randint(2, 9))) for _ in range(600)]
    deltas = [w + " " for w in words]

    def new() -> None:
        m = DeltaMasker(r)
        for d in deltas:
            m.feed(d)
        m.finish()

    def master_style() -> None:  # the old per-delta work: prefix scan and find over the values
        raw = ""
        for d in deltas:
            raw += d
            tail = 0
            for value in secrets:
                for size in range(min(len(value) - 1, len(raw)), tail, -1):
                    if raw.endswith(value[:size]):
                        tail = size
                        break
            for value in secrets:
                raw.find(value)
            r.text(raw)

    base = min(_cpu(master_style) for _ in range(2))
    took = min(_cpu(new) for _ in range(2))
    assert took < base * 3 + 0.05, (took, base)


def test_total_forms_cap_is_counted_and_the_secret_itself_stays_masked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(Redactor, "MAX_FORMS_TOTAL", 300)
    r = Redactor()
    secrets = [f"p@ss w0rd/{i:05d}+x=&\u00e9" for i in range(100)]
    r.add(*secrets)
    assert len(r.all_forms) <= 300 + len(secrets)
    assert any("forms" in n and "not registered" in n for n in r.notes)
    assert r.text(f"x {secrets[99]} y") == f"x {REPLACEMENT} y"


def test_forms_per_secret_are_capped() -> None:
    r = Redactor()
    r.add("\n".join(f"line-number-{i:04d}-abcdef" for i in range(500)))
    cap = 1 + Redactor.MAX_FORMS_PER_SECRET + Redactor.MAX_LINES_PER_SECRET
    assert len(r.all_forms) <= cap
    assert any("per-secret" in n for n in r.notes)
    assert any("244 lines" in n for n in r.notes)  # 500 lines, 256 kept


@pytest.mark.parametrize(
    ("text", "leaked"),
    [
        ("curl -u admin:hunter2 https://x", "hunter2"),
        ("curl --user admin:hunter2 https://x", "hunter2"),
        ("curl --user=admin:hunter2 https://x", "hunter2"),
        ('curl -u "admin:hunter2" https://x', "hunter2"),
        ("curl -H 'X-Api-Key: abcdef1234' https://x", "abcdef1234"),
        ("curl -H 'x-api-key: abcdef1234' https://x", "abcdef1234"),
        ("apikey: abcdef1234", "abcdef1234"),
        ("api-key: abcdef1234", "abcdef1234"),
        ('curl -H "Api-Key: abcdef1234"', "abcdef1234"),
        ("Authorization: Basic YWRtaW46aHVudGVyMg==", "YWRtaW46aHVudGVyMg"),
        ("curl -H 'Authorization: Basic YWRtaW46aHVudGVyMg=='", "YWRtaW46aHVudGVyMg"),
        ("tool --api-key abc123 run", "abc123"),
        ("tool --token abc123 run", "abc123"),
        ("tool --api-key=abc123", "abc123"),
        ("Authorization: Token abc123", "abc123"),
        ("Authorization: ApiKey abc123", "abc123"),
        ("Authorization: Bearer abc", "Bearer abc"),
        ('curl -H "Authorization: Bearer abc123"', "abc123"),
        ('Authorization: Digest username="bob", response="f00dfeed"', "f00dfeed"),
        # decision (PR 113 review): masking is the safe direction; numeric:numeric after -u is
        # masked in a curl/wget/http command (an account and a PIN), kept elsewhere (uid:gid)
        ("curl -u 1234:5678 https://x", "5678"),
        ("wget --user 1234:5678 https://x", "5678"),
        ("docker run -u root:root img", "root:root"),
        ("sort -u a:b", "a:b"),
    ],
)
def test_command_patterns(text: str, leaked: str) -> None:
    out = mask_secrets(text)
    assert leaked not in out, out
    assert mask_secrets(out) == out  # idempotent


@pytest.mark.parametrize(
    "text",
    [
        "docker run -u 1000:1000 img",
        "ls -u",
        "git log --user-name",
        "curl -u",
        "x -u a",
        "tool --token-file x",
        "tool --token --verbose",
    ],
)
def test_command_patterns_leave_plain_text(text: str) -> None:
    assert mask_secrets(text) == text
