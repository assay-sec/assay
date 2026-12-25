"""live-logs fix pass, review P11: the hunter log and the masking keep a command readable."""

from __future__ import annotations

import json
from pathlib import Path

from assay.hunt.tools import HuntLog
from assay.redact import Redactor, mask_secrets
from tests.test_ll_s1 import make_log

U2028 = chr(0x2028)


def physical(path: Path) -> list[dict]:
    return [json.loads(x) for x in path.read_bytes().decode("utf-8").split("\n") if x]


def test_masking_leaves_json_parseable():
    raw = (
        '{"authentication":{"token":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"},'
        '"user":{"password":"5f4dcc3b5aa765d61d8327deb882cf99","email":"a@b.c"}}'
    )
    masked = mask_secrets(raw)
    parsed = json.loads(masked)  # `[REDACTED]"token"` used to break this
    assert parsed["authentication"]["token"] == "[REDACTED]"
    assert parsed["user"] == {"password": "[REDACTED]", "email": "a@b.c"}
    assert mask_secrets(masked) == masked  # still idempotent


def test_masking_inside_an_escaped_json_string_keeps_the_escapes():
    command = (
        'curl -d \'{"email":"a@b.c","password":"hunter2hunter2"}\' -H \'Cookie: token=abcdefgh12\''
    )
    line = "box_exec " + json.dumps({"command": command, "timeout_s": 30})
    args = json.loads(mask_secrets(line).split(" ", 1)[1])  # the escaped quotes survive
    assert "hunter2hunter2" not in args["command"] and "abcdefgh12" not in args["command"]
    assert '"password":"[REDACTED]"' in args["command"] and args["timeout_s"] == 30


def test_masking_still_masks_plain_values():
    assert mask_secrets("password=abc123xyz") == "password=[REDACTED]"
    assert mask_secrets('{"api_key": "abcd1234efgh"}') == '{"api_key": "[REDACTED]"}'
    assert mask_secrets('{"secrets": {"a": 1}}') == '{"secrets": {"a": 1}}'  # structure, no value


def test_the_hunter_log_keeps_a_multi_line_command_parseable(tmp_path: Path):
    log = make_log(tmp_path)
    hunt = HuntLog(tmp_path / "run.run" / "hunt", Redactor(), log)
    script = 'T=$(curl -s -d \'{"password":"hunter2hunter2"}\' http://t/login)\necho "$T"'
    hunt.command(script, 0, 1.25)
    hunt.output(f"line one{U2028}still one\nline two", "")
    recs = physical(log.dir / "hunter.jsonl")
    assert recs[0]["kind"] == "box_cmd"
    quoted = recs[0]["line"].split(" command=", 1)[1]
    assert json.loads(quoted) == script.replace("hunter2hunter2", "[REDACTED]")
    assert [r["line"] for r in recs[1:]] == [f"line one{U2028}still one", "line two"]
