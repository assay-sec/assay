"""web-polish: small fixes from the real-browser pass (masking keeps rule ids, the Live tab follows
a new scan, the expired-session wording, the composer excerpt width)."""

from __future__ import annotations

from pathlib import Path

import pytest

from assay.chat.actions import check_action, mask_text
from assay.redact import Redactor, is_rule_id, mask_secrets, mask_secrets_walk
from assay.web.i18n import UI
from tests.js_support import run_node
from tests.web_support import document, fid, finding

STATIC = Path(__file__).parent.parent / "src" / "assay" / "web" / "static"
AWS = "AKIAABCDEFGHIJKLMNOP"


@pytest.mark.parametrize(
    "text",
    [
        "Secret: aws-access-token",
        "Secret: generic-api-key",
        "Token: github-pat",
        "secret: generic.secrets.security.detected-generic-secret",
    ],
)
def test_a_rule_id_after_a_credential_word_is_kept(text: str) -> None:
    assert mask_secrets(text) == text
    assert mask_text(text, Redactor()) == text
    assert mask_secrets_walk({"label": text}) == {"label": text}


@pytest.mark.parametrize(
    ("text", "value"),
    [
        ("Secret: abcd1234efgh5678", "abcd1234efgh5678"),
        ("password=hunter2hunter2", "hunter2hunter2"),
        ("secret: correct-horse-battery", "correct-horse-battery"),  # a slug, but not a rule id
        ("Secret: aws-access-token1234", "aws-access-token1234"),
        (f"Secret: {AWS}", AWS),
        ('{"api_key": "sk-live-9f8e7d6c5b4a"}', "9f8e7d6c5b4a"),
    ],
)
def test_a_real_value_after_a_credential_word_is_still_masked(text: str, value: str) -> None:
    assert value not in mask_secrets(text)
    assert "[REDACTED]" in mask_secrets(text)


def test_only_a_credential_shaped_slug_counts_as_a_rule_id() -> None:
    assert is_rule_id("aws-access-token") and is_rule_id("generic-api-key")
    assert not is_rule_id("AKIAABCDEFGHIJKLMNOP") and not is_rule_id("hunter2hunter2")
    assert not is_rule_id("Aws-Access-Token") and not is_rule_id("token")


def test_the_suggested_action_label_keeps_the_rule_and_masks_the_value() -> None:
    doc = document([finding(1, title="Secret: aws-access-token")])
    fields, why = check_action(
        doc, 0, "mark_note", fid(1), f"Secret: aws-access-token ({AWS})", "accepted",
        Redactor(["hunter2hunter2"]),
    )  # fmt: skip
    assert why is None and fields is not None
    assert "Secret: aws-access-token" in fields["label"]
    assert AWS not in fields["label"] and "[REDACTED]" in fields["label"]


def test_node_live_follow_rules() -> None:
    run_node("live.test.mjs", "follow")


def test_the_live_tab_follows_a_new_scan_and_the_nav_click_looks_again() -> None:
    view = (STATIC / "live-view.js").read_text(encoding="utf-8")
    assert "newerRun(" in view and "ctx.followRun(" in view and "watchNewer()" in view
    dash = (STATIC / "dashboard.js").read_text(encoding="utf-8")
    assert "liveNavParams(" in dash and "view === 'live' ? openLive()" in dash
    assert "if (location.hash === before) draw();" in dash  # same hash: no event, draw by hand


def test_an_expired_session_is_not_called_in_progress_and_says_what_to_do() -> None:
    view = (STATIC / "live-view.js").read_text(encoding="utf-8")
    assert "ended || expired ? (live.kind || 'scan') : t('live_kind'" in view
    assert "t('session_expired_hint')" in view
    assert "t('session_expired_hint')" in (STATIC / "dashboard.js").read_text(encoding="utf-8")
    for lang in ("en", "pt-BR"):
        assert "assay web" in UI[lang]["session_expired_hint"]
    assert "in progress" not in UI["en"]["live_expired"]


def test_the_composer_excerpt_stays_inside_the_panel() -> None:
    css = (STATIC / "dashboard.css").read_text(encoding="utf-8")
    block = next(line for line in css.splitlines() if line.startswith(".chip-block {"))
    assert "min-width: 0" in block and "max-width: 100%" in block
    excerpt = next(line for line in css.splitlines() if line.startswith(".excerpt {"))
    assert "overflow: auto" in excerpt  # long lines scroll inside the box
