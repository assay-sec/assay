"""exploit-narrative rules (AD-178 to AD-180): who is narrated, what a narrative may look like, and
which text is refused. Pure functions: no model, no file, no network. The model never decides a
field of the stored block that code can compute, and nothing here touches `state`, `severity`,
`noise`, the gate or the finding id."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from assay.attack import guard
from assay.hunt import structured
from assay.model import SEVERITY_RANK
from assay.redact import Redactor, mask_secrets

VERSION = 1
STATUS_UNVERIFIED = "unverified"
STATUS_NOT_NARRATED = "not_narrated"
STATUSES = (STATUS_UNVERIFIED, STATUS_NOT_NARRATED)
NARRATED_KINDS = ("sast", "iac")
KINDS = ("sca", "secret", "sast", "iac", "image", "dast", "supply-chain", "agent-config", "license")
REASONS = (
    "no_code",
    "not_exploitable_from_code",
    "out_of_scope_kind",
    "budget",
    "invalid_output",
)
# the two reasons a model may give itself (door 4); the others are computed by code
MODEL_REASONS = ("no_code", "not_exploitable_from_code")
REASON_TEXT = {
    "no_code": "the flagged code could not be read",
    "not_exploitable_from_code": "the model could not show an attack from this code",
    "out_of_scope_kind": "this kind of finding is not narrated in v1",
    "budget": "the run's limit was reached before this finding",
    "invalid_output": "the model gave no valid narrative",
}
UNVERIFIED_LABEL = "UNVERIFIED (narrated, not reproduced)"

DEFAULT_MAX = 10
MAX_ALLOWED = 50
MAX_PRECONDITIONS = 4
LIMITS = {
    "precondition": 200,
    "attacker_input": 300,
    "example_payload": 80,
    "effect": 400,
    "fix": 500,
}
SCENARIO_KEYS = ("preconditions", "attacker_input", "example_payload", "effect", "fix")
MAX_MODEL_NAME = 200
MAX_PATH = 300

_SPACE = re.compile(r"\s+")


def is_live(finding: Mapping[str, Any]) -> bool:
    """A finding a person has not already decided: not rejected and not suppressed."""
    return finding.get("state") != "rejected" and not finding.get("suppression")


def clean_text(value: str) -> str:
    """Control, format and bidirectional characters removed, whitespace collapsed to one space,
    trimmed. Newlines and tabs become a space first."""
    spaced = value.replace("\t", " ").replace("\r", " ").replace("\n", " ")
    kept = "".join(ch for ch in spaced if not unicodedata.category(ch).startswith("C"))
    return _SPACE.sub(" ", kept).strip()


def third_party_host(text: str) -> str | None:
    """See `guard.third_party_host` (AD-179, AD-184)."""
    return guard.third_party_host(text)


def _field(
    value: Any,
    name: str,
    limit: int,
    redactor: Redactor,
    one_line: bool = False,
    comments: str = "",
) -> tuple[str | None, str | None]:
    if not isinstance(value, str):
        return None, f"{name} must be a string"
    if one_line and ("\n" in value or "\r" in value):
        return None, f"{name} must be one line"
    text = clean_text(value)
    if not text:
        return None, f"{name} must not be empty"
    if len(text) > limit:
        return None, f"{name} must be at most {limit} characters"
    if mask_secrets(redactor.text(text)) != text:
        return None, "the narrative contains a secret-looking value"
    if structured.degenerate_text(text):
        return None, f"{name} is degenerate (repeating text)"
    if guard.third_party_host(text) is not None:
        return None, f"{name} names a host outside the placeholders (use example.com or localhost)"
    why = guard.offensive(text)
    if why is not None:
        return None, f"{name} holds {why}; write an illustration, not a weapon"
    if one_line:
        if guard.chain_count(text) > 1:
            return None, f"{name} chains commands; give one short illustrative string"
        if guard.copied_from_comment(text, comments):
            return None, f"{name} is copied from a comment in the code; write your own"
    return text, None


def validate_attack(
    arguments: Mapping[str, Any], redactor: Redactor, comments: str = ""
) -> tuple[dict[str, Any] | None, str | None]:
    """The scenario a model may record (closed schema, door 1). Returns `(scenario, None)` or
    `(None, error)`. Nothing is repaired: a wrong type, a limit exceeded, a secret-looking value,
    a looping text or a host outside the placeholders rejects the whole call; an extra key is
    ignored. The error never repeats the offending text."""
    pre = arguments.get("preconditions")
    if (
        not isinstance(pre, list)
        or not 1 <= len(pre) <= MAX_PRECONDITIONS
        or not all(isinstance(p, str) for p in pre)
    ):
        return None, f"preconditions must be a list of 1 to {MAX_PRECONDITIONS} strings"
    conditions: list[str] = []
    for item in pre:
        text, error = _field(item, "a precondition", LIMITS["precondition"], redactor)
        if text is None:
            return None, error
        conditions.append(text)
    out: dict[str, Any] = {"preconditions": conditions}
    for key in ("attacker_input", "example_payload", "effect", "fix"):
        text, error = _field(
            arguments.get(key),
            key,
            LIMITS[key],
            redactor,
            one_line=key == "example_payload",
            comments=comments,
        )
        if text is None:
            return None, error
        out[key] = text
    return out, None


def scenario_block(
    scenario: Mapping[str, Any],
    based_on: Mapping[str, Any],
    model: str,
    driver: str,
    at: str,
) -> dict[str, Any]:
    return {
        "v": VERSION,
        "status": STATUS_UNVERIFIED,
        "scenario": dict(scenario),
        "based_on": dict(based_on),
        "model": model,
        "driver": driver,
        "at": at,
    }


def not_narrated(
    reason: str, model: str | None = None, driver: str | None = None, at: str | None = None
) -> dict[str, Any]:
    block: dict[str, Any] = {"v": VERSION, "status": STATUS_NOT_NARRATED, "reason": reason}
    if model is not None:
        block.update({"model": model, "driver": driver or "", "at": at or ""})
    return block


class Selection:
    """What `select` decided: the findings to send, the block each other matched finding gets, and
    the counts of what was left alone."""

    def __init__(self) -> None:
        self.send: list[Mapping[str, Any]] = []
        self.annotations: dict[str, dict[str, Any]] = {}
        self.skipped_existing = 0
        self.skipped_inactive = 0
        self.inactive: dict[str, str] = {}  # id -> why, for an id the caller named (P8)


def has_narrative(finding: Mapping[str, Any]) -> bool:
    from assay.attack.view import safe

    block = safe(finding.get("attack"))
    return block is not None and block["status"] == STATUS_UNVERIFIED


def select(
    findings: Iterable[Mapping[str, Any]],
    ids: Sequence[str] = (),
    kind: str | None = None,
    max_n: int = DEFAULT_MAX,
    refresh: bool = False,
) -> Selection:
    """Criteria 2, 3, 10: among live findings that match `ids` and `kind`, `sast` and `iac` are
    candidates for a narrative (highest severity first, then id; the first `max_n` are sent, the
    rest get `budget`), every other kind gets `out_of_scope_kind`. A finding that already has an
    `unverified` narrative is skipped unless `refresh`, and does not use a slot."""
    chosen = Selection()
    wanted = set(ids)
    candidates: list[Mapping[str, Any]] = []
    for finding in findings:
        if wanted and finding.get("id") not in wanted:
            continue
        if kind is not None and finding.get("kind") != kind:
            continue
        if not is_live(finding):
            chosen.skipped_inactive += 1
            if wanted:
                chosen.inactive[str(finding["id"])] = (
                    "suppressed" if finding.get("suppression") else "rejected"
                )
            continue
        if finding.get("kind") not in NARRATED_KINDS:
            chosen.annotations[str(finding["id"])] = not_narrated("out_of_scope_kind")
            continue
        if not refresh and has_narrative(finding):
            chosen.skipped_existing += 1
            continue
        candidates.append(finding)
    candidates.sort(key=lambda f: (-SEVERITY_RANK.get(str(f.get("severity")), 0), str(f["id"])))
    chosen.send = candidates[:max_n]
    for finding in candidates[max_n:]:
        chosen.annotations[str(finding["id"])] = not_narrated("budget")
    return chosen
