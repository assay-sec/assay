"""The optional model assist on `needs_review` findings (false-positive-reduction S6, AD-130).

Pure functions: which findings may be sent, what a model verdict must look like, and the one rule
that lets a `likely_noise` verdict collapse a finding in the default view. The model never decides
the hint: a verdict is advisory, recorded beside the code-computed signals, and no function here
writes `state`, `severity`, `noise.hint`, `noise.floor` or anything the gate reads."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from assay.model import SEVERITY_RANK

VERDICTS = ("likely_noise", "needs_review", "likely_real")
CONFIDENCE = ("low", "medium", "high")
# the closed vocabulary of reasons a model may give; a code outside it rejects the verdict
REASON_CODES = (
    "test_or_example_code",
    "generated_or_vendored",
    "placeholder_or_sample_value",
    "dead_or_unreachable_code",
    "input_is_validated",
    "safe_by_construction",
    "rule_misfire",
    "user_input_reaches_sink",
    "credential_like_value",
    "known_vulnerable_pattern",
    "matches_rule_description",
    "needs_more_context",
)
REASON_TEXT_EN = {
    "test_or_example_code": "test, example or documentation code",
    "generated_or_vendored": "generated or vendored code",
    "placeholder_or_sample_value": "a placeholder or sample value",
    "dead_or_unreachable_code": "dead or unreachable code",
    "input_is_validated": "the input is validated or escaped",
    "safe_by_construction": "safe by construction",
    "rule_misfire": "the rule does not apply here",
    "user_input_reaches_sink": "user input reaches a dangerous call",
    "credential_like_value": "the value looks like a real credential",
    "known_vulnerable_pattern": "a known vulnerable pattern",
    "matches_rule_description": "the code matches the rule's description",
    "needs_more_context": "more context is needed",
}
REASON_TEXT_PT = {
    "test_or_example_code": "código de teste, exemplo ou documentação",
    "generated_or_vendored": "código gerado ou de terceiros",
    "placeholder_or_sample_value": "valor de exemplo ou placeholder",
    "dead_or_unreachable_code": "código morto ou inalcançável",
    "input_is_validated": "a entrada é validada ou escapada",
    "safe_by_construction": "seguro por construção",
    "rule_misfire": "a regra não se aplica aqui",
    "user_input_reaches_sink": "entrada do usuário chega a uma chamada perigosa",
    "credential_like_value": "o valor parece uma credencial real",
    "known_vulnerable_pattern": "um padrão vulnerável conhecido",
    "matches_rule_description": "o código corresponde à descrição da regra",
    "needs_more_context": "falta contexto",
}
MAX_REASON_CODES = 3
MAX_REASONING = 800
MAX_SOURCES = 5
MAX_SOURCE_LEN = 300
DEFAULT_MAX = 25  # criterion 50: findings sent per run
MAX_ALLOWED = 100
SNIPPET_CHARS = 600
HEADER_CHARS = 700
# a model `likely_noise` collapses a finding only below these severities (AD-130): a high is
# never hidden by an advisory verdict, however sure the model sounds
NEVER_COLLAPSED = ("high", "critical")
_CLOSE = re.compile(r"</?\s*untrusted_target_data", re.IGNORECASE)
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def selectable(finding: Mapping[str, Any]) -> bool:
    """Criterion 50 (widened by AD-133): `needs_review`, or a supply-chain finding the code
    collapsed (a second opinion on exactly what a path class hid); no floor, live, not
    suppressed. Nothing else is sent."""
    block = finding.get("noise")
    if not isinstance(block, Mapping):
        return False
    hint = block.get("hint")
    open_hint = hint == "needs_review" or (
        hint == "likely_noise" and finding.get("kind") == "supply-chain"
    )
    return (
        open_hint
        and not block.get("floor")
        and finding.get("state") not in ("rejected", "confirmed")
        and not finding.get("suppression")
    )


def select(
    findings: Iterable[Mapping[str, Any]], cap: int = DEFAULT_MAX
) -> tuple[list[Mapping[str, Any]], int]:
    """At most `cap` selectable findings, highest severity first, `needs_review` before a
    collapsed supply-chain one, then by id; and how many selectable ones were left out."""
    eligible = sorted(
        (f for f in findings if selectable(f)),
        key=lambda f: (
            -SEVERITY_RANK.get(str(f.get("severity")), 0),
            f["noise"].get("hint") != "needs_review",
            str(f.get("id")),
        ),
    )
    return eligible[:cap], max(0, len(eligible) - cap)


def validate_record(arguments: Mapping[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    """The verdict a model may record for a finding that is not supply-chain (closed schema).
    Returns `(record, None)` or `(None, error)`. Nothing is repaired: a wrong value, a missing
    field or a list that is not a list rejects the whole call; an extra key is
    ignored."""
    verdict = arguments.get("verdict")
    if verdict not in VERDICTS:
        return None, f"verdict must be one of {', '.join(VERDICTS)}"
    codes = arguments.get("reason_codes")
    if not isinstance(codes, list) or not codes or not all(isinstance(c, str) for c in codes):
        return None, f"reason_codes must be a non-empty list from: {', '.join(REASON_CODES)}"
    if any(c not in REASON_CODES for c in codes):
        return None, f"reason_codes must come from: {', '.join(REASON_CODES)}"
    if len(set(codes)) > MAX_REASON_CODES:
        return None, f"reason_codes holds at most {MAX_REASON_CODES} codes"
    confidence = arguments.get("confidence")
    if confidence not in CONFIDENCE:
        return None, f"confidence must be one of {', '.join(CONFIDENCE)}"
    reasoning = arguments.get("reasoning")
    if not isinstance(reasoning, str) or not reasoning.strip():
        return None, "reasoning must be a non-empty string"
    if len(reasoning) > MAX_REASONING:
        return None, f"reasoning must be at most {MAX_REASONING} characters"
    sources = arguments.get("sources", [])
    if not isinstance(sources, list) or not all(isinstance(s, str) for s in sources):
        return None, "sources must be a list of strings"
    return {
        "verdict": verdict,
        "reason_codes": list(dict.fromkeys(codes)),
        "confidence": confidence,
        "reasoning": reasoning.strip(),
        "sources": [s[:MAX_SOURCE_LEN] for s in sources[:MAX_SOURCES]],
    }, None


def _defang(text: str) -> str:
    return _CLOSE.sub("[marker removed]", _CONTROL.sub("", text))


def untrusted_block(text: str, header: str = "") -> str:
    """The target's text as a data block: control characters dropped, the block's own markers
    defanged, the snippet cut at `SNIPPET_CHARS` and the header (title, rule, location, which the
    scanned project controls too) at `HEADER_CHARS`. The caller masks secrets before this."""
    clean = _defang(text)[:SNIPPET_CHARS]
    top = _defang(header)[:HEADER_CHARS]
    body = f"{top}\n{clean}" if top and clean else top or clean
    return f"<untrusted_target_data>\n{body}\n</untrusted_target_data>"


def valid_verdict(triage: Any) -> Mapping[str, Any] | None:
    """The triage block when it is one of this slice's closed-schema verdicts, else None (the
    supply-chain verdicts and anything malformed are not)."""
    if not isinstance(triage, Mapping) or triage.get("verdict") not in VERDICTS:
        return None
    codes = triage.get("reason_codes")
    ok = isinstance(codes, list) and bool(codes) and all(c in REASON_CODES for c in codes)
    return triage if ok and triage.get("confidence") in CONFIDENCE else None


def _noise_signals(block: Mapping[str, Any]) -> tuple[bool, bool]:
    """Whether the block holds a noise signal and whether it holds a real one."""
    signals = [s for s in block.get("signals") or [] if isinstance(s, Mapping)]
    return (
        any(s.get("effect") == "noise" for s in signals),
        any(s.get("effect") == "real" for s in signals),
    )


def collapses(finding: Mapping[str, Any]) -> Mapping[str, Any] | None:
    """The verdict that lets a finding collapse in the default view, or None. Only a recorded
    `likely_noise` with `confidence: high`, on a finding whose code hint is `needs_review` that
    already carries a noise signal and no real one (the model confirms a code hint, it never
    creates one: AD-133), no floor, below `high`, not confirmed and not suppressed (criterion
    52). Any other `likely_noise` is shown as advisory only. The recorded hint stays as it is."""
    triage = valid_verdict(finding.get("triage"))
    if triage is None or triage.get("verdict") != "likely_noise":
        return None
    if triage.get("confidence") != "high":
        return None
    block = finding.get("noise")
    if not isinstance(block, Mapping) or block.get("hint") != "needs_review" or block.get("floor"):
        return None
    noise, real = _noise_signals(block)
    if not noise or real:
        return None
    if finding.get("severity") in NEVER_COLLAPSED or finding.get("state") == "confirmed":
        return None
    return triage


REAL_VERDICTS = frozenset({"likely_real", "likely_malicious"})


def uncollapses(finding: Mapping[str, Any]) -> Mapping[str, Any] | None:
    """The model verdict that brings a collapsed (`likely_noise`) finding back into the default
    view: `likely_real`, or `likely_malicious` for a supply-chain finding (AD-133). It moves the
    shown hint one step, to `needs_review`, with the reason; it never reaches `confirmed`."""
    triage = finding.get("triage")
    block = finding.get("noise")
    if not isinstance(triage, Mapping) or triage.get("verdict") not in REAL_VERDICTS:
        return None
    if not isinstance(block, Mapping) or block.get("hint") != "likely_noise":
        return None
    kind_ok = (triage["verdict"] == "likely_malicious") == (finding.get("kind") == "supply-chain")
    return triage if kind_ok else None


def reason_text(codes: Sequence[str], lang: str = "en") -> str:
    table = REASON_TEXT_PT if lang == "pt-BR" else REASON_TEXT_EN
    return ", ".join(table.get(c, c) for c in codes)


def model_signal(triage: Mapping[str, Any]) -> dict[str, Any]:
    """The reason line shown for a collapse the model asked for; never stored in `finding.noise`."""
    reasons = reason_text(triage.get("reason_codes") or [])
    return {
        "code": "model_verdict",
        "effect": "noise",
        "weight": 1,
        "reason": f"model verdict (advisory): {reasons} ({triage.get('model')})",
    }


def uncollapse_signal(triage: Mapping[str, Any]) -> dict[str, Any]:
    """The reason line shown when a model verdict brings a collapsed finding back."""
    codes = triage.get("reason_codes")
    what = reason_text(codes) if isinstance(codes, list) and codes else str(triage.get("verdict"))
    return {
        "code": "model_verdict",
        "effect": "real",
        "weight": 1,
        "reason": f"model verdict (advisory): {what} ({triage.get('model')})",
    }


def verdict_line(triage: Mapping[str, Any]) -> str:
    """Criterion 55: `Model verdict (advisory): <verdict>, <model>`."""
    return f"Model verdict (advisory): {triage.get('verdict')}, {triage.get('model')}"
