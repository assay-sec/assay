"""The closed signal vocabulary (door 1) and its weights (door 2)."""

from __future__ import annotations

from dataclasses import dataclass

STRONG = 30
WEAK = 10
REAL_WEIGHT = 25

NOISE_CODES = (
    "test_file",
    "bundled_file",
    "tooling_copy",
    "other_version_only",
    "repeat_info_rule",
    "history_repeat",
    "placeholder_value",
    "low_entropy",
    "first_party_mutable_ref",
    "rule_marked_noise",
    "no_fix_available",
    "dev_only",
    "transitive_only",
)
REAL_CODES = (
    "corroborated",
    "verified",
    "install_time_file",
    "poc_replayed",
    "exact_advisory_match",
    "critical_severity",
    "rule_marked_real",
    "real_format",
)
# real signals that make a finding `likely_real`; `corroborated` only blocks `likely_noise`
# (criterion 9: a corroborated finding in a test path stays `needs_review`; AD-125); a prior is
# the same: it blocks the collapse but is no evidence of its own (AD-128)
LIFTING = frozenset(REAL_CODES) - {"corroborated", "rule_marked_real"}


@dataclass(frozen=True)
class Signal:
    code: str
    effect: str  # "noise" or "real"
    weight: int
    reason: str

    def to_json(self) -> dict[str, object]:
        return {
            "code": self.code,
            "effect": self.effect,
            "weight": self.weight,
            "reason": self.reason,
        }


def strong(code: str, reason: str) -> Signal:
    return Signal(code, "noise", STRONG, reason)


def weak(code: str, reason: str) -> Signal:
    return Signal(code, "noise", WEAK, reason)


def real(code: str, reason: str) -> Signal:
    return Signal(code, "real", REAL_WEIGHT, reason)
