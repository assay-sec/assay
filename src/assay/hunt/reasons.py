"""Door 3 of hunt-proof (AD-319): the closed list of reason codes a hunter candidate is refused or
discarded with. Free text lives only in `detail`. Each code is permanent once released: it is
written to `hunt/outcomes.json`, `findings.json` and `assay hunt --json`. Pure."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass

INVALID_CANDIDATE = "invalid_candidate"
INVALID_SNIPPET = "invalid_snippet"
DUPLICATE = "duplicate"
CANDIDATE_LIMIT = "candidate_limit"
PASSES_WITH_TARGET_STOPPED = "passes_with_target_stopped"
NOT_REPRODUCED = "not_reproduced"
TIMEOUT = "timeout"
TARGET_NOT_READY = "target_not_ready"
TIME_LIMIT = "time_limit"
POC_FAILED_IN_BOX = "poc_failed_in_box"  # AD-461: the report-time dry run failed

CODES = (
    INVALID_CANDIDATE,
    INVALID_SNIPPET,
    DUPLICATE,
    CANDIDATE_LIMIT,
    PASSES_WITH_TARGET_STOPPED,
    NOT_REPRODUCED,
    TIMEOUT,
    TARGET_NOT_READY,
    TIME_LIMIT,
    POC_FAILED_IN_BOX,
)
DETAIL_MAX = 200

# What `report_finding` answers (`{"rejected": <key>}`, unchanged for every driver) -> code.
_REJECTED_KEY = {"limit": CANDIDATE_LIMIT, "duplicate": DUPLICATE, "snippet": INVALID_SNIPPET}


@dataclass(frozen=True)
class Reason:
    code: str
    detail: str = ""

    def __post_init__(self) -> None:
        if self.code not in CODES:
            raise ValueError(f"unknown reason code: {self.code!r}")
        if len(self.detail) > DETAIL_MAX:
            object.__setattr__(self, "detail", self.detail[:DETAIL_MAX])


def from_rejected(key: str) -> Reason:
    """The reason of a `report_finding` refusal: `limit`, `duplicate`, `snippet`, or the name of
    the wrong field."""
    code = _REJECTED_KEY.get(key)
    if code is not None:
        return Reason(code, key)
    return Reason(INVALID_CANDIDATE, key)


def count(codes: Iterable[str]) -> dict[str, int]:
    """Code to count, codes in alphabetical order."""
    counted = Counter(codes)
    return {code: counted[code] for code in sorted(counted)}


def summary_line(label: str, counts: dict[str, int]) -> str | None:
    """`  discarded 3 (not_reproduced 2, timeout 1)`, or None when the total is 0 (criterion 6)."""
    total = sum(counts.values())
    if total == 0:
        return None
    parts = ", ".join(f"{code} {counts[code]}" for code in sorted(counts))
    return f"  {label} {total} ({parts})"
