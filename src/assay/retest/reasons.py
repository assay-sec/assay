"""Door 2 of retest: the closed result and reason lists. They are written to disk and to `--json`,
so each is permanent once released (AD-387)."""

from __future__ import annotations

STILL_REPRODUCIBLE = "still_reproducible"
FIXED = "fixed"
CANNOT_CONFIRM = "cannot_confirm"
RESULTS = (STILL_REPRODUCIBLE, FIXED, CANNOT_CONFIRM)

POC_MISSING = "poc_missing"
POC_PASSES_WITHOUT_TARGET = "poc_passes_without_target"
TIMEOUT = "timeout"
TARGET_NOT_READY = "target_not_ready"
TIME_LIMIT = "time_limit"
POC_ERROR = "poc_error"
NO_RESPONSE_SEEN = "no_response_seen"
TARGET_ERROR = "target_error"
UNEXPECTED_STATUS = "unexpected_status"
INCOMPLETE = "incomplete"
REASONS = (
    POC_MISSING,
    POC_PASSES_WITHOUT_TARGET,
    TIMEOUT,
    TARGET_NOT_READY,
    TIME_LIMIT,
    POC_ERROR,
    NO_RESPONSE_SEEN,
    TARGET_ERROR,
    UNEXPECTED_STATUS,
    INCOMPLETE,
)

# door 3: the exit codes (AD-389)
EXIT_FIXED = 0
EXIT_STILL = 1
EXIT_USAGE = 2
EXIT_CANNOT = 3
EXIT_OF = {FIXED: EXIT_FIXED, STILL_REPRODUCIBLE: EXIT_STILL, CANNOT_CONFIRM: EXIT_CANNOT}

DETAIL_MAX = 200
