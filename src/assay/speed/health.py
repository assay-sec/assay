"""Is a tool's output complete enough to trust and to store? Pure (scan-speed D4)."""

from __future__ import annotations

import json
from typing import Any

# scan-speed-2 S3: the engine's own default is 5 s per rule per file and 3 timed-out rules per file
# (`semgrep scan --help`: `--timeout` "Maximum time to spend running a rule on a single file in
# seconds", `--timeout-threshold` "Maximum number of rules that can time out on a file before the
# file is skipped"). Under the CPU share of a parallel scan 5 s lost a rule on a file in every run;
# 30 s gives it the time, and the threshold stays so a pathological file still ends.
RULE_TIMEOUT_S = 30
RULE_TIMEOUT_THRESHOLD = 3
RULE_TIMEOUT_ARGS = (
    "--timeout",
    str(RULE_TIMEOUT_S),
    "--timeout-threshold",
    str(RULE_TIMEOUT_THRESHOLD),
)


def _is_timeout(kind: Any) -> bool:
    if isinstance(kind, str):
        return kind == "Timeout"
    if isinstance(kind, list):
        return bool(kind) and kind[0] == "Timeout"
    return False


def rule_timeouts(text: str) -> int:
    """How many rule `Timeout` errors a Semgrep or Opengrep JSON document carries. Under CPU load
    the engine gives up on single rules and the findings of those rules are silently missing, so a
    run with any is noted and never stored. Unreadable text counts 0 (the parser reports it)."""
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return 0
    errors = data.get("errors") if isinstance(data, dict) else None
    if not isinstance(errors, list):
        return 0
    return sum(1 for e in errors if isinstance(e, dict) and _is_timeout(e.get("type")))


def timeout_note(count: int) -> str | None:
    return f"{count} rule timeout(s)" if count else None
