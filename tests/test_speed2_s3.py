"""scan-speed-2 S3: Semgrep and Opengrep rules get time under CPU load (AD-542, AD-523)."""

from __future__ import annotations

from pathlib import Path

from assay.speed.cache import CachingRunner
from assay.speed.health import RULE_TIMEOUT_S, RULE_TIMEOUT_THRESHOLD, timeout_note
from assay.speed.key import argv_shape
from assay.tools import opengrep, semgrep
from tests.test_speed_s2 import Counting, make_cache, scans

FLAGS = ["--timeout", "30", "--timeout-threshold", "3"]


def _has_flags(argv: list[str]) -> bool:
    i = argv.index("--timeout")
    return argv[i : i + 4] == FLAGS


def test_values_are_30_seconds_and_the_default_threshold() -> None:
    assert (RULE_TIMEOUT_S, RULE_TIMEOUT_THRESHOLD) == (30, 3)


def test_semgrep_argv_carries_the_rule_timeout_and_threshold() -> None:
    assert _has_flags(semgrep.argv())
    assert _has_flags(semgrep.argv(threads=2))  # the thread share does not move it


def test_opengrep_argv_carries_the_rule_timeout_and_threshold(tmp_path: Path) -> None:
    assert _has_flags(opengrep.argv(tmp_path))


def test_the_flags_stay_in_the_cache_key_shape() -> None:
    new = argv_shape(semgrep.argv(threads=4), {})
    assert new[new.index("--timeout") : new.index("--timeout") + 4] == FLAGS
    old = [a for a in new if a not in FLAGS]
    assert new != old  # an entry stored without the flags is a miss


def test_a_run_with_a_rule_timeout_is_still_noted_and_never_stored(tmp_path: Path) -> None:
    cache = make_cache(tmp_path)
    doc = '{"results": [], "errors": [{"type": ["Timeout", []]}, {"type": "Timeout"}]}'
    inner = Counting(doc)
    argv = semgrep.argv()
    CachingRunner(inner, cache, "semgrep")(argv, cwd=cache.target)
    cache.flush(True)
    CachingRunner(inner, cache, "semgrep")(argv, cwd=cache.target)
    assert scans(inner) == 2  # AD-523: not stored
    assert timeout_note(2) == "2 rule timeout(s)"  # the ledger note is unchanged
