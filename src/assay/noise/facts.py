"""Facts about a secret that a parser reads from the value it already holds (S2, criteria 21, 22).

The value is read here and never kept: `facts_of` returns an entropy, and two booleans, and
nothing else. The caller has already registered the value with the run's `Redactor`; no fact,
reason or log line built from these ever contains any part of the value (AGENTS.md hard rule)."""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any

LOW_ENTROPY = 3.0  # bits per character; the recorded gitleaks hits are 3.78 and 5.22 (plan)
MIN_REAL_LENGTH = 16

# whole words that mark a value as a placeholder, an example or a test credential (AD-133): a word
# inside another one (`latest`, `contest`) is not a mark, and a weak password (`password`) alone
# is a finding to review, not a placeholder
PLACEHOLDER_WORDS = frozenset(
    {"example", "examples", "changeme", "dummy", "placeholder", "sample", "fake", "test"}
    | {"notasecret", "yourkey", "yourtoken", "yoursecret", "your"}
)
_X_RUN = re.compile(r"x{4,}")
# a value that has the shape of a real provider credential is only a placeholder by these long,
# deliberate markers: a short word such as `test` can occur by chance in 36 random characters
_STRICT_TOKENS = ("example", "changeme", "change_me", "xxxx", "your_", "your-", "dummy")
# values the providers publish for documentation
DOCUMENTED = frozenset({"AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"})
TEST_PREFIXES = ("sk_test_", "pk_test_", "rk_test_")

# known provider credential shapes: AWS, GitHub, Stripe, Slack, Google, GitLab, npm, Anthropic,
# OpenAI, SendGrid and PEM private keys
REAL_FORMATS = tuple(
    re.compile(p)
    for p in (
        r"(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}",
        r"gh[pousr]_[A-Za-z0-9]{36,}",
        r"github_pat_[A-Za-z0-9_]{22,}",
        r"(?:sk|rk)_live_[0-9A-Za-z]{16,}",
        r"xox[abprs]-[0-9A-Za-z-]{10,}",
        r"AIza[0-9A-Za-z_-]{35}",
        r"glpat-[0-9A-Za-z_-]{20,}",
        r"npm_[A-Za-z0-9]{36}",
        r"sk-ant-[A-Za-z0-9_-]{20,}",
        r"sk-(?:proj-)?[A-Za-z0-9_-]{32,}",
        r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}",
        r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----",
    )
)


def commit_epoch(value: Any) -> int | None:
    """The time of a commit as whole seconds since the epoch, from the date a tool printed (ISO
    8601, or the `YYYY-MM-DD HH:MM:SS +0000` form of `git log`); None when it cannot be read."""
    if not isinstance(value, str) or not value.strip():
        return None
    from datetime import UTC, datetime

    text = value.strip().replace("Z", "+00:00")
    for candidate in (text, text.replace(" ", "T", 1)):
        try:
            when = datetime.fromisoformat(candidate)
        except ValueError:
            continue
        return int((when if when.tzinfo else when.replace(tzinfo=UTC)).timestamp())
    return None


def shannon(value: str) -> float:
    """Bits per character of `value`."""
    if not value:
        return 0.0
    n = len(value)
    return -sum(c / n * math.log2(c / n) for c in Counter(value).values())


def _template(value: str) -> bool:
    stripped = value.strip()
    return (
        (stripped.startswith("<") and stripped.endswith(">"))
        or (stripped.startswith("${") and stripped.endswith("}"))
        or (stripped.startswith("{{") and stripped.endswith("}}"))
    )


def has_real_format(value: str) -> bool:
    return any(p.search(value) for p in REAL_FORMATS)


def _words(text: str) -> list[str]:
    """The words of `text`: runs of letters or digits, split at a lower to upper case change, so
    `my_TestKey` and `my-test-key` both give `my`, `test`, `key`."""
    spaced = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", text)
    return [w.lower() for w in re.findall(r"[A-Za-z]+|\d+", spaced)]


def _checked_part(value: str) -> str:
    """The part of a value a placeholder word is looked for in: for a URL the userinfo (and an
    RFC 2606 `example` host), never the URL path or arbitrary host (a database named `/test` or
    endpoint `/v1/test/hook` must not collapse a real credential as a placeholder)."""
    if "://" not in value:
        return value
    rest = value.split("://", 1)[1]
    authority, _slash, _path = rest.partition("/")
    userinfo, _at, host = authority.rpartition("@")
    keep = [userinfo]
    if "example" in _words(host.split(":", 1)[0]):
        keep.append("example")  # RFC 2606 example.com, example.org, example.net
    return " ".join(keep)


def is_placeholder(value: str) -> bool:
    """Criterion 22: a known documented test key, a template, a value of one repeated character
    or one that holds a placeholder word as a whole word (a provider-shaped value only a long
    marker, as a short word can occur by chance in 36 random characters)."""
    if not value:
        return False
    if value in DOCUMENTED or value.startswith(TEST_PREFIXES) or _template(value):
        return True
    body = value.split("://", 1)[-1] if "://" in value else value
    if len(set(body)) == 1:
        return True
    low = value.lower()
    if has_real_format(value):
        return any(t in low for t in _STRICT_TOKENS)
    words = _words(_checked_part(value))
    if any(w in PLACEHOLDER_WORDS or _X_RUN.fullmatch(w) for w in words):
        return True
    return "change" in words and "me" in words[words.index("change") + 1 :]


def facts_of(value: Any, reported_entropy: Any = None) -> dict[str, Any]:
    """`{"entropy", "placeholder", "real_format"}` for a value the parser holds, `{}` without one.
    `reported_entropy` is the tool's own figure (gitleaks `Entropy`); else it is computed."""
    if not isinstance(value, str) or not value:
        return {}
    given = reported_entropy if isinstance(reported_entropy, int | float) else None
    entropy = round(float(given) if given is not None else shannon(value), 2)
    placeholder = is_placeholder(value)
    real = (
        not placeholder
        and len(value) >= MIN_REAL_LENGTH
        and entropy >= LOW_ENTROPY
        and has_real_format(value)
    )
    return {"entropy": entropy, "placeholder": placeholder, "real_format": real}
