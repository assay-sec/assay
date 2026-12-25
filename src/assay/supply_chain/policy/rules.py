"""The decisions of the dependency policy: facts, thresholds and the run clock in, signals and
ledger notes out. Pure: no network, no file, no clock of its own (AGENTS.md, rules that change a
result live in the tested layer)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from assay.supply_chain.policy.registry import Facts, clean_text, parse_ts
from assay.supply_chain.policy.settings import PolicySettings

RECENT = "dependency-recent-release"
DEPRECATED = "dependency-deprecated"
YANKED = "dependency-yanked"
STALE = "dependency-stale"
RULES = (RECENT, DEPRECATED, YANKED, STALE)
FUTURE_SLACK = timedelta(days=1)
UNREADABLE = "unreadable publish time"


@dataclass(frozen=True)
class Signal:
    rule_id: str
    title: str  # what the dependency is, without the package name and version
    evidence: str


@dataclass(frozen=True)
class Age:
    """`status`: recent | ok | unknown. `days` are whole days; `published` the registry's text."""

    status: str
    published: str | None = None
    days: int | None = None
    reason: str | None = None


def age_of(published: str | None, now: datetime, cooldown_days: int) -> Age:
    """Criteria 1 and 11: younger than the cooldown is `recent`; exactly the cooldown is `ok`;
    an unparseable stamp, or one more than a day after the run clock, is `unknown`, never
    `recent`. A cooldown of 0 is off: the age is still reported."""
    if published is None:
        return Age("unknown", None, None, "the registry gave no publish time")
    when = parse_ts(published)
    if when is None or when > now + FUTURE_SLACK:
        return Age("unknown", clean_text(published), None, UNREADABLE)
    delta = now - when
    days = max(delta.days, 0)
    recent = cooldown_days > 0 and delta < timedelta(days=cooldown_days)
    return Age("recent" if recent else "ok", clean_text(published), days)


def recent_signal(age: Age, cooldown_days: int) -> Signal | None:
    if age.status != "recent":
        return None
    return Signal(
        RECENT,
        f"was published {age.days} day(s) ago, less than the {cooldown_days}-day cooldown",
        f"published {age.published}, {age.days} day(s) before this run; the cooldown is "
        f"{cooldown_days} days: a release this new may be malicious before any advisory exists",
    )


def withdrawn_signals(facts: Facts) -> list[Signal]:
    out = []
    if facts.deprecated:
        out.append(
            Signal(
                DEPRECATED,
                "is marked deprecated by its maintainer",
                f"deprecated: {clean_text(facts.deprecated)}",
            )
        )
    if facts.yanked:
        reason = f": {clean_text(facts.yanked_reason)}" if facts.yanked_reason else ""
        out.append(
            Signal(
                YANKED,
                "was yanked by its maintainer",
                f"the registry marks this release yanked{reason}",
            )
        )
    return out


def stale_signal(latest_release: str | None, now: datetime, stale_days: int) -> Signal | None:
    """Criterion 16: the newest release is older than `stale_days` (0 is off)."""
    if stale_days <= 0 or latest_release is None:
        return None
    when = parse_ts(latest_release)
    if when is None or now - when <= timedelta(days=stale_days):
        return None
    return Signal(
        STALE,
        f"has had no release since {clean_text(latest_release)[:10]}",
        f"the newest release is from {clean_text(latest_release)}, more than {stale_days} days "
        "before this run: the package may be unmaintained",
    )


def signals_for(
    facts: Facts, now: datetime, settings: PolicySettings
) -> tuple[list[Signal], str | None]:
    """The signals of one locked version and, when the publish time cannot be read, the reason
    (the caller writes the ledger note). A version the registry does not serve, or a lookup
    that failed, gives none (the caller has the error or the removed path)."""
    if facts.error is not None or not facts.present:
        return [], None
    out: list[Signal] = []
    age = age_of(facts.published, now, settings.cooldown_days)
    unreadable = age.reason if age.status == "unknown" and settings.cooldown_days > 0 else None
    if unreadable and facts.published is None and facts.age_reason:
        unreadable = facts.age_reason
    recent = recent_signal(age, settings.cooldown_days)
    if recent is not None:
        out.append(recent)
    if facts.state_known:
        out.extend(withdrawn_signals(facts))
    return out, unreadable
