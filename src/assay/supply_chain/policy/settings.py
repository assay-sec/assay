"""The thresholds of the dependency policy and who may set them (AD-227).

The operator's `~/.assay/config.yaml` `dependency_policy` block is the source. A scanned
repository's `assay.yaml` may only RAISE `cooldown_days` (that adds findings and hides none);
every other key, and a lower value, is ignored with a warning, so a pull request head cannot
write `cooldown_days: 0` and make a finding disappear under `--baseline`. Pure."""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any

from assay.scope import printable

DEFAULT_COOLDOWN_DAYS = 7
DEFAULT_STALE_DAYS = 1095
DEFAULT_MAX_LOOKUPS = 1000
DEFAULT_TOTAL_SECONDS = 120
MAX_COOLDOWN_DAYS = 365
MAX_REPO_COOLDOWN_DAYS = 90  # what a repository may raise it to; the operator is not capped
DISABLED_NOTE = "dependency policy is disabled by the operator config"


@dataclass(frozen=True)
class PolicySettings:
    enabled: bool = True
    cooldown_days: int = DEFAULT_COOLDOWN_DAYS
    stale_days: int = DEFAULT_STALE_DAYS
    max_lookups: int = DEFAULT_MAX_LOOKUPS
    total_seconds: int = DEFAULT_TOTAL_SECONDS
    private_modules: tuple[str, ...] = ()  # Go module globs the operator keeps off the proxy
    ignored: tuple[str, ...] = ()  # repository keys that were ignored, as `dependency_policy.<key>`


def from_block(block: Any) -> PolicySettings:
    """The operator's block (a `DependencyPolicyConfig`) or the defaults."""
    if block is None:
        return PolicySettings()
    return PolicySettings(
        enabled=block.enabled,
        cooldown_days=block.cooldown_days,
        stale_days=block.stale_days,
        max_lookups=block.max_lookups,
        total_seconds=block.total_seconds,
        private_modules=tuple(block.private_modules),
    )


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def resolve(block: Any, repo: Any) -> tuple[PolicySettings, list[str]]:
    """The operator's settings with the repository's raw `dependency_policy` value applied under
    the one rule above. Returns the settings and the stderr warnings, one per ignored key."""
    base = from_block(block)
    if repo is None:
        return base, []
    if not isinstance(repo, dict):
        return _with(base, base.cooldown_days, ["dependency_policy"])
    ignored: list[str] = []
    cooldown = base.cooldown_days
    for key, value in repo.items():
        label = f"dependency_policy.{printable(str(key))[:60]}"
        if (
            key == "cooldown_days"
            and base.enabled
            and _is_int(value)
            and base.cooldown_days < value <= MAX_REPO_COOLDOWN_DAYS
        ):
            cooldown = value
        elif (
            key == "cooldown_days"
            and base.enabled
            and _is_int(value)
            and value > MAX_REPO_COOLDOWN_DAYS
        ):
            ignored.append(f"{label} (above the repository limit of {MAX_REPO_COOLDOWN_DAYS})")
        else:
            ignored.append(label)
    return _with(base, cooldown, ignored)


def _with(
    base: PolicySettings, cooldown: int, ignored: list[str]
) -> tuple[PolicySettings, list[str]]:
    warnings = [f"ignored: {label} in the repository config" for label in ignored]
    return replace(base, cooldown_days=cooldown, ignored=tuple(ignored)), warnings
