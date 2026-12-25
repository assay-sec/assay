"""How the PR comment is configured (pr-inline S1, door 1): defaults, the trusted layers and the
restricted `comment:` block of the scanned repository. Pure apart from `load_*`.

Precedence per key: flag, `--comment-config`, `~/.assay/config.yaml`, the repository's
`assay.yaml` (only to be MORE verbose), default. The repository is the PR head and its author
controls it: it may lower `min_severity` / `inline_min_severity` and add `include` sections, and
every other key from it is ignored with a warning (AD-132, extends AD-092). A flag pins its key:
the repository cannot move it."""

from __future__ import annotations

import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from assay.comment_keys import (
    CHECKS,
    DEFAULT_MAX_CHARS,
    DEFAULT_MAX_INLINE,
    KEYS,
    SECTIONS,
    SEVERITY_ORDER,
    CommentConfig,
)
from assay.config import CONFIG_NAME, UsageError, _first_error, read_yaml


@dataclass(frozen=True)
class Policy:
    mode: str = "always"
    title: str = "Assay"
    id: str = "assay"
    max_chars: int = DEFAULT_MAX_CHARS
    min_severity: str = "info"
    include: tuple[str, ...] = SECTIONS
    # None: today's pr-feedback behaviour (Top risks over every live finding, noise block over
    # the new ones when compared); True narrows Top risks to the new, False widens the noise block
    only_new: bool | None = None
    collapse_noise: bool = True
    links: bool = True
    inline: bool = False
    max_inline: int = DEFAULT_MAX_INLINE
    inline_min_severity: str = "high"
    inline_scope: str = "added"
    group_by_rule: bool = True

    def shows(self, section: str) -> bool:
        return section in self.include

    @property
    def is_default(self) -> bool:
        """The view keys (not `mode`, `max_chars` or the inline keys) are all the defaults."""
        d = Policy()
        return (self.title, self.id, self.min_severity, self.include, self.only_new) == (
            d.title,
            d.id,
            d.min_severity,
            d.include,
            d.only_new,
        ) and (self.collapse_noise, self.links) == (d.collapse_noise, d.links)


def verbose_rank(severity: str) -> int:
    """Higher is more verbose: a lower threshold lets more findings through."""
    return SEVERITY_ORDER.index(severity)


def _warn_stderr(message: str) -> None:
    print(f"assay: warning: {message}", file=sys.stderr)


def check_flag(key: str, value: Any) -> Any:
    """A flag value through the same closed validator as the config key."""
    check = CHECKS.get(key)
    if check is None:
        return value
    try:
        return check(value)
    except ValueError as exc:
        text = str(exc)
        raise UsageError(
            text if text.startswith("--") else f"--{key.replace('_', '-')}: {text}"
        ) from exc


def _set(cfg: CommentConfig | None) -> dict[str, Any]:
    if cfg is None:
        return {}
    return {k: getattr(cfg, k) for k in KEYS if getattr(cfg, k) is not None}


def restrict_repo(
    trusted: Mapping[str, Any],
    pinned: frozenset[str],
    repo: CommentConfig | None,
    warn: Callable[[str], None] = _warn_stderr,
) -> dict[str, Any]:
    """The part of the repository's block that is allowed to apply, given the trusted values
    (already merged from flag, `--comment-config`, home and defaults) and the pinned keys."""
    out: dict[str, Any] = {}
    for key, value in _set(repo).items():
        if key in pinned:
            continue
        if key != "include" and value == trusted[key]:
            continue  # it asks for what already applies: nothing to ignore, nothing to warn about
        if key in ("min_severity", "inline_min_severity"):
            if verbose_rank(value) > verbose_rank(trusted[key]):
                out[key] = value
                continue
            if value == trusted[key]:
                continue
        elif key == "include":
            extra = [s for s in value if s not in trusted["include"]]
            if extra:
                out[key] = tuple(s for s in SECTIONS if s in trusted["include"] or s in extra)
            continue
        warn(
            f"repository config: comment.{key} ignored: only the user config, a flag or "
            "--comment-config can set it"
        )
    return out


def effective(
    flags: Mapping[str, Any] | None = None,
    comment_config: CommentConfig | None = None,
    home: CommentConfig | None = None,
    repo: CommentConfig | None = None,
    warn: Callable[[str], None] = _warn_stderr,
) -> Policy:
    """The merged policy. Flags are validated here with the same rules as the config keys."""
    flag_values = {k: check_flag(k, v) for k, v in (flags or {}).items() if v is not None}
    values: dict[str, Any] = {k: getattr(Policy(), k) for k in KEYS}
    for layer in (home, comment_config):  # later layers win
        values.update(_set(layer))
    values.update(flag_values)
    values["include"] = tuple(values["include"])
    values.update(restrict_repo(values, frozenset(flag_values), repo, warn))
    return Policy(**values)


def _read_block(path: Path) -> CommentConfig | None:
    raw: Any = read_yaml(path)
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise UsageError(f"{path}: must be a mapping")
    block = raw.get("comment")
    if block is None:
        return None
    try:
        return CommentConfig.model_validate(block)
    except ValidationError as exc:
        raise UsageError(f"{path}: comment.{_first_error(exc)}") from exc


def load_comment_config(path: Path) -> CommentConfig | None:
    """`--comment-config FILE`: only its `comment:` block is read (so a copy of the base ref's
    `assay.yaml` works); the other keys are not validated here."""
    return _read_block(path)


def load_repo_block(repo: Path) -> CommentConfig | None:
    """The scanned repository's `assay.yaml` `comment:` block, or None when there is none."""
    path = repo / CONFIG_NAME
    return _read_block(path) if path.is_file() else None
