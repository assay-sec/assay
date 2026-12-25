"""The `comment:` config block (pr-inline S1, door 1): the keys, their ranges and the closed
validators. A leaf module: `config.py` holds the block in `SharedConfig` and `comment_policy.py`
merges it, so neither can be imported here. Pure."""

from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, ConfigDict, StrictBool, StrictInt, field_validator

MODES = ("always", "on-failure", "never")
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")  # most severe first
SECTIONS = ("new", "fixed", "changed", "top", "gaps", "suppressed", "noise", "intel")
SCOPES = ("added", "diff")
MIN_MAX_CHARS = 1_000
MAX_MAX_CHARS = 65_536
DEFAULT_MAX_CHARS = 60_000
MAX_INLINE_CAP = 25
DEFAULT_MAX_INLINE = 10
TITLE = re.compile(r"[A-Za-z0-9 _.:/()-]{1,60}", re.ASCII)
IDENT = re.compile(r"[a-z0-9][a-z0-9-]{0,31}", re.ASCII)
COMMIT = re.compile(r"[0-9a-f]{40,64}", re.ASCII)
KEYS = (
    "mode",
    "title",
    "id",
    "max_chars",
    "min_severity",
    "include",
    "only_new",
    "collapse_noise",
    "links",
    "inline",
    "max_inline",
    "inline_min_severity",
    "inline_scope",
    "group_by_rule",
)


def check_mode(value: str) -> str:
    if value not in MODES:
        raise ValueError(f"must be one of {', '.join(MODES)}")
    return value


def check_title(value: str) -> str:
    if not TITLE.fullmatch(value) or not value.strip():
        raise ValueError("must be 1 to 60 characters of A-Z a-z 0-9 space _ . : / ( ) -")
    return value


def check_id(value: str) -> str:
    if not IDENT.fullmatch(value):
        raise ValueError("must match ^[a-z0-9][a-z0-9-]{0,31}$")
    return value


def check_max_chars(value: int) -> int:
    if not MIN_MAX_CHARS <= value <= MAX_MAX_CHARS:
        raise ValueError(f"--max-chars must be between {MIN_MAX_CHARS} and {MAX_MAX_CHARS}")
    return value


def check_severity(value: str) -> str:
    if value not in SEVERITY_ORDER:
        raise ValueError(f"must be one of {', '.join(SEVERITY_ORDER)}")
    return value


def check_include(value: list[str]) -> list[str]:
    for item in value:
        if item not in SECTIONS:
            raise ValueError(f"unknown section {item!r}: one of {', '.join(SECTIONS)}")
    return [s for s in SECTIONS if s in value]  # canonical order, no duplicates


def check_max_inline(value: int) -> int:
    if not 1 <= value <= MAX_INLINE_CAP:
        raise ValueError(f"must be between 1 and {MAX_INLINE_CAP}")
    return value


def check_scope(value: str) -> str:
    if value not in SCOPES:
        raise ValueError(f"must be one of {', '.join(SCOPES)}")
    return value


def check_commit(value: str) -> str:
    if not COMMIT.fullmatch(value):
        raise ValueError("must be a commit sha of 40 to 64 lowercase hex characters")
    return value


CHECKS: dict[str, Any] = {
    "mode": check_mode,
    "title": check_title,
    "id": check_id,
    "max_chars": check_max_chars,
    "min_severity": check_severity,
    "include": check_include,
    "max_inline": check_max_inline,
    "inline_min_severity": check_severity,
    "inline_scope": check_scope,
}


class CommentConfig(BaseModel):
    """The `comment:` block of `assay.yaml`, `~/.assay/config.yaml` or `--comment-config`. Every
    key is optional here; the defaults live in `comment_policy.Policy`."""

    model_config = ConfigDict(extra="forbid")
    mode: str | None = None
    title: str | None = None
    id: str | None = None
    max_chars: StrictInt | None = None
    min_severity: str | None = None
    include: list[str] | None = None
    only_new: StrictBool | None = None
    collapse_noise: StrictBool | None = None
    links: StrictBool | None = None
    inline: StrictBool | None = None
    max_inline: StrictInt | None = None
    inline_min_severity: str | None = None
    inline_scope: str | None = None
    group_by_rule: StrictBool | None = None

    @field_validator(*CHECKS)
    @classmethod
    def _closed(cls, value: Any, info: Any) -> Any:
        return value if value is None else CHECKS[info.field_name](value)
