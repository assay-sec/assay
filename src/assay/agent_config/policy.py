"""The MCP allowlist (door 4, AD-204). Pure matching, plus the two trusted readers.

The list comes ONLY from `~/.assay/config.yaml` (`agent_config.mcp_allow`) and from a file the
operator names with `--mcp-allow`; never from the scanned tree. A wildcard is `*` (any run of
characters) or `?` (one); no other syntax, so no pattern can make the matcher backtrack."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from assay.agent_config.findings import make
from assay.agent_config.model import MCP_SERVER, Component
from assay.model import Finding

FIELDS = ("name", "launcher", "url")
MAX_ENTRIES = 500
MAX_PATTERN = 200
RULE = "agent-mcp-not-allowed"
HOME, FLAG = "home", "flag"


class PolicyError(ValueError):
    """A malformed allowlist: the message is one line for the operator (exit 2)."""


@dataclass(frozen=True)
class Entry:
    name: str | None = None
    launcher: str | None = None
    url: str | None = None

    def label(self) -> str:
        return ", ".join(f"{k}={getattr(self, k)}" for k in FIELDS if getattr(self, k) is not None)


@dataclass(frozen=True)
class Policy:
    entries: tuple[Entry, ...] = ()
    enforce: bool = False
    sources: tuple[str, ...] = field(default_factory=tuple)

    @property
    def active(self) -> bool:
        return bool(self.sources)

    def note(self) -> str:
        origin = "both" if len(self.sources) > 1 else (self.sources[0] if self.sources else "none")
        extra = "; enforced (a finding is high)" if self.enforce else ""
        return f"mcp allowlist: {len(self.entries)} entries from {origin}{extra}"


def glob_match(pattern: str, text: str) -> bool:
    """`*` and `?` wildcards, whole-string, case-sensitive, iterative (no recursion, no regex)."""
    p = t = 0
    star = -1
    mark = 0
    while t < len(text):
        if p < len(pattern) and (pattern[p] == "?" or pattern[p] == text[t]):
            p += 1
            t += 1
        elif p < len(pattern) and pattern[p] == "*":
            star, mark = p, t
            p += 1
        elif star != -1:
            p = star + 1
            mark += 1
            t = mark
        else:
            return False
    while p < len(pattern) and pattern[p] == "*":
        p += 1
    return p == len(pattern)


def parse_entry(raw: Any, where: str = "mcp_allow") -> Entry:
    if not isinstance(raw, Mapping):
        raise PolicyError(f"{where}: each entry must be a mapping with name, launcher or url")
    extra = [k for k in raw if k not in FIELDS]
    if extra:
        raise PolicyError(f"{where}: unknown key {str(extra[0])[:40]!r}; use name, launcher, url")
    values: dict[str, str] = {}
    for key in FIELDS:
        if key not in raw:
            continue
        value = raw[key]
        if not isinstance(value, str) or not value or len(value) > MAX_PATTERN:
            raise PolicyError(f"{where}: {key} must be a string of 1 to {MAX_PATTERN} characters")
        values[key] = value
    if not values:
        raise PolicyError(f"{where}: an entry needs at least one of name, launcher, url")
    return Entry(**values)


def parse_entries(raw: Any, where: str = "mcp_allow") -> tuple[Entry, ...]:
    if not isinstance(raw, Sequence) or isinstance(raw, str | bytes):
        raise PolicyError(f"{where}: must be a list")
    if len(raw) > MAX_ENTRIES:
        raise PolicyError(f"{where}: more than {MAX_ENTRIES} entries")
    return tuple(parse_entry(item, where) for item in raw)


def load_file(path: Path, target: Path | None = None) -> tuple[tuple[Entry, ...], bool | None]:
    """The `--mcp-allow` file: YAML, a list of entries or `{mcp_allow: [...], mcp_allow_enforce}`.
    It must exist and, when `target` is given, resolve outside of it (a file inside the scanned
    tree is not the operator's)."""
    from assay.config import UsageError, read_yaml

    if not path.is_file():
        raise PolicyError(f"--mcp-allow file not found: {path}")
    if target is not None:
        try:
            inside = path.resolve().is_relative_to(target.resolve())
        except OSError:
            inside = False
        if inside:
            raise PolicyError(
                f"--mcp-allow {path} is inside the scanned target: the allowlist must come from "
                "a file outside it"
            )
    try:
        raw = read_yaml(path)
    except UsageError as exc:
        raise PolicyError(str(exc)) from exc
    enforce = None
    if isinstance(raw, Mapping):
        extra = [k for k in raw if k not in ("mcp_allow", "mcp_allow_enforce")]
        if extra:
            raise PolicyError(f"{path}: unknown key {str(extra[0])[:40]!r}")
        enforce = raw.get("mcp_allow_enforce")
        if enforce is not None and not isinstance(enforce, bool):
            raise PolicyError(f"{path}: mcp_allow_enforce must be true or false")
        raw = raw.get("mcp_allow")
    if raw is None:
        raise PolicyError(f"{path}: no mcp_allow list")
    return parse_entries(raw, str(path)), enforce


def build(
    home: Iterable[Entry] | None,
    flag: Iterable[Entry] | None,
    *,
    enforce: bool = False,
) -> Policy | None:
    """The policy, or None when neither trusted source defines a list."""
    entries: list[Entry] = []
    sources: list[str] = []
    for source, group in ((HOME, home), (FLAG, flag)):
        if group is not None:
            entries.extend(group)
            sources.append(source)
    if not sources:
        return None
    return Policy(tuple(entries), enforce, tuple(sources))


def allowed(entry: Entry, comp: Component) -> bool:
    d = comp.details
    if d.get("name_clean") is False:
        return False  # a name with control, format or blank-run characters is on no list
    if d.get("reference"):  # a name an agent file refers to: its definition is checked elsewhere
        return entry.name is not None and glob_match(entry.name, comp.name)
    for key, value in (
        ("name", comp.name),
        ("launcher", d.get("launcher")),
        ("url", d.get("url")),
    ):
        pattern = getattr(entry, key)
        if pattern is not None and not (isinstance(value, str) and glob_match(pattern, value)):
            return False
    return True


def check(policy: Policy | None, components: Iterable[Component]) -> list[Finding]:
    """`agent-mcp-not-allowed` for each declared server no entry allows."""
    if policy is None or not policy.active:
        return []
    out: list[Finding] = []
    severity = "high" if policy.enforce else "medium"
    for comp in components:
        if comp.type != MCP_SERVER or any(allowed(e, comp) for e in policy.entries):
            continue
        how = comp.details.get("launcher") or comp.details.get("url") or "no launcher"
        out.append(
            make(
                RULE,
                severity,
                f"MCP server {comp.name} is not on the allowlist",
                path=comp.file,
                line=comp.line,
                component=MCP_SERVER,
                name=comp.name,
                evidence=f"declared as {how}; no allowlist entry matches it",
                doc="policy",
            )
        )
    return out
