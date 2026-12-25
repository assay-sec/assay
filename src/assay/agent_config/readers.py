"""Bounded readers for files a pull request may control (AD-205). Every failure is an `Unreadable`
with a reason, never a traceback and never a silent skip."""

from __future__ import annotations

import bisect
import hashlib
import json
import os
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from assay.jsonguard import TooDeep, check_depth

MAX_BYTES = 1_048_576  # a real agent file is a few KiB
MAX_FRONTMATTER = 65_536
MAX_LINE = 20_000  # characters of one piece of a line the per-line rules look at
OVERLAP = 400  # pieces of a longer line overlap by this much


class Unreadable(Exception):
    """The reason is what the ledger prints."""


@dataclass
class Raw:
    text: str
    sha256: str
    data: bytes


def read_file(root: Path, rel: str) -> Raw:
    """The bytes of one file of the tree: not a symbolic link, inside the tree, at most MAX_BYTES,
    UTF-8. Opened with O_NOFOLLOW so a link swapped in after discovery is refused too."""
    full = root / rel
    try:
        if full.is_symlink():
            raise Unreadable("symbolic link refused")
        real = full.resolve()
        if not real.is_relative_to(root.resolve()):
            raise Unreadable("resolves outside the scanned tree")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(full, flags)
        with os.fdopen(fd, "rb") as handle:
            size = os.fstat(handle.fileno()).st_size
            if size > MAX_BYTES:
                raise Unreadable(f"file is {size} bytes, over the {MAX_BYTES} byte limit")
            data = handle.read(MAX_BYTES + 1)
    except Unreadable:
        raise
    except OSError as exc:
        raise Unreadable(f"cannot read: {exc.strerror or exc}") from exc
    if len(data) > MAX_BYTES:
        raise Unreadable(f"file is over the {MAX_BYTES} byte limit")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise Unreadable("not valid UTF-8") from exc
    return Raw(text, hashlib.sha256(data).hexdigest(), data)


_LONG_DIGITS = re.compile(r"\d{4000,}")


def _int(_text: str) -> int:
    """A JSON integer of any length parses (json.loads refuses one over 4300 digits, which would
    hide every server of the file); its value is never used, so it is not computed."""
    return 0


def parse_json(text: str) -> Any:
    text = text.lstrip("\ufeff")
    try:
        check_depth(text)
        return json.loads(text, parse_int=_int)
    except (TooDeep, RecursionError, MemoryError) as exc:
        raise Unreadable("not valid JSON: nested too deeply") from exc
    except ValueError as exc:
        raise Unreadable(f"not valid JSON: {str(exc)[:120]}") from exc


def parse_toml(text: str) -> Any:
    text = text.lstrip("\ufeff")
    # tomllib refuses an integer over 4300 digits, which would hide every server of the file; a
    # digit run that long is never a value that matters here, so it becomes 0
    text = _LONG_DIGITS.sub("0", text)
    try:
        return tomllib.loads(text, parse_float=float)
    except (RecursionError, MemoryError) as exc:
        raise Unreadable("not valid TOML: nested too deeply") from exc
    except (tomllib.TOMLDecodeError, ValueError) as exc:
        raise Unreadable(f"not valid TOML: {str(exc)[:120]}") from exc


MAX_FLOW_DEPTH = 100  # a real frontmatter is two or three levels deep


def _flow_depth(block: str) -> int:
    """The deepest `[`/`{` nesting outside quoted text: the YAML parser recurses on it, so a deep
    one is refused (a finding) instead of costing seconds. Brackets in a quoted string do not
    count, so a long quoted description is parsed."""
    depth = deepest = 0
    quote = ""
    for ch in block:
        if quote:
            if ch == quote or ch == "\n":
                quote = ""
        elif ch in "\"'":
            quote = ch
        elif ch in "[{":
            depth += 1
            deepest = max(deepest, depth)
        elif ch in "]}":
            depth = max(0, depth - 1)
    return deepest


class _NoAnchorLoader(yaml.SafeLoader):
    """SafeLoader that refuses anchors and aliases (the billion-laughs shape) by their parser
    events, so an `&` or `*` inside a quoted scalar is just text."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.events.AliasEvent):
            raise yaml.YAMLError("aliases are not read")
        if self.peek_event().anchor is not None:
            raise yaml.YAMLError("anchors are not read")
        return super().compose_node(parent, index)


def split_frontmatter(text: str) -> tuple[str | None, int]:
    """`(frontmatter text, line where the body starts)`; None when the file has none. The opening
    `---` must be the first line (the skills spec)."""
    text = text.lstrip("﻿")
    if not text.startswith("---"):
        return None, 1
    lines = text.split("\n", 400)
    if lines[0].rstrip() != "---":
        return None, 1
    for i in range(1, len(lines)):
        if lines[i].rstrip() == "---":
            return "\n".join(lines[1:i]), i + 2
    return None, 1


def parse_frontmatter(block: str) -> tuple[dict[str, Any] | None, str | None]:
    """`(mapping, None)`, or `(None, reason)` when the block is not parsed: too large, nested too
    deeply, with an anchor or alias, or not YAML. The caller reports it and still runs the rules
    that need no parsing."""
    if len(block.encode("utf-8")) > MAX_FRONTMATTER:
        return None, f"over {MAX_FRONTMATTER} bytes"
    if _flow_depth(block) > MAX_FLOW_DEPTH:
        return None, "nested too deeply"
    try:
        value = yaml.load(block, Loader=_NoAnchorLoader)  # noqa: S506 (a SafeLoader subclass)
    except yaml.YAMLError as exc:
        text = str(exc).splitlines()[0][:100] if str(exc) else "error"
        if "anchors are not read" in text or "aliases are not read" in text:
            return None, text
        return None, f"not valid YAML: {text}"
    except (RecursionError, MemoryError):
        return None, "nested too deeply"
    if value is None:
        return {}, None
    if not isinstance(value, dict):
        return None, "not a mapping"
    return value, None


_RAW_TOOLS = re.compile(r"^allowed[-_]tools:[ \t]*(.*)$", re.MULTILINE)
_RAW_LIST_ITEM = re.compile(r"^[ \t]+-[ \t]+(.+)$")
_RAW_MODE = re.compile(r"^permissionMode:[ \t]*[\"']?(\w+)", re.MULTILINE)


def raw_frontmatter_facts(block: str) -> dict[str, Any]:
    """What can be read from an unparsed frontmatter by its lines alone: `allowed-tools` (a value
    on the line, or `- item` lines after it) and `permissionMode`. Hooks and inline MCP servers
    cannot, which is why an unparsed frontmatter is a finding."""
    out: dict[str, Any] = {}
    m = _RAW_TOOLS.search(block)
    if m:
        value = m.group(1).strip()
        if value:
            out["allowed-tools"] = value.strip("\"'") if value[:1] in "\"'" else value
        else:
            items = []
            for line in block[m.end() :].split("\n")[:200]:
                lm = _RAW_LIST_ITEM.match(line)
                if not lm:
                    if line.strip():
                        break
                    continue
                items.append(lm.group(1).strip().strip("\"'"))
            if items:
                out["allowed-tools"] = items
        out["_line_hint"] = block[: m.start()].count("\n")
    mode = _RAW_MODE.search(block)
    if mode:
        out["permissionMode"] = mode.group(1)
    return out


def segments(text: str) -> list[tuple[int, str]]:
    """`(1-based line number, piece)` for every line. A line over MAX_LINE is split into pieces
    that overlap by OVERLAP characters, so a pattern across a boundary is still seen and nothing
    after the first MAX_LINE characters goes unchecked."""
    out: list[tuple[int, str]] = []
    for n, line in enumerate(text.split("\n"), start=1):
        if len(line) <= MAX_LINE:
            out.append((n, line))
            continue
        step = MAX_LINE - OVERLAP
        for start in range(0, len(line), step):
            out.append((n, line[start : start + MAX_LINE]))
            if start + MAX_LINE >= len(line):
                break
    return out


_JSON_KEY = re.compile(r'"((?:[^"\\\n]|\\.){0,200})"\s*:')


class KeyIndex:
    """Where each JSON object key sits, for a line number. Built once per file in linear time."""

    def __init__(self, text: str) -> None:
        self._breaks = [m.start() for m in re.finditer("\n", text)]
        self._keys: dict[str, list[int]] = {}
        for m in _JSON_KEY.finditer(text):
            self._keys.setdefault(_unescape(m.group(1)), []).append(m.start())

    def line_at(self, offset: int) -> int:
        return bisect.bisect_left(self._breaks, offset) + 1

    def find(self, key: str, after: int = -1) -> int | None:
        """The offset of the first occurrence of `key` after `after`."""
        for off in self._keys.get(key, ()):
            if off > after:
                return off
        return None

    def line(self, key: str, after: int = -1) -> tuple[int | None, int]:
        """`(line, offset)` of `key` after `after`; line None when it is not found."""
        off = self.find(key, after)
        if off is None:
            return None, after
        return self.line_at(off), off


def _unescape(raw: str) -> str:
    if "\\" not in raw:
        return raw
    try:
        return json.loads(f'"{raw}"')
    except ValueError:
        return raw


_TOML_TABLE = re.compile(
    r"^\s*\[\s*mcp_servers\s*\.\s*(\"[^\"\n]{1,200}\"|'[^'\n]{1,200}'|[A-Za-z0-9_-]+)"
)


def toml_server_lines(text: str) -> dict[str, int]:
    """The line of the first `[mcp_servers.<name>...]` table of each server."""
    out: dict[str, int] = {}
    for i, line in enumerate(text.split("\n"), start=1):
        if len(line) > 400:
            continue
        m = _TOML_TABLE.match(line)
        if m:
            out.setdefault(m.group(1).strip("\"'"), i)
    return out
