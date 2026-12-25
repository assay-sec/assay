"""An explicit nesting limit for JSON (and YAML flow text) read from the network or from a file
anyone can edit.

The parser's own recursion limit is not a contract: newer Pythons no longer raise `RecursionError`
for a body that is only brackets, and older ones raise it deep inside the caller. `check_depth`
counts nesting in one linear pass before parsing, so the answer is the same on every Python, and
`loads` is the one way the readers parse JSON they do not control: a document that is too deep, or
not JSON at all, is one `ValueError` (`TooDeep` for the depth)."""

from __future__ import annotations

import contextlib
import json
import re
from array import array
from itertools import accumulate
from typing import Any

import yaml

MAX_JSON_DEPTH = 128  # a real config or registry document is a dozen levels deep
MAX_INT_DIGITS = 4000  # json.loads refuses more than 4300; such a value is never used

_NOT_BRACKET = bytes(b for b in range(256) if b not in b"[]{}")
_CHUNK = 128
_TO_STEP = bytes(1 if chr(b) in "[{" else 255 if chr(b) in "]}" else 0 for b in range(256))


class TooDeep(ValueError):
    """The document nests deeper than `MAX_JSON_DEPTH`."""


_SPAN = 1 << 20  # strings are cut out of the text one mebibyte at a time


def decode(blob: bytes) -> str:
    """`blob` as `json.loads` reads it: the encoding comes from `json.detect_encoding` (UTF-8,
    UTF-8 with a BOM, UTF-16 or UTF-32 of either byte order), so the depth is counted on the
    same characters the parser will see. `ValueError` when the bytes do not decode."""
    return blob.decode(json.detect_encoding(blob), "surrogatepass")


def _outside_strings(text: bytes) -> bytes:
    """`text` with every JSON string cut out (an unterminated one runs to the end). Escapes are
    removed first (`\\\\` pairs, then `\\"`), so the quotes left alternate: the text between an
    even quote and the next one is outside a string. All of it in C, one mebibyte at a time, so
    a document of 21 million `""` costs seconds and not minutes."""
    if b"\\" in text:
        text = text.replace(b"\\\\", b"").replace(b'\\"', b"")
    out: list[bytes] = []
    inside = False
    for start in range(0, len(text), _SPAN):
        parts = text[start : start + _SPAN].split(b'"')
        out.extend(parts[1 if inside else 0 :: 2])
        inside ^= (len(parts) - 1) % 2 == 1
    return b"".join(out)


def check_depth(blob: bytes | str, limit: int = MAX_JSON_DEPTH) -> None:
    """Raise `TooDeep` when `blob` opens more than `limit` arrays or objects at once. Linear in
    the size of `blob`, all of it in C: bytes are decoded the way `json.loads` decodes them
    (`decode`), strings are cut out, then the running count of brackets is taken. A closer with
    no opener drives the count negative, which only lowers it: such a document is refused by the
    parser at that closer, before it recurses."""
    if isinstance(blob, bytes):
        with contextlib.suppress(ValueError):  # the parser refuses it; count the raw bytes
            blob = decode(blob)
    raw = blob.encode("utf-8", "replace") if isinstance(blob, str) else blob
    if raw.count(b"[") + raw.count(b"{") <= limit:
        return  # not enough opening brackets to reach the limit, strings or not
    if _bracket_depth(_outside_strings(raw), limit) > limit:
        raise TooDeep("nested too deeply")


def _bracket_depth(raw: bytes, limit: int) -> int:
    """The deepest bracket nesting of `raw`, or any value over `limit` once it is passed."""
    brackets = raw.translate(None, _NOT_BRACKET)
    base = deepest = 0
    for start in range(0, len(brackets), _CHUNK):
        chunk = brackets[start : start + _CHUNK]
        opens = chunk.count(b"[") + chunk.count(b"{")
        if base + opens > limit:  # this chunk could reach the limit: count it exactly
            steps = array("b", chunk.translate(_TO_STEP))  # +1 for an opener, -1 for a closer
            deepest = max(deepest, max(accumulate(steps, initial=base)))
            if deepest > limit:
                return deepest
        base += opens - (len(chunk) - opens)
    return deepest


def _int(text: str) -> int:
    return int(text) if len(text) < MAX_INT_DIGITS else 0


def loads(blob: bytes | str, **kwargs: Any) -> Any:
    """The JSON value of `blob`. `TooDeep` for a document nested past the limit, `ValueError` for
    anything else that is not JSON (bad syntax, bytes that are not UTF-8, an integer of thousands
    of digits becomes 0); never `RecursionError`."""
    blob = decode(blob) if isinstance(blob, bytes) else blob
    blob = blob.lstrip("\ufeff")
    check_depth(blob)
    kwargs.setdefault("parse_int", _int)
    try:
        return json.loads(blob, **kwargs)
    except (RecursionError, MemoryError) as exc:
        raise TooDeep("nested too deeply") from exc


class YamlTooDeep(TooDeep, yaml.YAMLError):
    """YAML nested past the limit: a `yaml.YAMLError` (what the YAML readers already catch) and a
    `TooDeep` (what the JSON readers already catch)."""


def _block_depth(text: str, limit: int) -> int:
    """The deepest block nesting by indentation, counting every `- ` of a line `- - - x` as a
    level. Linear in the number of lines; a count over `limit` ends the scan."""
    stack: list[int] = []
    for line in text.splitlines():
        body = line.lstrip(" ")
        if not body or body[0] == "#":
            continue
        col = len(line) - len(body)
        while stack and stack[-1] >= col:
            stack.pop()
        stack.append(col)
        while body[:2] in ("- ", "-\t") and len(stack) <= limit:
            body = body[2:].lstrip(" ")
            col += 2
            if not body or body[0] == "#":
                break
            stack.append(col)
        if len(stack) > limit:
            return len(stack)
    return len(stack)


class YamlTooLarge(yaml.YAMLError):
    """The aliases of a YAML document expand to more nodes than `MAX_YAML_NODES` (a billion-laughs
    document): a `yaml.YAMLError`, so every YAML reader reports it as an unreadable file."""


MAX_YAML_NODES = 1_000_000  # a 1 MiB file with no alias has fewer; aliases repeat nodes
# text that is not structure: comments, and quoted scalars. A quote opens a quoted scalar only
# where a scalar can start (see `_scalar_may_start`); inside a plain scalar (`x "y`, `it's`) it is
# text, and the brackets after it still count.
_YAML_SPECIAL = re.compile(r"[#\"']")
_DOUBLE = re.compile(r'"[^"\\]*+(?:\\.[^"\\]*+)*+(?:"|\Z)', re.DOTALL)
_SINGLE = re.compile(r"'[^']*+(?:''[^']*+)*+(?:'|\Z)", re.DOTALL)
_TAIL = 256
_QUOTED = "\x00"  # stands for a removed quoted scalar in the tail
_OPENERS = "[{,"


def _scalar_may_start(tail: str, depth: int = 0) -> bool:
    """Whether a scalar can start right after `tail` (the kept text before a quote). It leans
    toward False when unsure: a quote taken for plain text keeps its brackets in the count, so a
    valid file may be refused, but a deep file is never let through by deleting real brackets."""
    stripped = tail.rstrip()
    if not stripped:
        return len(tail) < _TAIL  # start of the document, or of the kept text
    last = stripped[-1]
    gap = len(tail) > len(stripped)  # whitespace between the last token and the quote
    if last in _OPENERS:
        return True
    if last in "-?:":
        before = stripped[:-1]
        # `- `, `? ` and `: ` are indicators only when a space follows and (for `-`, `?`) a space
        # or the line start precedes; a `:` right after a quoted key (`{"a":"b"}`) also counts
        if last == ":" and before.endswith(_QUOTED):
            return True
        return gap and (last == ":" or not before or before[-1].isspace())
    word = re.search(r"[^\s\[\]{},]+\Z", stripped)
    if depth < 4 and word and word.group()[0] in "&!" and (word.start() > 0 or len(tail) < _TAIL):
        return _scalar_may_start(stripped[: word.start()], depth + 1)  # `&anchor "x"`, `!!str "x"`
    return False


def _yaml_flow_text(text: str) -> str:
    """`text` without its comments and quoted scalars, for counting brackets."""
    out: list[str] = []
    tail = ""
    pos = 0
    size = len(text)
    while pos < size:
        found = _YAML_SPECIAL.search(text, pos)
        if found is None:
            out.append(text[pos:])
            break
        at = found.start()
        chunk = text[pos:at]
        out.append(chunk)
        tail = (tail + chunk)[-_TAIL:]
        char = text[at]
        if char == "#":
            if at == 0 or text[at - 1].isspace():
                end = text.find("\n", at)
                pos = size if end < 0 else end
            else:
                out.append("#")
                tail = (tail + "#")[-_TAIL:]
                pos = at + 1
            continue
        if _scalar_may_start(tail):
            match = (_DOUBLE if char == '"' else _SINGLE).match(text, at)
            assert match is not None
            pos = match.end()
            tail = (tail + _QUOTED)[-_TAIL:]
        else:
            out.append(char)
            tail = (tail + char)[-_TAIL:]
            pos = at + 1
    return "".join(out)


def _expansion(root: yaml.Node, limit: int) -> int:
    """The number of nodes `root` becomes once every alias is expanded, counted once per node of
    the shared graph (an anchor is counted once and reused), or any value over `limit`."""
    size: dict[int, int] = {}
    stack: list[tuple[yaml.Node, bool]] = [(root, False)]
    while stack:
        node, done = stack.pop()
        key = id(node)
        if key in size:
            continue
        children: list[yaml.Node] = []
        if isinstance(node, yaml.SequenceNode):
            children = list(node.value)
        elif isinstance(node, yaml.MappingNode):
            children = [c for pair in node.value for c in pair]
        if done:
            size[key] = 1 + sum(size[id(c)] for c in children)
            if size[key] > limit:
                return size[key]
        else:
            stack.append((node, True))
            stack.extend((c, False) for c in children if id(c) not in size)
    return size[id(root)]


def yaml_load(blob: bytes | str, loader: type[yaml.SafeLoader] = yaml.SafeLoader) -> Any:
    """The YAML value of `blob`. `YamlTooDeep` for flow text (`[[[[`, `{{{{`) or block nesting past
    `MAX_JSON_DEPTH`, or when the parser itself runs out of recursion or memory; `YamlTooLarge`
    for aliases that expand past `MAX_YAML_NODES`; `yaml.YAMLError` for anything else that is not
    YAML. Brackets inside quoted scalars and comments are text and do not count. Never
    `RecursionError`."""
    text = blob.decode("utf-8") if isinstance(blob, bytes) else blob
    if text.count("[") + text.count("{") > MAX_JSON_DEPTH:
        flow = _yaml_flow_text(text)
        if _bracket_depth(flow.encode("utf-8", "replace"), MAX_JSON_DEPTH) > MAX_JSON_DEPTH:
            raise YamlTooDeep("nested too deeply")
    if _block_depth(text, MAX_JSON_DEPTH) > MAX_JSON_DEPTH:
        raise YamlTooDeep("nested too deeply")
    loaded = loader(text)
    try:
        node = loaded.get_single_node()
        if node is None:
            return None
        if _expansion(node, MAX_YAML_NODES) > MAX_YAML_NODES:
            raise YamlTooLarge("aliases expand to too many nodes")
        return loaded.construct_document(node)
    except (RecursionError, MemoryError) as exc:
        raise YamlTooDeep("nested too deeply") from exc
    finally:
        loaded.dispose()
