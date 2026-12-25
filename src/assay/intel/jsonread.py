"""Read JSON that came from the network or from a file anyone can edit, without a crash.

Python's parser recurses, so a body that is only brackets raises `RecursionError`; a guard that
costs one regex pass refuses long runs of opening brackets before parsing (the same idea as
`assay.suppress`), and every failure of the parser comes out as one `ValueError`."""

from __future__ import annotations

import re
from typing import Any

from assay.jsonguard import check_depth

# 64 opening brackets in a row (blanks allowed): no record of any source nests that deep
_DEEP = re.compile(rb"(?:[\[{]\s*){64}")


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key")
        out[key] = value
    return out


def loads(blob: bytes | str, strict_keys: bool = False) -> Any:
    """The JSON value of `blob`; `ValueError` for anything that is not plain, shallow JSON, and,
    with `strict_keys`, for an object that repeats a key. An integer of thousands of digits is
    refused by the parser itself (`ValueError`)."""
    import json

    raw = blob.encode("utf-8", "replace") if isinstance(blob, str) else blob
    if _DEEP.search(raw):
        raise ValueError("nested too deeply")
    check_depth(raw)
    try:
        return json.loads(blob, object_pairs_hook=_no_duplicates if strict_keys else None)
    except (RecursionError, MemoryError, TypeError) as exc:
        raise ValueError(type(exc).__name__) from exc
