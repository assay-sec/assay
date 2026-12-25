"""OSV request batching (scan-speed S3, criterion 25): at most `IN_FLIGHT` requests at once.

Pure scheduling, no network of its own: the caller passes the function that sends one payload.
A `next_page_token` is followed until it is absent, for that query only."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from typing import Any

IN_FLIGHT = 4


def ordered_map[T, R](fn: Callable[[T], R], items: Sequence[T], limit: int = IN_FLIGHT) -> list[R]:
    """`fn` over `items` with at most `limit` calls at once; results in input order, the first
    exception (in input order) re-raised."""
    if len(items) <= 1 or limit <= 1:
        return [fn(i) for i in items]
    with ThreadPoolExecutor(max_workers=min(limit, len(items))) as pool:
        return [f.result() for f in [pool.submit(fn, i) for i in items]]


def run_batches[K](
    keys: Sequence[K],
    batch: int,
    build: Callable[[list[tuple[K, str | None]]], dict[str, Any]],
    send: Callable[[dict[str, Any]], dict[str, Any]],
    absorb: Callable[[list[tuple[K, str | None]], dict[str, Any]], list[tuple[K, str]]],
    limit: int = IN_FLIGHT,
) -> None:
    """Send `keys` in requests of at most `batch` queries, `limit` requests in flight; `absorb`
    reads each answer (in request order, in the caller's thread) and returns the (key, page
    token) pairs that need one more query."""
    pending: list[tuple[K, str | None]] = [(k, None) for k in keys]
    while pending:
        chunks = []
        while pending and len(chunks) < limit:
            chunks.append(pending[:batch])
            pending = pending[batch:]
        answers = ordered_map(send, [build(c) for c in chunks], limit)
        for chunk, answer in zip(chunks, answers, strict=True):
            pending.extend(absorb(chunk, answer))
