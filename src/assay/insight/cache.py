"""A memory cache of parsed `findings.json` files, keyed by (path, mtime, size): a second read of
files that did not change reads nothing (web-redesign criterion 28). `reads` counts the real
reads so a test can prove it."""

from __future__ import annotations

import threading
from collections import OrderedDict
from pathlib import Path
from typing import Any

from assay.config import UsageError
from assay.runs import read_document

MAX_ENTRIES = 128
MAX_BYTES = 64 * 1024 * 1024  # the size on disk of the files held, in total


class DocumentCache:
    def __init__(self, max_entries: int = MAX_ENTRIES, max_bytes: int = MAX_BYTES) -> None:
        self.max_entries = max_entries
        self.max_bytes = max_bytes
        self.bytes = 0
        self.reads = 0
        self._items: OrderedDict[tuple[str, int, int], dict[str, Any]] = OrderedDict()
        self._lock = threading.Lock()

    def read(self, path: Path) -> dict[str, Any]:
        """The parsed document; UsageError when it cannot be read. Callers must not change it."""
        try:
            stat = path.stat()
        except OSError as exc:
            raise UsageError(f"cannot read {path}: {exc}") from exc
        key = (str(path), stat.st_mtime_ns, stat.st_size)
        with self._lock:
            hit = self._items.get(key)
            if hit is not None:
                self._items.move_to_end(key)
                return hit
        doc = read_document(path)
        with self._lock:
            self.reads += 1
            self._items[key] = doc
            self.bytes += key[2]
            while self._items and (
                len(self._items) > self.max_entries or self.bytes > self.max_bytes
            ):
                (_, _, size), _evicted = self._items.popitem(last=False)
                self.bytes -= size
        return doc


DOCS = DocumentCache()
