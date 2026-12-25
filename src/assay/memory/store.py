"""`~/.assay/memory/<kind>/<id>.json`, one file per item, `0600` (door 2)."""

from __future__ import annotations

import json
from pathlib import Path

from assay.home import assay_home, write_private
from assay.memory.rules import KINDS, Memory


class MemoryStore:
    def __init__(self, home: Path | None = None) -> None:
        self.root = (home or assay_home()) / "memory"

    def _path(self, kind: str, memory_id: str) -> Path:
        return self.root / kind / f"{memory_id}.json"

    def add(self, memory: Memory) -> Memory:
        write_private(
            self._path(memory.kind, memory.id), json.dumps(memory.to_json(), indent=2) + "\n"
        )
        return memory

    def all(self) -> list[Memory]:
        found: list[Memory] = []
        for kind in KINDS:
            for path in sorted((self.root / kind).glob("*.json")):
                try:
                    found.append(Memory.from_json(json.loads(path.read_text(encoding="utf-8"))))
                except (OSError, ValueError, KeyError, TypeError, AttributeError):
                    continue  # a hand-edited broken file is skipped, never fatal
        return found

    def get(self, memory_id: str) -> Memory | None:
        return next((m for m in self.all() if m.id == memory_id), None)

    def forget(self, memory_id: str) -> bool:
        found = self.get(memory_id)
        if found is None:
            return False
        self._path(found.kind, found.id).unlink(missing_ok=True)
        return True
