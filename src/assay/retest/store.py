"""Door 1 of retest: `<repo>/.assay/retests/<finding_id>/<UTC stamp>/result.json`, one new
directory per retest, never rewritten and never inside `.assay/runs/` (AD-388)."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from assay.chat.store import chat_key
from assay.retest import reasons

SCHEMA = 1
ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,80}$")


def retests_dir(repo: Path) -> Path:
    return repo / ".assay" / "retests"


def stamp_of(now: datetime) -> str:
    return now.astimezone(UTC).strftime("%Y-%m-%dT%H-%M-%SZ")


def result_doc(
    *,
    finding: str,
    run: str,
    result: str,
    reason: str | None,
    detail: str,
    runs: int,
    passed: int,
    poc_sha256: str,
    commit: str | None,
    run_commit: str | None,
    now: datetime,
    seconds: int,
) -> dict[str, Any]:
    """The door 1 shape; `same_commit` is null when either commit is unknown."""
    same = None if commit is None or run_commit is None else commit == run_commit
    return {
        "schema": SCHEMA,
        "finding": finding,
        "run": run,
        "result": result,
        "reason": reason,
        "detail": detail[: reasons.DETAIL_MAX],
        "runs": runs,
        "passed": passed,
        "poc_sha256": poc_sha256,
        "target": {"commit": commit, "run_commit": run_commit, "same_commit": same},
        "at": now.astimezone(UTC).isoformat(timespec="seconds"),
        "seconds": seconds,
    }


def _canonical(doc: dict[str, Any]) -> str:
    return json.dumps(
        {k: v for k, v in doc.items() if k != "mac"}, ensure_ascii=False, sort_keys=True
    )


def mac_of(key: bytes, doc: dict[str, Any]) -> str:
    """HMAC-SHA256 over the finding id and the document, under the per-user key of AD-095."""
    body = f"retest\n{doc.get('finding')}\n{_canonical(doc)}".encode()
    return hmac.new(key, body, hashlib.sha256).hexdigest()


def sign(doc: dict[str, Any]) -> None:
    """Criterion 24a. Without a usable key the file is unsigned and every reader skips it."""
    key = chat_key(create=True)
    if key is not None:
        doc["mac"] = mac_of(key, doc)


def verified(doc: dict[str, Any]) -> bool:
    key = chat_key(create=False)
    seen = doc.get("mac")
    if key is None or not isinstance(seen, str):
        return False
    # bytes, so a non-ASCII `mac` in a file a scanned repository shipped is a mismatch, not a crash
    return hmac.compare_digest(seen.encode("utf-8"), mac_of(key, doc).encode("ascii"))


def linked_part(repo: Path, finding: str) -> Path | None:
    """The first of `.assay`, `.assay/retests`, `.assay/retests/<finding>` that is a symlink: a
    scanned repository can ship one to send the result, the PoC copy and the log outside it."""
    for part in (repo / ".assay", retests_dir(repo), retests_dir(repo) / finding):
        if part.is_symlink():
            return part
    return None


def write(repo: Path, doc: dict[str, Any], files: Path | None, now: datetime) -> Path:
    """A new directory under `.assay/retests/<finding>/`; `files` (the PoC copy and the replay log)
    is copied beside `result.json`. Returns the directory."""
    link = linked_part(repo, doc["finding"])
    if link is not None:
        raise OSError(f"refusing to write a retest through the symlink {link}")
    base = retests_dir(repo) / doc["finding"]
    base.mkdir(parents=True, exist_ok=True)
    stamp = stamp_of(now)
    for n in range(100):
        target = base / (stamp if n == 0 else f"{stamp}-{n}")
        try:
            target.mkdir()
        except FileExistsError:
            continue
        break
    else:  # pragma: no cover - a hundred retests in one second
        raise OSError(f"cannot create a retest directory in {base}")
    if files is not None and files.is_dir():
        shutil.copytree(files, target, dirs_exist_ok=True)
    sign(doc)
    (target / "result.json").write_text(
        json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return target
