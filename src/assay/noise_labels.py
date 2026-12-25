"""The user's own marks on noise hints (door 4, S3): `~/.assay/noise/labels.json`.

`{"version": 1, "labels": [{"id", "repo", "label", "reason", "at"}]}`, mode 0600, written
atomically under a lock, one label per finding id and repository. A label changes the hint SHOWN
for that finding id in this and later runs; the recorded signals and the findings.json do not
change. Only a click or a command of the user writes it (never a scan, a hunt or a model), and
nothing is ever read from the scanned repository: the file lives in the home folder only, as the
suppressions do (AD-108)."""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import secrets
import time
from collections.abc import Iterator, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from assay.config import UsageError
from assay.home import FILE_MODE, assay_home
from assay.noise import triage as noise_triage
from assay.noise_files import read_json, version_is

VERSION = 1
LABELS = ("real", "noise")
MAX_REASON = 500
MAX_LABELS = 5000
MAX_BYTES = 2 * 1024 * 1024
LOCK_WAIT_S = 10.0


def labels_path() -> Path:
    return assay_home() / "noise" / "labels.json"


def repo_key(repo: Path) -> str:
    return str(repo.resolve())


def _clean(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, Mapping):
        return None
    ident, repo, label = raw.get("id"), raw.get("repo"), raw.get("label")
    if not (isinstance(ident, str) and isinstance(repo, str) and label in LABELS):
        return None
    reason, at = raw.get("reason"), raw.get("at")
    out = {
        "id": ident[:64],
        "repo": repo,
        "label": label,
        "reason": reason[:MAX_REASON] if isinstance(reason, str) else "",
        "at": at if isinstance(at, str) else "",
    }
    # S4 (AD-128): the tool and rule of the marked finding, so priors need no run to be read
    tool, rule = raw.get("tool"), raw.get("rule_id")
    if isinstance(tool, str) and isinstance(rule, str) and tool and rule:
        out["tool"], out["rule_id"] = tool[:64], rule[:200]
    return out


def load(path: Path | None = None) -> tuple[list[dict[str, Any]], str | None]:
    """The labels of the file and a warning when it could not be read (then none are used)."""
    path = path or labels_path()
    data, warning = read_json(path, "labels", MAX_BYTES)
    if warning is not None or data is None:
        return [], warning
    if not version_is(data, VERSION):
        return [], f"labels ignored: {path.name} has an unknown version"
    raw = data.get("labels")
    if not isinstance(raw, list):
        return [], f"labels ignored: {path.name} has no labels list"
    return [c for c in (_clean(r) for r in raw[:MAX_LABELS]) if c], None


def for_repo(rows: Sequence[Mapping[str, Any]], repo: Path) -> dict[str, dict[str, Any]]:
    key = repo_key(repo)
    return {r["id"]: dict(r) for r in rows if r["repo"] == key}


def labels_of(repo: Path) -> dict[str, dict[str, Any]]:
    """The labels of `repo` by finding id; an unreadable file gives none."""
    rows, _ = load()
    return for_repo(rows, repo)


@contextlib.contextmanager
def _lock(path: Path) -> Iterator[None]:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path.with_name(path.name + ".lock"), os.O_RDWR | os.O_CREAT, FILE_MODE)
    try:
        deadline = time.monotonic() + LOCK_WAIT_S
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise UsageError("another write to the labels is running; try again") from None
                time.sleep(0.01)
        yield
    finally:
        os.close(fd)


def _write(path: Path, rows: list[dict[str, Any]]) -> None:
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, FILE_MODE)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            doc = {"version": VERSION, "labels": rows}
            handle.write(json.dumps(doc, indent=2, ensure_ascii=False, sort_keys=True) + "\n")
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise


_BIDI = re.compile("[\u061c\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
_CONTROL = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def _reason(text: str | None) -> str:
    """At most 500 characters, no control character, bidi marks dropped, masked like a note."""
    from assay.notes import mask_text  # late: assay.notes reaches assay.scan

    value = _BIDI.sub("", text or "").strip()
    if _CONTROL.search(value):
        raise UsageError("the reason contains a control character")
    if len(value) > MAX_REASON:
        raise UsageError(f"the reason is longer than {MAX_REASON} characters")
    return mask_text(value)


def put(
    repo: Path,
    finding_id: str,
    label: str,
    reason: str | None = None,
    rule: tuple[str, str] | None = None,
) -> dict[str, Any]:
    """Write (or replace) the label of one finding. UsageError for a label outside the
    vocabulary, a bad reason or a full file. The caller has already checked the finding."""
    if label not in LABELS:
        raise UsageError(f"label must be one of: {', '.join(LABELS)}")
    entry = {
        "id": finding_id,
        "repo": repo_key(repo),
        "label": label,
        "reason": _reason(reason),
        "at": datetime.now(UTC).isoformat(timespec="seconds"),
    }
    if rule and rule[0] and rule[1]:
        entry["tool"], entry["rule_id"] = rule[0][:64], rule[1][:200]
    path = labels_path()
    with _lock(path):
        rows, warning = load(path)
        if warning is not None and path.is_file():
            raise UsageError(f"cannot use {path.name}: fix or delete it")
        rows = [r for r in rows if not (r["id"] == finding_id and r["repo"] == entry["repo"])]
        if len(rows) >= MAX_LABELS:
            raise UsageError(f"the labels file holds {MAX_LABELS} labels already")
        rows.append(entry)
        _write(path, rows)
    return entry


def remove(repo: Path, finding_id: str) -> bool:
    """Delete the label of one finding; False when there was none."""
    path = labels_path()
    key = repo_key(repo)
    with _lock(path):
        rows, warning = load(path)
        if warning is not None and path.is_file():
            raise UsageError(f"cannot use {path.name}: fix or delete it")
        kept = [r for r in rows if not (r["id"] == finding_id and r["repo"] == key)]
        if len(kept) == len(rows):
            return False
        _write(path, kept)
    return True


def effective(
    block: Mapping[str, Any],
    label: Mapping[str, Any] | None,
    finding: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """The block as shown. First a model `likely_noise` verdict on the `finding` (S6, AD-130:
    only a `needs_review` finding below `high`, never a floor) moves the hint to `likely_noise`
    with its reasons; then the user's label moves the hint one step (`real`: noise to review,
    review to real; `noise`: review to noise, real to review; never from a floor, never to
    `likely_noise` for a floor finding), so one click on "mark real" undoes a model collapse.
    The recorded hint and signals are kept."""
    out = dict(block)
    model = noise_triage.collapses(finding) if finding is not None else None
    if model is not None:
        out["hint"] = "likely_noise"
        out["signals"] = [*block.get("signals", []), noise_triage.model_signal(model)]
        out["model_collapsed"] = True
    back = noise_triage.uncollapses(finding) if finding is not None and model is None else None
    if back is not None:  # a model second opinion on a collapsed finding: back into the view
        out["hint"] = "needs_review"
        out["signals"] = [*block.get("signals", []), noise_triage.uncollapse_signal(back)]
        out["model_uncollapsed"] = True
    if label is None and model is None and back is None:
        return out
    hint = out.get("hint")
    if label is not None and label.get("label") == "real":
        out["hint"] = {"likely_noise": "needs_review", "needs_review": "likely_real"}.get(
            hint, hint
        )
    elif label is not None and label.get("label") == "noise" and not block.get("floor"):
        out["hint"] = {"needs_review": "likely_noise", "likely_real": "needs_review"}.get(
            hint, hint
        )
    out["recorded_hint"] = block.get("hint")
    if label is not None:
        out["label"] = {k: label.get(k) for k in ("label", "reason", "at")}
    return out


def overlay(
    findings: Sequence[Mapping[str, Any]], marks: Mapping[str, Mapping[str, Any]]
) -> list[Mapping[str, Any]]:
    """The findings with the shown hint; a finding without a label, a model collapse or a block
    is the same object. Nothing is changed in place."""
    out: list[Mapping[str, Any]] = []
    for f in findings:
        mark = marks.get(f.get("id")) if marks else None
        block = f.get("noise")
        if isinstance(block, Mapping) and (
            mark is not None or noise_triage.collapses(f) or noise_triage.uncollapses(f)
        ):
            out.append({**f, "noise": effective(block, mark, f)})
        else:
            out.append(f)
    return out


def rule_of(finding: Mapping[str, Any]) -> tuple[str, str] | None:
    """The (tool, rule id) of a finding dict: its first source that names a rule."""
    for source in finding.get("sources") or []:
        if isinstance(source, Mapping) and source.get("tool") and source.get("rule_id"):
            return str(source["tool"]), str(source["rule_id"])
    return None
