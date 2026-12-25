"""The run history of a target (`<target>/.assay/runs/<UTC timestamp>/`): which folders count as
runs, how a run id resolves (confined to that folder), and the comparison of two runs. Pure apart
from reading files; the CLI (`assay diff`) and the web dashboard call the same functions."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from assay.config import UsageError
from assay.gate import Baseline
from assay.report.groups import where

RUN_ID_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}Z(?:-\d+)?$")
SEVERITIES = ("critical", "high", "medium", "low", "info")


def runs_dir(repo: Path) -> Path:
    return repo / ".assay" / "runs"


def resolve_run(repo: Path, run_id: str) -> Path | None:
    """The `findings.json` of run `run_id`, or None. The id must match the run-folder format, the
    folder must be a real directory (not a symlink) whose parent resolves to `.assay/runs/`."""
    if not RUN_ID_RE.fullmatch(run_id):
        return None
    base = runs_dir(repo)
    folder = base / run_id
    try:
        if folder.is_symlink() or not folder.is_dir():
            return None
        if folder.resolve().parent != base.resolve():
            return None
        findings = folder / "findings.json"
        if findings.is_symlink() or not findings.is_file():
            return None
        return findings
    except OSError:
        return None


def resolve_run_folder(repo: Path, run_id: str) -> Path | None:
    """The run folder of `run_id`, or None: the same validation as `resolve_run`, but without
    requiring `findings.json` (a scan in progress has none yet)."""
    if not RUN_ID_RE.fullmatch(run_id):
        return None
    base = runs_dir(repo)
    folder = base / run_id
    try:
        if folder.is_symlink() or not folder.is_dir():
            return None
        if folder.resolve().parent != base.resolve():
            return None
        return folder
    except OSError:
        return None


def list_run_folders(repo: Path) -> list[Path]:
    """Every valid run folder (a findings.json is not required), newest first."""
    base = runs_dir(repo)
    if not base.is_dir():
        return []
    found = [f for p in base.iterdir() if (f := resolve_run_folder(repo, p.name)) is not None]
    return sorted(found, key=lambda f: f.name, reverse=True)


def resolve_run_arg(arg: str, repo: Path) -> Path:
    """CLI argument: a run id of `repo`, a run folder or a findings.json. UsageError if none."""
    found = resolve_run(repo, arg)
    if found is not None:
        return found
    path = Path(arg).expanduser()
    if path.is_dir() and (path / "findings.json").is_file():
        return path / "findings.json"
    if path.is_file():
        return path
    raise UsageError(
        f"unknown run {arg!r}: not a run id of {repo}, a run folder or a findings.json"
    )


def resolve_findings_arg(path: Path) -> Path:
    """`assay hunt`: a findings.json, a run folder, or a scanned folder (its newest full run)."""
    path = path.expanduser()
    if not path.is_dir():
        return path
    if (path / "findings.json").is_file():
        return path / "findings.json"
    run_id = default_run_id(path)
    found = resolve_run(path, run_id) if run_id else None
    if found is None:
        raise UsageError(f"no findings.json in {path} or in its .assay/runs/")
    return found


def load_baseline(arg: str, repo: Path) -> Baseline:
    """`--baseline`: the run `arg` names, read as a findings document. UsageError if `arg` is
    unknown, unreadable or not a findings document."""
    path = resolve_run_arg(arg, repo)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise UsageError(f"cannot read baseline {path}: {exc}") from exc
    if not isinstance(raw, dict) or not isinstance(raw.get("findings"), list):
        raise UsageError(f"baseline {path} is not a findings document")
    return Baseline(path.resolve().parent.name, read_document(path))


def trigger_of(doc: Mapping[str, Any]) -> Mapping[str, Any]:
    """`run.trigger` of a findings document, or an empty mapping (a manual run has none)."""
    trigger = (doc.get("run") or {}).get("trigger")
    return trigger if isinstance(trigger, dict) else {}


def is_scoped(doc: Mapping[str, Any]) -> bool:
    """A trigger run that covered only some files: never a base nor the "previous run"."""
    return trigger_of(doc).get("scoped") is True


def run_ids(repo: Path) -> list[str]:
    """Run ids that have a findings.json, newest first (the ids are UTC timestamps)."""
    base = runs_dir(repo)
    if not base.is_dir():
        return []
    ids = [p.name for p in base.iterdir() if resolve_run(repo, p.name) is not None]
    return sorted(ids, reverse=True)


def default_run_id(repo: Path) -> str | None:
    """The run a command with no run argument describes: the newest full run, so a push's few
    scoped files do not become "the run"; with only scoped runs, the newest of them."""
    ids = run_ids(repo)
    for run_id in ids:
        path = resolve_run(repo, run_id)
        try:
            if path is not None and not is_scoped(read_document(path)):
                return run_id
        except UsageError:
            continue
    return ids[0] if ids else None


def read_document(findings: Path) -> dict[str, Any]:
    try:
        data = json.loads(findings.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise UsageError(f"cannot read {findings}: {exc}") from exc
    if not isinstance(data, dict):
        raise UsageError(f"{findings} is not a findings document")
    return clean_document(data)


_REQUIRED_STR = ("id", "state", "severity", "kind", "title")


def usable_finding(f: Any) -> bool:
    """A finding the dashboard can count and list: a mapping whose `id`, `state`, `severity`,
    `kind` and `title` are strings and whose severity is a known one."""
    return (
        isinstance(f, dict)
        and all(isinstance(f.get(k), str) for k in _REQUIRED_STR)
        and f["severity"] in SEVERITIES
    )


def clean_document(doc: dict[str, Any]) -> dict[str, Any]:
    """The document with only usable findings; `skipped_findings` counts the others. A valid JSON
    document that is off-schema (an older or partial one) is read, never a reason to fail:
    `run` and `target` that are not mappings become empty ones and `coverage` keeps its mappings."""
    out = dict(doc)
    for key in ("run", "target"):
        if not isinstance(out.get(key), dict):
            out[key] = {}
    coverage = out.get("coverage", [])
    kept = [c for c in coverage if isinstance(c, dict)] if isinstance(coverage, list) else []
    out["coverage"] = kept
    raw = out.get("findings", [])
    if not isinstance(raw, list):
        out["findings"], out["skipped_findings"] = [], 1
        return out
    good = [f for f in raw if usable_finding(f)]
    out["findings"] = good
    if len(good) != len(raw):
        out["skipped_findings"] = len(raw) - len(good)
    return out


def skipped_of(doc: Mapping[str, Any]) -> dict[str, int]:
    """`{"skipped": n}` when findings were left out as off-schema, nothing otherwise."""
    n = doc.get("skipped_findings", 0)
    return {"skipped": n} if n else {}


# the gate status of a run, derived from `run.exit_code` (web-redesign: passed, failed, incomplete)
GATE_NAMES = {0: "passed", 1: "failed", 3: "incomplete"}


def list_runs(repo: Path) -> list[dict[str, Any]]:
    out = []
    for run_id in run_ids(repo):
        findings = resolve_run(repo, run_id)
        assert findings is not None
        try:
            doc = read_document(findings)
        except UsageError:
            continue
        counts = dict.fromkeys(SEVERITIES, 0)
        for f in doc.get("findings", []):
            if f.get("state") == "rejected":  # no count of the dashboard includes them
                continue
            if f.get("severity") in counts:
                counts[f["severity"]] += 1
        run = doc.get("run", {})
        live = sum(1 for f in doc.get("findings", []) if f.get("state") != "rejected")
        out.append(
            {
                "id": run_id,
                "date": run.get("finished_at"),
                "exit_code": run.get("exit_code"),
                "exit_reason": run.get("exit_reason"),
                "counts": counts,
                "total": len(doc.get("findings", [])),
                "live_total": live,
                "commit": (doc.get("target") or {}).get("commit"),
                "gate": GATE_NAMES.get(run.get("exit_code"), "incomplete"),
                "trigger": trigger_of(doc).get("kind"),
            }
            | skipped_of(doc)
        )
    return out


def _brief(f: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "id": f["id"],
        "severity": f["severity"],
        "kind": f["kind"],
        "title": f["title"],
        "where": where(f),
    }


def diff_documents(base: Mapping[str, Any], current: Mapping[str, Any]) -> dict[str, Any]:
    """Findings by `id`: `entered` (in `current` only), `left` (in `base` only) and `changed`
    (in both, severity differs). A base finding of a tool that ran in `base` and did not run in
    `current` is not `left`: it is `not_rechecked` (dynamic-trust, AD-271), still open."""
    from assay.gate import not_rechecked

    held = {f["id"]: tool for f, tool in not_rechecked(base, current)}
    before = {f["id"]: f for f in base.get("findings", [])}
    after = {f["id"]: f for f in current.get("findings", [])}
    entered = [_brief(after[i]) for i in sorted(after.keys() - before.keys())]
    left = [_brief(before[i]) for i in sorted(before.keys() - after.keys() - held.keys())]
    kept = [{**_brief(before[i]), "tool": held[i]} for i in sorted(held)]
    changed = [
        {**_brief(after[i]), "from": before[i]["severity"], "to": after[i]["severity"]}
        for i in sorted(before.keys() & after.keys())
        if before[i]["severity"] != after[i]["severity"]
    ]
    out: dict[str, Any] = {"entered": entered, "left": left, "changed": changed}
    if kept:  # additive: the key exists only when something is still open and was not re-checked
        out["not_rechecked"] = kept
    return out


def diff_files(base: Path, current: Path) -> dict[str, Any]:
    result = diff_documents(read_document(base), read_document(current))
    return {"base": base.parent.name, "current": current.parent.name, **result}


def render_diff(diff: Mapping[str, Any]) -> str:
    lines = [
        f"diff {diff['base']} -> {diff['current']}: {len(diff['entered'])} entered, "
        f"{len(diff['left'])} left, {len(diff['changed'])} changed severity"
        + (f", {len(diff['not_rechecked'])} not re-checked" if diff.get("not_rechecked") else "")
    ]
    for key in ("entered", "left"):
        for f in diff[key]:
            lines.append(f"  {key:<8}{f['severity']:<9}{f['id']}  {f['title']} ({f['where']})")
    for f in diff.get("not_rechecked", []):
        lines.append(
            f"  not re-checked {f['severity']:<9}{f['id']}  {f['title']} ({f['where']}): "
            f"{f['tool']} did not run in this scan"
        )
    for f in diff["changed"]:
        lines.append(f"  changed {f['from']} -> {f['to']}  {f['id']}  {f['title']} ({f['where']})")
    return "\n".join(lines)
