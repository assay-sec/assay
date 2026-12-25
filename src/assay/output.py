"""Step 8: findings.json written atomically after schema validation, and the terminal summary."""

from __future__ import annotations

import json
import os
import tempfile
from collections import Counter
from datetime import UTC, datetime
from functools import cache
from itertools import count
from pathlib import Path
from typing import Any

import jsonschema

from assay import repo_tool_config, suppress
from assay.config import UsageError
from assay.home import LinkedPath, refuse_linked_run, refuse_links
from assay.model import KINDS, SEVERITIES
from assay.osvscan import remedy
from assay.scope import printable


def schema_path() -> Path:
    packaged = Path(__file__).parent / "schema" / "findings.v1.json"
    if packaged.exists():
        return packaged
    return Path(__file__).resolve().parents[2] / "schema" / "findings.v1.json"


@cache
def _validator() -> jsonschema.protocols.Validator:
    schema = json.loads(schema_path().read_text(encoding="utf-8"))
    cls = jsonschema.validators.validator_for(schema)
    cls.check_schema(schema)
    return cls(schema)


def validate(document: dict[str, Any]) -> None:
    """Raises `jsonschema.ValidationError` when the document breaks schema v1."""
    _validator().validate(document)


_PROCESS_UMASK: int | None = None


def _umask() -> int:
    """Process umask, read once to avoid mutating the process-global umask across threads."""
    global _PROCESS_UMASK
    if _PROCESS_UMASK is None:
        mask = os.umask(0o022)
        os.umask(mask)
        _PROCESS_UMASK = mask
    return _PROCESS_UMASK


def _share(path: Path | str, mode: int) -> None:
    """mkstemp and mkdtemp create 0600 and 0700; a CI step running as another user must be able
    to read the result. Give the mode a normal file or directory would get under the umask."""
    os.chmod(path, mode & ~_umask())


def write_atomic(path: Path, text: str, mode: int | None = None) -> None:
    """Write to a sibling temporary file, fsync, then rename: a reader sees the old file, the
    whole new file, or nothing - never a partial one. `mode` keeps the mode of a file that
    already exists (default: what a normal file gets under the umask)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        if mode is None:
            _share(tmp, 0o644)
        else:
            os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def write_findings(path: Path, document: dict[str, Any]) -> None:
    validate(document)
    write_atomic(path, json.dumps(document, indent=2, ensure_ascii=False) + "\n")


def _entries(held: dict[str, Any]) -> str:
    return ", ".join(
        f"{k} {[printable(str(v)) for v in held[k]]}"
        for k in ("exclude", "skip", "include")
        if held.get(k)
    )


def repo_scope_lines(repo: dict[str, Any] | None) -> list[str]:
    """paths-exclude-trust criteria 5 and 14: what the repository's assay.yaml hid or lost."""
    if not repo:
        return []
    out = []
    held = repo.get("narrowing") or {}
    if any(held.get(k) for k in ("exclude", "skip", "include")):
        out.append(
            "scope hidden by the repository's assay.yaml: "
            f"{repo.get('files_hidden', 0)} file(s) in the working tree not scanned "
            f"({_entries(held)}); Gitleaks and TruffleHog history scans get the excludes too"
        )
    ignored = repo.get("ignored") or []
    if ignored:
        out.append(f"scope ignored from the repository's assay.yaml: {len(ignored)} entries")
    return out


def repo_config_lines(held: dict[str, Any] | None) -> list[str]:
    """head-config-trust criterion 7: what the repository's assay.yaml tried to lower."""
    if not held:
        return []
    out = []
    ignored = held.get("ignored") or []
    if ignored:
        out.append(f"config ignored from the repository's assay.yaml: {len(ignored)} entries")
    if held.get("recipe"):
        out.append(
            "config: the repository's run recipe is honoured (--trust-repo-recipe): "
            "its build and containers run this pull request's code"
        )
    shown = repo_tool_config.parts(held.get("tool_files"))
    if shown["neutralized"]:
        out.append(
            "config: the repository's tool config was ignored: "
            f"{len(shown['neutralized'])} file(s) ({', '.join(shown['neutralized'])})"
        )
    if shown["inline_neutralized"]:
        out.append(
            "config: inline skip markers were blanked in a sanitised copy: "
            + ", ".join(shown["inline_neutralized"])
        )
    if shown["not_read"]:
        out.append(f"config: present but not read by this run: {', '.join(shown['not_read'])}")
    if shown["active"]:
        out.append(f"config: cannot be ignored: {'; '.join(shown['active'])}")
    if shown["honored"]:
        out.append(
            f"config: the repository's tool config is honoured ({repo_tool_config.FLAG}): "
            f"{', '.join(shown['honored'])}"
        )
    return out


def tracked_hidden_lines(held: dict[str, Any] | None) -> list[str]:
    """AD-151: tracked files the scan never reads (`.assay/`, default presets)."""
    if not held:
        return []
    by = ", ".join(f"{k} {n}" for k, n in sorted((held.get("by") or {}).items()))
    return [f"scope: {held.get('files', 0)} tracked file(s) never scanned ({by})"]


def summary(
    document: dict[str, Any],
    out_path: Path,
    repo_scope: bool = False,
    note_lines: list[str] | None = None,
) -> str:
    """`note_lines`: the user's notes on findings of this run (`assay.notes.summary_lines`)."""
    every = document["findings"]
    findings = [f for f in every if not suppress.is_suppressed(f)]  # criterion 41
    lines = []
    recent = [f for f in findings if f.get("recent")]
    if recent:  # supply-chain S4: advisories of the last 90 days come first
        lines.append(f"recent advisories (last 90 days): {len(recent)}")
        for f in recent:
            loc = f.get("location") or {}
            lines.append(
                f"  {f['severity']} {loc.get('package')} {loc.get('version')} "
                f"{(f.get('references') or {}).get('advisory')}"
            )
    lines.append(f"findings: {len(findings)}")
    by = Counter((f["kind"], f["severity"]) for f in findings)
    for kind in KINDS:
        row = [f"{sev} {by[(kind, sev)]}" for sev in SEVERITIES if by[(kind, sev)]]
        if row:
            lines.append(f"  {kind:<7} " + ", ".join(row))
    lines.extend(remedy.summary_lines(document.get("remediation") or []))
    scope = document.get("scope")
    if repo_scope and scope:
        dropped = sum((scope.get("findings_dropped") or {}).values())
        lines.append(
            f"scope: include {scope['include']}, exclude {scope['exclude']} (from the "
            f"repository's assay.yaml); {scope['ignored_skipped']} git-ignored paths skipped, "
            f"{dropped} findings dropped"
        )
    ignored_n = (scope or {}).get("ignored_skipped")
    if not repo_scope and isinstance(ignored_n, int) and ignored_n > 0:
        lines.append(f"{ignored_n} git-ignored paths not scanned")
    grounding_n = ((document.get("run") or {}).get("grounding") or {}).get("skipped")
    if isinstance(grounding_n, int) and grounding_n > 0:
        lines.append(f"grounding skipped for {grounding_n} finding(s) (limit 500)")
    redaction = ((document.get("run") or {}).get("redaction") or {}).get("notes")
    lines.extend(f"redaction: {note}" for note in redaction or [] if isinstance(note, str))
    lines.extend(repo_scope_lines((scope or {}).get("repo")))
    lines.extend(tracked_hidden_lines((scope or {}).get("tracked_hidden")))
    lines.extend(repo_config_lines((document.get("run") or {}).get("repo_config")))
    skipped = (scope or {}).get("skipped") or []
    if skipped:
        lines.append(
            "skipped by preset: "
            + ", ".join(f"{s['preset']} ({s['files']} files)" for s in skipped)
            + " (--scan <preset> brings one back)"
        )
    lines.extend(note_lines or [])
    lines.append("tools:")
    for entry in document["coverage"]:
        detail = f" - {entry['reason']}" if entry.get("reason") else ""
        shown = entry.get("notes") or []
        if len(shown) > MAX_SUMMARY_NOTES:  # all of them stay in findings.json
            more = f"+{len(shown) - MAX_SUMMARY_NOTES} more notes in findings.json"
            shown = [*shown[:MAX_SUMMARY_NOTES], more]
        notes = f" ({'; '.join(shown)})" if shown else ""
        lines.append(
            f"  {(entry['tool'] + ' '):<11}{entry['kind']:<7} {entry['status']}{detail}{notes}"
        )
    lines.append(f"output: {out_path}")
    lines.extend(suppress.summary_lines(every))
    lines.append(f"exit {document['run']['exit_code']}: {document['run']['exit_reason']}")
    return "\n".join(lines)


ASSAY_DIR = ".assay"
LATEST = "latest"


def assay_base(target: str) -> Path:
    """AD-081: the folder that keeps the runs. A local directory target holds it; a git URL has
    no local source, so it is the current directory's."""
    path = Path(target).expanduser()
    return (path.resolve() if path.is_dir() else Path.cwd()) / ASSAY_DIR


def reserve_run(target: str, now: datetime) -> Path:
    """Create `<base>/runs/<UTC timestamp>/` and return the `findings.json` path inside it. Two
    runs in the same second get a `-1`, `-2`... suffix. A folder that cannot be written is a
    `UsageError` (exit 2) pointing at `--out`."""
    base = assay_base(target)
    stamp = now.astimezone(UTC).strftime("%Y-%m-%dT%H-%M-%SZ")
    try:
        refuse_links(base, base / "runs")
        (base / "runs").mkdir(parents=True, exist_ok=True)
        for n in count():
            run = base / "runs" / (stamp if n == 0 else f"{stamp}-{n}")
            try:
                run.mkdir()
            except FileExistsError:
                continue
            return run / "findings.json"
    except OSError as exc:
        raise UsageError(
            f"cannot write to {base}: {exc.strerror or exc}; use --out to choose another place"
        ) from exc
    raise AssertionError("unreachable")  # pragma: no cover


def point_latest(findings: Path) -> None:
    """`<base>/latest` -> `runs/<run>`, a relative symlink replaced atomically."""
    run = findings.parent
    base = run.parent.parent
    tmp = base / f".{LATEST}.{os.getpid()}.tmp"
    tmp.unlink(missing_ok=True)
    os.symlink(Path("runs") / run.name, tmp)
    try:
        os.replace(tmp, base / LATEST)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def refuse_linked_output(findings: Path, *also: Path) -> None:
    """`UsageError` when the run of `findings`, its run directory or anything in it is a link: a
    repository can commit a run that sends what a command adds to it to another place."""
    run_dir = run_dir_for(findings)
    try:
        refuse_linked_run(findings)
        refuse_links(run_dir, *also)
        for top in (run_dir, *(p for p in also if p.is_dir())):
            for folder, folders, files in os.walk(top):
                refuse_links(*(Path(folder) / name for name in (*folders, *files)))
    except LinkedPath as exc:
        raise UsageError(str(exc)) from exc


def run_dir_for(out: Path) -> Path:
    """Door 7: next to the output, `<output without .json>.run/`."""
    name = out.name[: -len(".json")] if out.name.endswith(".json") else out.name
    return out.parent / f"{name}.run"


MAX_SUMMARY_NOTES = 8  # notes of one ledger row shown in the terminal summary


def log_stem(tool: str, kind: str) -> str:
    return f"{tool}-image" if kind == "image" else tool


SQLMAP_POC_DIR = "dast/sqlmap/"
POC_DIRS = (SQLMAP_POC_DIR, "dast/dalfox/")  # dast PoCs live in the run directory


def attach_logs(document: dict[str, Any], out: Path) -> None:
    """Each coverage entry names its tool's log, relative to findings.json (criterion 51)."""
    base = run_dir_for(out).name
    for entry in document["coverage"]:
        entry["log"] = f"{base}/tools/{log_stem(entry['tool'], entry['kind'])}.log"
    for finding in document["findings"]:  # the sqlmap PoCs live in the run directory (AD-188)
        poc = finding.get("poc")
        if isinstance(poc, dict) and str(poc.get("path", "")).startswith(POC_DIRS):
            poc["path"] = f"{base}/{poc['path']}"


def write_run_dir(
    out: Path, runs: list[Any], dynamic: Any, mask: Any, finalize: Any = None
) -> Path:
    """Raw output and stderr of every tool, the target's container logs and the URLs ZAP
    visited, each masked. Built in a sibling temporary directory, then renamed into place.
    `finalize(directory)` runs on the finished temporary directory, before the rename: the scan
    uses it to mask what the target printed and the tools did not report."""
    import shutil

    final = run_dir_for(out)
    final.parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix=f".{final.name}.", dir=final.parent))
    try:
        _share(tmp, 0o755)
        old_logs = final / "logs"  # the structured logs of this run outlive the swap
        if old_logs.is_dir() and not old_logs.is_symlink():
            # a copy to mask with the rest; the live folder stays where readers look for it
            shutil.copytree(
                old_logs, tmp / "logs", ignore=shutil.ignore_patterns("live.json", ".*.tmp")
            )
        tools = tmp / "tools"
        tools.mkdir()
        for run in runs:
            stem = log_stem(run.tool, run.kinds[0])
            if run.raw_out:
                (tools / f"{stem}.out").write_text(mask(run.raw_out), encoding="utf-8")
            log = run.raw_err or ""
            if run.status != "ran":
                log += f"\n{run.status}: {run.reason}\n"
            for note in run.notes:
                log += f"note: {note}\n"
            (tools / f"{stem}.log").write_text(mask(log), encoding="utf-8")
        for run in runs:
            for rel, text in run.artifacts.items():
                dest = tmp / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(mask(text), encoding="utf-8")
        if dynamic is not None and dynamic.target_logs:
            target = tmp / "target"
            target.mkdir()
            for service, text in dynamic.target_logs.items():
                (target / f"{service}.log").write_text(mask(text), encoding="utf-8")
        if dynamic is not None and dynamic.zap_urls is not None:
            (tmp / "dast").mkdir(exist_ok=True)  # the sqlmap PoCs may be in it
            (tmp / "dast" / "urls.txt").write_text(mask(dynamic.zap_urls), encoding="utf-8")
        if finalize is not None:
            finalize(tmp)
        _swap_in(tmp, final)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return final


def _swap_in(tmp: Path, final: Path) -> None:
    """Put the finished `tmp` in place of `final` without ever making `final/logs` disappear: a
    reader following the live logs (the Live tab, `assay logs --follow`) must not see a gap. Every
    other entry is replaced; each log file is replaced by a rename, so a reader sees the old file
    or the masked one."""
    import shutil

    if final.is_symlink() or (final.exists() and not final.is_dir()):
        final.unlink()
    new = not final.exists()
    final.mkdir(parents=True, exist_ok=True)
    if new:
        _share(final, 0o755)
    for child in list(final.iterdir()):
        if child.name == "logs":
            continue
        if child.is_dir() and not child.is_symlink():
            shutil.rmtree(child, ignore_errors=True)
        else:
            child.unlink(missing_ok=True)
    live = final / "logs"
    if live.is_symlink() or (live.exists() and not live.is_dir()):
        live.unlink()
    for child in list(tmp.iterdir()):
        if child.name == "logs":
            live.mkdir(exist_ok=True)
            for log_file in child.iterdir():
                os.replace(log_file, live / log_file.name)
        else:
            os.replace(child, final / child.name)
    shutil.rmtree(tmp, ignore_errors=True)
