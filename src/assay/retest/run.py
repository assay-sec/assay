"""`assay retest`: check everything first (exit 2, no container), open the session, replay the
stored PoC N times with no model, decide with `assay.retest.verdict`, write the result beside the
run (AD-386..AD-393). The run folder is only read."""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TextIO

from assay import runlog
from assay.config import CONFIG_NAME, FileConfig, RunRecipe, UsageError, load_config
from assay.dynamic.recipe import (
    Compose,
    load_compose,
    validate_auth,
    validate_base_url,
    validate_compose,
)
from assay.git_safety import GIT
from assay.globalconfig import load_global
from assay.hunt import repo_copy
from assay.hunt.candidate import POC_MAX, REPLAY_TIMEOUT_S, Candidate
from assay.hunt.replay import replay_all, run_label
from assay.hunt.run import SECRET_ENV, HuntDeps
from assay.hunt.session import HuntSession, SessionError
from assay.hunt.settings import DEFAULT_REPLAY_RUNS, check_replay_runs
from assay.redact import Redactor
from assay.retest import reasons, static, store
from assay.retest.verdict import Control, RunIn, verdict
from assay.runs import read_document, resolve_run, resolve_run_arg, run_ids
from assay.scan import detect_environment
from assay.supply_chain.triage import read_confined

Out = tuple[str, str | None]  # (result, reason)
BUDGET_S = 20 * 60  # the whole retest (AD-390)
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$|^[0-9a-f]{64}$")


@dataclass
class Found:
    document: dict[str, Any]
    findings: Path  # the findings.json it came from
    finding: dict[str, Any]


class _Fail(Exception):
    """An error of the checks: printed on stderr with this exit code, no result file."""

    def __init__(self, message: str, code: int = reasons.EXIT_USAGE) -> None:
        super().__init__(message)
        self.code = code


def find_finding(repo: Path, finding_id: str, run: str | None) -> Found:
    """Criteria 15 and 26: the newest run that holds the id with a `poc` (or a static-retestable
    finding when no PoC exists, or the run `--run` names); a dynamic finding with no PoC is
    exit 2."""
    if run is not None:
        paths = [resolve_run_arg(run, repo)]
    else:
        paths = [p for rid in run_ids(repo) if (p := resolve_run(repo, rid)) is not None]
    without_poc: Found | None = None
    for path in paths:
        try:
            doc = read_document(path)
        except UsageError:
            continue
        for f in doc.get("findings", []):
            if isinstance(f, dict) and f.get("id") == finding_id:
                if isinstance(f.get("poc"), dict) and f["poc"].get("path"):
                    return Found(doc, path, f)
                without_poc = without_poc or Found(doc, path, f)
    if without_poc is not None:
        if static.is_static_retestable(without_poc.finding):
            return without_poc
        raise _Fail(f"finding {finding_id} has no stored PoC; retest replays hunter PoCs only")
    raise _Fail(f"finding {finding_id} not found in any run of {repo}")


def read_poc(found: Found) -> str | None:
    """The PoC text through the confined reader, or None (criterion 27: missing, a symlink,
    outside the run folder, empty or over 20000 characters)."""
    path = found.finding["poc"].get("path")
    if not isinstance(path, str):
        return None
    got = read_confined(found.findings.parent, path)
    if isinstance(got, str) or got[1]:
        return None
    text = got[0].decode("utf-8", errors="replace")
    return text if text.strip() and len(text) <= POC_MAX else None


def candidate_of(found: Found, poc: str) -> Candidate:
    f = found.finding
    cwes = (f.get("references") or {}).get("cwe") or [""]
    return Candidate(
        str(f["id"]),
        str(f.get("title") or ""),
        str(f.get("kind") or ""),
        str(f.get("severity") or ""),
        str(cwes[0]) if cwes else "",
        dict(f.get("location") or {}),
        str(f.get("evidence") or ""),
        poc,
    )


def check_recipe(config: Path | None, repo: Path) -> tuple[RunRecipe, Compose]:
    """The `run` block checks of the hunt, without a `hunt` block or a model key (criterion 2)."""
    path = config if config is not None else (repo / CONFIG_NAME)
    if config is not None and not config.is_file():
        raise UsageError(f"config not found: {config}")
    file_cfg: FileConfig = load_config(path) if path.is_file() else FileConfig()
    if file_cfg.run is None:
        raise UsageError("the run recipe is missing: add a `run` block to assay.yaml (or --config)")
    compose = load_compose(file_cfg.run, path.parent.resolve() if path.is_file() else repo)
    validate_compose(compose, repo, sibling_mode=detect_environment().in_container)
    validate_base_url(file_cfg.run, compose)
    validate_auth(file_cfg.run, compose)
    return file_cfg.run, compose


def plan_runs(flag: int | None, config: Path | None, repo: Path, stderr: TextIO) -> int:
    """Criterion 14: `--runs` (1 to 5), else the global `hunt.replay_runs`, else 3; the key in the
    repository's own file is ignored with a warning (AD-092, AD-320)."""
    if flag is not None and not 1 <= flag <= 5:
        raise UsageError("--runs must be an integer from 1 to 5")
    path = config if config is not None else repo / CONFIG_NAME
    if path.is_file():
        repo_hunt = load_config(path).hunt
        if repo_hunt is not None and repo_hunt.replay_runs is not None:
            print(
                f"assay: warning: ignoring hunt.replay_runs from {path}: only the global config "
                "or --runs may set how many times a PoC is replayed",
                file=stderr,
            )
    if flag is not None:
        return flag
    glob = load_global().hunt
    value = glob.replay_runs if glob is not None else None
    return check_replay_runs(value) or DEFAULT_REPLAY_RUNS


def head_commit(repo: Path, deps: HuntDeps) -> str | None:
    out = deps.runner([*GIT, "-C", str(repo), "rev-parse", "HEAD"], timeout=60)
    text = out.stdout.strip()
    return text if out.rc == 0 and COMMIT_RE.match(text) else None


def render(doc: dict[str, Any]) -> str:
    lines = [
        f"retest {doc['finding']}: {doc['result']}",
        f"  runs {doc['passed']} of {doc['runs']} reproduced",
    ]
    if doc["result"] == reasons.CANNOT_CONFIRM and doc["reason"]:
        lines.append(f"  reason {doc['reason']}")
    if doc["target"]["same_commit"] is True:
        lines.append("  note: code unchanged since the run")
    return "\n".join(lines)


def run_retest(
    finding_id: str,
    repo: Path,
    *,
    run: str | None = None,
    config: Path | None = None,
    runs: int | None = None,
    as_json: bool = False,
    deps: HuntDeps | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    import sys

    stdout, stderr = stdout or sys.stdout, stderr or sys.stderr
    deps = deps or HuntDeps()

    def fail(message: str, code: int) -> int:
        print(f"assay: error: {message}", file=stderr)
        return code

    try:
        repo = repo.expanduser().resolve()
        if not store.ID_RE.match(finding_id):
            raise _Fail(f"finding {finding_id!r} is not a finding id")
        link = store.linked_part(repo, finding_id)
        if link is not None:
            raise _Fail(f"{link} is a symlink; a retest writes only inside the repository")
        planned = plan_runs(runs, config, repo, stderr)
        found = find_finding(repo, finding_id, run)
        static_mode = static.is_static_retestable(found.finding)
        recipe: RunRecipe | None = None
        compose: Compose | None = None
        if not static_mode:
            recipe, compose = check_recipe(config, repo)
    except _Fail as exc:
        return fail(str(exc), exc.code)
    except UsageError as exc:
        return fail(str(exc), reasons.EXIT_USAGE)
    started = deps.monotonic()
    redactor = Redactor(deps.env.get(k) for k in SECRET_ENV)
    run_id = found.findings.parent.name
    run_commit = (found.document.get("target") or {}).get("commit")
    if not isinstance(run_commit, str) or not COMMIT_RE.match(run_commit):
        run_commit = None
    commit = head_commit(repo, deps)
    if static_mode:
        return static.run_static_retest(
            finding_id=finding_id,
            run_id=run_id,
            finding=found.finding,
            repo=repo,
            deps=deps,
            started=started,
            commit=commit,
            run_commit=run_commit,
            as_json=as_json,
            stdout=stdout,
        )
    assert recipe is not None and compose is not None
    poc = read_poc(found)

    def finish(out: Out, text: str, files: Path | None, detail: str = "", passed: int = 0) -> int:
        now = deps.now()
        doc = store.result_doc(
            finding=finding_id,
            run=run_id,
            result=out[0],
            reason=out[1],
            detail=redactor.text(detail),
            runs=planned,
            passed=passed,
            poc_sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
            commit=commit,
            run_commit=run_commit,
            now=now,
            seconds=int(deps.monotonic() - started),
        )
        store.write(repo, doc, files, now)
        doc["exit"] = reasons.EXIT_OF[doc["result"]]
        print(json.dumps(doc, indent=2) if as_json else render(doc), file=stdout)
        return int(doc["exit"])

    if poc is None:
        return finish((reasons.CANNOT_CONFIRM, reasons.POC_MISSING), "", None)

    candidate = candidate_of(found, poc)
    ops = deps.docker(runlog.LoggingRunner(deps.runner))
    if not ops.daemon_ok():
        return fail("docker daemon not reachable", reasons.EXIT_CANNOT)
    work = tempfile.TemporaryDirectory(prefix="assay-retest-")
    out_dir = Path(work.name) / "out"
    session = HuntSession(
        ops,
        compose,
        recipe,
        repo,
        found.findings.parent,
        Path(work.name) / "session",
        deps.clock,
        auth=recipe.auth,
        redactor=redactor,
        login_fn=deps.login,
        scope=repo_copy.scope_of(found.document),
    )
    exchanges: list[dict[str, Any]] | None = None
    try:
        try:
            try:
                session.open()
            except SessionError as exc:
                return fail(redactor.text(str(exc)), reasons.EXIT_CANNOT)
            replay = replay_all(
                session,
                [candidate],
                out_dir,
                "retest",
                redactor,
                timeout_s=REPLAY_TIMEOUT_S,
                remaining_s=lambda: BUDGET_S - (deps.monotonic() - started),
                runs=planned,
            )
            with contextlib.suppress(Exception):
                exchanges = session.collect_recording()
        finally:
            session.close()
        for line in session.box_notes:  # AD-410: a stale or unknown box must be visible
            print(f"assay: warning: {line}", file=stderr)
        control = replay.controls.get(candidate.id)
        if control is None:
            return fail("the control run did not start (time limit)", reasons.EXIT_CANNOT)
        records = replay.records.get(candidate.id, [])
        notes = replay.not_ready.get(candidate.id, [])
        attempts: list[RunIn | None] = [
            RunIn(r.rc, r.timed_out, run_label(candidate.id, r.round), r.marked) for r in records
        ]
        attempts += [None] * len(notes)
        why = notes[0].split(": ", 1)[1] if notes and ": " in notes[0] else ""
        decided = verdict(
            Control(*control),
            attempts,
            exchanges,
            candidate.location,
            planned,
            redactor.text(why),
        )
        detail = "; ".join(filter(None, [decided.detail, *session.box_notes]))
        log = out_dir / "replays" / f"{candidate.id}.log"
        if log.is_file():
            with log.open("a", encoding="utf-8") as handle:
                handle.write(
                    redactor.text(
                        f"retest: {decided.result}"
                        + (f" ({decided.reason})" if decided.reason else "")
                        + "\n"
                    )
                )
        return finish((decided.result, decided.reason), poc, out_dir, detail, decided.passed)
    finally:
        work.cleanup()
