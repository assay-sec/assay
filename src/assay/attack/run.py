"""`assay explain-attack` (exploit-narrative, AD-178 to AD-183): reads the code of selected `sast`
and `iac` findings, asks the configured model for a narrated attack scenario, and writes
`finding.attack` and `run.attack` into `findings.json`, and nothing else. Nothing is executed or
fetched. The result never changes `id`, `state`, `severity`, `noise`, the gate, `coverage` or
`run.exit_code`."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from assay.attack import brief, guard, rules, scrub
from assay.attack import view as attack_view
from assay.attack.tools import ATTACK_TOOLSET, AttackTools, build_attack_mcp
from assay.findings_io import locked_update
from assay.gate import EXIT_USAGE
from assay.grounding import GroundingContext
from assay.hunt.caps import BUDGET, Caps
from assay.hunt.driver import Driver, DriverFailed, DriverRefused
from assay.hunt.endpoint import LoopbackEndpoint
from assay.hunt.run import SECRET_ENV, _drive, load_document
from assay.hunt.settings import HuntSettings, is_local_url
from assay.output import refuse_linked_output
from assay.redact import Redactor
from assay.supply_chain.triage import TriageDeps, make_driver

SOURCE_NOTE = "code lines of {n} finding(s) went to the configured model"


@dataclass
class AttackDeps(TriageDeps):
    """The triage deps with the attack endpoint as the default (tests inject a fake one)."""

    endpoint_factory: Any = lambda tools: LoopbackEndpoint(tools, build_attack_mcp)


@dataclass
class Result:
    """What one run decided, for the CLI to print."""

    code: int = 0
    annotations: dict[str, dict[str, Any]] = field(default_factory=dict)
    summary: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    reason: str | None = None
    skipped: dict[str, str] = field(default_factory=dict)  # a named id left alone, and why (P8)
    kept: dict[str, str] = field(default_factory=dict)  # a refresh that failed: id -> reason (P7)


def summarize(
    annotations: Mapping[str, Mapping[str, Any]],
    skipped_existing: int,
    settings: HuntSettings | None,
    cost: float | None,
    at: str,
) -> dict[str, Any]:
    """`run.attack` (door 2)."""
    by_reason: dict[str, int] = {}
    narrated = 0
    for block in annotations.values():
        if block["status"] == rules.STATUS_UNVERIFIED:
            narrated += 1
        else:
            by_reason[block["reason"]] = by_reason.get(block["reason"], 0) + 1
    out: dict[str, Any] = {
        "selected": len(annotations),
        "narrated": narrated,
        "not_narrated": len(annotations) - narrated,
        "by_reason": dict(sorted(by_reason.items())),
        "skipped_existing": skipped_existing,
        "at": at,
    }
    if settings is not None:
        out.update({"driver": settings.driver, "model": settings.model, "cost_usd": cost})
    return out


def unknown_ids(document: Mapping[str, Any], ids: Sequence[str]) -> list[str]:
    known = {f.get("id") for f in document.get("findings", [])}
    return [i for i in ids if i not in known]


def apply(
    document: dict[str, Any],
    annotations: Mapping[str, Any],
    summary: Mapping[str, Any],
    keep_good: bool = False,
) -> dict[str, str]:
    """Sets `finding.attack` and `run.attack` and touches nothing else (criterion 9). With
    `keep_good` (a refresh), a finding that already holds a narrative keeps it unless the new
    outcome is a narrative too (P7); returns the kept ids with the reason that was dropped."""
    kept: dict[str, str] = {}
    for finding in document["findings"]:
        block = annotations.get(finding["id"])
        if block is None:
            continue
        if (
            keep_good
            and block["status"] != rules.STATUS_UNVERIFIED
            and rules.has_narrative(finding)
        ):
            kept[finding["id"]] = block["reason"]
            continue
        finding["attack"] = dict(block)
    document["run"]["attack"] = dict(summary)
    return kept


def run_attack(
    findings_path: Path,
    settings: HuntSettings,
    deps: AttackDeps,
    source: Path | None,
    ids: Sequence[str] = (),
    kind: str | None = None,
    max_n: int = rules.DEFAULT_MAX,
    refresh: bool = False,
) -> Result:
    """The whole run. Raises `UsageError` for an unreadable document, an unknown finding id."""
    from assay.config import UsageError

    document = load_document(findings_path)
    missing = unknown_ids(document, ids)
    if missing:
        raise UsageError(f"unknown finding {missing[0]!r} in run {findings_path.parent.name}")
    redactor = Redactor(deps.env.get(k) for k in SECRET_ENV)
    if settings.api_key_env:
        redactor.add(deps.env.get(settings.api_key_env))
    chosen = rules.select(document["findings"], ids, kind, max_n, refresh)
    result = Result(annotations=dict(chosen.annotations), skipped=dict(chosen.inactive))
    ctx = GroundingContext(source if source is not None and source.is_dir() else None)
    mask = scrub.mask_fn(redactor)
    comments: dict[str, str] = {}
    sent: list[tuple[Mapping[str, Any], Sequence[tuple[int, str]]]] = []
    based_on: dict[str, dict[str, Any]] = {}
    for finding in chosen.send:
        got = brief.excerpt(ctx, finding)
        if got is None:  # criterion 5: nothing to read, nothing sent
            result.annotations[finding["id"]] = rules.not_narrated("no_code")
            continue
        withheld = scrub.secret_lines(document["findings"], got[0]["path"])
        based_on[finding["id"]], rows = got[0], scrub.window(got[1], withheld)
        comments[finding["id"]] = guard.comment_text([mask(t) for _, t in rows])
        sent.append((finding, rows))
    cost: float | None = None
    status = "ran"
    if sent:
        if settings.driver in ("openai", "anthropic") and not is_local_url(settings.base_url or ""):
            result.notes.append(SOURCE_NOTE.format(n=len(sent)) + " (a remote provider)")
        elif settings.driver == "claude-code":
            result.notes.append(SOURCE_NOTE.format(n=len(sent)) + " (claude-code)")
        status, cost = _ask(
            findings_path, settings, deps, redactor, sent, based_on, mask, result, comments
        )
    at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    if chosen.skipped_inactive:
        result.notes.append(
            f"{chosen.skipped_inactive} rejected or suppressed finding(s) left alone"
        )
    _write(findings_path, redactor, result, chosen.skipped_existing, settings, cost, at, refresh)
    if status == "failed":
        result.code = 1
    return result


def _write(
    findings_path: Path,
    redactor: Redactor,
    result: Result,
    skipped_existing: int,
    settings: HuntSettings,
    cost: float | None,
    at: str,
    refresh: bool,
) -> None:
    """Merge only `finding.attack` and `run.attack` into a FRESH read of `findings.json` under a
    lock and write it atomically (P1): the model turn can take minutes, and a suppression, a
    state change or a note made meanwhile must survive."""

    def mutate(fresh: dict[str, Any]) -> dict[str, Any]:
        by_id = {f["id"]: f for f in fresh["findings"]}
        for finding_id in list(result.annotations):
            current = by_id.get(finding_id)
            if current is None:
                del result.annotations[finding_id]
            elif not rules.is_live(current) and not rules.has_narrative(current):
                # decided by a person during the turn: do not write onto it (it stays as it is)
                result.skipped[finding_id] = (
                    "suppressed" if current.get("suppression") else "rejected"
                )
                del result.annotations[finding_id]
        result.kept = apply(fresh, result.annotations, {}, keep_good=refresh)
        for finding_id in result.kept:
            result.annotations.pop(finding_id, None)
        result.summary = summarize(result.annotations, skipped_existing, settings, cost, at)
        fresh["run"]["attack"] = dict(result.summary)
        return fresh

    # AD-210: the shared locked update; only `finding.attack` and `run.attack` are owned
    locked_update(findings_path, mutate, owns=ATTACK_OWNS, redact=redactor.walk)
    for finding_id, reason in result.kept.items():
        result.notes.append(
            f"refresh of {finding_id} failed ({reason}); the previous narrative was kept"
        )


ATTACK_OWNS = ("findings[*].attack", "run.attack")


def _ask(
    findings_path: Path,
    settings: HuntSettings,
    deps: AttackDeps,
    redactor: Redactor,
    sent: Sequence[tuple[Mapping[str, Any], Sequence[tuple[int, str]]]],
    based_on: dict[str, dict[str, Any]],
    mask: Any,
    result: Result,
    comments: Mapping[str, str],
) -> tuple[str, float | None]:
    """The model turn. Fills `result.annotations` for every sent finding: the recorded block, or
    `budget` when a ceiling stopped the run, or `invalid_output`."""
    started = time.monotonic()
    caps = Caps(settings.max_usd, settings.max_minutes, settings.max_steps, started)
    log_dir = findings_path.parent / "attack"
    refuse_linked_output(findings_path, log_dir)
    log_dir.mkdir(parents=True, exist_ok=True)
    log_lock = threading.Lock()

    def log(event: dict[str, Any]) -> None:
        line = json.dumps(scrub.walk(redactor.walk(event), redactor), ensure_ascii=False)
        with log_lock, (log_dir / "transcript.jsonl").open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")

    tools = AttackTools(
        {f["id"]: dict(f) for f, _ in sent},
        based_on,
        settings.model,
        redactor,
        caps,
        log,
        driver=settings.driver,
        comments=dict(comments),
    )
    endpoint = deps.endpoint_factory(tools)
    driver: Driver | None = None
    status, reason, cost = "ran", None, None
    refused: str | None = None
    try:
        endpoint.start()
        driver = make_driver(settings, log, deps, ATTACK_TOOLSET)
        caps.cost = lambda d=driver: d.progress().cost_usd
        try:
            outcome = _drive(driver, endpoint, tools, caps, brief.build_brief(sent, mask), "triage")
            reason = outcome.reason
        except DriverFailed as exc:
            status, reason = "failed", str(exc)
        except DriverRefused as exc:
            refused = str(exc)
    finally:
        if driver is not None:
            done = driver.stop()
            cost = done.cost_usd
            if refused is None and done.status == "error":
                status, reason = "failed", done.reason or "driver error"
        endpoint.stop()
    if refused is not None:
        from assay.config import UsageError

        raise UsageError(redactor.text(refused))
    stopped = None if status == "failed" else (reason or tools.limit_hit)
    if (
        stopped is None
        and status != "failed"
        and caps.max_usd is not None
        and cost is not None
        and cost >= caps.max_usd
    ):
        stopped = BUDGET
    for finding, _ in sent:
        block = tools.records.get(finding["id"])
        if block is None:
            block = rules.not_narrated(
                "budget" if stopped else "invalid_output", settings.model, settings.driver, _now()
            )
        result.annotations[finding["id"]] = block
    result.reason = stopped or (reason if status == "failed" else None)
    if tools.rejected:
        result.notes.append(
            f"{tools.rejected} reply(ies) rejected: not valid for the closed schema"
        )
    return status, cost


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def view_of(finding: Mapping[str, Any]) -> dict[str, Any] | None:
    return attack_view.safe(finding.get("attack"))


__all__ = ["EXIT_USAGE", "AttackDeps", "Result", "run_attack", "unknown_ids", "view_of"]
