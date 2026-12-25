"""The `params` step of the dynamic stage (param-xss S1, AD-341, AD-342): hidden-parameter
discovery. Per selected path one throwaway container on the run's `--internal` network runs
`assay.params` (the very file, stdlib only) and hands back one JSON document; the host decides
nothing about requests, it only applies the caps and writes the result. The host sends no request:
it has no route to the internal network. No finding is made (criterion 16)."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from importlib import resources

from assay import params as rules
from assay import runlog
from assay.config import RunRecipe
from assay.dynamic import docker as images
from assay.dynamic import volume_run
from assay.dynamic.docker import DockerOps
from assay.dynamic.login import Session
from assay.params_names import BUILTIN_NAMES
from assay.tools.base import ToolRun, failure_reason

PROGRAM = "params.py"
PLAN = "plan.json"
HEADER = "header"
CURATED_LIST = "Discovery/Web-Content/burp-parameter-names.txt"
LIMITS = volume_run.lockdown(pids=64, memory="256m")
MIN_SLICE_S = 1.0


@dataclass
class Discovery:
    """What discovery hands to the next stages: (path, name) pairs sorted by path then name."""

    document: dict = field(default_factory=lambda: {"version": 1, "paths": [], "cut": {}})
    names: list[tuple[str, str]] = field(default_factory=list)


def program_text() -> str:
    return resources.files("assay").joinpath("params.py").read_text("utf-8")


def name_list(max_names: int, known: set[str]) -> tuple[rules.Names, str]:
    """The candidate names and the ledger note saying which list they came from (criterion 3)."""
    from assay.wordlists import wordlists_dir  # lazy: wordlists -> installer -> hunt -> stage

    curated = wordlists_dir() / CURATED_LIST
    try:
        text = curated.read_text(encoding="utf-8")
    except OSError:
        text = ""
    if text:
        found = rules.candidate_names(text, known, max_names)
        total = len(found.names) + found.cut
        return (
            found,
            f"params: names from SecLists burp-parameter-names.txt ({len(found.names)} of {total})",
        )
    found = rules.candidate_names("\n".join(BUILTIN_NAMES), known, max_names)
    return found, (
        f"params: names from the built-in list ({len(found.names)} names); run: assay install "
        "--wordlists curated for the larger list"
    )


def discovered_pairs(document: dict) -> list[tuple[str, str]]:
    return [(p["path"], n["name"]) for p in document["paths"] for n in p["names"]]


def prepare(ops: DockerOps, run: ToolRun) -> None:
    """Before the internal network exists: the pinned image must be local (criterion 10)."""
    if run.status != "ran":
        return
    out = ops.pull(images.SQLMAP_IMAGE)
    if out.rc != 0:
        run.fail(f"cannot pull {images.SQLMAP_IMAGE}: " + failure_reason("docker", out))


def run_discovery(
    ops: DockerOps,
    run: ToolRun,
    recipe: RunRecipe,
    network: str,
    run_id: str,
    zap_urls: str | None,
    session: Session | None,
    now: Callable[[], float],
    mask: Callable[[str], str] = lambda text: text,
) -> Discovery:
    """Fills `run` (status, reason, notes, artifacts) and returns what was found."""
    out = Discovery()
    if run.status != "ran":
        return out
    cfg = recipe.params
    if zap_urls is None:
        run.fail("no endpoints: zap produced no URL list")
        return out
    selection = rules.select_paths(zap_urls, recipe.base_url, cfg.max_paths)
    if not selection.paths:
        run.skip("no path to test (0 paths)")
        return out
    start = now()
    results: list[dict] = []
    not_tested: list[str] = list(selection.cut)
    problems: list[str] = []
    used = 0
    program = program_text()
    note_done = False
    for index, path in enumerate(selection.paths):
        left_s = cfg.total_seconds - (now() - start)
        left_req = cfg.max_requests - used
        if left_s < MIN_SLICE_S or left_req < rules.BASELINE_REQUESTS + 1:
            not_tested.extend(selection.paths[index:])
            problems.append(
                "request cap reached" if left_req < rules.BASELINE_REQUESTS + 1
                else "total time cap reached"
            )  # fmt: skip
            break
        known = {k for k, _ in _query_pairs(zap_urls, recipe.base_url, path)}
        names, note = name_list(cfg.max_names, known)
        if not note_done:
            run.notes.append(note)
            note_done = True
        plan = {
            "base_url": recipe.base_url, "path": path, "names": names.names,
            "batch_size": cfg.batch_size, "max_requests": left_req,
        }  # fmt: skip
        files = {PROGRAM: program, PLAN: json.dumps(plan)}
        if session is not None:
            files[HEADER] = session.header + "\n"
        plan["header_file"] = f"{volume_run.MOUNT}/{HEADER}" if session is not None else None
        files[PLAN] = json.dumps(plan)
        runlog.emit("params", f"params {path} started", event="start")
        result: dict | None = None
        why = ""
        try:
            outcome, why = volume_run.run_in_volume(
                ops, f"assay-{run_id}-params-{index}", network, files=files,
                command=["python", "-B", f"{volume_run.MOUNT}/{PROGRAM}",
                         f"{volume_run.MOUNT}/{PLAN}"],
                limits=LIMITS, timeout=min(float(cfg.total_seconds), max(left_s, MIN_SLICE_S)),
            )  # fmt: skip
            if outcome is None:
                pass
            elif outcome.timed_out:
                why = "timed out"
            elif outcome.rc != 0:
                why = f"container exited {outcome.rc}"
            else:
                try:
                    result = json.loads(mask(outcome.stdout))
                except ValueError:
                    why = "unreadable output"
        finally:
            runlog.emit("params", f"params {path} finished", event="end" if result else "fail",
                        rc=0 if result else 1)  # fmt: skip
        if result is None:
            not_tested.append(path)
            problems.append(f"{path}: {why}")
            continue
        results.append(result)
        used += len(result["requests"])
        if result["skipped"]:
            not_tested.append(f"{path} ({result['skipped']})")
        if result["not_tested"] and not result["skipped"]:
            problems.append(f"{path}: {len(result['not_tested'])} names not sent (request cap)")
    return _finish(run, out, results, selection, not_tested, problems, used)


def _query_pairs(zap_urls: str, base_url: str, path: str) -> list[tuple[str, str]]:
    from urllib.parse import parse_qsl, urlsplit

    pairs: list[tuple[str, str]] = []
    for line in zap_urls.splitlines():
        u = urlsplit(line.strip())
        if u.path == path and rules._origin(line.strip()) == rules._origin(base_url):
            pairs += parse_qsl(u.query, keep_blank_values=True)
    return pairs


def _finish(
    run: ToolRun,
    out: Discovery,
    results: list[dict],
    selection: rules.PathSelection,
    not_tested: list[str],
    problems: list[str],
    used: int,
) -> Discovery:
    unresolved = sum(len(r["unresolved"]) for r in results)
    names_cut = sum(len(r["not_tested"]) for r in results)
    cut = {"paths": sorted(not_tested), "names": names_cut, "requests": used}
    out.document = rules.build_discovered(results, cut)
    out.names = discovered_pairs(out.document)
    accepted_paths = len(out.document["paths"])
    total_paths = len(selection.paths) + len(selection.cut)
    run.notes.append(
        rules.coverage_note(
            len(out.names),
            accepted_paths,
            total_paths,
            used,
            len(not_tested),
            names_cut,
            unresolved,
        )
    )
    run.artifacts["params/discovered.json"] = (
        json.dumps(out.document, indent=2, sort_keys=True) + "\n"
    )
    run.artifacts["params/requests.jsonl"] = rules.requests_jsonl(results)
    if not_tested or problems or unresolved or names_cut:
        bits = [f"tested {len(results)} of {total_paths} paths"]
        if not_tested:
            bits.append("not tested: " + ", ".join(sorted(not_tested)))
        if unresolved:
            bits.append(f"{unresolved} unresolved batches")
        if problems:
            bits.append("; ".join(problems))
        run.status = "failed"
        run.reason = "incomplete: " + "; ".join(bits)
        run.keep_findings = True
    return out
