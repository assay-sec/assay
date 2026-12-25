"""Trust of the repository's own `tools` and `fail_on` keys (head-config-trust, AD-235).

In a pull request the scanned tree is the PR head, so its author writes `assay.yaml`. `tools`
without a tool skips it and `fail_on: never` lowers the gate: both are false negatives. The base
run is the trusted reference (its `findings.json` records `run.options.tools` and `run.fail_on`),
so under `--baseline` the head may only keep or raise what the base did. These are pure functions.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from assay.config import TOOLS, default_tools
from assay.gate import DEFAULT_FAIL_ON

# from the most lenient gate to the strictest: a lower severity threshold fails more often
STRICTNESS = ("never", "critical", "high", "medium", "low", "info")
FLAG = "--untrusted-repo-config"
BASE_HAD = "the baseline run had it"
LOOSER = "looser than the baseline run"
OPT_IN_ADDED = "an opt-in tool the baseline run did not have"
NO_TOOLS_RECORDED = "baseline records no tools"
NO_FAIL_ON_RECORDED = "baseline records no fail_on"
SHOWN = 10
RECIPE_FLAG = "--trust-repo-recipe"
RECIPE_HONORED = f"honored: {RECIPE_FLAG}"


def _rank(value: str) -> int:
    return STRICTNESS.index(value) if value in STRICTNESS else STRICTNESS.index(DEFAULT_FAIL_ON)


def _recorded_tools(baseline: Mapping[str, Any] | None) -> bool:
    run = (baseline or {}).get("run")
    options = run.get("options") if isinstance(run, Mapping) else None
    listed = options.get("tools") if isinstance(options, Mapping) else None
    return (
        isinstance(listed, list)
        and bool(listed)
        and all(isinstance(t, str) and t in TOOLS for t in listed)
    )


def base_tools(baseline: Mapping[str, Any] | None, default: list[str]) -> list[str]:
    """The tools the base run selected, or the default tools when it did not record them."""
    run = (baseline or {}).get("run")
    options = run.get("options") if isinstance(run, Mapping) else None
    listed = options.get("tools") if isinstance(options, Mapping) else None
    if (
        isinstance(listed, list)
        and listed
        and all(isinstance(t, str) and t in TOOLS for t in listed)
    ):
        return list(listed)
    return list(default)


def base_fail_on(baseline: Mapping[str, Any] | None) -> str:
    run = (baseline or {}).get("run")
    value = run.get("fail_on") if isinstance(run, Mapping) else None
    return value if isinstance(value, str) and value in STRICTNESS else DEFAULT_FAIL_ON


def apply(
    repo_tools: list[str] | None,
    repo_fail_on: str | None,
    baseline: Mapping[str, Any] | None,
    *,
    untrusted: bool,
    fallback_tools: list[str],
    fallback_fail_on: str,
    tools: list[str],
    fail_on: str,
) -> tuple[list[str], str, list[dict[str, str]]]:
    """`(tools, fail_on, ignored)` to use. `repo_tools` / `repo_fail_on` are the values that came
    from the repository's own file (None: they did not); `tools` / `fail_on` are the current
    effective ones; `fallback_*` are what the run uses without the file (global or default).

    `untrusted` (`--untrusted-repo-config`): the repository values are dropped. With a baseline:
    `tools` is the base's list plus the head's additions and `fail_on` is the head's only when at
    least as strict as the base's. Each change is an entry `{key, value, effective, reason}`."""
    ignored: list[dict[str, str]] = []
    if repo_tools is None and repo_fail_on is None:
        return tools, fail_on, ignored
    if untrusted:
        if repo_tools is not None and list(repo_tools) != list(fallback_tools):
            ignored.append(
                {
                    "key": "tools",
                    "value": ",".join(repo_tools),
                    "effective": ",".join(fallback_tools),
                    "reason": FLAG,
                }
            )
        if repo_fail_on is not None and repo_fail_on != fallback_fail_on:
            ignored.append(
                {
                    "key": "fail_on",
                    "value": repo_fail_on,
                    "effective": fallback_fail_on,
                    "reason": FLAG,
                }
            )
        return (
            list(fallback_tools) if repo_tools is not None else tools,
            fallback_fail_on if repo_fail_on is not None else fail_on,
            ignored,
        )
    if baseline is None:
        return tools, fail_on, ignored
    if repo_tools is not None:
        base = base_tools(baseline, fallback_tools)
        # AD-241: the head may add only tools of the default set; an opt-in tool the base run did
        # not have (sqlmap, codeql, ...) is ignored and recorded
        allowed = set(default_tools())
        merged = [t for t in TOOLS if t in base or (t in repo_tools and t in allowed)]
        effective = ",".join(merged)
        for gone in (t for t in base if t not in repo_tools):
            ignored.append(
                {"key": "tools", "value": gone, "effective": effective, "reason": BASE_HAD}
            )
        for extra in (t for t in repo_tools if t not in base and t not in allowed):
            ignored.append(
                {"key": "tools", "value": extra, "effective": effective, "reason": OPT_IN_ADDED}
            )
        tools = merged
    if repo_fail_on is not None:
        base_value = base_fail_on(baseline)
        if _rank(repo_fail_on) >= _rank(base_value):
            fail_on = repo_fail_on
        else:
            fail_on = base_value
            ignored.append(
                {
                    "key": "fail_on",
                    "value": repo_fail_on,
                    "effective": base_value,
                    "reason": LOOSER,
                }
            )
    return tools, fail_on, ignored


def additions(
    repo_tools: list[str] | None, baseline: Mapping[str, Any] | None, fallback_tools: list[str]
) -> list[dict[str, str]]:
    """AD-241: every tool the head's `tools` adds to the baseline run's list, for the ledger:
    `honored` (a default tool, it runs) or `ignored` (opt-in, never started)."""
    if repo_tools is None or baseline is None:
        return []
    base = base_tools(baseline, fallback_tools)
    allowed = set(default_tools())
    out = []
    for tool in (t for t in TOOLS if t in repo_tools and t not in base):
        if tool in allowed:
            out.append({"tool": tool, "state": "honored", "reason": "a default tool"})
        else:
            out.append({"tool": tool, "state": "ignored", "reason": OPT_IN_ADDED})
    return out


def baseline_gaps(
    repo_tools: list[str] | None, repo_fail_on: str | None, baseline: Mapping[str, Any] | None
) -> list[str]:
    """Why the clamp used defaults (decision (c)): an older baseline records no tools or no
    fail_on, so the rule failed closed. Only when the head's file tried to set that key."""
    if baseline is None:
        return []
    out = []
    if repo_tools is not None and not _recorded_tools(baseline):
        out.append(NO_TOOLS_RECORDED)
    run = baseline.get("run")
    held = run.get("fail_on") if isinstance(run, Mapping) else None
    if repo_fail_on is not None and not (isinstance(held, str) and held in STRICTNESS):
        out.append(NO_FAIL_ON_RECORDED)
    return out


def warnings(items: list[Mapping[str, str]]) -> list[str]:
    """AD-240: one clear stderr line per clamp. Removed tools share one line, added opt-in tools
    another; every other entry has its own line (see `warning`)."""
    from assay.scope import printable

    out: list[str] = []
    gone = [printable(i["value"]) for i in items if i["key"] == "tools" and i["reason"] == BASE_HAD]
    if gone:
        out.append(
            f"assay: warning: head tools list ignored: the baseline run had {', '.join(gone)} "
            "(head removed them)"
        )
    extra = [
        printable(i["value"]) for i in items if i["key"] == "tools" and i["reason"] == OPT_IN_ADDED
    ]
    if extra:
        out.append(
            f"assay: warning: head tools list ignored: {', '.join(extra)} added by the head "
            "(opt-in, not in the baseline run)"
        )
    out.extend(
        warning(i)
        for i in items
        if not (i["key"] == "tools" and i["reason"] in (BASE_HAD, OPT_IN_ADDED))
    )
    return out


def warning(item: Mapping[str, str]) -> str:
    """The stderr line for one ignored or clamped entry (criterion 7)."""
    from assay.scope import printable

    if item["key"] == "run":
        return (
            f"assay: warning: the repository's run recipe ({printable(item['value'])}) is not used "
            f"unless you ask: dynamic tools are skipped ({item['reason']}). It builds and starts "
            f"the repository's code; {RECIPE_FLAG} uses it, only for code you trust"
        )
    why = f"ignored by {FLAG}" if item["reason"] == FLAG else item["reason"]
    return (
        f"assay: warning: the repository's assay.yaml {item['key']} {printable(item['value'])} "
        f"is {why}: using {printable(item['effective'])}"
    )


def notice(ignored: list[Mapping[str, str]]) -> str:
    """The one terminal summary line."""
    return f"config ignored from the repository's assay.yaml: {len(ignored)} entries"


def config_inside(config: Path, target: Path) -> bool:
    """Whether the target decides what `config` says or where its recipe starts: the file, or the
    folder it is named in (a link in the target to a file outside it), is inside the target."""
    config, target = config.expanduser(), target.expanduser().resolve()
    return any(p.is_relative_to(target) for p in (config.resolve(), config.parent.resolve()))
