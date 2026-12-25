"""What every tool adapter receives and returns."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from assay.model import Finding
from assay.redact import Redactor, mask_secrets
from assay.runner import Outcome, Runner
from assay.scope import Scope
from assay.supply_chain.http import Http

_VERSION = re.compile(r"v?(\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.]+)?)")


HISTORY_REFS = ("all", "head")


def history_note(refs: str) -> str:
    """The ledger line for which refs a history scan covers (never silent about narrowing)."""
    if refs == "head":
        return "history: HEAD only (--history-refs head; other branches and tags are not read)"
    return "history: all refs"


SHALLOW_RULE = "secret-history-shallow"


def shallow_history(ctx: ToolContext, tool: str) -> tuple[str | None, Finding | None]:
    """AD-283: (the note replacing `history: all refs`, the finding when only 1 commit was read)
    for a history scan of a shallow clone; (None, None) for a full repository."""
    from assay.git_safety import shallow_commits
    from assay.model import Source, finding_id

    n = shallow_commits(ctx.target, ctx.runner, ctx.history_refs)
    if n is None:
        return None, None
    note = f"history: shallow clone, {n} commit(s) scanned (use fetch-depth: 0)"
    if n != 1:
        return note, None
    return note, Finding(
        id=finding_id("secret", [".", SHALLOW_RULE, None]),
        kind="secret",
        severity="info",
        state="needs_validation",
        title="The history scanned is one commit (shallow clone): older secrets were not read",
        rule_id=SHALLOW_RULE,
        sources=[Source(tool, SHALLOW_RULE)],
        location={"path": ".", "line": None},
        evidence="the checkout holds 1 commit; fetch the full history (fetch-depth: 0) to scan it",
    )


@dataclass
class ToolContext:
    target: Path
    is_git: bool
    history: bool
    verification: bool
    active: bool
    runner: Runner
    redactor: Redactor
    workdir: Path
    # the supply-chain stage talks HTTPS itself: an injected fetcher, and the few environment
    # values it may use (GITHUB_TOKEN). Never passed to a tool binary.
    http: Http | None = None
    env: Mapping[str, str] = field(default_factory=dict)
    # supply-chain code analysis (S3): downloads and reads every package of a supported
    # ecosystem. Off by default here; `Deps.code_analysis` turns it on for a real scan.
    code_analysis: bool = False
    cache_dir: Path | None = None  # None: ~/.cache/assay/supply-chain (see code.cache)
    # dependency-policy: a `supply_chain.policy.settings.PolicySettings` (None: the stage is off,
    # the default here as for `code_analysis`) and the run clock (None: the wall clock)
    dependency_policy: Any = None
    clock: Callable[[], datetime] | None = None
    scope: Scope = field(default_factory=Scope)  # which paths the static stage reads
    # agent-config S5: the operator's MCP allowlist (a policy object); None: no allowlist
    agent_policy: Any = None
    # which refs the secret tools read when they scan history: "all" (every ref, the tools'
    # default) or "head" (only the commits reachable from HEAD; opt-in, trial finding 3)
    history_refs: str = "all"
    # head-config-trust (AD-236): run the tools as if the repository's own config and ignore files
    # were absent, where a tool allows it (a baseline run or --untrusted-repo-config)
    harden_tool_config: bool = False
    # AD-239: also pass Semgrep's internal `--x-ignore-semgrepignore-files` (pinned version only)
    semgrep_ignore_off: bool = False
    opengrep_ignore_off: bool = False  # AD-256
    # AD-279: (pass the internal ignore flag to turn the engine's built-in default ignore off, a
    # loud note when that default is in effect); decided once per run by `sg_coverage.default_plan`
    semgrep_default: tuple[bool, str | None] = (False, None)
    opengrep_default: tuple[bool, str | None] = (False, None)
    # the `--version` of Semgrep / Opengrep, read once per run by the orchestrator
    engine_version: dict[str, str | None] = field(default_factory=dict)
    # app-controls S1 (AD-296, AD-297): the effective CodeQL suite and Semgrep rulesets, decided
    # once per run by `assay.rules` (the repository may only broaden / add)
    codeql_suite: str = "security-extended"
    semgrep_rulesets: list[str] = field(default_factory=lambda: ["p/default", "p/owasp-top-ten"])
    # app-controls S3a: the controls settings after head-config-trust (a `controls.trust.Settings`),
    # and the runs that finished before this stage (the stage reads CodeQL and Semgrep findings)
    controls: Any = None
    # sbom-licences S2 (AD-313): the `licenses` policy after head-config-trust (a `Policy`)
    licenses: Any = None
    # osv-native S4: `online` or `offline` (the global config only); offline opens no socket
    osv_mode: str = "online"
    prior_runs: list[Any] = field(default_factory=list)
    # scan-speed S1: the cores this tool may use while others run (`assay.speed.budget`): Semgrep
    # and Opengrep `--jobs`, CodeQL `--threads`. None: the tool's own default (a lone tool)
    threads: int | None = None
    # scan-speed-3 S1: worker processes for supply-chain's pure-Python file rules (0: in-thread)
    rule_workers: int = 0
    # scan-speed S2: `assay.speed.cache.ToolCache` (CodeQL's adapter uses it; the runner-level tools
    # get a `CachingRunner` in `ctx.runner` instead). None: no cache
    cache: Any = None
    # scan-speed S4: a narrowed scope for named tools only (Semgrep, Opengrep under --incremental)
    tool_scopes: dict[str, Any] = field(default_factory=dict)
    trivy_offline: bool = False  # scan-speed S3: `--trivy-offline`


@dataclass
class ToolRun:
    """One tool's run: a status per kind it covers, the findings, and its raw output."""

    tool: str
    kinds: list[str]
    status: str = "ran"
    reason: str | None = None
    notes: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    # findings about the repository itself (AD-273), not about a kind the tool covers: kept when
    # the tool ran, whatever the kind and the path scope say
    unfiltered: list[Finding] = field(default_factory=list)
    version: str | None = None
    raw_out: str = ""
    # a failed run whose findings are still trustworthy (supply-chain advisories, AD-088)
    keep_findings: bool = False
    raw_err: str = ""
    # extra files for the run directory: relative path -> text (e.g. supply-chain/inventory.json)
    artifacts: dict[str, str] = field(default_factory=dict)
    # per-kind status when one invocation covers kinds differently (else `status` for all)
    kind_status: dict[str, tuple[str, str | None]] = field(default_factory=dict)
    # app-controls S3a: the additive `controls` block of findings.json, from the controls stage
    controls: dict[str, Any] | None = None
    # osv-native: the supply-chain stage's inventory object, so `osv` does not read the files twice
    inventory: Any = None

    def fail(self, reason: str) -> ToolRun:
        self.status = "failed"
        self.reason = reason
        self.findings = []
        return self

    def fail_partial(
        self, reason: str, findings: list[Finding], unreadable: bool = False
    ) -> ToolRun:
        """A failed run that keeps what its parser could read (AD-285); status stays `failed`."""
        self.status = "failed"
        self.reason = reason
        self.findings = findings
        self.keep_findings = True
        self.notes.append(
            f"kept {len(findings)} partial finding(s)"
            + (": output unreadable" if unreadable else "")
        )
        return self

    def skip(self, reason: str) -> ToolRun:
        self.status = "skipped"
        self.reason = reason
        self.findings = []
        return self


def parse_version(text: str) -> str | None:
    match = _VERSION.search(text or "")
    return match.group(1) if match else None


def version_of(
    runner: Runner, argv: list[str], parse: Callable[[str], str | None] = parse_version
) -> str | None:
    out: Outcome = runner(argv, timeout=60)
    if out.missing or out.rc != 0:
        return None
    return parse(out.stdout + "\n" + out.stderr)


# lines a tool prints after its error that carry no cause (Docker Desktop's build link)
_TRAILING_HINTS = ("View build details:", "What's next:")


def failure_reason(binary: str, out: Outcome) -> str:
    """Why a run failed, naming the binary. The caller masks it before it is written."""
    if out.missing:
        return f"{binary} is not installed (binary `{binary}` not found on PATH)"
    if out.timed_out:
        return f"{binary} timed out"
    # stdout carries findings (trufflehog, gitleaks, trivy, semgrep, nuclei...), so a cut line can
    # hold a raw secret: only stderr is ever quoted, masked and cut
    lines = [x.strip() for x in (out.stderr or "").splitlines() if x.strip()]
    lines = [x for x in lines if not x.startswith(_TRAILING_HINTS)] or lines
    if not lines:
        return f"{binary} exited {out.rc} with no error output"
    return f"{binary} exited {out.rc}: {mask_secrets(lines[-1])[:200]}"


def relative(path: str, root: Path) -> str:
    for base in {str(root).rstrip("/") + "/", str(root.resolve()).rstrip("/") + "/"}:
        if path.startswith(base):
            return path[len(base) :]
    return path.removeprefix("./")
