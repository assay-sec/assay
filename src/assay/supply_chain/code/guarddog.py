"""GuardDog (door 3): `guarddog <ecosystem> scan <dir> --output-format json`.

Pinned at 3.2.0, installed on its own (`uv tool install guarddog==3.2.0`, or its own virtual
environment in the image like Semgrep), never in Assay's dependencies. It supports npm, PyPI,
Go, RubyGems and crates.io (`guarddog --help`: commands `npm pypi go rubygems crates`).

Signals come from the report's `risks` (the threat rules that fired, with `threat_location`
`file:line` and the matched code) and from any non-`capability-` entry of `results`. The
`capability-*` rules describe what code *can* do (read a file, open a socket), which most
packages do, so they are not signals on their own.

Not found on PATH: the analysis is skipped for those ecosystems with a note (the advisory part
of the stage still runs). GuardDog's own start-up contacts packages.ecosyste.ms to refresh its
typosquatting list; that traffic is GuardDog's and its failure is not a failure of the scan.

GuardDog reads each package inside a kernel sandbox (Landlock on Linux) and refuses to scan
without one. Some kernels have none, for example the virtual machine of Docker Desktop. Assay never
passes `--no-sandbox`, because the packages are the untrusted input: the analysis is skipped with
the reason, like a GuardDog that is not installed."""

from __future__ import annotations

import re
from typing import Any

from assay.jsonguard import loads
from assay.runner import Runner
from assay.supply_chain.code.api import AnalyzerResult, Job, Signal, register_analyzer
from assay.supply_chain.model import CARGO, GO, NPM, PYPI, RUBYGEMS

GUARDDOG_VERSION = "3.2.0"
SUBCOMMANDS = {NPM: "npm", PYPI: "pypi", GO: "go", RUBYGEMS: "rubygems", CARGO: "crates"}
SCAN_TIMEOUT_S = 300
NO_SANDBOX = "Kernel-level sandbox is not available"  # guarddog/cli.py, 3.2.0
SANDBOX_SKIP = (
    "not run: this kernel does not offer the sandbox it needs (Landlock), as in Docker Desktop"
)
_LOCATION = re.compile(r"^(.*):(\d+)$")


def parse_report(text: str) -> list[Signal]:
    """The pure parser: GuardDog's JSON to signals. Raises ValueError on anything else."""
    try:
        doc = loads(text)
    except ValueError as exc:
        raise ValueError(f"not JSON: {exc}") from exc
    if not isinstance(doc, dict) or "results" not in doc:
        raise ValueError("no `results` in the report")
    out: list[Signal] = []
    seen: set[tuple[str, str]] = set()

    def add(rule: str, location: str, message: str, code: str) -> None:
        m = _LOCATION.match(location or "")
        file, line = (m.group(1), int(m.group(2))) if m else (location or "", None)
        key = (rule, file)
        if key in seen:
            return
        seen.add(key)
        out.append(Signal(f"guarddog-{rule}", file, line, message, code or "", "guarddog"))

    for risk in doc.get("risks") or []:
        if isinstance(risk, dict) and risk.get("threat_rule"):
            add(
                str(risk["threat_rule"]),
                str(risk.get("threat_location") or risk.get("file_path") or ""),
                str(risk.get("threat_description") or risk.get("name") or ""),
                str(risk.get("threat_code") or ""),
            )
    results: dict[str, Any] = doc.get("results") or {}
    for rule, hits in results.items():
        if rule.startswith("capability-") or not isinstance(hits, list):
            continue
        for hit in hits:
            if isinstance(hit, dict):
                add(
                    rule,
                    str(hit.get("location") or ""),
                    str(hit.get("message") or rule),
                    str(hit.get("code") or ""),
                )
    return out


class GuardDog:
    name = "guarddog"

    def __init__(self, binary: str = "guarddog") -> None:
        self.binary = binary

    def applies(self, ecosystem: str) -> bool:
        return ecosystem in SUBCOMMANDS

    def version(self, runner: Runner) -> str:
        out = runner([self.binary, "--version"], timeout=60)
        if out.missing or out.rc != 0:
            return "missing"
        m = re.search(r"\d+\.\d+\.\d+", out.stdout + out.stderr)
        return m.group(0) if m else "unknown"

    def analyze(self, job: Job) -> AnalyzerResult:
        sub = SUBCOMMANDS[job.dep.ecosystem]
        argv = [self.binary, sub, "scan", str(job.root), "--output-format", "json"]
        out = job.runner(argv, timeout=SCAN_TIMEOUT_S)
        if out.missing:
            return AnalyzerResult(skipped="guarddog is not installed (not found on PATH)")
        if out.timed_out:
            raise RuntimeError("guarddog timed out")
        if out.rc != 0 and not out.stdout.strip() and NO_SANDBOX in out.stderr:
            return AnalyzerResult(skipped=SANDBOX_SKIP)
        try:
            return AnalyzerResult(parse_report(out.stdout))
        except ValueError as exc:
            tail = (out.stderr.strip().splitlines() or [""])[-1][:200]
            raise RuntimeError(f"guarddog exited {out.rc}: {exc} {tail}".strip()) from exc


register_analyzer(GuardDog())
