"""exploit-narrative test doubles: a real scan over a throwaway tree (fake semgrep), a fake driver
that calls the real attack tools, no model and no network."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

from assay.attack.run import AttackDeps
from assay.attack.tools import AttackTools
from assay.cli import run_scan
from assay.config import ScanOptions
from assay.model import Finding, Source
from assay.scan import Deps
from assay.tools.base import ToolRun
from tests.conftest import FakeRunner
from tests.test_sc_s5 import FakeDriver, FakeEndpoint

HUNT_BLOCK = (
    "hunt:\n  driver: openai\n  model: qwen3:8b\n  max_minutes: 5\n  max_steps: 10\n"
    "  base_url: http://localhost:1/v1\n"
)
GOOD = {
    "preconditions": ["the request reaches /run", "the name parameter is not validated"],
    "attacker_input": "the `name` query parameter",
    "example_payload": "; id",
    "effect": "the server runs the extra command and returns its output",
    "fix": "pass an argument list to subprocess and never use shell=True",
}
APP = "\n".join(f"line {n}" for n in range(1, 101)) + "\n"


def fid(n: int) -> str:
    return f"{n:016x}"


def finding(
    n: int,
    kind: str = "sast",
    severity: str = "high",
    path: str = "app.py",
    line: int | None = 20,
    evidence: str = "os.system(name)",
    title: str | None = None,
) -> Finding:
    location: dict[str, Any] = {"path": path}
    if line is not None:
        location["line"] = line
    return Finding(
        fid(n),
        kind,
        severity,
        "needs_validation",
        title or f"finding {n}",
        f"rule.{n}",
        [Source("semgrep", f"rule.{n}")],
        location,
        evidence=evidence,
    )


class Env:
    """A target tree with `assay.yaml`, a source file and one scan that wrote `findings.json`."""

    def __init__(
        self, tmp_path: Path, findings: list[Finding], files: dict[str, str] | None = None
    ):
        self.target = tmp_path / "target"
        self.target.mkdir()
        (self.target / "assay.yaml").write_text(HUNT_BLOCK)
        for name, text in (files if files is not None else {"app.py": APP}).items():
            path = self.target / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        self.out = tmp_path / "out" / "findings.json"
        found = [f for f in findings if f.kind in ("sast", "iac")]
        extra = [f for f in findings if f.kind not in ("sast", "iac")]

        def fake(_ctx: Any) -> ToolRun:
            return ToolRun("semgrep", ["sast", "iac"], findings=list(found))

        opts = ScanOptions(target=str(self.target), out=self.out, tools=["semgrep"])
        deps = Deps(
            runner=FakeRunner(),
            static_tools=[("semgrep", ["sast", "iac"], fake)],
            cache_dir=tmp_path / "cache",
        )
        run_scan(opts, {"tools"}, deps, stdout=io.StringIO(), stderr=io.StringIO())
        if extra:  # kinds the fake scanner does not produce are added to the written document
            doc = self.doc()
            doc["findings"] += [f.to_json() for f in extra]
            self.out.write_text(json.dumps(doc))

    def doc(self) -> dict[str, Any]:
        return json.loads(self.out.read_text())


def attack_deps(script: Any, cost: float | None = 0.0):
    made: list[FakeDriver] = []

    def factory(settings: Any, sink: Any) -> FakeDriver:
        d = FakeDriver(script, cost)
        made.append(d)
        return d

    deps = AttackDeps(
        env={}, which=lambda b: f"/bin/{b}", driver_factory=factory, endpoint_factory=FakeEndpoint
    )
    deps.made = made  # type: ignore[attr-defined]
    return deps


def narrate_all(**over: Any):
    def script(tools: AttackTools, _drv: Any) -> None:
        for finding_id in list(tools.findings):
            tools.record_attack(finding_id, **{**GOOD, **over})

    return script


def strip_attack(doc: dict[str, Any]) -> dict[str, Any]:
    """The document without the two additive keys, to compare before and after (criterion 9)."""
    out = json.loads(json.dumps(doc))
    for f in out["findings"]:
        f.pop("attack", None)
    out["run"].pop("attack", None)
    return out
