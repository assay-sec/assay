"""`assay bench`: run the pinned benchmark cases through the normal scan path and compare each
`findings.json` with the case's `expected` list (criteria 41-47, 52).

The case file format is door 6 of the plan. Matching and recall are pure functions: a finding
matches an expected item when it has the same `kind` and satisfies every `match` key; neither
`rule_id` nor the line is ever looked at for SAST and DAST."""

from __future__ import annotations

import io
import json
import re
import shutil
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from assay import __version__
from assay.config import CONFIG_NAME, HuntConfig, RunRecipe, ScanOptions, UsageError, load_config
from assay.jsonguard import yaml_load
from assay.model import KINDS
from assay.noise import guard as noise_guard

CASE_FILE = "case.yaml"
EXIT_OK = 0
EXIT_MISSING = 1
EXIT_USAGE = 2
EXIT_NOT_RUN = 3

MATCH_KEYS: dict[str, tuple[str, ...]] = {
    "sca": ("package", "advisory"),
    "image": ("package", "advisory"),
    "secret": ("path",),
    "sast": ("cwe", "path"),
    "iac": ("path",),
    "dast": ("cwe", "url_path"),
}
# Optional keys, checked only when given. Trivy's misconfiguration output carries no CWE, so an
# `iac` item is keyed by `path` and may add Trivy's own check id as `rule_id` or a `cwe` (AD-022).
# A `dast` item may pin the tool's `rule_id` (AD-158), so a generic CWE on a URL is not enough.
OPTIONAL_KEYS: dict[str, tuple[str, ...]] = {"iac": ("cwe", "rule_id"), "dast": ("rule_id",)}
_SHA = re.compile(r"^[0-9a-f]{40}$")


class Expected(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: str
    match: dict[str, str]
    needs: Literal["hunter"] | None = None  # door 9: only `assay bench --hunt` counts this item

    @model_validator(mode="after")
    def _keys(self) -> Expected:
        if self.kind not in MATCH_KEYS:
            raise ValueError(f"unknown kind {self.kind!r}; valid kinds: {', '.join(KINDS)}")
        required = set(MATCH_KEYS[self.kind])
        allowed = required | set(OPTIONAL_KEYS.get(self.kind, ()))
        if not required <= set(self.match) <= allowed:
            raise ValueError(
                f"kind {self.kind} needs match keys {', '.join(MATCH_KEYS[self.kind])}"
                + (
                    f" (optional: {', '.join(OPTIONAL_KEYS[self.kind])})"
                    if self.kind in OPTIONAL_KEYS
                    else ""
                )
            )
        return self

    def name(self) -> str:
        order = MATCH_KEYS[self.kind] + OPTIONAL_KEYS.get(self.kind, ())
        return f"{self.kind} " + " ".join(f"{k}={self.match[k]}" for k in order if k in self.match)


class Forbidden(BaseModel):
    """AD-449 (door 4): a finding that must NOT appear. Same `kind`, `match` and `needs` as
    `expected`, but `match` may hold any subset of the kind's keys, including none (any finding
    of the kind)."""

    model_config = ConfigDict(extra="forbid")
    kind: str
    match: dict[str, str] = Field(default_factory=dict)
    needs: Literal["hunter"] | None = None

    @model_validator(mode="after")
    def _keys(self) -> Forbidden:
        if self.kind not in MATCH_KEYS:
            raise ValueError(f"unknown kind {self.kind!r}; valid kinds: {', '.join(KINDS)}")
        allowed = set(MATCH_KEYS[self.kind]) | set(OPTIONAL_KEYS.get(self.kind, ()))
        unknown = sorted(set(self.match) - allowed)
        if unknown:
            raise ValueError(
                f"unknown match key {', '.join(unknown)} for kind {self.kind}; "
                f"allowed: {', '.join(sorted(allowed))}"
            )
        return self

    def name(self) -> str:
        order = MATCH_KEYS[self.kind] + OPTIONAL_KEYS.get(self.kind, ())
        keys = " ".join(f"{k}={self.match[k]}" for k in order if k in self.match)
        return f"{self.kind} {keys}".strip()


class LocalSource(BaseModel):
    """AD-450 (door 5): a target that lives inside the case directory (a clean app written for
    this repository), instead of a pinned clone."""

    model_config = ConfigDict(extra="forbid")
    path: str

    @field_validator("path")
    @classmethod
    def _inside(cls, value: str) -> str:
        parts = Path(value).parts
        if not value or Path(value).is_absolute() or ".." in parts:
            raise ValueError("must be a relative path inside the case directory (no '..')")
        return value


class BenchCase(BaseModel):
    model_config = ConfigDict(extra="forbid")
    repo: str | None = None
    commit: str | None = None
    source: LocalSource | None = None
    run: RunRecipe
    expected: list[Expected] = Field(default_factory=list)
    forbidden: list[Forbidden] = Field(default_factory=list)

    @model_validator(mode="after")
    def _shape(self) -> BenchCase:
        pinned = self.repo is not None and self.commit is not None
        if (self.repo is None) != (self.commit is None):
            raise ValueError("repo and commit go together")
        if pinned == (self.source is not None):
            raise ValueError("give either repo and commit or source, not both and not neither")
        if not self.expected and not self.forbidden:
            raise ValueError("expected needs at least one item (or give forbidden items)")
        return self

    @field_validator("repo")
    @classmethod
    def _repo(cls, value: str) -> str:
        if not value.startswith("https://"):
            raise ValueError("must be an https git URL")
        return value

    @field_validator("commit")
    @classmethod
    def _commit(cls, value: str) -> str:
        if not _SHA.match(value):
            raise ValueError("must be a full 40-character lowercase sha")
        return value


@dataclass(frozen=True)
class CaseRef:
    name: str
    directory: Path
    case: BenchCase


def case_names(root: Path) -> list[str]:
    if not root.is_dir():
        return []
    return sorted(p.name for p in root.iterdir() if (p / CASE_FILE).is_file())


def load_case(directory: Path) -> BenchCase:
    path = directory / CASE_FILE
    try:
        raw: Any = yaml_load(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise UsageError(f"{path}: cannot read: {exc.strerror}") from exc
    except yaml.YAMLError as exc:
        raise UsageError(f"{path} is not valid YAML") from exc
    if not isinstance(raw, dict):
        raise UsageError(f"{path}: must be a mapping")
    try:
        case = BenchCase.model_validate(raw)
    except ValidationError as exc:
        err = exc.errors()[0]
        where = ".".join(str(p) for p in err["loc"]) or "(top level)"
        raise UsageError(f"{path}: {where}: {err['msg']}") from exc
    if case.source is not None:
        root = directory.resolve()
        target = (root / case.source.path).resolve()
        if not target.is_dir() or not target.is_relative_to(root):
            raise UsageError(
                f"{path}: source.path: no such directory inside the case: {case.source.path}"
            )
    return case


def scan_target(ref: CaseRef) -> tuple[str, str | None]:
    """What the scan is given: the case's own folder for a local source (no clone, no ref), else
    the pinned URL and commit."""
    case = ref.case
    if case.source is not None:
        return str((ref.directory.resolve() / case.source.path).resolve()), None
    assert case.repo is not None
    return case.repo, case.commit


def select_cases(root: Path, wanted: str | None) -> list[CaseRef]:
    """Validate and return the cases to run: all of them, or the one named by `--case`."""
    names = case_names(root)
    if wanted is not None and wanted not in names:
        raise UsageError(f"unknown case {wanted!r}; valid cases: {', '.join(names) or '(none)'}")
    if not names:
        raise UsageError(f"no benchmark cases in {root}")
    chosen = [wanted] if wanted is not None else names
    return [CaseRef(n, root / n, load_case(root / n)) for n in chosen]


# ---- matching and recall: pure ----------------------------------------------------------


def _cwe_norm(value: str) -> str:
    text = str(value).strip().upper()
    digits = text.removeprefix("CWE-").lstrip("0")
    return f"CWE-{digits}" if digits.isdigit() else text


def _path_norm(value: object) -> str:
    return str(value or "").removeprefix("./").lstrip("/")


def _url_path(url: object) -> str:
    return urlsplit(str(url or "")).path or "/"


def matches(expected: Expected | Forbidden, finding: dict[str, Any]) -> bool:
    """Door 6: same kind and every match key satisfied."""
    if finding.get("kind") != expected.kind:
        return False
    loc = finding.get("location") or {}
    refs = finding.get("references") or {}
    for key, want in expected.match.items():
        if key == "package":
            ok = loc.get("package") == want
        elif key == "advisory":
            ok = want in (refs.get("cve"), finding.get("rule_id"))
        elif key == "path":
            ok = _path_norm(loc.get("path")) == _path_norm(want)
        elif key == "url_path":
            ok = _url_path(loc.get("url")) == _url_path(want)
        elif key == "rule_id":
            ok = finding.get("rule_id") == want
        elif key == "cwe":
            ok = _cwe_norm(want) in {_cwe_norm(c) for c in refs.get("cwe") or []}
        else:
            ok = False
        if not ok:
            return False
    return True


@dataclass
class KindResult:
    expected: int = 0
    found: int = 0
    missing: list[str] = field(default_factory=list)
    outside: int = 0
    covered: bool = True  # a tool of this kind ran

    @property
    def recall(self) -> float | None:
        return self.found / self.expected if self.expected else None

    def to_json(self) -> dict[str, Any]:
        return {
            "expected": self.expected,
            "found": self.found,
            "missing": list(self.missing),
            "outside": self.outside,
            "recall": self.recall,
            "covered": self.covered,
        }


def compare(
    expected: list[Expected], findings: list[dict[str, Any]], ran_kinds: set[str] | None = None
) -> dict[str, KindResult]:
    """Per kind: how many expected items were found, which were not, and how many findings of
    that kind are on no expected item. Findings outside the list never lower recall."""
    kinds = {e.kind for e in expected} | {f.get("kind") for f in findings}
    out: dict[str, KindResult] = {}
    for kind in (k for k in KINDS if k in kinds):
        items = [e for e in expected if e.kind == kind]
        of_kind = [f for f in findings if f.get("kind") == kind]
        result = KindResult(expected=len(items))
        for item in items:
            if any(matches(item, f) for f in of_kind):
                result.found += 1
            else:
                result.missing.append(item.name())
        result.outside = sum(1 for f in of_kind if not any(matches(e, f) for e in items))
        result.covered = ran_kinds is None or kind in ran_kinds
        out[kind] = result
    return out


def total_recall(results: dict[str, KindResult]) -> float | None:
    expected = sum(r.expected for r in results.values())
    found = sum(r.found for r in results.values())
    return found / expected if expected else None


# ---- running ----------------------------------------------------------------------------


@dataclass
class CaseOutcome:
    name: str
    ran: bool
    reason: str | None = None
    gate_exit: int | None = None  # informational only (criterion 47)
    kinds: dict[str, KindResult] = field(default_factory=dict)
    tools: list[dict[str, Any]] = field(default_factory=list)
    hunter: HunterResult | None = None
    noise: noise_guard.Guard | None = None  # S5: the zero-loss guard
    forbidden: list[str] = field(default_factory=list)  # scan findings on a forbidden item
    forbids: bool = False  # the case lists forbidden items

    @property
    def missing(self) -> int:
        return sum(len(r.missing) for r in self.kinds.values())

    @property
    def forbidden_total(self) -> int:
        """Forbidden findings of the scan plus those of the hunts that ran (AD-451)."""
        return len(self.forbidden) + (len(self.hunter.forbidden_hits) if self.hunter else 0)

    @property
    def lost(self) -> int:
        """Expected findings that were found but collapsed as `likely_noise` (S5, criterion 44)."""
        return len(self.noise.lost) if self.noise else 0

    def to_json(self) -> dict[str, Any]:
        recall = total_recall(self.kinds)
        return {
            "ran": self.ran,
            "reason": self.reason,
            "gate_exit": self.gate_exit,
            "recall": recall,
            "expected": sum(r.expected for r in self.kinds.values()),
            "found": sum(r.found for r in self.kinds.values()),
            "kinds": {k: r.to_json() for k, r in self.kinds.items()},
            "tools": self.tools,
            **({"forbidden": list(self.forbidden)} if self.forbids else {}),
            **({"noise": self.noise.to_json()} if self.noise else {}),
            **({"hunter": self.hunter.to_json()} if self.hunter else {}),
        }

    def line(self) -> str:
        if not self.ran:
            return f"{self.name}: did not run - {self.reason}"
        recall = total_recall(self.kinds)
        parts = " ".join(f"{k} {r.found}/{r.expected}" for k, r in self.kinds.items() if r.expected)
        outside = sum(r.outside for r in self.kinds.values())
        shown = "n/a" if recall is None else f"{recall:.2f}"
        noise = (
            f"; noise {self.noise.collapsed}/{self.noise.total}; lost to noise {self.lost}"
            if self.noise
            else ""
        )
        hunted = self.hunter.forbidden_corroborated if self.hunter else 0
        forbids = (
            f"; forbidden hits {self.forbidden_total} (corroborated {hunted})"
            if self.forbids
            else ""
        )
        return (
            f"{self.name}: recall {shown} ({parts}); missing {self.missing}; "
            f"outside the list {outside}{noise}{forbids}"
        )


ScanRunner = Callable[[ScanOptions], int]


def _ran_kinds(document: dict[str, Any]) -> set[str]:
    return {c["kind"] for c in document.get("coverage", []) if c.get("status") == "ran"}


def expected_guard(items: list[Expected], document: dict[str, Any]) -> noise_guard.Guard:
    """S5 (criteria 43-45): the hint of every finding each expected item matches, from the
    recorded `finding.noise` (classified in memory for an older scan)."""
    return noise_guard.check(
        [(e.name(), lambda f, e=e: matches(e, dict(f))) for e in items], document
    )


def run_case(ref: CaseRef, out_root: Path, scan: ScanRunner, active: bool = False) -> CaseOutcome:
    """One case through the same scan path as `assay scan`: git URL, pinned commit, the case's
    recipe with its paths resolved from the case directory. The scan removes its checkout,
    containers, network and volumes itself; `findings.json` and the run directory stay."""
    case_out = out_root / ref.name
    shutil.rmtree(case_out, ignore_errors=True)  # never read a result an earlier run left behind
    out = case_out / "findings.json"
    target, pin = scan_target(ref)
    opts = ScanOptions(target=target, ref=pin, out=out)
    opts.recipe = ref.case.run
    opts.recipe_root = ref.directory.resolve()
    opts.verification = False  # TruffleHog contacts no provider
    opts.active = active
    try:
        code = scan(opts)
    except Exception as exc:  # a crash is a case that did not run
        return CaseOutcome(ref.name, False, f"scan crashed: {exc}")
    if not out.is_file():
        return CaseOutcome(ref.name, False, f"no findings.json written (scan exit {code})")
    try:
        document = json.loads(out.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return CaseOutcome(ref.name, False, f"findings.json unreadable: {exc}")
    ran = _ran_kinds(document)
    gate_items = [e for e in ref.case.expected if e.needs is None]  # criterion 45
    results = compare(gate_items, document.get("findings", []), ran)
    blind = [k for k, r in results.items() if r.expected and not r.covered]
    outcome = CaseOutcome(
        ref.name, True, None, document.get("run", {}).get("exit_code"), results,
        document.get("tools", []), None, expected_guard(gate_items, document),
    )  # fmt: skip
    outcome.forbids = bool(ref.case.forbidden)
    findings = document.get("findings", [])
    outcome.forbidden = [  # AD-449: a scan finding on an item with no `needs`
        f.name()
        for f in ref.case.forbidden
        if f.needs is None and any(matches(f, x) for x in findings)
    ]
    if blind:
        outcome.ran = False
        outcome.reason = f"no tool ran for kind {', '.join(blind)}"
    return outcome


# ---- the hunter pass (door 9, criteria 44-50) ------------------------------------------

HUNT_CEILING_USD = 20.0  # criterion 50: above this the run needs `--yes`
HUNTER = "hunter"


@dataclass(frozen=True)
class HuntJob:
    findings: Path  # the scan's findings.json (its run directory sits beside it)
    out: Path  # where the hunt writes its findings.json
    config: Path  # a generated assay.yaml: the case's `run` block plus the bench `hunt` block
    tasks: bool = False  # AD-459: the queue and free task; False: the forced open hunt (AD-399)


HuntRunner = Callable[[HuntJob], int]


@dataclass
class HunterRun:
    status: str  # ran | failed
    reason: str | None = None
    found: list[str] = field(default_factory=list)
    outside: list[str] = field(default_factory=list)
    candidates: int = 0
    discarded: int = 0
    cost_usd: float | None = None
    forbidden_hits: list[str] = field(default_factory=list)  # hunter findings on a forbidden item
    forbidden_corroborated: int = 0  # of those, the ones whose `poc.oracle.result` is corroborated

    @property
    def false_positives_per_100_candidates(self) -> float | None:
        """Criterion 26: null when no candidate was made or the hunt did not run."""
        if self.status != "ran" or not self.candidates:
            return None
        return 100 * len(self.forbidden_hits) / self.candidates

    def to_json(self) -> dict[str, Any]:
        return {
            "forbidden_hits": list(self.forbidden_hits),
            "forbidden_corroborated": self.forbidden_corroborated,
            "false_positives_per_100_candidates": self.false_positives_per_100_candidates,
            "status": self.status,
            "reason": self.reason,
            "found": list(self.found),
            "outside": list(self.outside),
            "candidates": self.candidates,
            "discarded": self.discarded,
            "cost_usd": self.cost_usd,
        }


@dataclass
class HunterResult:
    expected: list[str]
    runs: list[HunterRun] = field(default_factory=list)
    mode: str = "open"  # AD-459: `open` or `tasks`; scores of the two are never mixed silently

    def runs_found(self, name: str) -> int:
        return sum(1 for r in self.runs if name in r.found)

    @property
    def found(self) -> list[str]:
        """Expected items found in at least one run."""
        return [n for n in self.expected if self.runs_found(n)]

    @property
    def missing(self) -> list[str]:
        return [n for n in self.expected if not self.runs_found(n)]

    @property
    def discarded(self) -> int:
        return sum(r.discarded for r in self.runs)

    @property
    def outside(self) -> int:
        return sum(len(r.outside) for r in self.runs)

    @property
    def cost_usd(self) -> float:
        return sum(r.cost_usd or 0.0 for r in self.runs)

    @property
    def forbidden_hits(self) -> list[str]:
        return [h for r in self.runs for h in r.forbidden_hits]

    @property
    def forbidden_corroborated(self) -> int:
        return sum(r.forbidden_corroborated for r in self.runs)

    @property
    def false_positives_per_100_candidates(self) -> float | None:
        ran = [r for r in self.runs if r.status == "ran"]
        candidates = sum(r.candidates for r in ran)
        return 100 * sum(len(r.forbidden_hits) for r in ran) / candidates if candidates else None

    def to_json(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "expected": len(self.expected),
            "found": len(self.found),
            "missing": self.missing,
            "per_expected": {n: f"{self.runs_found(n)}/{len(self.runs)}" for n in self.expected},
            "outside": self.outside,
            "discarded": self.discarded,
            "forbidden_hits": self.forbidden_hits,
            "forbidden_corroborated": self.forbidden_corroborated,
            "false_positives_per_100_candidates": self.false_positives_per_100_candidates,
            "cost_usd": self.cost_usd,
            "runs": [r.to_json() for r in self.runs],
        }


def hunter_items(case: BenchCase) -> list[Expected]:
    return [e for e in case.expected if e.needs == HUNTER]


def hunt_ceiling(cases: int, runs: int, max_usd: float | None) -> float:
    """Criterion 50: the most a bench can spend, from the per-hunt ceiling."""
    return cases * runs * (max_usd or 0.0)


def load_hunt_config(path: Path) -> HuntConfig:
    """The `hunt` block of the assay.yaml given to `assay bench --config` (AD-060)."""
    if not path.is_file():
        raise UsageError(f"config not found: {path}")
    cfg = load_config(path)
    if cfg.hunt is None:
        raise UsageError(f"{path}: no `hunt` block")
    return cfg.hunt


def write_hunt_config(ref: CaseRef, hunt: HuntConfig, dest: Path) -> Path:
    """A self-contained config directory for one case: the case files (compose and any
    Dockerfile) plus an assay.yaml with the case's `run` block and the bench `hunt` block."""
    shutil.rmtree(dest, ignore_errors=True)
    shutil.copytree(ref.directory, dest, ignore=shutil.ignore_patterns(CASE_FILE))
    document = {
        "run": ref.case.run.model_dump(mode="json"),
        "hunt": hunt.model_dump(mode="json", exclude_none=True),
    }
    path = dest / CONFIG_NAME
    path.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    return path


def _forbidden_hits(
    mine: list[dict[str, Any]], forbidden: list[Forbidden]
) -> tuple[list[str], int]:
    """The hunter findings on a forbidden item (any `needs`), and how many of them the oracle
    called corroborated (the number the benign twin is meant to push to 0)."""
    hit = [f for f in mine if any(matches(x, f) for x in forbidden)]
    names = [f.get("title") or f.get("id", "?") for f in hit]
    corroborated = sum(
        1 for f in hit if ((f.get("poc") or {}).get("oracle") or {}).get("result") == "corroborated"
    )
    return names, corroborated


def _hunter_run(
    document: dict[str, Any], items: list[Expected], forbidden: list[Forbidden] | None = None
) -> HunterRun:
    entry = next((c for c in document.get("coverage", []) if c.get("tool") == HUNTER), None)
    if entry is None:
        return HunterRun("failed", "no hunter entry in the result")
    mine = [
        f
        for f in document.get("findings", [])
        if any(s.get("tool") == HUNTER for s in f.get("sources", []))
    ]
    cost = entry.get("cost_usd")
    status = entry.get("status", "failed")
    hits, corroborated = _forbidden_hits(mine, forbidden or []) if status == "ran" else ([], 0)
    return HunterRun(
        status,
        entry.get("reason"),
        [e.name() for e in items if any(matches(e, f) for f in mine)],
        [f.get("title") or f.get("id", "?") for f in mine if not any(matches(e, f) for e in items)],
        int(entry.get("candidates") or 0),
        int(entry.get("discarded") or 0),
        float(cost) if cost is not None else None,
        hits,
        corroborated,
    )


def run_hunter(
    ref: CaseRef,
    out_root: Path,
    hunt: HuntRunner,
    config: HuntConfig,
    runs: int,
    tasks: bool = False,
) -> HunterResult:
    """Hunt `runs` times on the case's scan result. A hunt that fails is recorded and never
    changes the bench exit code (criterion 48)."""
    items = hunter_items(ref.case)
    result = HunterResult([e.name() for e in items], mode="tasks" if tasks else "open")
    case_out = out_root / ref.name
    cfg_path = write_hunt_config(ref, config, case_out / "hunt-config")
    for n in range(1, runs + 1):
        out = case_out / f"hunt-{n}" / "findings.json"
        job = HuntJob(case_out / "findings.json", out, cfg_path, tasks)
        try:
            code = hunt(job)
        except Exception as exc:  # a crashed hunt is a run that did not happen
            result.runs.append(HunterRun("failed", f"hunt crashed: {exc}"))
            continue
        try:
            document = json.loads(out.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            result.runs.append(HunterRun("failed", f"no result written (hunt exit {code})"))
            continue
        result.runs.append(_hunter_run(document, items, ref.case.forbidden))
    return result


def bench_document(
    outcomes: list[CaseOutcome],
    hunt: HuntConfig | None = None,
    runs: int = 1,
    tasks: bool = False,
) -> dict[str, Any]:
    tools: dict[str, str | None] = {}
    for outcome in outcomes:
        for tool in outcome.tools:
            if tools.get(tool["name"]) is None:
                tools[tool["name"]] = tool.get("version")
    document: dict[str, Any] = {
        "assay_version": __version__,
        "tools": [{"name": n, "version": v} for n, v in sorted(tools.items())],
        "cases": {o.name: o.to_json() for o in outcomes},
    }
    if hunt is not None:  # criterion 49
        hunted = [o.hunter for o in outcomes if o.hunter]
        document["hunt"] = {
            "driver": hunt.driver,
            "model": hunt.model,
            "runs": runs,
            "mode": "tasks" if tasks else "open",
            "total_cost_usd": sum(h.cost_usd for h in hunted),
            "cost_usd_per_case": {o.name: o.hunter.cost_usd for o in outcomes if o.hunter},
        }
    return document


def exit_code(outcomes: list[CaseOutcome]) -> int:
    """3 when a case did not run, else 1 when an expected item is missing or was collapsed as
    likely noise (S5) or a forbidden finding shows (a scan finding, or a hunter finding of a hunt
    that ran: AD-451), else 0. The gate's own exit code and the hunter's missing items are
    deliberately not inputs (criteria 47, 48)."""
    if any(not o.ran for o in outcomes):
        return EXIT_NOT_RUN
    if any(o.missing or o.lost or o.forbidden_total for o in outcomes):
        return EXIT_MISSING
    return EXIT_OK


def render(outcomes: list[CaseOutcome]) -> str:
    lines: list[str] = []
    for outcome in outcomes:
        lines.append(outcome.line())
        for result in outcome.kinds.values():
            for item in result.missing:
                lines.append(f"  missing: {item}")
        for item in outcome.noise.lost if outcome.noise else []:
            lines.append(f"  collapsed as likely noise: {item}")
        h = outcome.hunter
        if h is None:
            continue
        lines.append(
            f"  hunter: expected {len(h.expected)}, found {len(h.found)}; "
            f"outside the list {h.outside}; discarded {h.discarded}; cost ${h.cost_usd:.4f}; "
            f"mode {h.mode}"
        )
        for item in h.missing:
            lines.append(f"  hunter missing: {item}")
        if len(h.runs) > 1:
            for n, r in enumerate(h.runs, 1):
                state = r.status + (f" ({r.reason})" if r.reason else "")
                lines.append(f"  run {n}: {state}; found {len(r.found)}/{len(h.expected)}")
            for name in h.expected:
                lines.append(f"  {h.runs_found(name)}/{len(h.runs)} {name}")
        elif h.runs and h.runs[0].status != "ran":
            lines.append(f"  hunter {h.runs[0].status}: {h.runs[0].reason}")
    return "\n".join(lines)


def run_bench(
    root: Path,
    out_root: Path,
    scan: ScanRunner,
    only: str | None = None,
    active: bool = False,
    stdout: io.TextIOBase | Any = None,
    hunt: HuntRunner | None = None,
    hunt_config: HuntConfig | None = None,
    runs: int = 1,
    yes: bool = False,
    tasks: bool = False,
) -> int:
    """Validate every selected case first (exit 2 before anything runs), then run them one at
    a time, write `bench.json` and print one line per case. With `hunt` and `hunt_config`
    (`--hunt`), each case that ran is hunted `runs` times after its scan."""
    cases = select_cases(root, only)
    if runs < 1:
        raise UsageError("--runs must be at least 1")
    if hunt is not None and hunt_config is not None:
        total = hunt_ceiling(len(cases), runs, hunt_config.max_usd)
        if total > HUNT_CEILING_USD and not yes:
            raise UsageError(
                f"hunt ceilings add up to ${total:.2f} ({len(cases)} cases x {runs} runs x "
                f"${hunt_config.max_usd or 0:.2f}), over ${HUNT_CEILING_USD:.0f}; pass --yes"
            )
    outcomes: list[CaseOutcome] = []
    for ref in cases:
        outcome = run_case(ref, out_root, scan, active)
        if outcome.ran and hunt is not None and hunt_config is not None:
            outcome.hunter = run_hunter(ref, out_root, hunt, hunt_config, runs, tasks)
        outcomes.append(outcome)
    from assay.output import write_atomic

    config = hunt_config if hunt is not None else None
    write_atomic(
        out_root / "bench.json",
        json.dumps(bench_document(outcomes, config, runs, tasks), indent=2) + "\n",
    )
    if stdout is not None:
        print(render(outcomes), file=stdout)
    return exit_code(outcomes)


# ---- the guard on recorded scans (S5, criterion 43) ------------------------------------------


@dataclass
class RecordedCase:
    name: str
    guard: noise_guard.Guard | None  # None: no recorded scan
    reason: str | None = None


def recorded_guard(cases_dir: Path, out_root: Path) -> list[RecordedCase]:
    """For every case of `cases_dir`, the zero-loss guard on `<out_root>/<case>/findings.json`.
    A case with no recorded scan (or one that does not read) is listed with the reason, never
    passed silently. Nothing is scanned and no container is started."""
    results: list[RecordedCase] = []
    for ref in select_cases(cases_dir, None):
        path = out_root / ref.name / "findings.json"
        if not path.is_file():
            results.append(
                RecordedCase(
                    ref.name,
                    None,
                    f"nothing at {path}; record it with: assay bench --case {ref.name}",
                )
            )
            continue
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(document, dict):
                raise ValueError("not a findings document")
            items = [e for e in ref.case.expected if e.needs is None]
            results.append(RecordedCase(ref.name, expected_guard(items, document)))
        except (OSError, ValueError) as exc:
            results.append(RecordedCase(ref.name, None, f"recorded scan unreadable: {exc}"))
    return results


def render_recorded(results: list[RecordedCase]) -> list[str]:
    lines = []
    for r in results:
        if r.guard is None:
            lines.append(f"{r.name}: no recorded scan - NOT checked ({r.reason})")
            continue
        g = r.guard
        verdict = f"{len(g.lost)} collapsed as likely noise" if g.lost else "0 likely_noise"
        if g.partly:
            verdict += f", {len(g.partly)} with a collapsed repeat but a shown hit"
        lines.append(
            f"{r.name}: {g.found}/{g.expected} expected found, {verdict}; "
            f"noise {g.collapsed}/{g.total}"
        )
        for item, hints in g.checked.items():
            lines.append(f"  {item}: {', '.join(sorted(set(hints)))}")
        for item in g.lost:
            lines.append(f"  LOST: {item}")
    return lines


def recorded_exit(results: list[RecordedCase], canary_kept: bool) -> int:
    return (
        EXIT_MISSING
        if (not canary_kept or any(r.guard and r.guard.lost for r in results))
        else EXIT_OK
    )
