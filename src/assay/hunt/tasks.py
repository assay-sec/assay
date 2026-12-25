"""hunt-tasks door 1 (AD-394, AD-395, AD-396): the task queue of a hunt, built in code. Pure: the
findings document, the text of `dast/urls.txt`, the identity names of `run.auth` and the flags go
in; the ordered tasks come out. No clock, no randomness, no model, no network. What gets tested is
auditable and the same scan always yields the same ids and the same order."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, replace
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from assay.config import UsageError
from assay.hunt import oracles
from assay.noise.common import is_test_location

# door 7: constants of code, never config (a repository could set CLEAN_MIN_EXCHANGES to 1)
FREE_SHARE = 0.25
CAP_FACTOR = 2
MIN_TASK_STEPS = 5
MIN_TASK_USD = 0.15
MIN_TASK_MINUTES = 1
CLEAN_MIN_EXCHANGES = 3
DEFAULT_MAX_TASKS = 12
MAX_TASKS_LIMIT = 40
MAX_CELLS = 500

# door 5: closed vocabularies, permanent once released
CLASSES = ("sqli", "xss_reflected", "open_redirect", "file_read", "access_control")
OTHER = "other"
STATES = ("tested", "clean", "not_tested")
REASONS = (
    "finding",
    "cut_short",
    "too_few_requests",
    "not_recorded",
    "over_task_cap",
    "budget_spent",
    "time_spent",
    "steps_too_few",
    "unsafe_target_text",
    "target_not_ready",
    "login_failed",
    "box_reset_failed",
    "driver_failed",
    "no_requests",
    "no_candidate",
    "interrupted",
    "filtered_out",
    "session_failed",
    "repeated_actions",
)
KINDS = ("endpoint", "finding", "free")
FREE_ID = "T-free"
METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
MODES = ("queue", "focus", "open")
DEFAULT_MODE = "tasks"  # `hunt.mode` default (AD-399); `open` is the legacy hunt

CLASS_RANK = {
    "access_control": 0,
    "sqli": 1,
    "file_read": 2,
    "xss_reflected": 3,
    "open_redirect": 4,
}
CWE_OF_CLASS = {
    "sqli": "CWE-89",
    "xss_reflected": "CWE-79",
    "open_redirect": "CWE-601",
    "file_read": "CWE-22",
}
CLASS_OF_CWE = {
    "CWE-89": "sqli",
    "CWE-79": "xss_reflected",
    "CWE-601": "open_redirect",
    "CWE-22": "file_read",
    "CWE-23": "file_read",
    "CWE-36": "file_read",
    "CWE-639": "access_control",
    "CWE-284": "access_control",
    "CWE-285": "access_control",
}
_REDIRECT = "url next redirect return returnurl dest destination continue goto to target redir"
REDIRECT_PARAMS = frozenset(_REDIRECT.split()) | {"callback"}
_FILE = "file path page doc template include dir folder name download img image filename"
FILE_PARAMS = frozenset(_FILE.split())
SEVERITIES = ("critical", "high", "medium", "low")
SAFE_TEXT = re.compile(r"[A-Za-z0-9_./~%:@!$&'()*+,;=-]{1,200}")
# AD-456: a parameter name (never a path or another field) may also hold `[` and `]`, the Rails
# and PHP nested form `a[b][c]`; the name is still framed with the nonce in the brief
SAFE_PARAM = re.compile(r"[A-Za-z0-9_./~%:@!$&'()*+,;=\[\]-]{1,200}")
UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
FOCUS_ENDPOINT = re.compile(r"^(" + "|".join(METHODS) + r") (/\S*)$", re.IGNORECASE)

HYPOTHESES = {
    "sqli": "{where} may pass {what} into a SQL query without parameterisation.",
    "xss_reflected": "{where} may reflect {what} into an HTML response without encoding it.",
    "open_redirect": "{where} may redirect to a host chosen by {what}.",
    "file_read": "{where} may read a file of the server chosen by {what}.",
    "access_control": (
        "{where} may return or change an object that belongs to another identity ({who}) "
        "when {what} is changed."
    ),
    "other": "The scan finding {finding} ({detail}) may be exploitable at runtime.",
}
TEST_PATH_NOTE = " The location is a test path, so the code is likely not reachable at runtime."
PROOF_ORACLE = (
    "Report a finding only with a proof of concept that makes the automatic check {check} pass "
    "when Assay replays it."
)
PROOF_POC = (
    "Report a finding only with a proof of concept that the replay reproduces; no automatic "
    "check applies to this class."
)


@dataclass(frozen=True)
class Task:
    id: str
    kind: str
    cls: str | None  # None for the free task
    method: str
    path: str
    param: str
    finding: str
    hypothesis: str
    check: str | None
    proof: str
    group: int = 1  # 0: a scan dast finding sits at the path
    severity: str = ""
    reason: str | None = None  # a `not_tested` reason decided by the plan

    def with_reason(self, reason: str) -> Task:
        return replace(self, reason=reason)


@dataclass(frozen=True)
class Plan:
    mode: str  # queue | focus
    tasks: tuple[Task, ...]  # runnable first in order, then the ones cut by the plan

    @property
    def digest(self) -> str:
        return hashlib.sha256("\n".join(t.id for t in self.tasks).encode()).hexdigest()

    @property
    def runnable(self) -> list[Task]:
        return [t for t in self.tasks if t.reason is None]


def cwe_of_class(cls: str | None) -> str | None:
    """The CWE a task class stands for (memory selection, criterion 65); None for `other`."""
    return "CWE-639" if cls == "access_control" else CWE_OF_CLASS.get(cls or "")


def task_id(kind: str, method: str, target: str, param: str, cls: str) -> str:
    raw = "|".join((kind, method.upper(), target, param, cls))
    return "T-" + hashlib.sha256(raw.encode()).hexdigest()[:10]


def safe_text(value: str) -> bool:
    return SAFE_TEXT.fullmatch(value) is not None


def safe_param(value: str) -> bool:
    return SAFE_PARAM.fullmatch(value) is not None


def resolve_mode(open_flag: bool | None, focus: Sequence[str], default: str = DEFAULT_MODE) -> str:
    """`open`, `queue` or `focus`. `--open` wins over the config default; with `--focus` it is
    exit 2 (criterion 8)."""
    if open_flag and focus:
        raise UsageError("--focus and --open cannot be used together")
    if focus:
        return "focus"
    if open_flag:
        return "open"
    if open_flag is False:
        return "queue"
    return "queue" if default == "tasks" else "open"


def check_max_tasks(value: int | None, name: str = "--max-tasks") -> int | None:
    if value is not None and not 1 <= value <= MAX_TASKS_LIMIT:
        raise UsageError(f"{name} must be an integer from 1 to {MAX_TASKS_LIMIT}")
    return value


# -- the text of a task (criterion 4): closed templates, slots only ------------------------------


def _text(
    cls: str,
    kind: str,
    method: str,
    path: str,
    param: str,
    finding: dict[str, Any] | None,
    identities: Sequence[str],
) -> tuple[str, str | None, str]:
    where = f"{method} {path}"
    what = f"the parameter {param}" if param else "its input"
    if cls == "access_control" and not param:
        what = "the identifier in its path"
    if kind == "finding" and finding is not None:
        loc = finding.get("location") or {}
        place = str(loc.get("path") or loc.get("url") or "")
        detail = f"{finding.get('severity')}, rule {finding.get('rule_id')}, at {place}"
        hypothesis = HYPOTHESES["other"].format(finding=finding["id"], detail=detail)
    else:
        hypothesis = HYPOTHESES[cls].format(where=where, what=what, who=" and ".join(identities))
    cwe = CWE_OF_CLASS.get(cls)
    check = oracles.CHECK_OF_CWE.get(cwe) if cwe else None
    proof = PROOF_ORACLE.format(check=check) if check else PROOF_POC
    return hypothesis, check, proof


# -- the cells from the URL list (criterion 2) ----------------------------------------------------


def _url_entries(urls_text: str | None) -> dict[str, set[str]]:
    """Path -> parameter names, over every line of the list."""
    paths: dict[str, set[str]] = {}
    for line in (urls_text or "").splitlines():
        if not line.strip():
            continue
        try:
            parts = urlsplit(line.strip())
            params = {k for k, _ in parse_qsl(parts.query, keep_blank_values=True) if k}
        except ValueError:
            continue
        paths.setdefault(parts.path or "/", set()).update(params)
    return paths


def _has_id_segment(path: str) -> bool:
    return any(s.isdigit() or UUID.fullmatch(s) for s in path.split("/") if s)


def _id_param(name: str) -> bool:
    low = name.lower()
    return low == "id" or low.endswith("_id")


def _applicable(path: str, params: Iterable[str], identities: int) -> list[tuple[str, str]]:
    """The (class, param) cells of one path by the closed table."""
    cells: list[tuple[str, str]] = []
    ordered = sorted(params)
    for p in ordered:
        cells += [("sqli", p), ("xss_reflected", p)]
        if p.lower() in REDIRECT_PARAMS:
            cells.append(("open_redirect", p))
        if p.lower() in FILE_PARAMS:
            cells.append(("file_read", p))
    if identities >= 2:
        id_params = [p for p in ordered if _id_param(p)]
        if id_params:
            cells += [("access_control", p) for p in id_params]
        elif _has_id_segment(path):
            cells.append(("access_control", ""))
    return cells


def _endpoint_task(
    cls: str, method: str, path: str, param: str, identities: Sequence[str], group: int
) -> Task:
    unsafe = not safe_text(path) or (param != "" and not safe_param(param))
    hypothesis, check, proof = _text(cls, "endpoint", method, path, param, None, identities)
    tid = task_id("endpoint", method, path, param, cls)
    if unsafe:  # the text goes nowhere: not in a brief, not in tasks.json (criterion 16)
        return Task(
            tid, "endpoint", cls, method, "", "", "", "", check, "", group, "", "unsafe_target_text"
        )
    return Task(tid, "endpoint", cls, method, path, param, "", hypothesis, check, proof, group)


def class_of_finding(finding: dict[str, Any]) -> str:
    cwes = (finding.get("references") or {}).get("cwe") or []
    return CLASS_OF_CWE.get(str(cwes[0]), OTHER) if cwes else OTHER


def is_test_finding(finding: dict[str, Any]) -> bool:
    """A scan finding whose file is a test, spec or fixture path (the noise classifier): it is
    not reachable at runtime, so its task sorts after every runtime task (AD-454)."""
    path = (finding.get("location") or {}).get("path")
    return isinstance(path, str) and path != "" and is_test_location(path)


def _finding_task(finding: dict[str, Any], identities: Sequence[str]) -> Task:
    cls = class_of_finding(finding)
    loc = finding.get("location") or {}
    method = str(loc.get("method") or "").upper() if loc.get("url") else ""
    method = method if method in METHODS else ""  # scanner text: only a known verb reaches a brief
    path = urlsplit(str(loc["url"])).path if loc.get("url") else ""
    slots = [str(finding["id"]), str(finding.get("rule_id") or ""), str(loc.get("path") or "")]
    tid = task_id("finding", method, str(finding["id"]), "", cls)
    severity = str(finding.get("severity"))
    unsafe = any(s and not safe_text(s) for s in slots) or (path != "" and not safe_text(path))
    if unsafe:
        return Task(
            tid, "finding", cls, method, "", "", "", "", None, "", 1, severity, "unsafe_target_text"
        )
    hypothesis, check, proof = _text(cls, "finding", method, path, "", finding, identities)
    if is_test_finding(finding):
        hypothesis += TEST_PATH_NOTE
    return Task(
        tid, "finding", cls, method, path, "", str(finding["id"]), hypothesis, check, proof, 1,
        severity,
    )  # fmt: skip


def finding_tasks(document: dict[str, Any], identities: Sequence[str]) -> list[Task]:
    """Criterion 3: open sast and dast findings, low or higher, with no PoC yet."""
    out = [
        _finding_task(f, identities)
        for f in document["findings"]
        if f.get("kind") in ("sast", "dast")
        and f.get("state") == "needs_validation"
        and f.get("severity") in SEVERITIES
        and not f.get("poc")
    ]
    return sorted(out, key=lambda t: (SEVERITIES.index(t.severity), t.check is None, t.finding))


def test_finding_ids(document: dict[str, Any]) -> set[str]:
    return {str(f["id"]) for f in document["findings"] if is_test_finding(f)}


def endpoint_tasks(
    document: dict[str, Any], urls_text: str | None, identities: Sequence[str]
) -> list[Task]:
    dast_paths = {
        urlsplit(str(f["location"]["url"])).path
        for f in document["findings"]
        if f.get("kind") == "dast" and (f.get("location") or {}).get("url")
    }
    out: list[Task] = []
    for path, params in _url_entries(urls_text).items():
        group = 0 if path in dast_paths else 1
        for cls, param in _applicable(path, params, len(identities)):
            out.append(_endpoint_task(cls, "GET", path, param, identities, group))
    return sorted(
        out,
        key=lambda t: (t.group, t.check is None, CLASS_RANK[t.cls or ""], t.path, t.param, t.id),
    )


# -- --focus (criteria 5-7) ----------------------------------------------------------------------


def _focus_cells(path: str, method: str, identities: Sequence[str]) -> list[Task]:
    """`METHOD /path` that is not in the URL list: one cell per class, no parameter rule."""
    classes = ["sqli", "xss_reflected", "open_redirect", "file_read"]
    if len(identities) >= 2:
        classes.insert(0, "access_control")
    return [_endpoint_task(c, method, path, "", identities, 0) for c in classes]


def _matches(task: Task, value: str, entries: dict[str, set[str]]) -> bool:
    if value in CLASSES:
        return task.cls == value
    m = FOCUS_ENDPOINT.match(value)
    if m:
        return task.method == m.group(1).upper() and task.path == m.group(2)
    return task.kind == "finding" and task.finding == value


def valid_classes_text() -> str:
    return "valid classes: " + ", ".join(CLASSES)


def build_plan(
    document: dict[str, Any],
    urls_text: str | None,
    identities: Sequence[str],
    focus: Sequence[str] = (),
    max_tasks: int = DEFAULT_MAX_TASKS,
) -> Plan:
    """Criteria 1-7 and 23-26. Raises `UsageError` when `--focus` matches nothing."""
    entries = _url_entries(urls_text)
    endpoints = endpoint_tasks(document, urls_text, identities)
    findings = finding_tasks(document, identities)
    if focus:
        added: list[Task] = []
        for value in focus:
            m = FOCUS_ENDPOINT.match(value)
            if m and not (m.group(1).upper() == "GET" and m.group(2) in entries):
                added += _focus_cells(m.group(2), m.group(1).upper(), identities)
        known = {t.id for t in endpoints}
        endpoints = [*endpoints, *(t for t in added if t.id not in known)]
        for value in focus:
            if not any(_matches(t, value, entries) for t in (*endpoints, *findings)):
                raise UsageError(f"no task matches --focus {value}; {valid_classes_text()}")
        endpoints = [t for t in endpoints if any(_matches(t, v, entries) for v in focus)]
        findings = [t for t in findings if any(_matches(t, v, entries) for v in focus)]
    unsafe = [t for t in (*findings, *endpoints) if t.reason is not None]
    findings = [t for t in findings if t.reason is None]
    endpoints = [t for t in endpoints if t.reason is None]
    endpoints, cut_cells = endpoints[:MAX_CELLS], endpoints[MAX_CELLS:]
    test_ids = test_finding_ids(document)
    runtime_f = [t for t in findings if t.finding not in test_ids]
    test_f = [t for t in findings if t.finding in test_ids]
    chosen, over = order_queue(runtime_f, endpoints, max_tasks, test_f)
    cut = [t.with_reason("over_task_cap") for t in (*over, *cut_cells)]
    seen: set[str] = set()
    ordered: list[Task] = []
    for t in (*chosen, *cut, *unsafe):
        if t.id not in seen:
            seen.add(t.id)
            ordered.append(t)
    return Plan("focus" if focus else "queue", tuple(ordered))


def order_queue(
    findings: list[Task], endpoints: list[Task], max_tasks: int, tail: Sequence[Task] = ()
) -> tuple[list[Task], list[Task]]:
    """Criterion 24: finding tasks take at most a third of the slots (rounded up), slot k takes
    the next finding task when k mod 3 is 1, else the next endpoint task; an empty list hands its
    slot to the other, and finding tasks never pass the cap. `tail` (test-path findings, AD-454)
    only fills slots left after every other task, inside the same cap. Returns (queue, over)."""
    cap = -(-max_tasks // 3)
    f_left, e_left = list(findings), list(endpoints)
    taken_f = 0
    chosen: list[Task] = []
    for k in range(1, max_tasks + 1):
        can_f = bool(f_left) and taken_f < cap
        if (k % 3 == 1 and can_f) or (not e_left and can_f):
            chosen.append(f_left.pop(0))
            taken_f += 1
        elif e_left:
            chosen.append(e_left.pop(0))
        else:
            break
    t_left = list(tail)
    while t_left and len(chosen) < max_tasks and taken_f < cap:
        chosen.append(t_left.pop(0))
        taken_f += 1
    return chosen, [*f_left, *e_left, *t_left]


def free_task() -> Task:
    return Task(FREE_ID, "free", None, "", "", "", "", "", None, "", 1)
