"""kube-linter (Apache-2.0), opt-in: Kubernetes manifests, Helm charts and kustomize output. A
static binary with no network use. It runs from an empty working directory with `--config` naming
Assay's own file (`kube-linter.yaml` beside this module), on a copy of the in-scope files (AD-299),
so the repository's `.kube-linter.yaml` and, in a hardened run, its `ignore-check.kube-linter.io/`
annotations never reach it. It reads files; it never builds or runs them."""

from __future__ import annotations

import json
import re
from pathlib import Path

from assay import severity
from assay.model import Finding, Source, finding_id
from assay.scope import scoped_files
from assay.tools import iac_copy
from assay.tools.base import ToolContext, ToolRun, failure_reason, parse_version

NAME = "kube-linter"
KIND = "iac"
CONFIG = Path(__file__).with_name("kube-linter.yaml")
# `kube-linter lint`: 0 clean, 1 "found N lint errors" (the JSON is still on stdout)
FINDING_RCS = (0, 1)
NOT_INSTALLED = "kube-linter is not installed; run assay install --tools kube-linter"
UNPARSED_RULE = "kube-linter-unparsed-input"
UNPARSED_TITLE = "kube-linter could not load this object; it was not checked"
NO_OBJECTS_RULE = "kube-linter-no-objects"
# `-v` prints one warning per file it could not load, to stderr; without it the file is dropped
# silently and, when it was the only one, the run ends 0 with an empty stdout
_LOAD_WARN = re.compile(r"^Warning: failed to load object from (.+?): (.+)$")


def pinned_version() -> str | None:
    try:
        from assay.installer import load_manifest

        return str(load_manifest().tools[NAME]["version"])
    except (KeyError, OSError, ValueError):
        return None


def argv(config: Path, target: Path) -> list[str]:
    """The closed argv (criterion 13): `lint`, the config file, JSON on stdout, `-v` so a file it
    cannot load is named on stderr, and the manifest folder as the one path."""
    return [NAME, "lint", "-v", "--config", str(config), "--format", "json", str(target)]


def run(ctx: ToolContext) -> ToolRun:
    result = ToolRun(NAME, [KIND])
    probe = ctx.runner([NAME, "version"], timeout=60)
    if probe.missing:
        return result.fail(NOT_INSTALLED)
    files = list(scoped_files(ctx.target, ctx.scope))
    if not iac_copy.candidates(NAME, ctx.target, files):
        return result.skip(iac_copy.SKIP_REASON)
    installed = parse_version(probe.stdout + "\n" + probe.stderr) if probe.rc == 0 else None
    pinned = pinned_version()
    pin_note = (
        None
        if installed is not None and installed == pinned
        else f"version {installed or 'unknown'} is not the pinned {pinned or 'unknown'}"
    )
    sanitize = ctx.harden_tool_config
    copy = iac_copy.build(
        NAME, ctx.target, files, ctx.workdir / "kube-linter-copy", sanitize=sanitize
    )
    config = CONFIG
    own = [c for c in copy.config if c.rsplit("/", 1)[-1] in iac_copy.KUBE_LINTER_CONFIG_NAMES]
    root_config = next((c for c in own if "/" not in c), None)
    if root_config is not None:
        config = copy.root / root_config  # a trusted local run honours the user's own file
    result.notes.append("offline: kube-linter makes no network call")
    result.notes += iac_copy.config_notes(NAME, copy, sanitize, pin_note)
    if root_config is not None:
        result.notes.append(
            f"config: {root_config} replaces Assay's kube-linter.yaml (trusted local run)"
        )
    empty = ctx.workdir / "kube-linter-cwd"
    empty.mkdir(exist_ok=True)
    out = ctx.runner(argv(config, copy.root), cwd=empty)
    result.raw_out, result.raw_err = out.stdout, out.stderr
    if out.missing:
        return result.fail(NOT_INSTALLED)
    result.version = installed
    unparsed = unparsed_inputs(out.stderr, copy.root)
    found: list[Finding] = []
    if out.stdout.strip():
        try:
            found = parse(out.stdout, copy.root)
        except ValueError as exc:
            return result.fail(f"kube-linter output unreadable: {exc}")
    elif out.rc in FINDING_RCS and copy.files:
        found.append(no_objects_finding(copy.files))
        result.notes.append(
            "coverage gap: kube-linter found no valid Kubernetes object in the "
            f"{len(copy.files)} file(s) it was given; nothing was checked"
        )
    for path, reason in unparsed:
        reason = ctx.redactor.text(reason)
        found.append(unparsed_finding(path, reason))
        result.notes.append(
            f"coverage gap: kube-linter could not load {path} ({reason[:160]}); it was not checked"
        )
    gaps, gap_notes = iac_copy.gap_findings(NAME, copy)
    found += gaps
    result.notes += gap_notes
    result.notes.append(
        "kube-linter reads Kubernetes manifests and Helm charts (framework: kubernetes)"
    )
    result.notes.append(iac_copy.COVERAGE_LINE)
    if out.rc not in FINDING_RCS:
        return result.fail_partial(failure_reason(NAME, out), found)
    result.findings = found
    return result


def unparsed_inputs(stderr: str, root: Path) -> list[tuple[str, str]]:
    """`(relative path, reason)` for every file kube-linter warned it could not load (pure)."""
    found = []
    for line in stderr.splitlines():
        if m := _LOAD_WARN.match(line.strip()):
            found.append((_relative(m.group(1), root), m.group(2).strip()))
    return found


def _relative(path: str, root: Path) -> str:
    try:
        return Path(path).relative_to(root).as_posix()
    except ValueError:
        return path.lstrip("/")


def unparsed_finding(path: str, reason: str) -> Finding:
    return Finding(
        id=finding_id(KIND, [NAME, UNPARSED_RULE, path]),
        kind=KIND,
        severity="medium",
        state="needs_validation",
        title=UNPARSED_TITLE,
        rule_id=UNPARSED_RULE,
        sources=[Source(NAME, UNPARSED_RULE)],
        location={"path": path, "line": None},
        evidence=f"kube-linter: {reason}"[:300],
    )


def no_objects_finding(files: list[str]) -> Finding:
    """The id carries the file list: the same gap on other files is a new finding."""
    return Finding(
        id=finding_id(KIND, [NAME, NO_OBJECTS_RULE, ".", "\n".join(files)]),
        kind=KIND,
        severity="medium",
        state="needs_validation",
        title="kube-linter found no valid Kubernetes object; nothing was checked",
        rule_id=NO_OBJECTS_RULE,
        sources=[Source(NAME, NO_OBJECTS_RULE)],
        location={"path": ".", "line": None},
        evidence=f"kube-linter loaded no object from {len(files)} candidate file(s)"[:300],
    )


def object_line(text: str, kind: str, name: str) -> int | None:
    """The 1-based line of the `kind:` key of the document that declares `kind` and
    `metadata.name == name`, or None (pure). kube-linter's JSON carries no line number."""
    start = 0
    lines = text.splitlines()
    docs: list[tuple[int, list[str]]] = []
    current: list[str] = []
    for i, line in enumerate(lines):
        if line.startswith("---"):
            docs.append((start, current))
            start, current = i + 1, []
        else:
            current.append(line)
    docs.append((start, current))
    kind_re = re.compile(rf"^kind:\s*[\"']?{re.escape(kind)}[\"']?\s*(#.*)?$")
    name_re = re.compile(rf"^\s+name:\s*[\"']?{re.escape(name)}[\"']?\s*(#.*)?$")
    for first, doc in docs:
        at = next((first + j + 1 for j, line in enumerate(doc) if kind_re.match(line)), None)
        if at is not None and any(name_re.match(line) for line in doc):
            return at
    return None


def parse(text: str, root: Path | None = None) -> list[Finding]:
    """One finding per kube-linter report (pure over the JSON; `root` maps its absolute file paths
    to relative ones and finds the object's line in the copied file)."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(str(exc)) from exc
    if not isinstance(data, dict) or "Reports" not in data:
        raise ValueError("no `Reports` in kube-linter output")
    findings: list[Finding] = []
    texts: dict[str, str] = {}
    for item in data["Reports"] or []:
        rule = str(item.get("Check") or "")
        obj = item.get("Object") or {}
        k8s = obj.get("K8sObject") or {}
        gvk = k8s.get("GroupVersionKind") or {}
        kind, name, namespace = gvk.get("Kind") or "", k8s.get("Name") or "", k8s.get("Namespace")
        raw_path = str((obj.get("Metadata") or {}).get("FilePath") or "")
        path = _relative(raw_path, root) if root is not None else raw_path.lstrip("/")
        line = None
        if root is not None and path and kind and name:
            if path not in texts:
                try:
                    texts[path] = (root / path).read_text(encoding="utf-8", errors="replace")
                except OSError:
                    texts[path] = ""
            line = object_line(texts[path], kind, name)
        message = str((item.get("Diagnostic") or {}).get("Message") or rule).strip()
        resource = f"{kind}/{name}" + (f" in {namespace}" if namespace else "")
        where = f"{path}:{line}" if line else path
        findings.append(
            Finding(
                id=finding_id(KIND, [NAME, rule, path, line, kind, namespace, name]),
                kind=KIND,
                severity=severity.kube_linter(rule),
                state="needs_validation",
                title=message[:200],
                rule_id=rule,
                sources=[Source(NAME, rule)],
                location={"path": path, "line": line},
                evidence=f"kubernetes: {rule} on {resource} ({where}): {message}"[:300],
            )
        )
    return findings
