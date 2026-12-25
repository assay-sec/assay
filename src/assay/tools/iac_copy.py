"""The files an IaC engine reads, and the copy it reads them from (app-controls S2, AD-299).

Checkov and kube-linter never read the scanned folder in place. Assay copies the in-scope files
the engine reads, as regular files, into a work folder and runs the engine there. That keeps the
engine inside the AD-120 scope (presets and exclude lists) and, in a hardened run (a baseline or
`--untrusted-repo-config`), lets the copy leave out what the repository's head wrote to hide
findings: the engine's own config file and every inline skip marker. Only the marker token is
changed (one letter, same length: `checkov:skip=` becomes `xheckov:skip=`), never the rest of the
line, so every delimiter and quote stays and every line number of a finding stays the line number
of the original file. A sanitised file that no longer parses while the original did is scanned as
the original, loudly (a note and a finding): a false negative is worse than a false positive.

Pure functions over bytes and paths. Checkov honours `.checkov.yaml` from the scanned folder even
with an empty `--config-file`, and `#checkov:skip=ID` comments (Terraform, CloudFormation,
Dockerfile), `checkov.io/skip<N>` annotations (Kubernetes, Helm) and a `checkov:` Metadata block
(CloudFormation); kube-linter honours `ignore-check.kube-linter.io/<check>` annotations and a
`.kube-linter.yaml` (measured on the pinned versions)."""

from __future__ import annotations

import re
import shutil
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from assay import jsonguard
from assay.model import Finding, Source, finding_id

MAX_FILE_BYTES = 5 * 1024 * 1024
SNIFF_BYTES = 256 * 1024
MAX_FINDINGS = 20  # per kind of gap: one finding per file, then a counted overflow note
MAX_FILES = 20000
MAX_TOTAL_BYTES = 64 * 1024 * 1024

CHECKOV_CONFIG_NAMES = (".checkov.yaml", ".checkov.yml")
KUBE_LINTER_CONFIG_NAMES = (".kube-linter.yaml", ".kube-linter.yml")

# inline marker kinds (the names the ledger shows), each with its closed byte regex
COMMENT = "checkov:skip"
ANNOTATION = "checkov.io/skip"
METADATA = "checkov-metadata-skip"
KUBE_LINTER = "ignore-check.kube-linter.io"
MARKERS = (COMMENT, ANNOTATION, METADATA, KUBE_LINTER)

_COMMENT = re.compile(rb"(checkov|bridgecrew|cortex)(:skip=)")
_ANNOTATION = re.compile(rb"(?:checkov|bridgecrew|cortex)\.io/skip")
_METADATA = re.compile(rb"(?<![A-Za-z0-9_.-])(checkov|bridgecrew)([\"']?[ \t]*:)")
_KUBE_LINTER = re.compile(rb"ignore-check\.kube-linter\.io/")

_YAML = re.compile(r"\.ya?ml$", re.I)
_TERRAFORM = re.compile(r"\.(?:tf|tfvars|tf\.json|hcl)$", re.I)
_DOCKERFILE = re.compile(r"(?:^|/)(?:dockerfile(?:\.[^/]*)?|[^/]*\.dockerfile)$", re.I)
_TEMPLATE = re.compile(r"\.tpl$", re.I)
_JSON = re.compile(r"\.json$", re.I)
_HELM_NAMES = re.compile(r"(?:^|/)(?:Chart|values)\.ya?ml$")
_JSON_SNIFF = (b"AWSTemplateFormatVersion", b'"apiVersion"', b'"Resources"')
_K8S_SNIFF = re.compile(rb"^\s*[\"']?apiVersion[\"']?\s*:", re.M)


def blank(blob: bytes) -> tuple[bytes, Counter[str]]:
    """`blob` with every inline skip marker neutralised, and how many of each kind it held.

    Only the marker token changes, by one letter and never in length, so every delimiter, quote and
    closer around it stays and the file parses as before: `checkov:skip=` becomes `xheckov:skip=`
    (`bridgecrew:` and `cortex:` likewise), an annotation key `checkov.io/xkip1`, a Metadata key
    `xheckov:`, `ignore-xheck.kube-linter.io/`. The engines look for none of these."""
    counts: Counter[str] = Counter()

    def comment(match: re.Match[bytes]) -> bytes:
        counts[COMMENT] += 1
        return b"x" + match.group(1)[1:] + match.group(2)

    out = _COMMENT.sub(comment, blob)

    def annotation(match: re.Match[bytes]) -> bytes:
        counts[ANNOTATION] += 1
        return match.group(0)[:-4] + b"xkip"

    out = _ANNOTATION.sub(annotation, out)

    def metadata(match: re.Match[bytes]) -> bytes:
        counts[METADATA] += 1
        return b"x" + match.group(1)[1:] + match.group(2)

    out = _METADATA.sub(metadata, out)

    def kube(match: re.Match[bytes]) -> bytes:
        counts[KUBE_LINTER] += 1
        return b"ignore-xheck.kube-linter.io/"

    out = _KUBE_LINTER.sub(kube, out)
    return out, counts


def parses(rel: str, blob: bytes) -> bool | None:
    """Does `blob` parse as what its name says? None when it cannot be told (HCL, Dockerfile,
    templates: Checkov reports its own `parsing_errors`). YAML is read per document."""
    try:
        if _YAML.search(rel) and not _TEMPLATE.search(rel):
            text = blob.decode("utf-8")
            try:
                jsonguard.yaml_load(text)
            except yaml.composer.ComposerError:  # several documents in one file
                for part in re.split(r"(?m)^---.*$", text):
                    jsonguard.yaml_load(part)
            return True
        if _JSON.search(rel):
            jsonguard.loads(blob)
            return True
    except (ValueError, yaml.YAMLError, RecursionError):
        return False
    return None


def count_markers(blob: bytes) -> Counter[str]:
    """The markers `blank` would neutralise, without changing anything."""
    return blank(blob)[1]


def is_config(rel: str) -> str | None:
    """The engine (`checkov` or `kube-linter`) whose own config file this is, by base name."""
    name = rel.rsplit("/", 1)[-1]
    if name in CHECKOV_CONFIG_NAMES:
        return "checkov"
    if name in KUBE_LINTER_CONFIG_NAMES:
        return "kube-linter"
    return None


def _load(path: Path) -> tuple[bytes | None, str]:
    """`(content, status)`: `ok`, `oversize` (content is only the first `SNIFF_BYTES`), `symlink`,
    `unreadable` or `missing`. Nothing is dropped without a status."""
    try:
        if path.is_symlink():
            return None, "symlink"
        if not path.is_file():
            return None, "missing"
        if path.stat().st_size > MAX_FILE_BYTES:
            with path.open("rb") as handle:
                return handle.read(SNIFF_BYTES), "oversize"
        return path.read_bytes(), "ok"
    except OSError:
        return None, "unreadable"


def might_read(engine: str, rel: str) -> bool:
    """Fast filename/extension pre-filter before touching disk: False guarantees `engine` will
    never read `rel` regardless of its contents."""
    if engine == "checkov":
        return bool(
            _TERRAFORM.search(rel)
            or _DOCKERFILE.search(rel)
            or _YAML.search(rel)
            or _JSON.search(rel)
        )
    return bool(
        _TEMPLATE.search(rel) or _HELM_NAMES.search(rel) or _YAML.search(rel) or _JSON.search(rel)
    )


def named(engine: str, rel: str, head: bytes | None) -> bool:
    """Would `engine` read this file going by its name (and, for JSON, its first bytes), when its
    content cannot be read whole? Errs towards yes: a file that cannot be read is a gap, and a gap
    reported on a file the engine would have ignored costs a note, never a finding."""
    if engine == "checkov":
        if _TERRAFORM.search(rel) or _DOCKERFILE.search(rel) or _YAML.search(rel):
            return True
        return bool(_JSON.search(rel)) and head is not None and any(x in head for x in _JSON_SNIFF)
    if _TEMPLATE.search(rel) or _HELM_NAMES.search(rel) or _YAML.search(rel):
        return True
    return bool(_JSON.search(rel)) and head is not None and b'"apiVersion"' in head


def reads(engine: str, rel: str, blob: bytes | None) -> bool:
    """Does `engine` read this file? `blob` is the content (None: unreadable, never read).

    Checkov: Terraform, Dockerfile and YAML files (Kubernetes, Helm, CloudFormation and every CI
    system it knows), and JSON that looks like CloudFormation or Kubernetes. kube-linter: YAML or
    JSON with an `apiVersion`, Helm `Chart.yaml`, `values.yaml` and `.tpl` templates."""
    if blob is None:
        return False
    if engine == "checkov":
        if _TERRAFORM.search(rel) or _DOCKERFILE.search(rel) or _YAML.search(rel):
            return True
        return bool(_JSON.search(rel)) and any(s in blob for s in _JSON_SNIFF)
    if _TEMPLATE.search(rel) or _HELM_NAMES.search(rel):
        return True
    if _YAML.search(rel):
        return bool(_K8S_SNIFF.search(blob))
    return bool(_JSON.search(rel)) and b'"apiVersion"' in blob


@dataclass
class Copy:
    """What `build` did: the files it copied, the config files it left out, the markers it
    neutralised, the files it could not read or neutralise, and the limits it hit."""

    root: Path
    files: list[str] = field(default_factory=list)
    omitted: list[str] = field(default_factory=list)
    markers: Counter[str] = field(default_factory=Counter)
    config: list[str] = field(default_factory=list)  # config files copied (a trusted run)
    cut: str | None = None
    oversize: list[tuple[str, int]] = field(default_factory=list)  # (path, bytes): not analysed
    symlinks: list[str] = field(default_factory=list)  # not followed
    unreadable: list[str] = field(default_factory=list)
    unneutralised: list[str] = field(default_factory=list)  # copied as written (see `build`)


def build(
    engine: str,
    source: Path,
    files: Iterable[str],
    dest: Path,
    *,
    sanitize: bool,
) -> Copy:
    """Copy the files `engine` reads from `files` (relative, in scope) into `dest`.

    `sanitize` (a hardened run): leave out the config file of either engine and neutralise every
    inline marker. If the neutralised file no longer parses while the original did, the ORIGINAL is
    copied and the file is listed in `unneutralised` (its markers may hide findings; a false
    negative is worse than a false positive). Without `sanitize` (a trusted local run) the config
    file is copied and the markers stay, so the engine honours the user's own files; the caller
    says so in the notes. A file over `MAX_FILE_BYTES`, a symlink or an unreadable file is never
    dropped silently: it is listed in `oversize`, `symlinks` or `unreadable`."""
    shutil.rmtree(dest, ignore_errors=True)
    dest.mkdir(parents=True)
    copy = Copy(dest)
    total = 0
    for rel in sorted(files):
        if len(copy.files) >= MAX_FILES:
            copy.cut = f"more than {MAX_FILES} files"
            break
        owner = is_config(rel)
        if owner is None and not might_read(engine, rel):
            continue
        blob, status = _load(source / rel)
        if owner is not None:
            if sanitize:
                copy.omitted.append(rel)
                continue
            if blob is None or status != "ok":
                continue
        elif status == "ok":
            if not reads(engine, rel, blob):
                continue
        elif status != "missing" and named(engine, rel, blob):
            if status == "oversize":
                copy.oversize.append((rel, (source / rel).stat().st_size))
            elif status == "symlink":
                copy.symlinks.append(rel)
            else:
                copy.unreadable.append(rel)
            continue
        else:
            continue
        assert blob is not None
        if sanitize and owner is None:
            clean, found = blank(blob)
            if found:
                if parses(rel, blob) is True and parses(rel, clean) is False:
                    copy.unneutralised.append(rel)
                else:
                    blob = clean
                    copy.markers.update(found)
        total += len(blob)
        if total > MAX_TOTAL_BYTES:
            copy.cut = f"more than {MAX_TOTAL_BYTES // (1024 * 1024)} MB"
            break
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(blob)
        if owner is not None:
            copy.config.append(rel)
        else:
            copy.files.append(rel)
    return copy


def candidates(engine: str, source: Path, files: Iterable[str]) -> list[str]:
    """The in-scope files `engine` would read or must report it could not (no copy made): empty
    means no such file exists and the engine is skipped."""
    out = []
    for rel in files:
        if is_config(rel) is not None or not might_read(engine, rel):
            continue
        blob, status = _load(source / rel)
        if status == "ok":
            if reads(engine, rel, blob):
                out.append(rel)
        elif status != "missing" and named(engine, rel, blob):
            out.append(rel)
    return out


SKIP_REASON = "no Kubernetes, Terraform, CloudFormation or pipeline file in the target"
COVERAGE_LINE = (
    "CI/CD not covered: Jenkins (Jenkinsfile), Tekton, Drone, Buildkite, TeamCity; covered with "
    "few checks: GitLab CI, CircleCI, Bitbucket Pipelines, Azure Pipelines, Argo Workflows"
)


def _listing(paths: list[str]) -> str:
    more = f" and {len(paths) - 5} more" if len(paths) > 5 else ""
    return f"{len(paths)} file(s): {', '.join(paths[:5])}{more}"


def config_notes(engine: str, copy: Copy, sanitized: bool, pin_note: str | None) -> list[str]:
    """What the run says about the repository's own config and skip markers (AD-299) and about
    every file it could not read (nothing is silent)."""
    notes: list[str] = []
    if pin_note:
        notes.append(pin_note)
    if sanitized:
        total = sum(copy.markers.values())
        notes.append(
            "repo config and inline skip markers: neutralized in a sanitised copy "
            f"({len(copy.omitted)} config file(s) left out, {total} marker(s) blanked)"
        )
    elif copy.config or pin_note:
        notes.append(
            "repo config honoured"
            + (f": {', '.join(copy.config)}" if copy.config else "")
            + "; inline skip markers are read as written"
        )
    for rel in copy.unneutralised:
        notes.append(
            f"{rel}: markers could not be neutralised safely; skip markers in this file may "
            "hide findings (the original file was scanned)"
        )
    if copy.oversize:
        notes.append(
            f"coverage gap: {_listing([p for p, _ in copy.oversize])} over "
            f"{MAX_FILE_BYTES // (1024 * 1024)} MB were not analysed"
        )
    if copy.symlinks:
        notes.append(f"coverage gap: symlinks are not followed, {_listing(copy.symlinks)}")
    if copy.unreadable:
        notes.append(f"coverage gap: could not be read, {_listing(copy.unreadable)}")
    if copy.cut:
        notes.append(f"coverage gap: the copy stopped at {copy.cut}; later files were not read")
    return notes


def gap_findings(engine: str, copy: Copy) -> tuple[list[Finding], list[str]]:
    """One finding per file that was not analysed (over the size limit) and one per file whose
    markers could not be neutralised, the id carrying the path so a second file broken by a head
    is never taken for the one the base already had; at most `MAX_FINDINGS` of each kind, with a
    counted overflow note."""
    findings: list[Finding] = []
    notes: list[str] = []
    rows = [
        (
            "iac-file-not-analysed",
            "An infrastructure file was not analysed (too large)",
            [
                (p, f"{engine}: {p} is {n} bytes, over the {MAX_FILE_BYTES} byte limit")
                for p, n in copy.oversize
            ],
        ),
        (
            f"{engine}-neutralisation-failed",
            "Skip markers in this file could not be neutralised; findings may be hidden",
            [
                (p, f"{engine}: {p} was scanned as written; its skip markers may hide findings")
                for p in copy.unneutralised
            ],
        ),
    ]
    for rule, title, items in rows:
        for path, evidence in items[:MAX_FINDINGS]:
            findings.append(
                Finding(
                    id=finding_id("iac", [engine, rule, path]),
                    kind="iac",
                    severity="medium",
                    state="needs_validation",
                    title=title,
                    rule_id=rule,
                    sources=[Source(engine, rule)],
                    location={"path": path, "line": None},
                    evidence=evidence[:300],
                )
            )
        if len(items) > MAX_FINDINGS:
            notes.append(
                f"coverage gap: {len(items) - MAX_FINDINGS} more file(s) with {rule} "
                f"(findings capped at {MAX_FINDINGS})"
            )
    return findings, notes
