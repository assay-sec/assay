"""CodeQL on each language of the target that its extractor can read without a build
(`build-mode none`). A language that needs a build is skipped: the static stage never compiles,
installs or runs the target."""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from assay import severity
from assay.model import Finding, Source, finding_id
from assay.scope import Scope
from assay.tools.base import ToolContext, ToolRun, failure_reason, relative, version_of

NAME = "codeql"
TIMEOUT_S = 3600.0

EXTENSIONS: dict[str, str] = {
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "javascript",
    ".tsx": "javascript",
    ".py": "python",
    ".rb": "ruby",
    ".java": "java",
    ".kt": "kotlin",
    ".cs": "csharp",
    ".go": "go",
    ".c": "cpp",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".h": "cpp",
    ".hpp": "cpp",
    ".swift": "swift",
    ".rs": "rust",
}
# languages whose CodeQL extractor declares `build_modes: none` (checked against the extractors'
# codeql-extractor.yml in the installed bundle, see `none_build_languages`)
NO_BUILD_DEFAULT = ("cpp", "csharp", "java", "javascript", "python", "ruby", "rust")
# AD-023: Java and Kotlin never run, whatever the extractor declares: `build-mode none` for them
# invokes the target's own build tool (Maven, mvnw), which the static stage must never do.
NEVER_RUNNABLE = frozenset({"java", "kotlin"})
SKIP_DIRS = {
    ".git",
    "node_modules",
    "vendor",
    "bower_components",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    "target",
    ".tools",
    ".assay",  # AD-081: the run folders are results, not source
}
# `database create` has no exclude flag: the legacy index filter the extractors honor (checked
# with codeql 2.27.4 on a Python tree) takes one `exclude:<path or glob>` line per skipped path,
# built by `Scope.codeql_filters`. It has no usable `include:`; an include is applied by the
# language detection above and by the normalization.
_CWE_TAG = re.compile(r"external/cwe/cwe-0*(\d+)$")


def detect_languages(root: Path, scope: Scope | None = None) -> list[str]:
    """CodeQL language names present in the target (inside the scope), by extension, sorted."""
    found: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            lang = EXTENSIONS.get(Path(name).suffix.lower())
            if lang and (scope is None or scope.in_scope(_rel(root, dirpath, name))):
                found.add(lang)
    return sorted(found)


def _rel(root: Path, dirpath: str, name: str) -> str:
    return (Path(dirpath) / name).relative_to(root).as_posix()


def extractor_meta(runner: Any) -> dict[str, dict[str, Any]] | None:
    """`{language: codeql-extractor.yml}` of the installed bundle, from `codeql resolve languages`;
    None when the bundle cannot be listed. A language whose yml cannot be read is left out."""
    out = runner(["codeql", "resolve", "languages", "--format=json"], timeout=120)
    if out.rc != 0:
        return None
    try:
        extractors: dict[str, list[str]] = json.loads(out.stdout)
    except json.JSONDecodeError:
        return None
    found: dict[str, dict[str, Any]] = {}
    for lang, paths in extractors.items():
        for path in paths:
            yml = Path(path) / "codeql-extractor.yml"
            try:
                meta = yaml.safe_load(yml.read_text(encoding="utf-8")) or {}
            except (OSError, yaml.YAMLError):
                continue
            if isinstance(meta, dict):
                found.setdefault(lang, {}).update(meta)
    return found


def build_languages(meta: dict[str, dict[str, Any]] | None) -> tuple[str, ...]:
    """Languages whose extractor accepts `--build-mode=none` (`build_modes`); the documented list
    when nothing could be read."""
    langs = [lang for lang, m in (meta or {}).items() if "none" in (m.get("build_modes") or [])]
    return tuple(sorted(set(langs))) or NO_BUILD_DEFAULT


def none_build_languages(runner: Any) -> tuple[str, ...]:
    """Languages whose installed extractor accepts `--build-mode=none`, from
    each extractor's codeql-extractor.yml (`build_modes`). Falls back to the documented list."""
    return build_languages(extractor_meta(runner))


# scan-speed-5 (AD-553): a language's key covers every scanned file except the sources of OTHER
# languages. Extractors read more than their declared extensions (extensionless shebang scripts,
# `.mts`, `.pyw`, `.inc` includes, config files), so the key is a deny-list: a file is left out
# only when another extractor declares its suffix, this one does not, and the suffix is not a
# config or data type any extractor may read.
FILESET_VERSION = 3
NEVER_EXCLUDE = frozenset(
    [
        ".json",
        ".yml",
        ".yaml",
        ".xml",
        ".html",
        ".htm",
        ".txt",
        ".toml",
        ".cfg",
        ".ini",
        ".lock",
        ".md",
        ".properties",
        ".gradle",
        ".config",
    ]
)
# extractors that read headers, includes, project files or generated sources of any name
# java: its extractor also reads Kotlin and build files, and could not be probed here (judge #165)
WHOLE_KEY = frozenset({"cpp", "c-cpp", "c", "csharp", "swift", "java", "java-kotlin", "kotlin"})


def _declared(meta: dict[str, dict[str, Any]] | None, lang: str) -> frozenset[str]:
    kinds = (meta or {}).get(lang, {}).get("file_types") or []
    return frozenset(str(e).lower() for kind in kinds for e in (kind or {}).get("extensions") or [])


def foreign_extensions(
    lang: str, langs: list[str], meta: dict[str, dict[str, Any]] | None
) -> frozenset[str] | None:
    """The suffixes left out of `lang`'s key (those other extractors declare and `lang` does not,
    never a `NEVER_EXCLUDE` one); None: no narrowing, the key covers every file. That is the case
    for `WHOLE_KEY` languages and for every language when any scanned language's extractor yml
    could not be read, so the fallback never keys fewer files than the whole content."""
    if lang in WHOLE_KEY or not meta or any(not _declared(meta, lg) for lg in langs):
        return None
    own = _declared(meta, lang)
    others = frozenset().union(*(_declared(meta, other) for other in meta if other != lang))
    return frozenset(others - own - NEVER_EXCLUDE)


def file_filter(excluded: frozenset[str] | None) -> Callable[[str], bool] | None:
    """Does the scanned path belong to the key? A path is left out only when EVERY one of its
    suffixes is foreign: `x.html.erb` stays in the javascript key through `.html`, which the
    javascript extractor reads (judge F1 on #165). Case is ignored; a dot-file or an
    extensionless path has no suffix and is always in."""
    if excluded is None:
        return None

    def keep(rel: str) -> bool:
        suffixes = Path(rel.rsplit("/", 1)[-1].lower()).suffixes
        return not suffixes or any(s not in excluded for s in suffixes)

    return keep


def fileset_id(lang: str, excluded: frozenset[str] | None) -> str:
    """Identity of the rule above, a part of the key: a change of the list is a different key."""
    spec = [FILESET_VERSION, lang, None if excluded is None else sorted(excluded)]
    return hashlib.sha256(json.dumps(spec).encode()).hexdigest()[:16]


def split_threads(share: int, count: int) -> list[int]:
    """`count` thread shares that add up to `share` (the first ones get the remainder), at least
    1 each; when `share < count` the caller runs only `share` at once."""
    base, extra = divmod(max(share, 1), count)
    return [max(1, base + (1 if i < extra else 0)) for i in range(count)]


def run(ctx: ToolContext) -> ToolRun:
    result = ToolRun(NAME, ["sast"])
    version = version_of(ctx.runner, ["codeql", "version", "--format=terse"])
    if version is None:
        probe = ctx.runner(["codeql", "version", "--format=terse"], timeout=60)
        return result.fail(failure_reason("codeql", probe))
    result.version = version
    present = detect_languages(ctx.target, ctx.scope)
    if not present:
        return result.skip("no language CodeQL supports in the target")
    meta = extractor_meta(ctx.runner)
    no_build = build_languages(meta)
    runnable = [lang for lang in present if lang in no_build and lang not in NEVER_RUNNABLE]
    needs_build = [lang for lang in present if lang not in runnable]
    for lang in needs_build:
        result.notes.append(f"{lang} requires a build")
    if not runnable:
        return result.skip(", ".join(f"{lang} requires a build" for lang in needs_build))
    suite = ctx.codeql_suite
    result.notes.append(f"suite: {suite}")
    jobs = _run_languages(ctx, runnable, meta, suite, result.version)
    logs: list[str] = []
    succeeded = 0
    failures: list[str] = []
    for job in jobs:  # language order, whatever order the threads finished in
        logs.extend(job.logs)
        result.notes.extend(job.notes)
        error = job.error or _read_sarif(ctx, job.sarif or "", result)
        if error is None:
            succeeded += 1
            result.notes.append(f"analyzed: {job.lang}")
            # a clean run only; the cache refuses a secret
            if not job.hit and ctx.cache is not None:
                ctx.cache.put(
                    NAME,
                    job.key,
                    {"sarif": ctx.cache.tokenize(job.sarif or "")},
                    result.version,
                    [job.sarif or ""],
                )
        else:
            failures.append(f"{job.lang}: {error}")
            result.notes.append(f"{job.lang}: failed ({error})")
    result.raw_err = "\n".join(logs)
    if not succeeded:
        return result.fail("; ".join(failures))
    if failures:
        result.findings.append(incomplete_finding(failures, len(present)))
    return result


def incomplete_finding(failures: list[str], detected: int) -> Finding:
    """AD-284: one `sast` finding when a language failed but another succeeded: low, medium when
    more than half of the detected languages failed. The id does not depend on which."""
    rule = "codeql-incomplete-analysis"
    n = len(failures)
    return Finding(
        id=finding_id("sast", [".", rule, None]),
        kind="sast",
        severity="medium" if n * 2 > detected else "low",
        state="needs_validation",
        title=f"CodeQL did not analyse {n} of {detected} language(s): findings may be missing",
        rule_id=rule,
        sources=[Source(NAME, rule)],
        location={"path": ".", "line": None},
        evidence="; ".join(failures)[:500],
    )


def suite_spec(lang: str, suite: str) -> str:
    """The suite file of the language's own query pack, as `database analyze` takes it (the pack
    is in the installed bundle, so no download): `codeql/javascript-queries:codeql-suites/
    javascript-security-extended.qls`."""
    return f"codeql/{lang}-queries:codeql-suites/{lang}-{suite}.qls"


def _query_arg(
    ctx: ToolContext, lang: str, suite: str, result: ToolRun, logs: list[str]
) -> tuple[list[str], str]:
    """The suite argument of `database analyze` plus the identity of the queries it resolves (a
    hash of their paths, which carry the pack version). When the pack lacks the suite file there
    is no argument: the pack's default suite, `code-scanning`, runs and a note says so."""
    spec = suite_spec(lang, suite)
    found = ctx.runner(["codeql", "resolve", "queries", spec], timeout=300)
    logs.append(found.stderr)
    if found.rc == 0:
        return [spec], hashlib.sha256(found.stdout.encode()).hexdigest()
    if suite != "code-scanning":
        result.notes.append(f"{lang}: suite {suite} unavailable, ran code-scanning")
    return [], suite


@dataclass
class _Job:
    """One language's run: what the threads fill in and `run` merges in language order."""

    lang: str
    queries: list[str] = field(default_factory=list)
    key: str | None = None
    sarif: str | None = None  # the SARIF text, from the cache or from the run
    hit: bool = False
    error: str | None = None
    logs: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _run_languages(
    ctx: ToolContext,
    langs: list[str],
    meta: dict[str, dict[str, Any]] | None,
    suite: str,
    version: str | None,
) -> list[_Job]:
    """Every language answered from the cache or built, the misses concurrently (scan-speed-5).
    CodeQL's thread share is split between the languages that build, so the sum never passes it."""
    with ThreadPoolExecutor(max_workers=len(langs)) as pool:
        jobs = list(pool.map(lambda lg: _lookup(ctx, lg, langs, meta, suite, version), langs))
    todo = [job for job in jobs if job.sarif is None]
    if not todo:
        return jobs
    if len(todo) == 1:  # alone: the share as it was (None: the tool's own default)
        _build(ctx, todo[0], ctx.threads if ctx.threads else 0)
        return jobs
    share = ctx.threads if ctx.threads else (os.cpu_count() or 1)
    threads = split_threads(share, len(todo))
    with ThreadPoolExecutor(max_workers=min(len(todo), share)) as pool:
        list(pool.map(lambda pair: _build(ctx, *pair), zip(todo, threads, strict=True)))
    return jobs


def _lookup(
    ctx: ToolContext,
    lang: str,
    langs: list[str],
    meta: dict[str, dict[str, Any]] | None,
    suite: str,
    version: str | None,
) -> _Job:
    """The suite of the language and, when the cache holds its SARIF, that SARIF. The key covers
    every file but the sources of other languages (`foreign_extensions`)."""
    job = _Job(lang)
    probe = ToolRun(NAME, ["sast"])
    job.queries, queries_id = _query_arg(ctx, lang, suite, probe, job.logs)
    job.notes.extend(probe.notes)
    if ctx.cache is None:
        return job
    excluded = foreign_extensions(lang, langs, meta)
    job.key, doc = ctx.cache.get(
        NAME,
        {
            "tool_version": version,
            "lang": lang,
            "suite": suite,
            "queries": job.queries,
            "queries_id": queries_id,
            "filters": ctx.scope.codeql_filters(),
            "files": fileset_id(lang, excluded),
        },
        include=file_filter(excluded),
    )
    if doc is not None:
        job.sarif, job.hit = ctx.cache.detokenize(str(doc.get("sarif", ""))), True
    return job


def _build(ctx: ToolContext, job: _Job, threads: int) -> None:
    """Create and analyze one language's database with `threads` (0: all the cores)."""
    lang = job.lang
    db = ctx.workdir / f"codeql-db-{lang}"
    sarif = ctx.workdir / f"codeql-{lang}.sarif"
    create = ctx.runner(
        [
            "codeql",
            "database",
            "create",
            str(db),
            f"--language={lang}",
            f"--source-root={ctx.target}",
            "--build-mode=none",
            "--overwrite",
            f"--threads={threads}",
        ],
        cwd=ctx.workdir,
        timeout=TIMEOUT_S,
        extra_env={"LGTM_INDEX_FILTERS": ctx.scope.codeql_filters()},
    )
    job.logs.append(create.stdout + create.stderr)
    if create.rc != 0:
        job.error = failure_reason("codeql database create", create)
        return
    analyze = ctx.runner(
        [
            "codeql",
            "database",
            "analyze",
            str(db),
            *job.queries,
            f"--output={sarif}",
            "--format=sarif-latest",
            f"--threads={threads}",
            "--no-print-diagnostics-summary",
        ],
        cwd=ctx.workdir,
        timeout=TIMEOUT_S,
    )
    job.logs.append(analyze.stdout + analyze.stderr)
    if analyze.rc != 0 or not sarif.exists():
        job.error = failure_reason("codeql database analyze", analyze)
        return
    job.sarif = sarif.read_text(encoding="utf-8", errors="replace")


def _read_sarif(ctx: ToolContext, text: str, result: ToolRun) -> str | None:
    try:
        found = parse_sarif(text, ctx.target)
    except ValueError as exc:
        return f"SARIF unreadable: {exc}"
    result.raw_out += text + "\n"
    result.findings.extend(found)
    return None


def _rules(run: dict[str, Any]) -> dict[str, dict[str, Any]]:
    tool = run.get("tool") or {}
    components = [tool.get("driver") or {}, *(tool.get("extensions") or [])]
    rules: dict[str, dict[str, Any]] = {}
    for component in components:
        for rule in component.get("rules") or []:
            if rule.get("id"):
                rules[rule["id"]] = rule
    return rules


def rule_cwes(rule: dict[str, Any]) -> list[str]:
    tags = (rule.get("properties") or {}).get("tags") or []
    found: list[str] = []
    for tag in tags:
        match = _CWE_TAG.search(str(tag))
        if match and f"CWE-{match.group(1)}" not in found:
            found.append(f"CWE-{match.group(1)}")
    return found


def parse_sarif(text: str, root: Path) -> list[Finding]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(str(exc)) from exc
    findings: list[Finding] = []
    for run in data.get("runs") or []:
        rules = _rules(run)
        for item in run.get("results") or []:
            rule_id = item.get("ruleId") or (item.get("rule") or {}).get("id")
            rule = rules.get(rule_id or "", {})
            locs = item.get("locations") or [{}]
            phys = locs[0].get("physicalLocation") or {}
            path = relative(str((phys.get("artifactLocation") or {}).get("uri", "")), root)
            line = (phys.get("region") or {}).get("startLine")
            props = rule.get("properties") or {}
            message = ((item.get("message") or {}).get("text") or rule_id or "").splitlines()
            title = (rule.get("shortDescription") or {}).get("text") or (
                message[0] if message else ""
            )
            findings.append(
                Finding(
                    id=finding_id("sast", [path, rule_id, line]),
                    kind="sast",
                    severity=severity.codeql(props.get("security-severity")),
                    state="needs_validation",
                    title=title[:200],
                    rule_id=rule_id,
                    sources=[Source(NAME, rule_id)],
                    location={"path": path, "line": line},
                    cwe=rule_cwes(rule),
                )
            )
    return findings
