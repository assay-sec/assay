"""Reading and writing memories for a run: the glue between the pure rules and the commands.

`MemoryUse` is built once per command. With `--no-memory` or `memory.enabled: false` it is
disabled and every function here reads and writes nothing (criterion 14)."""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from assay.config import CONFIG_NAME, FileConfig, load_config
from assay.git_safety import GIT
from assay.globalconfig import load_global, memory_settings
from assay.memory import rules
from assay.memory.rules import Memory, MemoryError_, TargetContext
from assay.memory.store import MemoryStore
from assay.redact import Redactor
from assay.runner import Runner, run_binary

MANIFESTS = ("Gemfile", "requirements.txt", "pyproject.toml", "package.json", "pom.xml")
MANIFESTS += ("build.gradle", "composer.json")
MAX_FILES = 3000
MAX_FILE_BYTES = 512 * 1024
SKIP_DIRS = {".git", ".assay", "node_modules", ".venv", "vendor", "dist", "build"}


@dataclass
class MemoryUse:
    enabled: bool = True
    max_chars: int = rules.DEFAULT_MAX_CHARS
    store: MemoryStore = field(default_factory=MemoryStore)
    repo: str = ""
    repo_dir: Path | None = None
    runner: Runner = run_binary
    redactor: Redactor = field(default_factory=Redactor)
    now: Callable[[], datetime] = field(default=lambda: datetime.now(UTC))

    def stamp(self) -> str:
        return self.now().isoformat(timespec="seconds")


_URL_LIKE = re.compile(r"^[\w.+-]+://|^[^/\s]+@[^:/\s]+:")


def normalize_remote(url: str) -> str:
    """`host/path` of a git remote: scheme, credentials, `.git` and a trailing slash dropped, host
    lower-cased, so an https and an scp-style URL of one repository give one key."""
    url = url.strip()
    scp = re.fullmatch(r"(?:[^@/\s]+@)?([^:/\s]+):(?!//)(.+)", url)
    if scp and "://" not in url:
        host, path = scp.group(1), scp.group(2)
    else:
        parts = urlsplit(url)
        host, path = parts.hostname or "", parts.path
        if parts.port:
            host += f":{parts.port}"
    path = path.strip("/").removesuffix(".git")
    return f"{host.lower()}/{path}"


def _git(repo: Path, *args: str) -> str | None:
    """One read-only git query with a minimal environment and no fsmonitor."""
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.environ.get("HOME", ""),
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    try:
        done = subprocess.run(
            [*GIT, "-C", str(repo), *args],
            capture_output=True,
            text=True,
            timeout=15,
            env=env,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    out = done.stdout.strip()
    return out if done.returncode == 0 and out else None


def repo_id(source: str) -> str:
    """The identity that keys repo-bound memories: the normalized `origin` URL (credentials
    stripped) plus the root commit when there is one; the resolved absolute path when the
    repository has no `origin`. A URL source is normalized the same way."""
    path = Path(source).expanduser()
    if not path.exists():
        return normalize_remote(source) if _URL_LIKE.match(source) else source
    resolved = path.resolve()
    remote = _git(resolved, "config", "--get", "remote.origin.url") if resolved.is_dir() else None
    if not remote:
        return str(resolved)
    ident = normalize_remote(remote)
    root = _git(resolved, "rev-list", "--max-parents=0", "HEAD")
    return f"{ident}@{root.splitlines()[-1]}" if root else ident


def secret_env_redactor(env: Mapping[str, str]) -> Redactor:
    from assay.hunt.run import SECRET_ENV

    return Redactor(env.get(k) for k in SECRET_ENV)


def memory_use(
    source: str,
    config: Path | None = None,
    no_memory: bool = False,
    runner: Runner = run_binary,
    env: Mapping[str, str] | None = None,
    repo_dir: Path | None = None,
) -> MemoryUse:
    """The memory settings for a command about `source` (merged: flag > repo > global)."""
    repo_cfg: FileConfig | None = None
    path = config
    if path is None:
        candidate = Path(source).expanduser() / CONFIG_NAME
        path = candidate if candidate.is_file() else None
    if path is not None and path.is_file():
        repo_cfg = load_config(path)
    enabled, max_chars = memory_settings(repo_cfg, load_global(), no_memory)
    local = Path(source).expanduser()
    return MemoryUse(
        enabled,
        max_chars,
        MemoryStore(),
        repo_id(source),
        repo_dir or (local if local.is_dir() else None),
        runner,
        secret_env_redactor(env if env is not None else os.environ),
    )


# ---- the target context of a brief


def _top_level(repo_dir: Path | None) -> tuple[list[str], dict[str, str]]:
    if repo_dir is None or not repo_dir.is_dir():
        return [], {}
    names = [p.name for p in repo_dir.iterdir()]
    texts: dict[str, str] = {}
    for name in MANIFESTS:
        path = repo_dir / name
        try:
            if path.is_file():
                texts[name] = path.read_text(encoding="utf-8", errors="replace")[:65536]
        except OSError:
            continue
    return names, texts


def detect_stacks(repo_dir: Path | None) -> list[str]:
    names, texts = _top_level(repo_dir)
    return rules.stack_from_names(names, texts)


def context_from_document(
    document: Mapping[str, Any], repo: str, repo_dir: Path | None
) -> TargetContext:
    rule_ids: set[str] = set()
    packages: set[tuple[str, str]] = set()
    paths: set[str] = set()
    for f in document.get("findings", []):
        if f.get("rule_id"):
            rule_ids.add(str(f["rule_id"]))
        loc = f.get("location") or {}
        if loc.get("package"):
            packages.add((str(loc.get("ecosystem") or ""), str(loc["package"])))
        for key in ("path", "file"):
            if loc.get(key):
                paths.add(str(loc[key]))
    return TargetContext(
        repo,
        frozenset(rule_ids),
        frozenset(packages),
        frozenset(detect_stacks(repo_dir)),
        frozenset(paths),
    )


def brief_block(use: MemoryUse, document: Mapping[str, Any]) -> tuple[str, int]:
    """`(block, count)`: the labelled block of relevant memories and how many entered it. Empty
    and 0 when memory is off or nothing matches."""
    if not use.enabled:
        return "", 0
    ctx = context_from_document(document, use.repo, use.repo_dir)
    chosen = rules.select(use.store.all(), ctx, use.max_chars)
    return rules.render_block(chosen), len(chosen)


TASK_MEMORY_CHARS = 1500


def task_block(use: MemoryUse | None, document: Mapping[str, Any], cwe: str | None) -> str:
    """hunt-tasks criterion 65: the block of a task brief holds only the memories whose CWE equals
    the task class's CWE, at most 1500 characters. Empty when memory is off or `cwe` is None."""
    if use is None or not use.enabled or not cwe:
        return ""
    ctx = context_from_document(document, use.repo, use.repo_dir)
    same = [m for m in use.store.all() if m.fields.get("cwe") == cwe]
    return rules.render_block(rules.select(same, ctx, min(use.max_chars, TASK_MEMORY_CHARS)))


def ledger_note(count: int) -> str:
    return f"memory: {count} entries in the brief"


# ---- writing


def gitleaks_pass(runner: Runner) -> Callable[[str, Redactor], bool]:
    """The Gitleaks pass of criterion 12: the text goes to a temporary directory, Gitleaks
    registers whatever secret it finds with the redactor, and the directory is removed. False
    when Gitleaks is missing or fails."""

    def run(text: str, redactor: Redactor) -> bool:
        from assay.hunt.secrets import sweep

        with tempfile.TemporaryDirectory(prefix="assay-memory-") as tmp:
            root = Path(tmp)
            (root / "text.txt").write_text(text, encoding="utf-8")
            return not sweep(runner, root, redactor)

    return run


def repo_line_sets(repo_dir: Path | None) -> Iterable[set[str]]:
    """The set of stripped lines of each text file of the repository (bounded)."""
    if repo_dir is None or not repo_dir.is_dir():
        return
    seen = 0
    for dirpath, dirnames, filenames in os.walk(repo_dir):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            path = Path(dirpath) / name
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    continue
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            seen += 1
            if seen > MAX_FILES:
                return
            yield {ln.strip() for ln in text.splitlines() if len(ln.strip()) >= rules.MIN_CODE_LINE}


def _clean(use: MemoryUse, text: str) -> str:
    return rules.clean_text(
        text, use.redactor, list(repo_line_sets(use.repo_dir)), gitleaks_pass(use.runner)
    )


def add_note(
    use: MemoryUse,
    kind: str,
    text: str,
    *,
    rule: str | None = None,
    path_glob: str | None = None,
    package: str | None = None,
    finding_id: str | None = None,
    run: str | None = None,
    global_: bool = False,
) -> Memory | None:
    """Criteria 8 and 15: a note of the user (`false_positive`, `accepted`, `preference`)."""
    if not use.enabled:
        return None
    memory = rules.build_note(
        kind=kind,
        text=_clean(use, text),
        rule=rule,
        path_glob=path_glob,
        package=package,
        repo=use.repo,
        run=run,
        finding_id=finding_id,
        global_=global_,
        now=use.stamp(),
    )
    return use.store.add(memory)


def record_preference(use: MemoryUse, text: str, confirmed: bool) -> Memory | None:
    """Criterion 11: the agent only proposes; nothing is written before the user confirms."""
    if not confirmed or not use.enabled:
        return None
    return add_note(use, "preference", text)


def edit_memory(
    use: MemoryUse,
    memory: Memory,
    *,
    text: str | None = None,
    global_: bool | None = None,
) -> Memory:
    """Criterion 15: an edited item passes the text rule again. Memories Assay wrote from
    structured fields cannot gain text."""
    if text is not None:
        if memory.kind in ("technique", "verdict"):
            raise MemoryError_(f"a {memory.kind} memory holds only structured fields, no text")
        memory.text = _clean(use, text)
    if global_ is not None:
        memory.global_ = global_
    return use.store.add(memory)


def record_technique(
    use: MemoryUse,
    *,
    cwe: str | None,
    rule: str | None,
    finding_id: str,
    run: str,
) -> Memory | None:
    """Criterion 9, once per reproduced PoC."""
    if not use.enabled:
        return None
    stacks = detect_stacks(use.repo_dir)
    memory = rules.build_technique(
        stack=stacks[0],
        cwe=cwe,
        rule=rule,
        finding_id=finding_id,
        repo=use.repo,
        run=run,
        now=use.stamp(),
    )
    return use.store.add(memory)


def record_verdicts(
    use: MemoryUse, document: Mapping[str, Any], verdicts: Mapping[str, Mapping[str, Any]], run: str
) -> int:
    """Criterion 10: one `verdict` memory per triage verdict; the reasoning is dropped."""
    if not use.enabled:
        return 0
    by_id = {f["id"]: f for f in document.get("findings", [])}
    written = 0
    for fid, record in verdicts.items():
        f = by_id.get(fid)
        if f is None:
            continue
        loc = f.get("location") or {}
        try:
            memory = rules.build_verdict(
                verdict=str(record.get("verdict")),
                finding_id=fid,
                rule=f.get("rule_id"),
                package=loc.get("package"),
                ecosystem=loc.get("ecosystem"),
                repo=use.repo,
                run=run,
                now=use.stamp(),
            )
        except MemoryError_:
            continue
        use.store.add(memory)
        written += 1
    return written
