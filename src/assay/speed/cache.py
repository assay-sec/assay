"""The result cache as the static stage uses it (scan-speed S2, door 2).

`ToolCache` holds one scan's store, the lazily computed content digest of the scanned tree and
the per-tool record of what happened (`hit`, `miss`, `skipped`). `CachingRunner` wraps the runner
of one tool: a scan call of semgrep, opengrep, zizmor, checkov or kube-linter is answered from the
store when its key matches and is stored after a clean run. CodeQL is cached by its adapter
through the same `ToolCache.get` and `ToolCache.put` (the SARIF file, not a runner call).

Never cached: the secret tools, a run that failed, timed out or lost a rule to a timeout, and any
output the run's `Redactor` would change (a registered secret value never reaches the disk).
One exception (S6, AD-536): Semgrep and Opengrep print the matching source lines, so their output
often holds a registered value; it is stored with every string masked by the `Redactor`, and only
when replaying the masked text gives the same findings and notes as the live text
(`replay_same`)."""

from __future__ import annotations

import hashlib
import json
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from assay import __version__
from assay.redact import Redactor
from assay.runner import DEFAULT_TIMEOUT_S, Outcome, Runner
from assay.scope import Scope, scoped_files
from assay.speed import perfile
from assay.speed.health import rule_timeouts
from assay.speed.key import (
    argv_shape,
    file_manifest,
    make_key,
    manifest_digest,
    path_identity,
)
from assay.speed.store import CACHEABLE, Store

REDACTED_REPLAY = ("opengrep", "semgrep")  # tools whose masked output may be stored (AD-536)
RUNNER_CACHED = ("checkov", "kube-linter", "opengrep", "semgrep", "zizmor")
VERSION_ARGV = {"kube-linter": ["version"]}
# exit codes of a complete run (finding or not), per tool; zizmor encodes its top severity
OK_RCS = {"zizmor": frozenset({0, 11, 12, 13, 14})}
OK_DEFAULT = frozenset({0, 1})
CONFIG_FLAGS = ("--config", "-f", "-c")
TARGET_TOKEN = "\x00TARGET\x00"  # noqa: S105 - a path placeholder, not a password
WORK_TOKEN = "\x00WORK\x00"  # noqa: S105


@dataclass
class ToolCache:
    store: Store
    target: Path
    scope: Scope
    redactor: Redactor
    harden: bool
    work_root: Path
    events: dict[str, list[dict[str, str]]] = field(default_factory=dict)
    _pending: list[tuple[str, str, dict[str, Any], str | None, list[str], str | None]] = field(
        default_factory=list
    )
    per_file: bool = True  # scan-speed-4: reuse the results of unchanged files (Semgrep, Opengrep)
    _manifest: dict[str, str] | None = None
    _digest: str | None = None
    _digest_done: bool = False
    _lock: threading.Lock = field(default_factory=threading.Lock)

    # -- the tree ---------------------------------------------------------------------------
    def digest(self) -> str | None:
        with self._lock:
            if not self._digest_done:
                self._manifest = file_manifest(self.target, scoped_files(self.target, self.scope))
                self._digest = None if self._manifest is None else manifest_digest(self._manifest)
                self._digest_done = True
            return self._digest

    def digest_of(self, include: Callable[[str], bool]) -> str | None:
        """The digest of the manifest paths `include` accepts, None when a file is unreadable."""
        manifest = self.manifest()
        if manifest is None:
            return None
        return manifest_digest({rel: d for rel, d in manifest.items() if include(rel)})

    def manifest(self) -> dict[str, str] | None:
        """`{path: sha256}` of the scanned files (the digest's input), None when unreadable."""
        self.digest()
        return self._manifest

    def paths(self) -> dict[str, str]:
        found = {str(self.target): TARGET_TOKEN, str(self.work_root): WORK_TOKEN}
        for real, token in (
            (self.target.resolve(), TARGET_TOKEN),
            (self.work_root.resolve(), WORK_TOKEN),
        ):
            found[str(real)] = token
        return found

    def tokenize(self, text: str) -> str:
        for real, token in sorted(self.paths().items(), key=lambda kv: -len(kv[0])):
            text = text.replace(real, token)
        return text

    def detokenize(self, text: str) -> str:
        return text.replace(TARGET_TOKEN, str(self.target)).replace(WORK_TOKEN, str(self.work_root))

    # -- record -----------------------------------------------------------------------------
    def note(self, tool: str, status: str, reason: str, key: str | None = None) -> None:
        with self._lock:
            self.events.setdefault(tool, []).append(
                {"cache": status, "reason": reason, **({"key": key} if key else {})}
            )

    def summary(self, tool: str) -> dict[str, str] | None:
        """One entry per tool: `hit` only when every call of it was a hit."""
        items = self.events.get(tool)
        if not items:
            return None
        if self.store.off:
            return {"cache": "off", "reason": "--no-cache"}
        first = items[0]
        if all(i["cache"] == "hit" for i in items):
            return first
        for status in ("miss", "skipped"):
            for item in items:
                if item["cache"] == status:
                    return item
        return first

    # -- the store --------------------------------------------------------------------------
    def get(
        self,
        tool: str,
        parts: Mapping[str, Any],
        include: Callable[[str], bool] | None = None,
    ) -> tuple[str | None, dict[str, Any] | None]:
        """`(key, stored document)`; key None when the run may not use the cache. `include`
        narrows the content part to the scanned paths it accepts (scan-speed-5: a CodeQL language
        reads only the files of its extractor)."""
        if self.store.off or tool not in CACHEABLE:
            return None, None
        digest = self.digest() if include is None else self.digest_of(include)
        if digest is None:
            self.note(tool, "skipped", "a scanned file could not be read")
            return None, None
        key = make_key({**self.family_parts(tool, parts), "content_digest": digest})
        doc = self.store.load(tool, key)
        if doc is not None:
            self.note(tool, "hit", f"from cache {key[:12]}", key)
        return key, doc

    def family_parts(self, tool: str, parts: Mapping[str, Any]) -> dict[str, Any]:
        return {"tool": tool, "harden": self.harden, "assay_version": __version__, **parts}

    def family(self, tool: str, parts: Mapping[str, Any]) -> str:
        """Identity of every key part but the content: runs of one family differ only in files."""
        return make_key({"family": 1, **self.family_parts(tool, parts)})

    def put(
        self,
        tool: str,
        key: str | None,
        doc: dict[str, Any],
        tool_version: str | None,
        texts: Sequence[str],
        family: str | None = None,
    ) -> None:
        """Queue `doc` for `flush`: nothing reaches the disk before the stage ends (AD-538)."""
        if key is None or self.store.off:
            return
        with self._lock:
            self._pending.append((tool, key, doc, tool_version, list(texts), family))

    def flush(self, secret_scan_complete: bool) -> None:
        """Write the queued entries, once every tool that registers values has finished: an
        entry is stored only when the secret scan was complete (every selected secret tool ended
        `ran`, and at least one was selected) and no text of it changes under the final
        `Redactor`."""
        with self._lock:
            pending, self._pending = self._pending, []
        for tool, key, doc, tool_version, texts, family in pending:
            if not secret_scan_complete:
                self.note(tool, "miss", "cache_skipped: secret scan incomplete")
            elif any(self.redactor.text(t) != t for t in texts):
                self.note(tool, "miss", "not stored: output holds a registered secret value")
            elif self.store.save(tool, key, doc, tool_version):
                if family is not None:
                    self.store.link(tool, family, key)
                self.note(tool, "miss", f"stored {key[:12]}", key)
            else:
                self.note(tool, "miss", "not stored: cache directory not writable", key)


def masked_output(out: Outcome, redactor: Redactor, tool: str) -> tuple[str, str] | str:
    """`(stdout, stderr)` with every registered value masked, when replaying that text is proven
    to give what the live text gives; else the reason it may not be stored."""
    try:
        doc = json.loads(out.stdout)
    except ValueError:
        return "output is not JSON, so it cannot be masked field by field"
    stdout = json.dumps(redactor.walk(doc), ensure_ascii=False, separators=(",", ":"))
    stderr = redactor.text(out.stderr)
    if redactor.text(stdout) != stdout or redactor.text(stderr) != stderr:
        return "a registered secret value survives masking"
    if not replay_same(tool, out.stdout, stdout, redactor):
        return "the masked output would not replay to the same findings"
    return stdout, stderr


def _view(tool: str, text: str, redactor: Redactor) -> object:
    """Everything the adapter takes from the engine's JSON, as `findings.json` would hold it."""
    from dataclasses import asdict

    from assay.tools import opengrep, semgrep, sg_coverage

    if tool == "opengrep":
        parsed = [opengrep.parse(text)]
    else:  # the pinned flag only strips a rule-file prefix: look at both
        parsed = [semgrep.parse(text, False), semgrep.parse(text, True)]
    findings = [[asdict(f) for f in group] for group in parsed]
    return redactor.walk(
        {
            "findings": findings,
            "timeouts": rule_timeouts(text),
            "notes": sg_coverage.read(text).notes(),
        }
    )


def replay_same(tool: str, live: str, masked: str, redactor: Redactor) -> bool:
    """Do the live text and the masked text give the same findings (id, severity, state and every
    other field of the finding, after the redaction the final document gets), the same rule
    timeout count and the same coverage notes? Unreadable text is never the same."""
    try:
        return _view(tool, live, redactor) == _view(tool, masked, redactor)
    except (ValueError, KeyError, TypeError, AttributeError):
        return False


class CachingRunner:
    """A `Runner` for one tool that answers its scan call from the cache (see the module doc)."""

    def __init__(
        self, inner: Runner, cache: ToolCache, tool: str, version: str | None = None
    ) -> None:
        self.inner = inner
        self.cache = cache
        self.tool = tool
        # the engine version the scan already probed (semgrep, opengrep): no second call
        self._version = version
        self._version_done = version is not None

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)

    def _tool_version(self) -> str | None:
        if not self._version_done:
            probe = self.inner(
                [self.tool, *VERSION_ARGV.get(self.tool, ["--version"])], timeout=120
            )
            text = (probe.stdout + "\n" + probe.stderr).strip()
            self._version = text if probe.rc == 0 and not probe.missing and text else None
            self._version_done = True
        return self._version

    def _ruleset(self, argv: Sequence[str]) -> str | None:
        """Identity of every rules file or folder named by a config flag; None when one is a
        registry name (its content can change under the same name)."""
        ids: list[str] = []
        for i, arg in enumerate(argv[:-1]):
            if arg in CONFIG_FLAGS:
                value = argv[i + 1]
                found = path_identity(Path(value)) if Path(value).exists() else None
                if found is None:
                    return None
                ids.append(found)
        return hashlib.sha256("\n".join(ids).encode()).hexdigest()

    def __call__(
        self,
        argv: Sequence[str],
        *,
        cwd: Path | None = None,
        timeout: float = DEFAULT_TIMEOUT_S,
        extra_env: Mapping[str, str] | None = None,
    ) -> Outcome:
        def run() -> Outcome:
            return self.inner(argv, cwd=cwd, timeout=timeout, extra_env=extra_env)

        probe = list(argv[1:]) in (["--version"], ["version"])
        if self.cache.store.off or not argv or argv[0] != self.tool or probe:
            return run()
        version = self._tool_version()
        ruleset = self._ruleset(argv)
        if version is None or ruleset is None:
            self.cache.note(
                self.tool,
                "skipped",
                "tool version unknown" if version is None else "ruleset is a registry name",
            )
            return run()
        paths = self.cache.paths()
        env = {k: self.cache.tokenize(v) for k, v in sorted((extra_env or {}).items())}
        parts = {
            "tool_version": version,
            "argv_shape": argv_shape(argv, paths),
            "cwd": self.cache.tokenize(str(cwd)) if cwd is not None else None,
            "env": env,
            "ruleset_id": ruleset,
        }
        key, doc = self.cache.get(self.tool, parts)
        if doc is not None:
            return Outcome(
                int(doc["rc"]),
                self.cache.detokenize(str(doc["stdout"])),
                self.cache.detokenize(str(doc["stderr"])),
            )
        eligible = self._per_file_eligible(argv, cwd)
        family = self.cache.family(self.tool, parts) if eligible and key is not None else None
        out = self._reuse(family, argv, cwd, timeout, extra_env) if family else None
        if out is None:
            out = run()
        why = self.unstorable(out)
        if why is not None:
            self.cache.note(self.tool, "miss", f"not stored: {why}")
        else:
            stdout, stderr = out.stdout, out.stderr
            changed = self.cache.redactor.text(stdout) != stdout or (
                self.cache.redactor.text(stderr) != stderr
            )
            if changed and self.tool in REDACTED_REPLAY:
                masked = masked_output(out, self.cache.redactor, self.tool)
                if isinstance(masked, str):
                    self.cache.note(self.tool, "miss", f"not stored: {masked}")
                    return out
                stdout, stderr = masked
            stored: dict[str, Any] = {
                "rc": out.rc,
                "stdout": self.cache.tokenize(stdout),
                "stderr": self.cache.tokenize(stderr),
            }
            if family:
                stored["manifest"] = self.cache.manifest()
            self.cache.put(self.tool, key, stored, version, [stdout, stderr], family)
        return out

    def _per_file_eligible(self, argv: Sequence[str], cwd: Path | None) -> bool:
        return (
            self.cache.per_file
            and self.tool in perfile.PER_FILE_TOOLS
            and cwd is not None
            and Path(cwd).resolve() == self.cache.target.resolve()
            and perfile.unsafe_flags(argv) is None
            and self.cache.manifest() is not None
        )

    def _reuse(
        self,
        family: str,
        argv: Sequence[str],
        cwd: Path | None,
        timeout: float,
        extra_env: Mapping[str, str] | None,
    ) -> Outcome | None:
        """The whole-tree output built from the newest entry of the family and a run on the files
        that changed (see `speed.perfile`), or None for a full run (the reason is noted)."""
        cache = self.cache

        def full(why: str) -> None:
            cache.note(self.tool, "miss", f"per-file reuse not used: {why}")

        base_key = cache.store.linked(self.tool, family)
        base = cache.store.load(self.tool, base_key) if base_key else None
        manifest = cache.manifest() or {}
        before = base.get("manifest") if base else None
        if base is None or not isinstance(before, dict):
            return None  # no earlier run of this family: nothing to say
        text = cache.detokenize(str(base.get("stdout")))
        unclean = perfile.base_unclean(text)
        if unclean is not None or int(base.get("rc", -1)) not in OK_DEFAULT:
            full(unclean or "the stored run did not finish cleanly")
            return None
        change = perfile.diff(before, manifest)
        unsafe = perfile.unsafe_change(change)
        if unsafe is not None:
            full(unsafe)
            return None
        fresh: Outcome | None = None
        fresh_text: str | None = None
        if change.changed:
            narrowed = perfile.narrowed_argv(argv, change.changed)
            fresh = self.inner(narrowed, cwd=cwd, timeout=timeout, extra_env=extra_env)
            why = self.unstorable(fresh)
            if why is not None:
                full(f"the narrowed run is unusable ({why})")
                return None
            if not perfile.covers(fresh.stdout, change.changed, text):
                full("the narrowed run did not read exactly the changed files")
                return None
            fresh_text = fresh.stdout
        merged = perfile.merge(text, fresh_text, {*change.changed, *change.deleted})
        if merged is None:
            full("the outputs could not be merged")
            return None
        cache.note(
            self.tool, "miss", f"per-file reuse ({len(change.changed)} changed of {change.total})"
        )
        rc = fresh.rc if fresh is not None else int(base["rc"])
        err = fresh.stderr if fresh is not None else cache.detokenize(str(base.get("stderr")))
        return Outcome(rc, merged, err)

    def unstorable(self, out: Outcome) -> str | None:
        if out.missing or out.timed_out:
            return "the tool timed out or is not installed"
        if out.rc not in OK_RCS.get(self.tool, OK_DEFAULT):
            return f"exit code {out.rc}"
        if self.tool in ("semgrep", "opengrep") and rule_timeouts(out.stdout):
            return "rule timeouts"
        return None
