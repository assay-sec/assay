"""`finding.snippet_fp` (door 4): a second match key that survives a line shift. It never changes
the finding `id` (AD-111) and is read only by the baseline and by suppressions.

`sf1:` + the first 16 hex of sha256(path NUL rule NUL window): `rule` is the first source
`rule_id`, else the first CWE, else empty; `window` is the flagged line and the next two non-blank
lines, each stripped, blank lines dropped (CRLF is read as LF). Never computed for a secret, for a
finding whose source CWE is 798, 259 or 321, nor when a secret finding lies inside the window: a
hash of a line that holds a credential would let anyone test guesses offline. The guard is
conservative beyond those (review P3): also no fingerprint when a rule id or the title names a
credential (password, passwd, secret, token, api key, credential, private key), when the file is
a credential file (`.env*`, `*.pem`, `*.key`, `*credential*`, `*secret*`, `id_rsa`, `.htpasswd`),
or when a window line assigns to a credential-looking name. A missed fingerprint only means the
finding keeps matching by id."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Mapping
from typing import Any

from assay.grounding.compute import GroundingContext

PREFIX = "sf1:"
PATTERN = re.compile(r"^sf1:[0-9a-f]{16}$")
KINDS = ("sast", "iac")
CREDENTIAL_CWES = frozenset({798, 259, 321})
WINDOW = 3  # the flagged line and the next two non-blank lines
CREDENTIAL_WORDS = re.compile(
    r"pass(?:word|wd)|\bpwd\b|secret|token|api[-_ ]?key|credential|private[-_ ]?key", re.I
)
CREDENTIAL_FILE = re.compile(
    r"(?:^\.env|\.(?:pem|key|p12|pfx|jks)$|credential|secret|^id_(?:rsa|dsa|ecdsa|ed25519)|htpasswd)",
    re.I,
)
CREDENTIAL_ASSIGN = re.compile(
    r"(?:pass(?:word|wd)?|\bpwd|secret|token|api[-_]?key|credential|private[-_]?key)[\w.\-\"']*"
    r"\s*(?::|=|=>)\s*\S",
    re.I,
)


def rule_key(finding: Mapping[str, Any]) -> str:
    """The first source `rule_id`, else the first CWE, else empty (a finding as a dict)."""
    for source in finding.get("sources") or []:
        if isinstance(source, Mapping) and source.get("rule_id"):
            return str(source["rule_id"])
    cwes = (finding.get("references") or {}).get("cwe") or []
    return str(cwes[0]) if cwes else ""


def cwe_numbers(finding: Mapping[str, Any]) -> set[int]:
    out: set[int] = set()
    for cwe in (finding.get("references") or {}).get("cwe") or []:
        found = re.search(r"\d+", str(cwe))
        if found:
            out.add(int(found.group()))
    return out


def window_of(lines: list[str], line: int) -> tuple[list[str], int]:
    """The normalized window and the last source line it reaches; `([], line)` when empty."""
    if line < 1 or line > len(lines) or not lines[line - 1].strip():
        return [], line
    out = [lines[line - 1].strip()]
    last = line
    for index in range(line, len(lines)):
        if len(out) == WINDOW:
            break
        text = lines[index].strip()
        if text:
            out.append(text)
            last = index + 1
    return out, last


def credential_like(finding: Mapping[str, Any], path: str, window: list[str]) -> bool:
    """Review P3: the finding looks like a credential by its rule ids, its title, its file name
    or an assignment in the window."""
    names = [str(finding.get("title") or ""), rule_key(finding)]
    names += [str(s["rule_id"]) for s in finding.get("sources") or [] if s.get("rule_id")]
    if any(CREDENTIAL_WORDS.search(n) for n in names):
        return True
    if CREDENTIAL_FILE.search(path.replace("\\", "/").rsplit("/", 1)[-1]):
        return True
    return any(CREDENTIAL_ASSIGN.search(w) for w in window)


def digest(path: str, rule: str, window: list[str]) -> str:
    raw = "\0".join((path, rule, "\n".join(window)))
    return PREFIX + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def compute_all(findings: Iterable[Mapping[str, Any]], ctx: GroundingContext) -> dict[str, str]:
    """`{finding id: snippet_fp}` for the findings that qualify (criterion 49). Reads only each
    finding's own source file, through the run's cached context (criterion 56)."""
    findings = list(findings)
    secrets: dict[str, list[int]] = {}
    for f in findings:
        loc = f.get("location") or {}
        if f.get("kind") == "secret" and isinstance(loc.get("path"), str):
            line = loc.get("line")
            secrets.setdefault(loc["path"], []).append(line if isinstance(line, int) else 0)
    out: dict[str, str] = {}
    for f in findings:
        loc = f.get("location") or {}
        path, line = loc.get("path"), loc.get("line")
        if (
            f.get("kind") not in KINDS
            or not isinstance(path, str)
            or not isinstance(line, int)
            or isinstance(line, bool)
            or cwe_numbers(f) & CREDENTIAL_CWES
        ):
            continue
        lines = ctx.lines(path)
        if lines is None:
            continue
        window, last = window_of(lines, line)
        if not window:
            continue
        if any(line <= at <= last or at == 0 for at in secrets.get(path, [])):
            continue  # a secret in the window (a secret with no line counts for the whole file)
        if credential_like(f, path, window):
            continue
        out[f["id"]] = digest(path, rule_key(f), window)
    return out
