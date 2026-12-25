"""Door 3: the read tools' file access. Pure apart from reading files. The agent names a path; this
module decides whether it may be read: relative only, no `..`, no symlink out of the root, never a
`.git` or `.assay` segment (any letter case, checked before and after resolving links), at most
200 KB. The output still goes through the Redactor and the Gitleaks pass (`mask_output`)."""

from __future__ import annotations

import fnmatch
from pathlib import Path, PurePosixPath, PureWindowsPath

from assay.chat import tempdirs
from assay.hunt.secrets import register_from
from assay.redact import Redactor, mask_secrets
from assay.runner import Runner

MAX_FILE_BYTES = 200 * 1024
META_SEGMENTS = (".git", ".assay")
UNAVAILABLE = "secret scanning unavailable"
# file names that hold credentials: `read_repo_file` refuses them (matched case-insensitively)
SECRET_NAMES = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "id_rsa*",
    "id_ed25519*",
    "id_ecdsa*",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".git-credentials",
    "credentials",
    "credentials.*",
    "*.tfstate",
    "*.tfvars",
)


NOT_A_FILE = "not a file"


def secret_file_reason(name: str) -> str | None:
    """A reason when the file name is on the credential deny-list, else None."""
    lowered = name.lower()
    if any(fnmatch.fnmatchcase(lowered, pattern) for pattern in SECRET_NAMES):
        return f"{name!r} looks like a credentials file and is not readable"
    return None


def _bad_segment(parts: tuple[str, ...]) -> str | None:
    for part in parts:
        if part.lower() in META_SEGMENTS:
            return f"{part!r} is not readable"
    return None


def read_confined(
    root: Path,
    rel: object,
    forbid_meta: bool = True,
    limit: int = MAX_FILE_BYTES,
    deny_secrets: bool = False,
) -> tuple[str | None, str | None]:
    """`(text, None)` or `(None, reason)`. `root` is the only place that may be read."""
    if not isinstance(rel, str) or not rel.strip():
        return None, "path must be a non-empty string"
    if "\x00" in rel:
        return None, "path has a NUL byte"
    posix, windows = PurePosixPath(rel), PureWindowsPath(rel)
    if posix.is_absolute() or windows.is_absolute() or windows.drive or rel.startswith(("~", "\\")):
        return None, "absolute paths are not allowed"
    raw_parts = tuple(p for p in rel.replace("\\", "/").split("/") if p not in ("", "."))
    if ".." in raw_parts:
        return None, "'..' is not allowed"
    if forbid_meta and (why := _bad_segment(raw_parts)):
        return None, why
    if deny_secrets and raw_parts and (why := secret_file_reason(raw_parts[-1])):
        return None, why
    try:
        base = root.resolve()
        target = (base / Path(*raw_parts)).resolve() if raw_parts else base
        inside = target.relative_to(base)
    except (ValueError, OSError, RuntimeError):
        return None, "path resolves outside the allowed folder"
    if forbid_meta and (why := _bad_segment(inside.parts)):
        return None, why  # a symlink into .git or .assay
    if deny_secrets and inside.parts and (why := secret_file_reason(inside.parts[-1])):
        return None, why  # a symlink to a credentials file
    try:
        if not target.is_file():
            return None, NOT_A_FILE
        if target.stat().st_size > limit:
            return None, f"file is larger than {limit // 1024} KB"
        return target.read_bytes().decode("utf-8", errors="replace"), None
    except OSError as exc:
        return None, f"cannot read: {exc.strerror}"


def pick_lines(text: str, spec: object) -> tuple[str | None, str | None]:
    """`spec` is '' (everything), 'N' or 'A-B' (1-based, inclusive)."""
    if spec in (None, ""):
        return text, None
    try:
        first, _, last = str(spec).partition("-")
        start = int(first)
        end = int(last) if last else start
    except ValueError:
        return None, "lines must look like '10' or '10-40'"
    if start < 1 or end < start:
        return None, "lines must look like '10' or '10-40'"
    return "\n".join(text.splitlines()[start - 1 : end]), None


def mask_output(text: str, redactor: Redactor, runner: Runner) -> tuple[str | None, str | None]:
    """Criterion 28, fail closed: the Redactor, then Assay's own masking pass, then the Gitleaks
    pass (it registers the values it finds), then the Redactor again. `(text, None)`, or
    `(None, reason)` when Gitleaks could not run: nothing is returned that was not scanned."""
    text = mask_secrets(redactor.text(text))
    with tempdirs.new_dir("assay-chat-read-") as tmp:
        (Path(tmp) / "output.txt").write_text(text, encoding="utf-8")
        note = register_from(runner, Path(tmp), redactor)
    if note is not None:
        return None, UNAVAILABLE
    return redactor.text(text), None
