"""The target: a local path used as it is, or a git URL cloned with full history into a temporary
directory outside the current one, checked out at the asked commit, made read-only, and deleted
when the scan ends - also when it fails."""

from __future__ import annotations

import base64
import contextlib
import os
import re
import shutil
import stat
import tempfile
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from assay.config import UsageError
from assay.git_safety import GIT
from assay.runner import Runner

CLONE_TIMEOUT_S = 1800.0
_URL = re.compile(r"^(https?|ssh|git|file)://|^[\w.-]+@[\w.-]+:")


@dataclass(frozen=True)
class Target:
    source: str
    path: Path
    is_git: bool
    commit: str | None
    ref: str | None = None


def is_git_url(source: str) -> bool:
    return bool(_URL.match(source))


def strip_credentials(url: str) -> str:
    """The URL without `user:password@`, for messages and `target.source`."""
    if "://" not in url:
        return url
    parts = urlsplit(url)
    if parts.username is None and parts.password is None:
        return url
    host = parts.hostname or ""
    if parts.port:
        host += f":{parts.port}"
    return urlunsplit((parts.scheme, host, parts.path, parts.query, parts.fragment))


def github_auth_env(url: str, env: Mapping[str, str]) -> dict[str, str]:
    """The token as an http extraheader for this one git command, through `GIT_CONFIG_*`
    variables (never in argv, never in a scanner's environment)."""
    token = env.get("GITHUB_TOKEN")
    if not token or "://" not in url or urlsplit(url).hostname != "github.com":
        return {}
    basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    return {
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "http.https://github.com/.extraheader",
        "GIT_CONFIG_VALUE_0": f"AUTHORIZATION: basic {basic}",
    }


def git_info(path: Path, runner: Runner) -> tuple[bool, str | None]:
    """(is the path a git work tree's top level, HEAD commit). A subdirectory of a repository is
    scanned as plain files: its history belongs to the whole repository."""
    top = runner(
        [*GIT, "-C", str(path), "rev-parse", "--show-toplevel"],
        timeout=60,
    )
    if top.rc != 0 or Path(top.stdout.strip()).resolve() != path.resolve():
        return False, None
    head = runner([*GIT, "-C", str(path), "rev-parse", "HEAD"], timeout=60)
    return True, (head.stdout.strip() or None) if head.rc == 0 else None


def set_writable(root: Path, writable: bool) -> None:
    for path in (root, *root.rglob("*")):
        if path.is_symlink():
            continue
        mode = path.stat().st_mode
        path.chmod(mode | stat.S_IWUSR if writable else mode & ~0o222)


def remove_tree(root: Path) -> None:
    with contextlib.suppress(OSError):
        set_writable(root, True)
    shutil.rmtree(root, ignore_errors=True)


def _scrub(text: str, url: str, secrets: list[str]) -> str:
    text = text.replace(url, strip_credentials(url))
    for value in secrets:
        if value:
            text = text.replace(value, "[REDACTED]")
    return text


def _last_line(text: str) -> str:
    lines = [x.strip() for x in text.splitlines() if x.strip()]
    return lines[-1] if lines else "git failed"


@contextlib.contextmanager
def clone_target(
    url: str,
    ref: str | None,
    runner: Runner,
    env: Mapping[str, str] | None = None,
    follow_redirects: bool = True,
) -> Iterator[Target]:
    env = os.environ if env is None else env
    base = Path(tempfile.mkdtemp(prefix="assay-checkout-"))
    try:
        if base.resolve().is_relative_to(Path.cwd().resolve()):
            raise UsageError("the temporary checkout would be inside the current directory")
        checkout = base / "repo"
        parts = urlsplit(url) if "://" in url else None
        secrets = [env.get("GITHUB_TOKEN", "")]
        if parts is not None and parts.password:
            secrets.append(parts.password)
        clone_env = {
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_LFS_SKIP_SMUDGE": "1",
            **github_auth_env(url, env),
        }
        # a public server must not send a target a model chose to an address inside this network
        git = ["git"] if follow_redirects else ["git", "-c", "http.followRedirects=false"]
        done = runner(
            [*git, "clone", "--no-checkout", "--quiet", "--", url, str(checkout)],
            timeout=CLONE_TIMEOUT_S,
            extra_env=clone_env,
        )
        if done.rc != 0:
            why = _scrub(_last_line(done.stderr or done.stdout), url, secrets)
            raise UsageError(f"cannot clone {strip_credentials(url)}: {why}")
        commit = _resolve(checkout, ref, runner)
        if commit is None:
            raise UsageError(f"--ref {ref!r} not found in {strip_credentials(url)}")
        co = runner(
            ["git", "-C", str(checkout), "checkout", "--quiet", "--detach", commit],
            timeout=CLONE_TIMEOUT_S,
            extra_env={"GIT_LFS_SKIP_SMUDGE": "1"},
        )
        if co.rc != 0:
            raise UsageError(f"cannot check out {commit}: {_scrub(_last_line(co.stderr), url, [])}")
        set_writable(checkout, False)
        yield Target(strip_credentials(url), checkout, True, commit, ref)
    finally:
        remove_tree(base)


def _resolve(checkout: Path, ref: str | None, runner: Runner) -> str | None:
    candidates = ["HEAD"] if ref is None else [ref, f"origin/{ref}"]
    for candidate in candidates:
        out = runner(
            [
                *GIT,
                "-C",
                str(checkout),
                "rev-parse",
                "--verify",
                "--quiet",
                f"{candidate}^{{commit}}",
            ],
            timeout=60,
        )
        if out.rc == 0 and out.stdout.strip():
            return out.stdout.strip()
    return None


@contextlib.contextmanager
def open_target(
    source: str, ref: str | None, runner: Runner, follow_redirects: bool = True
) -> Iterator[Target]:
    path = Path(source).expanduser()
    if not path.exists() and is_git_url(source):
        with clone_target(source, ref, runner, follow_redirects=follow_redirects) as target:
            yield target
        return
    if not path.exists():
        raise UsageError(f"target not found: {source}")
    if not path.is_dir():
        raise UsageError(f"target is not a directory: {source}")
    if ref is not None:
        raise UsageError("--ref applies only to a git URL target")
    is_git, commit = git_info(path, runner)
    yield Target(str(path.resolve()), path.resolve(), is_git, commit)
