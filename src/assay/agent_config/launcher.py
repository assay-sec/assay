"""What a command starts and whether it is pinned (provenance). Pure; nothing is run or resolved.

Pins: `exact` (a full version), `commit` (a 40-hex git ref), `digest` (`@sha256:`), `tag` (a docker
tag other than latest: mutable, reported only in the inventory), `floating` (`latest`, a range or
a dist-tag), `none` (no version at all), `local` (not a package launcher)."""

from __future__ import annotations

import re
from dataclasses import dataclass

_EXACT = re.compile(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?")
_COMMIT = re.compile(r"[0-9a-fA-F]{40}")
_DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
UNPINNED = ("none", "floating")

NPM_RUNNERS = {"npx", "bunx", "pnpx"}
WRAPPERS = frozenset(
    {
        "env",
        "sudo",
        "doas",
        "command",
        "exec",
        "time",
        "nice",
        "nohup",
        "timeout",
        "stdbuf",
        "xargs",
    }
)
_WRAPPER_VALUE_OPTS = frozenset({"-u", "-g", "-n", "-s", "-k", "-C", "-d", "-a", "-p", "-i"})


def _opts(text: str) -> frozenset[str]:
    return frozenset(text.split())


DOCKER_VALUE_OPTS = _opts(
    "-e --env -v --volume -p --publish --name --network --net -w --workdir -u --user "
    "--entrypoint --env-file --mount -l --label --add-host --platform -m --memory --cpus "
    "--restart --pull --cap-add --cap-drop --security-opt --device -h --hostname --dns --ulimit "
    "--tmpfs --log-driver --pid --ipc --uts --group-add -a --attach --cidfile --shm-size "
    "--stop-signal --stop-timeout --runtime --gpus --sysctl --expose"
)
UV_VALUE_OPTS = _opts(
    "--from -p --python --with --with-requirements --index --extra-index-url --index-url "
    "--default-index --env-file --directory --project --cache-dir --config-file"
)
NPX_VALUE_OPTS = _opts("-p --package -c --call --registry --userconfig --cache")
NPX_SPEC = frozenset({"-p", "--package"})


@dataclass(frozen=True)
class Launch:
    launcher: str  # `npx`, `uvx`, `docker run`... or `local`
    ecosystem: str | None  # npm | pypi | docker | git | None
    package: str | None  # the name without a version, e.g. `@scope/name` (never a path or URL)
    pin: str
    spec: str | None = None  # what was asked for, shown in the inventory
    version: str | None = None  # the exact version or ref, when pinned

    @property
    def unpinned(self) -> bool:
        return self.pin in UNPINNED

    def label(self) -> str:
        """`npx @scope/name`: what an allowlist `launcher` pattern is matched against."""
        return f"{self.launcher} {self.package}" if self.package else self.launcher


LOCAL = Launch("local", None, None, "local")


def base_name(command: str) -> str:
    name = command.replace("\\", "/").rsplit("/", 1)[-1].lower()
    for suffix in (".cmd", ".exe", ".bat", ".ps1"):
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return name


def _git(spec: str) -> Launch:
    ref = (
        spec.rsplit("#", 1)[1]
        if "#" in spec
        else (spec.rsplit("@", 1)[1] if "@" in spec.split("://", 1)[-1] else "")
    )
    pin = "commit" if _COMMIT.fullmatch(ref) else "none"
    host_path = re.sub(r"^[a-z+]+://([^@/]+@)?", "", spec.split("#", 1)[0]).rstrip("/")
    return Launch("", "git", host_path.rsplit("@", 1)[0][:200], pin, None)


def _npm_spec(spec: str) -> tuple[str, str]:
    """`(name, version)`; the version is empty without `@`."""
    at = spec.rfind("@")
    if at > 0:
        return spec[:at], spec[at + 1 :]
    return spec, ""


def _npm_pin(version: str) -> str:
    if not version:
        return "none"
    if _EXACT.fullmatch(version):
        return "exact"
    return "floating"  # latest, next, ^1, ~1, 1, 1.2, >=1, *


def _pypi_spec(spec: str) -> tuple[str, str]:
    m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(.*)$", spec)
    if not m:
        return spec, ""
    rest = m.group(3).strip()
    if rest.startswith("@"):
        return m.group(1), rest[1:].strip()
    return m.group(1), rest


def _pypi_pin(rest: str) -> str:
    if not rest:
        return "none"
    if rest.startswith("=="):
        return "floating" if "*" in rest else "exact"  # `==1.0` pins; `==1.*` does not
    if _EXACT.fullmatch(rest):
        return "exact"  # `pkg@1.2.3` (uvx)
    return "floating"  # `latest`, `>=1`, `~=1`


def _first_positional(
    args: list[str], value_opts: frozenset[str], spec_opts: frozenset[str]
) -> tuple[str | None, str | None]:
    """`(from_value, first positional)`: `--from X` (or `-p X`) and the first non-option token."""
    spec_opt = None
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            break
        if a.startswith("-"):
            if "=" in a and a.split("=", 1)[0] in value_opts:
                if a.split("=", 1)[0] in spec_opts:
                    spec_opt = spec_opt or a.split("=", 1)[1]
            elif a in value_opts and i + 1 < len(args):
                if a in spec_opts:
                    spec_opt = spec_opt or args[i + 1]
                i += 1
            i += 1
            continue
        return spec_opt, a
    return spec_opt, None


def _from_spec(ecosystem: str, launcher: str, spec: str) -> Launch:
    if "://" in spec or spec.startswith(("git+", "github:", "gitlab:", "bitbucket:")):
        git = _git(spec)
        return Launch(launcher, "git", git.package, git.pin, None)
    if spec.startswith((".", "/", "~", "file:")):
        return Launch(launcher, ecosystem, None, "local", None)
    if ecosystem == "npm":
        if spec.startswith("npm:"):
            spec = spec[4:]
        name, version = _npm_spec(spec)
        pin = _npm_pin(version)
        return Launch(launcher, "npm", name, pin, spec, version if pin == "exact" else None)
    name, rest = _pypi_spec(spec)
    pin = _pypi_pin(rest)
    return Launch(
        launcher, "pypi", name, pin, spec, rest.lstrip("=@ ").strip() if pin == "exact" else None
    )


def _docker(args: list[str], runner: str) -> Launch:
    i = 0
    while i < len(args):
        a = args[i]
        if a.startswith("-"):
            if "=" not in a and a in DOCKER_VALUE_OPTS:
                i += 1
            i += 1
            continue
        return _image(a, runner)
    return Launch(f"{runner} run", "docker", None, "none")


def _image(ref: str, runner: str) -> Launch:
    label = f"{runner} run"
    if _DIGEST.search(ref):
        name = ref.split("@", 1)[0]
        if ":" in name.rsplit("/", 1)[-1]:
            name = name.rsplit(":", 1)[0]
        return Launch(label, "docker", name, "digest", ref)
    base = ref.split("@", 1)[0]
    last = base.rsplit("/", 1)[-1]
    if ":" in last:
        name, tag = base.rsplit(":", 1)
        return Launch(label, "docker", name, "floating" if tag == "latest" else "tag", ref)
    return Launch(label, "docker", base, "none", ref)


def _unwrap(cmd: str, args: list[str]) -> tuple[str, list[str]]:
    """`env npx x`, `sudo -u me npx x`, `timeout 5 npx x`: the program the wrapper starts."""
    for _ in range(4):
        if cmd not in WRAPPERS:
            break
        i = 0
        while i < len(args):
            a = args[i]
            if a.startswith("-"):
                i += 2 if cmd in ("sudo", "doas") and a in _WRAPPER_VALUE_OPTS else 1
            elif ("=" in a and cmd == "env") or (
                cmd == "timeout" and re.fullmatch(r"\d+[smhd]?", a)
            ):
                i += 1
            else:
                break
        if i >= len(args):
            return cmd, args
        cmd, args = base_name(args[i]), args[i + 1 :]
    return cmd, args


def _go(cmd: str, args: list[str]) -> Launch | None:
    """`go run pkg@version`, `go install pkg@version`: pinned only by an exact version."""
    if cmd != "go" or args[:1] not in (["run"], ["install"]):
        return None
    for a in args[1:]:
        if "@" in a and not a.startswith("-"):
            name, _, version = a.partition("@")
            exact = re.fullmatch(r"v\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?", version)
            return Launch(f"go {args[0]}", "go", name, "exact" if exact else "floating", a)
    return None


def _deno(args: list[str]) -> Launch | None:
    """`deno run npm:pkg@1.2.3`, `jsr:`, `https://`: a remote module is a package launch."""
    if args[:1] != ["run"]:
        return None
    for a in args[1:]:
        if a.startswith("npm:"):
            return _from_spec("npm", "deno run", a[4:])
        if a.startswith(("jsr:", "https://", "http://")):
            name, _, version = a.partition("@") if a.startswith("jsr:") else (a, "", "")
            exact = re.fullmatch(_EXACT.pattern, version) if version else None
            pin = "exact" if exact else ("floating" if version else "none")
            return Launch("deno run", "deno", name.split("?")[0][:200], pin, a)
    return None


def classify(command: str, args: list[str]) -> Launch:
    """The launcher of `command args...`. Anything that is not a known package launcher is
    `local`: a path or a program the repository ships or the machine has."""
    cmd = base_name(command)
    args = [a for a in args if isinstance(a, str)]
    cmd, args = _unwrap(cmd, args)
    found = _go(cmd, args) or (_deno(args) if cmd == "deno" else None)
    if found:
        return found
    if cmd == "uv" and args[:1] == ["run"]:
        for i, a in enumerate(args):  # `uv run --with pkg script`: pkg is fetched and run
            if a == "--with" and i + 1 < len(args):
                return _from_spec("pypi", "uv run --with", args[i + 1])
            if a.startswith("--with="):
                return _from_spec("pypi", "uv run --with", a.split("=", 1)[1])
    if cmd in NPM_RUNNERS:
        opt, pos = _first_positional(args, NPX_VALUE_OPTS, NPX_SPEC)
        spec = opt or pos
        return _from_spec("npm", cmd, spec) if spec else Launch(cmd, "npm", None, "none")
    if cmd == "bun" and args[:1] == ["x"]:
        opt, pos = _first_positional(args[1:], NPX_VALUE_OPTS, NPX_SPEC)
        spec = opt or pos
        return _from_spec("npm", "bunx", spec) if spec else Launch("bunx", "npm", None, "none")
    if cmd in ("pnpm", "yarn") and args[:1] == ["dlx"]:
        opt, pos = _first_positional(args[1:], NPX_VALUE_OPTS, NPX_SPEC)
        spec = opt or pos
        return (
            _from_spec("npm", f"{cmd} dlx", spec)
            if spec
            else Launch(f"{cmd} dlx", "npm", None, "none")
        )
    if cmd == "npm" and args[:1] == ["exec"]:
        opt, pos = _first_positional(args[1:], NPX_VALUE_OPTS, NPX_SPEC)
        spec = opt or pos
        return (
            _from_spec("npm", "npm exec", spec) if spec else Launch("npm exec", "npm", None, "none")
        )
    if cmd == "uvx" or (cmd == "uv" and args[:1] == ["tool"] and args[1:2] == ["run"]):
        rest = args if cmd == "uvx" else args[2:]
        opt, pos = _first_positional(rest, UV_VALUE_OPTS, frozenset({"--from"}))
        spec = opt or pos
        return _from_spec("pypi", "uvx", spec) if spec else Launch("uvx", "pypi", None, "none")
    if cmd == "pipx" and args[:1] == ["run"]:
        opt, pos = _first_positional(
            args[1:], frozenset({"--spec", "--python", "--index-url"}), frozenset({"--spec"})
        )
        spec = opt or pos
        return (
            _from_spec("pypi", "pipx run", spec)
            if spec
            else Launch("pipx run", "pypi", None, "none")
        )
    if cmd in ("docker", "podman") and args[:1] == ["run"]:
        return _docker(args[1:], cmd)
    return LOCAL


_PUNCT = frozenset("();<>|&")
_WS = frozenset(" \t\r\n")
_PLAIN = re.compile(r"""[^ \t\r\n#'"\\();<>|&]+""")


def _tokens(text: str) -> list[str]:
    """`shlex.shlex(text, posix=True, punctuation_chars=True)` with `whitespace_split`, token for
    token, but built from list parts: shlex appends to a string attribute and a 1 MiB word takes
    20 s. Raises ValueError on an unclosed quote or a trailing backslash, as shlex does."""
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch in _WS:
            i += 1
            continue
        if ch == "#":  # a comment runs to the end of the line
            nl = text.find("\n", i)
            i = n if nl < 0 else nl + 1
            continue
        if ch in _PUNCT:  # a run of punctuation is one token (`&&`, `||`, `;;`)
            j = i + 1
            while j < n and text[j] in _PUNCT:
                j += 1
            out.append(text[i:j])
            i = j
            continue
        parts: list[str] = []
        while i < n:
            ch = text[i]
            if ch in _WS or ch in _PUNCT:
                break
            if ch == "#":
                nl = text.find("\n", i)  # a comment ends the word, and the line
                i = n if nl < 0 else nl + 1
                break
            if ch == "'":
                end = text.find("'", i + 1)
                if end < 0:
                    raise ValueError("No closing quotation")
                parts.append(text[i + 1 : end])
                i = end + 1
            elif ch == '"':
                i += 1
                while True:
                    if i >= n:
                        raise ValueError("No closing quotation")
                    m = _DQ_RUN.match(text, i)
                    assert m is not None
                    parts.append(m.group())
                    i = m.end()
                    if i >= n:
                        raise ValueError("No closing quotation")
                    if text[i] == '"':
                        i += 1
                        break
                    if i + 1 >= n:  # a backslash at the end
                        raise ValueError("No escaped character")
                    nxt = text[i + 1]
                    parts.append(nxt if nxt in '\\"' else "\\" + nxt)
                    i += 2
            elif ch == "\\":
                if i + 1 >= n:
                    raise ValueError("No escaped character")
                parts.append(text[i + 1])
                i += 2
            else:
                m = _PLAIN.match(text, i)
                assert m is not None
                parts.append(m.group())
                i = m.end()
        out.append("".join(parts))
    return out


_DQ_RUN = re.compile(r'[^"\\]*')


def shell_segments(text: str) -> list[list[str]]:
    """The commands of a shell line (split at `&&`, `||`, `;`, `|`), each as tokens; a line that
    does not tokenize gives nothing (the caller still checks the raw text). The whole text is read,
    never cut: a launcher after 10,000 characters of other commands is still found (the file
    reader's own 1 MiB limit, reported as an unreadable file, is the only bound)."""
    try:
        tokens = _tokens(text)
    except ValueError:
        return []
    segments: list[list[str]] = [[]]
    for tok in tokens:
        if tok in ("&&", "||", ";", "|", "&", "(", ")"):
            segments.append([])
        else:
            segments[-1].append(tok)
    return [s for s in segments if s]


def classify_shell(text: str) -> list[Launch]:
    """The package launchers inside a shell line (a hook command, a `sh -c` string)."""
    out: list[Launch] = []
    for seg in shell_segments(text):
        while seg and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", seg[0]):
            seg = seg[1:]
        if seg:
            launch = classify(seg[0], seg[1:])
            if launch.pin != "local":
                out.append(launch)
    return out
