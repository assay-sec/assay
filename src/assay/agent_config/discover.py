"""Which files of the tree are agent files (AD-201). Paths only; nothing is opened here.

Every path and key below was read in the owning tool's official documentation (see the AD)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field, replace
from pathlib import PurePosixPath

from assay.scope import Scope
from assay.supply_chain.inventory import SKIP_DIRS

MCP_JSON = "mcp-json"  # .mcp.json                (key mcpServers)
MCP_CURSOR = "mcp-cursor"  # .cursor/mcp.json     (key mcpServers)
MCP_VSCODE = "mcp-vscode"  # .vscode/mcp.json     (key servers)
MCP_CODEX = "mcp-codex"  # .codex/config.toml     (tables mcp_servers.<name>)
MCP_GEMINI = "mcp-gemini"  # .gemini/settings.json (key mcpServers)
SETTINGS = "settings"  # .claude/settings.json and settings.local.json
SKILL = "skill"
SKILL_SCRIPT = "skill-script"
AGENT = "agent"
COMMAND = "command"
RULES = "rules"
INSTRUCTIONS = "instructions"

MCP_KINDS = (MCP_JSON, MCP_CURSOR, MCP_VSCODE, MCP_CODEX, MCP_GEMINI)
TEXT_KINDS = (SKILL, AGENT, COMMAND, RULES, INSTRUCTIONS)

# compared in lower case: `SKILL.MD` and `agents.md` are the same file on a case-insensitive disk
INSTRUCTION_NAMES = frozenset({"agents.md", "claude.md", "gemini.md", "claude.local.md"})
AGENT_DIRS = frozenset({".claude", ".cursor", ".vscode", ".codex", ".gemini", ".github"})
SCRIPT_EXTENSIONS = frozenset(
    {"sh", "bash", "zsh", "py", "js", "mjs", "cjs", "ts", "rb", "pl", "ps1", "bat", "cmd"}
)


@dataclass(frozen=True)
class Candidate:
    path: str
    kind: str
    local: bool = False  # read although git ignores it: what the local agent really runs


def _after(parts: tuple[str, ...], marker: str) -> tuple[str, ...] | None:
    """The parts after the LAST `marker` directory, or None."""
    for i in range(len(parts) - 2, -1, -1):
        if parts[i] == marker:
            return parts[i + 1 :]
    return None


def classify(rel: str) -> str | None:
    """The agent-file kind of a path relative to the tree root, or None."""
    parts = PurePosixPath(rel).parts
    name = parts[-1]
    if name == ".mcp.json":
        return MCP_JSON
    if name.lower() == "skill.md":
        return SKILL
    if name.lower() in INSTRUCTION_NAMES:
        return INSTRUCTIONS
    if name == ".cursorrules":
        return RULES  # unverified (AD-201): not in the current Cursor docs
    tail = _after(parts, ".cursor")
    if tail == ("mcp.json",):
        return MCP_CURSOR
    if tail is not None and tail[0] == "rules" and name.endswith(".mdc"):
        return RULES
    if _after(parts, ".vscode") == ("mcp.json",):
        return MCP_VSCODE
    if _after(parts, ".codex") == ("config.toml",):
        return MCP_CODEX
    if _after(parts, ".gemini") == ("settings.json",):
        return MCP_GEMINI
    tail = _after(parts, ".claude")
    if tail is not None:
        if tail in (("settings.json",), ("settings.local.json",)):
            return SETTINGS
        if tail == ("CLAUDE.md",):
            return INSTRUCTIONS
        if name.endswith(".md"):
            return (
                {
                    "skills": SKILL,
                    "agents": AGENT,
                    "commands": COMMAND,
                    "rules": RULES,
                }.get(tail[0])
                if len(tail) > 1
                else None
            )
    tail = _after(parts, ".github")
    if tail is not None:
        if tail == ("copilot-instructions.md",):
            return INSTRUCTIONS
        if len(tail) >= 2 and tail[0] == "instructions" and name.endswith(".instructions.md"):
            return INSTRUCTIONS
    return None


def _is_script(rel: str, skill_dirs: frozenset[str]) -> bool:
    parts = PurePosixPath(rel).parts
    name = parts[-1]
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ext not in SCRIPT_EXTENSIONS:
        return False
    for i in range(len(parts) - 1):
        if parts[i] == "scripts" and "/".join(parts[:i]) in skill_dirs:
            return True
    return False


@dataclass
class Found:
    candidates: list[Candidate]
    refused: list[tuple[str, str]]  # (path, reason): links the walk will not follow
    linked: list[tuple[str, str, str]] = field(default_factory=list)  # (path, kind, target)


LOCAL_DIRS = frozenset({".claude", ".cursor", ".codex", ".gemini", ".vscode"})


def _local_agent_file(rel: str) -> bool:
    """May a git-ignored file be read as the developer's local agent config? Only inside an agent
    folder, or the root `.mcp.json` and `CLAUDE.local.md`: a `SKILL.md` in ignored build output
    (`dist/`) is a copy, and stays out under the normal scope."""
    parts = PurePosixPath(rel).parts
    name = parts[-1]
    return (
        bool(LOCAL_DIRS & set(parts[:-1]))
        or name in (".mcp.json",)
        or (name.lower() == "claude.local.md")
    )


def _in_tree_target(root, full: str, scope: Scope | None) -> str | None:
    """The tree-relative path a link ends at, when that is a regular agent file inside the tree
    that the scope reads (so it is read there, as itself); else None."""
    try:
        real = os.path.realpath(full)
        base = os.path.realpath(root)
        if not (real == base or real.startswith(base + os.sep)) or not os.path.isfile(real):
            return None
        rel = os.path.relpath(real, base).replace(os.sep, "/")
    except OSError:
        return None
    if classify(rel) is None or (scope is not None and not scope.in_scope(rel)):
        return None
    return rel


def walk(root, scope: Scope | None = None) -> Found:
    """Every candidate under `root` that the scope reads, sorted. A file the repository's
    `.gitignore` ignores is read too when it is an agent file (a `Candidate.local`): it is what the
    developer's agent really runs, and the scan notes it. Symbolic links to an agent file inside the
    tree are `linked`; any other link to an agent file, or to a directory of one, is `refused`
    (a directory entry ends with `/`). Links are never followed."""
    found: list[Candidate] = []
    refused: list[tuple[str, str]] = []
    linked: list[tuple[str, str, str]] = []
    files: list[str] = []
    local_files: set[str] = set()
    wide = replace(scope, git_ignored="scan") if scope is not None else None
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        keep = []
        parent = os.path.basename(dirpath)
        for d in sorted(dirnames):
            full = os.path.join(dirpath, d)
            rel_dir = os.path.relpath(full, root).replace(os.sep, "/")
            if d in SKIP_DIRS:
                continue
            if os.path.islink(full):
                near_agent = d in AGENT_DIRS or parent in AGENT_DIRS
                if near_agent and (wide is None or wide.in_scope(rel_dir + "/x")):
                    refused.append((rel_dir + "/", "symbolic link refused"))
                continue
            keep.append(d)
        dirnames[:] = keep
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            local = False
            if scope is not None and not scope.in_scope(rel):
                if wide is None or not wide.in_scope(rel) or not _local_agent_file(rel):
                    continue
                local = True
            files.append(rel)
            kind = classify(rel)
            if local and kind is None:
                local_files.add(rel)  # a maybe-script of a skill: decided below
                continue
            if kind is None:
                continue
            if os.path.islink(full):
                target = _in_tree_target(root, full, wide)
                if target is None:
                    refused.append((rel, "symbolic link refused"))
                else:
                    linked.append((rel, kind, target))
                continue
            found.append(Candidate(rel, kind, local))
    skill_dirs = frozenset(
        "" if (d := str(PurePosixPath(c.path).parent)) == "." else d
        for c in found
        if c.kind == SKILL and c.path.lower().endswith("skill.md")
    )
    for rel in files:
        if _is_script(rel, skill_dirs) and not os.path.islink(os.path.join(root, rel)):
            found.append(Candidate(rel, SKILL_SCRIPT, rel in local_files))
    found.sort(key=lambda c: c.path)
    return Found(found, sorted(refused), sorted(linked))
