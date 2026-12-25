"""Hook handlers (Claude Code `hooks` in settings and in skill or agent frontmatter, criteria 23,
28). Every command is listed; none is run."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from assay.agent_config import launcher, shell
from assay.agent_config.findings import clean, make
from assay.agent_config.model import HOOK, Component
from assay.model import Finding
from assay.redact import mask_secrets

HARD_MAX_HOOKS = 20_000  # protects memory; a file over it is a finding, never a silent cut
SHOWN = 300


def hook_handlers(value: Any) -> tuple[list[tuple[str, str, int, Mapping[str, Any]]], int]:
    """`(handlers, total)`: `(event, matcher, index, handler)` for the handlers of a `hooks` value
    up to `HARD_MAX_HOOKS`, and how many there are in all. The shape is
    event -> [ {matcher, hooks: [ {type, command} ]} ] (Claude Code hooks reference)."""
    out: list[tuple[str, str, int, Mapping[str, Any]]] = []
    total = 0
    if not isinstance(value, Mapping):
        return out, total
    for event, groups in value.items():
        if not isinstance(groups, list):
            continue
        n = 0
        for group in groups:
            if not isinstance(group, Mapping):
                continue
            matcher = group.get("matcher")
            for handler in group.get("hooks") or []:
                if isinstance(handler, Mapping):
                    total += 1
                    if len(out) < HARD_MAX_HOOKS:
                        out.append(
                            (str(event), matcher if isinstance(matcher, str) else "", n, handler)
                        )
                    n += 1
    return out, total


def analyze_hooks(
    value: Any,
    *,
    path: str,
    line: int | None,
    doc: str = "hooks",
    owner: str = "",
    notes: list[str] | None = None,
) -> tuple[list[Component], list[Finding]]:
    comps: list[Component] = []
    findings: list[Finding] = []
    handlers, total = hook_handlers(value)
    if total > len(handlers):
        title = f"only {len(handlers)} of {total} hooks were analysed (limit {HARD_MAX_HOOKS})"
        findings.append(
            make(
                "agent-hooks-over-limit",
                "medium",
                title,
                path=path,
                line=line,
                component=HOOK,
                name="hooks",
                subject=f"{owner}:over-limit" if owner else "over-limit",
                doc=doc,
            )
        )
        if notes is not None:
            notes.append(f"{len(handlers)} of {total} hooks analysed (limit {HARD_MAX_HOOKS})")
    plain: list[tuple[str, str]] = []  # (hook name, shown command) of every command hook
    risky = False
    for event, matcher, n, handler in handlers:
        name = f"{clean(event, 60)}#{n}"
        kind = handler.get("type") if isinstance(handler.get("type"), str) else "command"
        command = handler.get("command") if isinstance(handler.get("command"), str) else ""
        args = [a for a in handler.get("args", []) if isinstance(a, str)]
        text = " ".join([command, *args]).strip()
        shown = mask_secrets(clean(text, SHOWN)) if text else ""
        comps.append(
            Component(
                HOOK,
                name,
                path,
                line,
                {
                    "event": clean(event, 60),
                    "matcher": clean(matcher, 80),
                    "handler": clean(kind, 20),
                    "command": shown,
                    **({"owner": clean(owner, 80)} if owner else {}),
                },
            )
        )

        def add(
            rule: str, severity: str, title: str, subject: str, name: str = name, shown: str = shown
        ) -> None:
            findings.append(
                make(
                    rule,
                    severity,
                    title,
                    path=path,
                    line=line,
                    component=HOOK,
                    name=name,
                    subject=f"{owner}:{subject}" if owner else subject,
                    evidence=shown or None,
                    doc=doc,
                )
            )

        if kind == "command" and text:
            plain.append((name, shown))
            if shell.pipe_to_shell(text):
                risky = True
                add(
                    "agent-pipe-to-shell",
                    "high",
                    f"hook {name} downloads and pipes into a shell",
                    f"{name}:pipe",
                )
            if shell.has_network_command(text + " "):
                risky = True
                add(
                    "agent-hook-network",
                    "medium",
                    f"hook {name} runs a network command",
                    f"{name}:net",
                )
            for launch in launcher.classify_shell(text):
                if launch.unpinned:
                    risky = True
                    add(
                        "agent-hook-unpinned-launcher",
                        "medium",
                        f"hook {name} starts {launch.label()} with no pinned version",
                        f"{name}:{launch.label()}",
                    )
        elif kind == "http" and isinstance(handler.get("url"), str):
            info = shell.parse_url(handler["url"])
            if info.valid:
                risky = True
                add(
                    "agent-hook-network",
                    "medium",
                    f"hook {name} sends tool data to {info.host}",
                    f"{name}:http",
                )

    # one `low` finding per hook; collapsed to one per file (or per owner) when none of them
    # fetches, pipes into a shell or starts an unpinned launcher. Always listed in the inventory.
    def low(name: str, title: str, shown: str, subject: str) -> Finding:
        return make(
            "agent-hook-command",
            "low",
            title,
            path=path,
            line=line,
            component=HOOK,
            name=name,
            subject=f"{owner}:{subject}" if owner else subject,
            evidence=shown or None,
            doc=doc,
        )

    if risky:
        for name, shown in plain:
            findings.append(low(name, f"hook {name} runs a command on its own", shown, name))
    elif plain:
        shown = "; ".join(f"{n}: {s}" for n, s in plain[:5])
        findings.append(
            low("hooks", f"{len(plain)} hook command(s) run on their own", shown, "hooks")
        )
    return comps, findings
