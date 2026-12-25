"""The CWE -> ATT&CK index and the per-finding lookup (plan doors 1 and 2). Pure.

The only path is MITRE's own: a CWE lists its `Related_Attack_Patterns` (CAPEC), and a CAPEC entry
maps to ATT&CK techniques in its `Taxonomy_Mapping`s. No mapping is guessed, and a technique that
is deprecated or revoked, or that the ATT&CK table does not know, is dropped."""

from __future__ import annotations

from typing import Any

# enterprise ATT&CK kill-chain order: (short name, display name)
TACTICS: tuple[tuple[str, str], ...] = (
    ("reconnaissance", "Reconnaissance"),
    ("resource-development", "Resource Development"),
    ("initial-access", "Initial Access"),
    ("execution", "Execution"),
    ("persistence", "Persistence"),
    ("privilege-escalation", "Privilege Escalation"),
    ("defense-evasion", "Defense Evasion"),
    # enterprise ATT&CK v19 split defense evasion into these two (AD-490)
    ("stealth", "Stealth"),
    ("defense-impairment", "Defense Impairment"),
    ("credential-access", "Credential Access"),
    ("discovery", "Discovery"),
    ("lateral-movement", "Lateral Movement"),
    ("collection", "Collection"),
    ("command-and-control", "Command and Control"),
    ("exfiltration", "Exfiltration"),
    ("impact", "Impact"),
)
TACTICS_PT = {
    "reconnaissance": "Reconhecimento",
    "resource-development": "Desenvolvimento de recursos",
    "initial-access": "Acesso inicial",
    "execution": "Execução",
    "persistence": "Persistência",
    "privilege-escalation": "Escalada de privilégios",
    "defense-evasion": "Evasão de defesa",
    "stealth": "Furtividade",
    "defense-impairment": "Comprometimento de defesas",
    "credential-access": "Acesso a credenciais",
    "discovery": "Descoberta",
    "lateral-movement": "Movimentação lateral",
    "collection": "Coleta",
    "command-and-control": "Comando e controle",
    "exfiltration": "Exfiltração",
    "impact": "Impacto",
}
TACTIC_ORDER = {short: i for i, (short, _name) in enumerate(TACTICS)}
TACTIC_NAMES = dict(TACTICS)


def tactic_key(short: str) -> tuple[int, str]:
    """Kill-chain position; a tactic MITRE adds later sorts after `impact`, by name."""
    return (TACTIC_ORDER.get(short, len(TACTICS)), short)


def tactic_name(short: str) -> str:
    return TACTIC_NAMES.get(short) or short.replace("-", " ").title()


def build_index(
    cwe_capec: dict[str, list[str]],
    capec_attack: dict[str, list[str]],
    techniques: dict[str, dict[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    """`{cwe: [{"technique": "T1190", "capec": ["CAPEC-66"]}]}`: for each CWE the techniques of
    every CAPEC pattern it lists, de-duplicated, sorted by technique id; a CWE with none has no
    entry."""
    index: dict[str, list[dict[str, Any]]] = {}
    for cwe, patterns in cwe_capec.items():
        via: dict[str, list[str]] = {}
        for capec in patterns:
            for technique in capec_attack.get(capec, []):
                known = techniques.get(technique)
                if known is None or known.get("deprecated"):
                    continue
                if capec not in via.setdefault(technique, []):
                    via[technique].append(capec)
        if via:
            index[cwe] = [
                {"technique": t, "capec": sorted(via[t], key=lambda c: int(c[6:]))}
                for t in sorted(via)
            ]
    return index


def for_cwes(
    cwes: list[str],
    index: dict[str, list[dict[str, Any]]],
    techniques: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """The `attack_techniques` of a finding whose CWEs are `cwes`: sorted by id, each with its
    name, tactics (kill-chain order) and the CAPEC patterns that link it (door 2)."""
    merged: dict[str, set[str]] = {}
    for cwe in cwes:
        for item in index.get(cwe, []):
            known = techniques.get(item["technique"])
            if known is None or known.get("deprecated"):
                continue
            merged.setdefault(item["technique"], set()).update(item["capec"])
    out = []
    for technique in sorted(merged):
        known = techniques[technique]
        out.append(
            {
                "id": technique,
                "name": known["name"],
                "tactics": sorted(known["tactics"], key=tactic_key),
                "capec": sorted(merged[technique], key=lambda c: int(c[6:])),
            }
        )
    return out
