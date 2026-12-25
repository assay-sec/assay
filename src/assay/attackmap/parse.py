"""Parsers of the three MITRE sources of the attack map. Pure: bytes in, small tables out.

The XML readers are expat with the doctype and entity handlers set to refuse (the same rule as
`assay.intel.cwe`), so no entity and no document type is ever expanded or fetched."""

from __future__ import annotations

import re
from typing import Any
from xml.parsers import expat

from assay.intel.jsonread import loads
from assay.intel.text import clean

MIB = 1024 * 1024
TECHNIQUE_RE = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?", re.ASCII)
ENTRY_RE = re.compile(r"[0-9]{4}(?:\.[0-9]{3})?", re.ASCII)
TACTIC_RE = re.compile(r"[a-z]+(?:-[a-z]+)*", re.ASCII)
NAME_CAP = 120
MAX_TACTICS = 14


class AttackMapError(ValueError):
    """A source is not what it should be; the message is one line."""


def _refuse(*_args: object) -> None:
    raise AttackMapError("document has a DTD or an entity declaration")


def _expat(start: Any, end: Any = None, text: Any = None) -> Any:
    parser = expat.ParserCreate()
    parser.StartDoctypeDeclHandler = _refuse
    parser.EntityDeclHandler = _refuse
    parser.StartElementHandler = start
    if end is not None:
        parser.EndElementHandler = end
    if text is not None:
        parser.CharacterDataHandler = text
    return parser


def _feed(parser: Any, xml: bytes) -> None:
    try:
        for offset in range(0, len(xml), MIB):
            parser.Parse(xml[offset : offset + MIB], False)
        parser.Parse(b"", True)
    except expat.ExpatError as exc:
        raise AttackMapError(f"document is not valid XML: {expat.ErrorString(exc.code)}") from exc


def _number(raw: str | None) -> str | None:
    return (
        raw
        if raw is not None and raw.isascii() and raw.isdigit() and 0 < int(raw) < 10**6
        else None
    )


def cwe_to_capec(xml: bytes) -> dict[str, list[str]]:
    """`{"CWE-89": ["CAPEC-108", ...]}` from the `Related_Attack_Patterns` of each `Weakness` of
    the CWE list; a weakness with none has no entry."""
    out: dict[str, list[str]] = {}
    current: list[str] = []  # the weakness being read (0 or 1 id)

    def start(tag: str, attrs: dict[str, str]) -> None:
        if tag == "Weakness":
            number = _number(attrs.get("ID"))
            current[:] = [f"CWE-{int(number)}"] if number else []
        elif tag == "Related_Attack_Pattern" and current:
            capec = _number(attrs.get("CAPEC_ID"))
            if capec:
                found = out.setdefault(current[0], [])
                if f"CAPEC-{int(capec)}" not in found:
                    found.append(f"CAPEC-{int(capec)}")

    def end(tag: str) -> None:
        if tag == "Weakness":
            current.clear()

    _feed(_expat(start, end), xml)
    return {k: sorted(v, key=lambda c: int(c[6:])) for k, v in out.items()}


def normalize_entry(raw: str) -> str | None:
    """`1190` -> `T1190`, `1059.007` -> `T1059.007`; None for anything else."""
    value = raw.strip()
    return f"T{value}" if ENTRY_RE.fullmatch(value) else None


def capec_to_attack(xml: bytes) -> dict[str, list[str]]:
    """`{"CAPEC-66": ["T1190"]}` from the `Taxonomy_Mapping`s named `ATTACK` of each
    `Attack_Pattern` of the CAPEC list (ids normalised, de-duplicated, sorted)."""
    out: dict[str, list[str]] = {}
    pattern: list[str] = []
    in_attack = [False]
    in_entry = [False]
    buffer: list[str] = []

    def start(tag: str, attrs: dict[str, str]) -> None:
        if tag == "Attack_Pattern":
            number = _number(attrs.get("ID"))
            pattern[:] = [f"CAPEC-{int(number)}"] if number else []
        elif tag == "Taxonomy_Mapping":
            in_attack[0] = attrs.get("Taxonomy_Name") == "ATTACK"
        elif tag == "Entry_ID" and in_attack[0] and pattern:
            in_entry[0] = True
            buffer.clear()

    def end(tag: str) -> None:
        if tag == "Entry_ID" and in_entry[0]:
            in_entry[0] = False
            entry = normalize_entry("".join(buffer))
            if entry:
                found = out.setdefault(pattern[0], [])
                if entry not in found:
                    found.append(entry)
        elif tag == "Taxonomy_Mapping":
            in_attack[0] = False
        elif tag == "Attack_Pattern":
            pattern.clear()

    def text(data: str) -> None:
        if in_entry[0] and len(buffer) < 16:
            buffer.append(data)

    _feed(_expat(start, end, text), xml)
    return {k: sorted(v) for k, v in out.items()}


def reduce_techniques(bundle: bytes) -> dict[str, dict[str, Any]]:
    """The STIX bundle of enterprise ATT&CK reduced to `{id: {name, tactics, deprecated}}`: one
    entry per `attack-pattern` object that has a `mitre-attack` id; `deprecated` is true for a
    deprecated or revoked object. Tactics are the `mitre-attack` kill-chain phases."""
    try:
        data = loads(bundle)
    except ValueError as exc:
        raise AttackMapError(f"answer is not JSON: {exc}") from exc
    objects = data.get("objects") if isinstance(data, dict) else None
    if not isinstance(objects, list):
        raise AttackMapError("bundle has no objects list")
    table: dict[str, dict[str, Any]] = {}
    for obj in objects:
        if not isinstance(obj, dict) or obj.get("type") != "attack-pattern":
            continue
        ident = next(
            (
                r["external_id"]
                for r in obj.get("external_references") or []
                if isinstance(r, dict)
                and r.get("source_name") == "mitre-attack"
                and isinstance(r.get("external_id"), str)
                and TECHNIQUE_RE.fullmatch(r["external_id"])
            ),
            None,
        )
        name = clean(obj.get("name"), NAME_CAP)
        if ident is None or not name:
            continue
        tactics: list[str] = []
        for phase in obj.get("kill_chain_phases") or []:
            if (
                isinstance(phase, dict)
                and phase.get("kill_chain_name") == "mitre-attack"
                and isinstance(phase.get("phase_name"), str)
                and TACTIC_RE.fullmatch(phase["phase_name"])
                and phase["phase_name"] not in tactics
                and len(tactics) < MAX_TACTICS
            ):
                tactics.append(phase["phase_name"])
        table[ident] = {
            "name": name,
            "tactics": tactics,
            "deprecated": bool(obj.get("x_mitre_deprecated") or obj.get("revoked")),
        }
    if not table:
        raise AttackMapError("bundle has no techniques")
    return table
