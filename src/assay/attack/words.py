"""The words the report and the web page show for `finding.attack` (criteria 27, 28), in the two
languages of the project. Pure data; the label is the same on every surface."""

from __future__ import annotations

from assay.attack.rules import REASON_TEXT

REASON_PT = {
    "no_code": "o código sinalizado não pôde ser lido",
    "not_exploitable_from_code": "o modelo não conseguiu mostrar um ataque a partir deste código",
    "out_of_scope_kind": "este tipo de achado não é narrado na v1",
    "budget": "o limite da execução foi atingido antes deste achado",
    "invalid_output": "o modelo não deu uma narrativa válida",
}

WORDS: dict[str, dict[str, str]] = {
    "en": {
        "attack_title": "Attack scenario (advisory)",
        "attack_label": "Unverified: narrated, not reproduced",
        "attack_model": "Written by {model} ({driver})",
        "attack_pre": "Preconditions",
        "attack_input": "What the attacker controls",
        "attack_payload": "Example input",
        "attack_effect": "Observable effect",
        "attack_fix": "Fix",
        "attack_based": "Based on {path}, lines {start} to {end}",
        "attack_none": "No scenario: {reason}",
        "attack_note": (
            "A model's narrative of how the flaw could be attacked. Nothing was run; it never "
            "changes the state, severity or gate."
        ),
        **{f"attack_reason_{k}": v for k, v in REASON_TEXT.items()},
    },
    "pt-BR": {
        "attack_title": "Cenário de ataque (consultivo)",
        "attack_label": "Não verificado: narrado, não reproduzido",
        "attack_model": "Escrito por {model} ({driver})",
        "attack_pre": "Pré-condições",
        "attack_input": "O que o atacante controla",
        "attack_payload": "Entrada de exemplo",
        "attack_effect": "Efeito observável",
        "attack_fix": "Correção",
        "attack_based": "Baseado em {path}, linhas {start} a {end}",
        "attack_none": "Sem cenário: {reason}",
        "attack_note": (
            "Narrativa de um modelo sobre como a falha poderia ser atacada. Nada foi executado; "
            "nunca muda o estado, a severidade nem o gate."
        ),
        **{f"attack_reason_{k}": v for k, v in REASON_PT.items()},
    },
}
