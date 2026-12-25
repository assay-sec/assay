"""The gap codes in words, English and pt-BR (grounding S4, criteria 44 and 45). The status and
confidence are shown as their own codes (`supported`, `partial`, `insufficient`; `high`, `medium`,
`low`) on every screen, so no catalog maps them to another word. Pure data."""

from __future__ import annotations

GAP_WORDS: dict[str, dict[str, str]] = {
    "en": {
        "no_poc_replay": "no proof of concept replayed",
        "single_tool": "only one tool reports it",
        "location_unchecked": "the line was not checked against the code",
        "location_approximate": "the line is approximate",
        "no_source": "the source file could not be read",
        "no_signal_table": "no signal table for this language",
        "no_entry_point_hint": "no entry point seen near the line",
        "no_sink_hint": "no dangerous call seen near the line",
        "mitigation_hint_present": "a mitigation appears near the line",
        "snippet_ambiguous": "the quoted code appears more than once",
        "snippet_unmatched": "the quoted code was not found",
        "no_snippet": "no code was quoted",
        "source_missing": "the file was not found",
        "snippet_partial": "the quoted code was only partly found",
    },
    "pt-BR": {
        "no_poc_replay": "nenhuma prova de conceito reproduzida",
        "single_tool": "só uma ferramenta reporta",
        "location_unchecked": "a linha não foi conferida com o código",
        "location_approximate": "a linha é aproximada",
        "no_source": "o arquivo de origem não pôde ser lido",
        "no_signal_table": "sem tabela de sinais para esta linguagem",
        "no_entry_point_hint": "nenhum ponto de entrada perto da linha",
        "no_sink_hint": "nenhuma chamada perigosa perto da linha",
        "mitigation_hint_present": "há uma mitigação perto da linha",
        "snippet_ambiguous": "o código citado aparece mais de uma vez",
        "snippet_unmatched": "o código citado não foi encontrado",
        "no_snippet": "nenhum código foi citado",
        "source_missing": "o arquivo não foi encontrado",
        "snippet_partial": "o código citado só foi achado em parte",
    },
}
