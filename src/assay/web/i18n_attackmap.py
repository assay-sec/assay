"""The texts of the ATT&CK card and view (attack-map), in `en` and `pt-BR`. Pure data, merged into
the dashboard tables by `assay.web.i18n`."""

from __future__ import annotations

from assay.attackmap.build import TACTICS, TACTICS_PT

ATTACKMAP_EN: dict[str, str] = {
    "nav_attack": "ATT&CK",
    "attackview_title": "ATT&CK",
    "attackview_hint": (
        "The MITRE ATT&CK techniques linked to the CWEs of this run, by tactic. Open a technique "
        "to see its findings. Display only."
    ),
    "attackview_empty": (
        "No ATT&CK mapping for this run (run assay intel update --source capec --source attack)"
    ),
    "attackview_totals": "unmapped: {unmapped} \u00b7 no CWE: {nocwe}",
    "attackview_unmapped_hint": (
        "{n} unmapped: findings with a CWE that MITRE does not link to ATT&CK, so no technique."
    ),
    "attack_filter": "ATT&CK {id}",
    "sec_attackmap": "ATT&CK",
    "attackmap_via": "via {capec}",
    "attackmap_none_linked": "ATT&CK: none linked by MITRE for {cwe}",
    "attackmap_no_cwe": "ATT&CK: no CWE, so no ATT&CK link",
    "attackmap_note": (
        "Techniques MITRE links to this weakness (CWE, then CAPEC). Display only: they never "
        "change severity, state or the gate."
    ),
}

ATTACKMAP_PT: dict[str, str] = {
    "nav_attack": "ATT&CK",
    "attackview_title": "ATT&CK",
    "attackview_hint": (
        "As técnicas MITRE ATT&CK ligadas aos CWEs desta execução, por tática. Abra uma técnica "
        "para ver seus achados. Apenas informação."
    ),
    "attackview_empty": (
        "Sem mapeamento ATT&CK nesta execução (rode assay intel update --source capec --source "
        "attack)"
    ),
    "attackview_totals": "sem técnica: {unmapped} \u00b7 sem CWE: {nocwe}",
    "attackview_unmapped_hint": (
        "{n} sem técnica: achados com um CWE que o MITRE não liga ao ATT&CK, logo sem técnica."
    ),
    "attack_filter": "ATT&CK {id}",
    "sec_attackmap": "ATT&CK",
    "attackmap_via": "por {capec}",
    "attackmap_none_linked": "ATT&CK: nenhuma ligação do MITRE para {cwe}",
    "attackmap_no_cwe": "ATT&CK: sem CWE, logo sem ligação ao ATT&CK",
    "attackmap_note": (
        "Técnicas que o MITRE liga a esta fraqueza (CWE, depois CAPEC). Apenas informação: nunca "
        "mudam a severidade, o estado nem o gate."
    ),
}

for _short, _name in TACTICS:
    _key = "attack_tactic_" + _short.replace("-", "_")
    ATTACKMAP_EN[_key] = _name
    ATTACKMAP_PT[_key] = TACTICS_PT[_short]
