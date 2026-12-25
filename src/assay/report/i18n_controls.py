"""app-controls S3c: the words of the "ASVS L1 coverage" section (criteria 39 and 40). Merged into
the report's `UI` table: every report carries them, because a run without the controls stage says
`not run` instead of showing zero counts."""

from __future__ import annotations

CONTROLS_UI = {
    "en": {
        "ctl_title": "ASVS L1 coverage",
        "ctl_not_run": "controls: not run (add {flag} to turn it on)",
        "ctl_invalid": "controls: the controls block of this findings file cannot be read",
        "ctl_passed": "passed",
        "ctl_failed": "failed",
        "ctl_unknown": "unknown",
        "ctl_accepted": "accepted",
        "ctl_standard": "Standard: {standard}, level {level}",
        "ctl_coverage": (
            "ASVS level 1: {n} of {total} requirements have a check; the other {rest} are not "
            "checked and are unknown, not missing"
        ),
        "ctl_col_id": "Control",
        "ctl_col_asvs": "ASVS",
        "ctl_col_title": "Title",
        "ctl_col_status": "Status",
        "ctl_col_evidence": "Evidence",
        "ctl_col_tool": "Tool and rule",
        "ctl_unknown_why": "Unknown, grouped by reason",
        "ctl_l2": "Also checked (ASVS L2)",
        "ctl_l2_note": "Level 2 entries are not part of the level 1 coverage count.",
        "ctl_accept": "accepted: {reason} (expires {expires}, source {source})",
        "ctl_accepted_failed": "accepted (failed check)",
        "ctl_failed_reason": "failed check: {reason}",
        "ctl_accept_expired": "failed (accept expired {expires})",
        "ctl_accepted_failed_n": "{n} failed check(s) accepted",
        "ctl_no_evidence": "no evidence",
        "ctl_method": "method: {method}",
        "ctl_unreadable": "{n} result(s) in the block could not be read",
        "ctl_too_large": (
            "controls: block too large ({n} results), see assay controls list; not counted here"
        ),
        "ctl_not_shown": (
            "{n} more results not shown (failed first); use assay controls list. "
            "The counts above include them."
        ),
        "ctl_evidence_more": "+{n} more evidence entries",
        "ctl_ids_more": "+{n} more",
        "ctl_groups_more": "{n} more reasons not shown",
        "ctl_advisory": "Advisory: a failed control does not fail the gate unless it is gated.",
        "ctl_gated": "Gating controls: {ids}",
        "acc_title": "Access probes",
        "acc_note": (
            "Findings of the two-account, JWT and CORS probes. A BOLA finding may be data that "
            "is shared by design between logged-in users."
        ),
        "acc_col_rule": "Rule",
        "acc_col_path": "URL path",
        "acc_col_state": "State",
        "acc_col_replay": "Replay",
        "acc_no_replay": "no replay file",
        "ctl_attr": (
            "OWASP Application Security Verification Standard 5.0.0, CC BY-SA 4.0, "
            "https://github.com/OWASP/ASVS. Control titles are Assay's own wording."
        ),
    },
    "pt-BR": {
        "ctl_title": "Cobertura ASVS N1",
        "ctl_not_run": "controls: não executado (adicione {flag} para ativar)",
        "ctl_invalid": "controls: o bloco controls deste arquivo de achados não pode ser lido",
        "ctl_passed": "passou",
        "ctl_failed": "falhou",
        "ctl_unknown": "desconhecido",
        "ctl_accepted": "aceito",
        "ctl_standard": "Padrão: {standard}, nível {level}",
        "ctl_coverage": (
            "ASVS nível 1: {n} de {total} requisitos têm uma verificação; os outros {rest} não "
            "são verificados e são desconhecidos, não ausentes"
        ),
        "ctl_col_id": "Controle",
        "ctl_col_asvs": "ASVS",
        "ctl_col_title": "Título",
        "ctl_col_status": "Status",
        "ctl_col_evidence": "Evidência",
        "ctl_col_tool": "Ferramenta e regra",
        "ctl_unknown_why": "Desconhecidos, agrupados por motivo",
        "ctl_l2": "Também verificado (ASVS N2)",
        "ctl_l2_note": "As entradas de nível 2 não entram na contagem de cobertura do nível 1.",
        "ctl_accept": "aceito: {reason} (vence em {expires}, origem {source})",
        "ctl_accepted_failed": "aceito (verificação falhou)",
        "ctl_failed_reason": "verificação falhou: {reason}",
        "ctl_accept_expired": "falhou (aceite venceu em {expires})",
        "ctl_accepted_failed_n": "{n} verificação(ões) com falha aceita(s)",
        "ctl_no_evidence": "sem evidência",
        "ctl_method": "método: {method}",
        "ctl_unreadable": "{n} resultado(s) do bloco não puderam ser lidos",
        "ctl_too_large": (
            "controls: bloco grande demais ({n} resultados), veja assay controls list; "
            "não contado aqui"
        ),
        "ctl_not_shown": (
            "{n} resultados a mais não exibidos (os que falharam vêm primeiro); use "
            "assay controls list. As contagens acima os incluem."
        ),
        "ctl_evidence_more": "+{n} entradas de evidência a mais",
        "ctl_ids_more": "+{n} a mais",
        "ctl_groups_more": "{n} motivos a mais não exibidos",
        "ctl_advisory": (
            "Consultivo: um controle que falha não reprova o gate, a menos que esteja no gate."
        ),
        "ctl_gated": "Controles com gate: {ids}",
        "acc_title": "Sondas de acesso",
        "acc_note": (
            "Achados das sondas de duas contas, JWT e CORS. Um achado BOLA pode ser dado "
            "compartilhado de propósito entre usuários logados."
        ),
        "acc_col_rule": "Regra",
        "acc_col_path": "Caminho da URL",
        "acc_col_state": "Estado",
        "acc_col_replay": "Replay",
        "acc_no_replay": "sem arquivo de replay",
        "ctl_attr": (
            "OWASP Application Security Verification Standard 5.0.0, CC BY-SA 4.0, "
            "https://github.com/OWASP/ASVS. Os títulos dos controles são palavras do Assay."
        ),
    },
}
