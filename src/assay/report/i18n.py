"""Fixed texts of the report in `en` and `pt-BR` (door 3 and criterion 14). Pure data."""

from __future__ import annotations

from assay.attackmap.build import TACTICS as _ATTACK_TACTICS
from assay.attackmap.build import TACTICS_PT as _ATTACK_TACTICS_PT
from assay.config import UsageError
from assay.noise.text import LABELS
from assay.report.i18n_controls import CONTROLS_UI

LANGS = ("en", "pt-BR")


def check_lang(value: str) -> str:
    if value not in LANGS:
        raise UsageError(f"--lang must be one of: {', '.join(LANGS)}")
    return value


# Deterministic fix texts (door 3). `{x}` fields are filled by assay.report.groups.
FIX = {
    "en": {
        "upgrade": "upgrade {package} from {installed} to {fixed}",
        "no_fix": "no fixed version published; see {advisory}",
        "secret": "revoke and rotate the credential, then remove it from the history",
        "iac": "apply the resolution of the rule: {url}",
        "rule": "see the official rule: {url}",
        "cwe": "see the weakness description: {url}",
        "sc_advisory": "remove or pin to a version without the advisory",
        "sc_review": "review the flagged file",
        "license": "review the licence against your policy, or replace the package",
    },
    "pt-BR": {
        "upgrade": "atualize {package} de {installed} para {fixed}",
        "no_fix": "nenhuma versão corrigida publicada; veja {advisory}",
        "secret": "revogue e troque a credencial, depois remova-a do histórico",
        "iac": "aplique a resolução da regra: {url}",
        "rule": "veja a regra oficial: {url}",
        "cwe": "veja a descrição da fraqueza: {url}",
        "sc_advisory": "remova ou fixe uma versão sem o aviso",
        "sc_review": "revise o arquivo apontado",
        "license": "revise a licença conforme a sua política, ou troque o pacote",
    },
}


UI = {
    "en": {
        "r_pass": "Passed",
        "r_fail": "Failed",
        "r_incomplete": "Incomplete",
        "r_error": "Error",
        "r_problems": "Problems",
        "r_ran": "What ran",
        "r_ran_summary": "{ran} ran, {failed} failed, {skipped} skipped",
        "r_details": "Details of each tool",
        "r_new": "new",
        "r_new_only": "Only what this change introduces ({n})",
        "r_new_line": "This change introduces {n}; {old} were already there.",
        "r_new_none": "This change introduces no problem; {old} were already there.",
        "r_expand": "Open all",
        "r_collapse": "Close all",
        "r_times": "{n} places",
        "k_sca": "Dependency",
        "k_secret": "Secret",
        "k_sast": "Code",
        "k_iac": "Configuration",
        "k_image": "Container image",
        "k_dast": "Running app",
        "k_supply-chain": "Supply chain",
        "k_agent-config": "Agent config",
        "k_license": "Licence",
        "title": "Security report",
        "target": "Target",
        "commit": "Commit",
        "date": "Date",
        "exit": "Exit",
        "problems": "problems",
        "hcov_title": "Hunter coverage",
        "hcov_summary": "{known} endpoints known, {attempted} attempted, {missed} not attempted",
        "hcov_not_recorded": "not recorded (the target is not http)",
        "hcov_no_list": "no scan url list; {n} paths recorded",
        "hcov_cut": "{n} more not shown",
        "htask_title": "Hunter tasks",
        "htask_summary": (
            "{planned} planned, {tested} tested, {clean} clean, {not_tested} not tested"
        ),
        "htask_task": "Task",
        "htask_class": "Class",
        "htask_target": "Target",
        "htask_state": "State",
        "htask_reason": "Reason",
        "htask_cost": "Cost",
        "htask_evidence": "Evidence",
        "htask_clean": "no flaw seen in {n} recorded requests; not a proof of absence",
        "htask_cut": "{n} more tasks not shown",
        "htask_state_tested": "tested",
        "htask_state_clean": "clean",
        "htask_state_not_tested": "not tested",
        "htask_reason_finding": "finding",
        "htask_reason_cut_short": "cut short",
        "htask_reason_too_few_requests": "too few requests",
        "htask_reason_not_recorded": "not recorded",
        "htask_reason_over_task_cap": "over the task cap",
        "htask_reason_budget_spent": "budget spent",
        "htask_reason_time_spent": "time spent",
        "htask_reason_steps_too_few": "too few steps",
        "htask_reason_unsafe_target_text": "unsafe target text",
        "htask_reason_target_not_ready": "target not ready",
        "htask_reason_login_failed": "login failed",
        "htask_reason_box_reset_failed": "box reset failed",
        "htask_reason_driver_failed": "driver failed",
        "htask_reason_no_requests": "no requests",
        "htask_reason_no_candidate": "no candidate",
        "htask_reason_interrupted": "interrupted",
        "htask_reason_filtered_out": "filtered out",
        "htask_reason_session_failed": "session failed",
        "htask_reason_repeated_actions": "repeated actions",
        "hegr_title": "Hunter egress",
        "hegr_passed": "self-test passed: {blocked} outside probes blocked",
        "hegr_failed": "self-test failed",
        "hegr_attempts": (
            "{n} attempts blocked at the box proxy (direct socket attempts are not counted)"
        ),
        "hegr_not_counted": "attempts not counted: deny proxy unavailable",
        "tool": "Tool",
        "kind": "Kind",
        "status": "Status",
        "reason": "Reason",
        "all": "All",
        "search": "Search",
        "fix": "How to fix",
        "guide": "Fix guide",
        "poc": "Proof of concept",
        "triage": "Model verdict (advisory)",
        "sources": "Sources",
        "more": "show {n} more",
        "none": "No problems match the filters.",
        "theme": "Theme",
        "state": "State",
        "note": "Your note",
        "suppressed": "suppressed {n} ({m} expiring within {days} days, {k} expired)",
        "suppression": "Suppression",
        "suppr_until": "until {day}",
        "suppr_expired": "expired {day}",
        "suppr_more": "{n} more (assay suppress list)",
        "x_suppressed": " ({n} suppressed)",
        "x_expired_sup": "; {n} expired suppression(s): {list}",
        "no_guide": "fix guide not generated: {reason}",
        "st_ran": "ran",
        "st_skipped": "skipped",
        "st_failed": "failed",
        "x_gate_failed": "gate failed: {n} finding(s) at or above {sev}",
        "x_verified": ", {n} verified credential(s)",
        "x_also_incomplete": "; also incomplete: {tools} failed",
        "x_incomplete": "scan incomplete: {tools} failed",
        "x_passed_never": "gate passed (--fail-on never)",
        "x_passed": "gate passed: no finding at or above {sev}",
        "shown": "{shown} of {total} problems, {findings} findings",
        "evidence": "Evidence (advisory)",
        "evidence_none": "Evidence not computed",
        "gaps": "gaps",
        "intel": "Vulnerability data",
        "intel_kev": "KEV due {day}",
        "intel_kev_nodue": "KEV",
        "intel_ransom": "ransomware use known",
        "intel_epss": "EPSS {n}% (percentile {p}%)",
        "intel_cvss": "CVSS {score} {severity}",
        "intel_fixed": "fixed in {versions}",
        "intel_affected": "affected: {value}",
        "intel_asof": "as of {day}",
        "intel_old": "data {n} days old",
        "intel_withdrawn": "withdrawn",
        "same_title": "Same advisory, several reports",
        "same_tail": "in {package}@{version}: reported by {tools}",
    },
    "pt-BR": {
        "r_pass": "Aprovado",
        "r_fail": "Reprovado",
        "r_incomplete": "Incompleto",
        "r_error": "Erro",
        "r_problems": "Problemas",
        "r_ran": "O que rodou",
        "r_ran_summary": "{ran} rodaram, {failed} falharam, {skipped} foram puladas",
        "r_details": "Detalhes de cada ferramenta",
        "r_new": "novo",
        "r_new_only": "Só o que esta mudança introduz ({n})",
        "r_new_line": "Esta mudança introduz {n}; {old} já existiam.",
        "r_new_none": "Esta mudança não introduz nenhum problema; {old} já existiam.",
        "r_expand": "Abrir todos",
        "r_collapse": "Fechar todos",
        "r_times": "{n} lugares",
        "k_sca": "Dependência",
        "k_secret": "Segredo",
        "k_sast": "Código",
        "k_iac": "Configuração",
        "k_image": "Imagem de contêiner",
        "k_dast": "Aplicação rodando",
        "k_supply-chain": "Cadeia de suprimentos",
        "k_agent-config": "Config de agente",
        "k_license": "Licença",
        "title": "Relatório de segurança",
        "target": "Alvo",
        "commit": "Commit",
        "date": "Data",
        "exit": "Saída",
        "problems": "problemas",
        "hcov_title": "Cobertura do hunter",
        "hcov_summary": "{known} endpoints conhecidos, {attempted} tentados, {missed} não tentados",
        "hcov_not_recorded": "não gravado (o alvo não é http)",
        "hcov_no_list": "sem lista de URLs do scan; {n} caminhos gravados",
        "hcov_cut": "mais {n} não mostrados",
        "htask_title": "Tarefas do hunter",
        "htask_summary": (
            "{planned} planejadas, {tested} testadas, {clean} limpas, {not_tested} não testadas"
        ),
        "htask_task": "Tarefa",
        "htask_class": "Classe",
        "htask_target": "Alvo",
        "htask_state": "Estado",
        "htask_reason": "Motivo",
        "htask_cost": "Custo",
        "htask_evidence": "Evidência",
        "htask_clean": "nenhuma falha vista em {n} requisições gravadas; não é prova de ausência",
        "htask_cut": "mais {n} tarefas não mostradas",
        "htask_state_tested": "testada",
        "htask_state_clean": "limpa",
        "htask_state_not_tested": "não testada",
        "htask_reason_finding": "achado",
        "htask_reason_cut_short": "interrompida pelo limite",
        "htask_reason_too_few_requests": "poucas requisições",
        "htask_reason_not_recorded": "não gravado",
        "htask_reason_over_task_cap": "acima do limite de tarefas",
        "htask_reason_budget_spent": "orçamento esgotado",
        "htask_reason_time_spent": "tempo esgotado",
        "htask_reason_steps_too_few": "passos insuficientes",
        "htask_reason_unsafe_target_text": "texto do alvo inseguro",
        "htask_reason_target_not_ready": "alvo não ficou pronto",
        "htask_reason_login_failed": "login falhou",
        "htask_reason_box_reset_failed": "reinício da caixa falhou",
        "htask_reason_driver_failed": "driver falhou",
        "htask_reason_no_requests": "sem requisições",
        "htask_reason_no_candidate": "sem candidato",
        "htask_reason_interrupted": "interrompida",
        "htask_reason_filtered_out": "fora do filtro",
        "htask_reason_session_failed": "sessão não abriu",
        "htask_reason_repeated_actions": "ações repetidas",
        "hegr_title": "Saída de rede do hunter",
        "hegr_passed": "auto-teste passou: {blocked} sondas externas bloqueadas",
        "hegr_failed": "auto-teste falhou",
        "hegr_attempts": (
            "{n} tentativas bloqueadas no proxy da caixa "
            "(tentativas diretas por socket não são contadas)"
        ),
        "hegr_not_counted": "tentativas não contadas: proxy de recusa indisponível",
        "tool": "Ferramenta",
        "kind": "Tipo",
        "status": "Status",
        "reason": "Motivo",
        "all": "Todos",
        "search": "Buscar",
        "fix": "Como corrigir",
        "guide": "Guia de correção",
        "poc": "Prova de conceito",
        "triage": "Parecer do modelo (consultivo)",
        "sources": "Fontes",
        "more": "mostrar mais {n}",
        "none": "Nenhum problema casa com os filtros.",
        "theme": "Tema",
        "state": "Estado",
        "note": "Sua nota",
        "suppressed": "suprimidos {n} ({m} vencem em até {days} dias, {k} vencidos)",
        "suppression": "Supressão",
        "suppr_until": "até {day}",
        "suppr_expired": "venceu em {day}",
        "suppr_more": "mais {n} (assay suppress list)",
        "x_suppressed": " ({n} suprimido(s))",
        "x_expired_sup": "; {n} supressão(ões) vencida(s): {list}",
        "no_guide": "guia de correção não gerado: {reason}",
        "st_ran": "executou",
        "st_skipped": "ignorada",
        "st_failed": "falhou",
        "x_gate_failed": "gate falhou: {n} achado(s) em {sev} ou acima",
        "x_verified": ", {n} credencial(is) verificada(s)",
        "x_also_incomplete": "; também incompleto: {tools} falhou",
        "x_incomplete": "scan incompleto: {tools} falhou",
        "x_passed_never": "gate passou (--fail-on never)",
        "x_passed": "gate passou: nenhum achado em {sev} ou acima",
        "shown": "{shown} de {total} problemas, {findings} achados",
        "evidence": "Evidência (consultiva)",
        "evidence_none": "Evidência não calculada",
        "gaps": "lacunas",
        "intel": "Dados de vulnerabilidade",
        "intel_kev": "KEV prazo {day}",
        "intel_kev_nodue": "KEV",
        "intel_ransom": "uso em ransomware conhecido",
        "intel_epss": "EPSS {n}% (percentil {p}%)",
        "intel_cvss": "CVSS {score} {severity}",
        "intel_fixed": "corrigido em {versions}",
        "intel_affected": "afetado: {value}",
        "intel_asof": "em {day}",
        "intel_old": "dados com {n} dias",
        "intel_withdrawn": "retirado",
        "same_title": "Mesmo aviso, vários relatos",
        "same_tail": "em {package}@{version}: relatado por {tools}",
    },
}
for _l, _w in CONTROLS_UI.items():
    UI[_l].update(_w)
# osv-native S3: the "Upgrades" section (the lines themselves are `osvscan.remedy.line`)
UI["en"]["fix_title"] = "Upgrades"
UI["pt-BR"]["fix_title"] = "Atualizações"
UI["en"]["fix_note"] = "Advice only: nothing is edited. Upgrades are ranked by advisories closed."
UI["pt-BR"]["fix_note"] = (
    "Apenas sugestão: nada é editado. As atualizações são ordenadas pelos avisos que fecham."
)


# false-positive-reduction S3: the likely-noise group of the report and the reasons it shows
_NOISE = {
    "en": {
        "noise_group": "Likely noise ({n})",
        "noise_empty": "Nothing was grouped as noise",
        "noise_hint": "Grouped as likely noise by code-computed signals. Nothing was removed.",
        "noise_why": "Why this was grouped as noise",
        "noise_marked_real": "Marked real by you",
        "noise_hint_likely_noise": "likely noise",
        "noise_hint_needs_review": "needs review",
        "noise_hint_likely_real": "likely real",
        "noise_shown": "{m} shown, {n} collapsed as likely noise",
    },
    "pt-BR": {
        "noise_group": "Provável ruído ({n})",
        "noise_empty": "Nada foi agrupado como ruído",
        "noise_hint": (
            "Agrupado como provável ruído por sinais calculados em código. Nada foi removido."
        ),
        "noise_why": "Por que foi agrupado como ruído",
        "noise_marked_real": "Marcado como real por você",
        "noise_hint_likely_noise": "provável ruído",
        "noise_hint_needs_review": "precisa de revisão",
        "noise_hint_likely_real": "provavelmente real",
        "noise_shown": "{m} exibidos, {n} agrupados como provável ruído",
    },
}
# merged into the page's table only when the run carries noise data, so a run without it renders
# byte for byte as before
NOISE_UI = {
    _lang: {**_words, **{f"sig_{code}": label for code, label in LABELS[_lang].items()}}
    for _lang, _words in _NOISE.items()
}

# attack-map S2: the "ATT&CK" section of the report (tactic names from `assay.attackmap.build`)
UI["en"]["atk_title"] = "ATT&CK"
UI["pt-BR"]["atk_title"] = "ATT&CK"
UI["en"]["atk_note"] = (
    "MITRE ATT&CK techniques linked to the CWEs of this run, by tactic, with the number of "
    "findings. Display only: they never change severity, state or the gate."
)
UI["pt-BR"]["atk_note"] = (
    "Técnicas MITRE ATT&CK ligadas aos CWEs desta execução, por tática, com o número de achados. "
    "Apenas informação: nunca mudam a severidade, o estado nem o gate."
)
UI["en"]["atk_unmapped_hint"] = (
    "{n} unmapped: findings with a CWE that MITRE does not link to ATT&CK, so no technique."
)
UI["pt-BR"]["atk_unmapped_hint"] = (
    "{n} sem técnica: achados com um CWE que o MITRE não liga ao ATT&CK, logo sem técnica."
)
UI["en"]["atk_totals"] = "unmapped: {unmapped} \u00b7 no CWE: {nocwe}"
UI["pt-BR"]["atk_totals"] = "sem técnica: {unmapped} \u00b7 sem CWE: {nocwe}"
for _short, _name in _ATTACK_TACTICS:
    UI["en"]["atk_t_" + _short] = _name
    UI["pt-BR"]["atk_t_" + _short] = _ATTACK_TACTICS_PT[_short]
