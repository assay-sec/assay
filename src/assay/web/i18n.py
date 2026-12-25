"""The texts of the dashboard and its assistant in `en` (the default) and `pt-BR`, chosen once by
`assay web --lang`. The page asks `GET /api/ui` for the table of the active language and puts every
string in with `textContent`; the report inside the page follows the same language through the
report's own table (`assay.report.i18n`). Pure data."""

from __future__ import annotations

from assay.attack.words import WORDS as ATTACK_WORDS
from assay.grounding.words import GAP_WORDS
from assay.report.i18n import LANGS
from assay.web.i18n_alerts import ALERTS_EN, ALERTS_PT
from assay.web.i18n_attackmap import ATTACKMAP_EN, ATTACKMAP_PT
from assay.web.i18n_details import DETAILS_EN, DETAILS_PT
from assay.web.i18n_enterprise import ENTERPRISE_EN, ENTERPRISE_PT
from assay.web.i18n_evidence import EVIDENCE_EN, EVIDENCE_PT
from assay.web.i18n_fixes import FIXES_EN, FIXES_PT
from assay.web.i18n_history import HISTORY_EN, HISTORY_PT
from assay.web.i18n_hunt import HUNT_EN, HUNT_PT
from assay.web.i18n_logs import LOGS_EN, LOGS_PT
from assay.web.i18n_noise import NOISE_EN, NOISE_PT
from assay.web.i18n_shell import SHELL_EN, SHELL_PT
from assay.web.i18n_views import VIEWS_EN, VIEWS_PT
from assay.web.i18n_wall import WALL_EN, WALL_PT

DEFAULT_LANG = "en"

UI: dict[str, dict[str, str]] = {
    "en": {
        # the page
        "app_title": "Assay dashboard",
        "runs": "Runs",
        "loading": "loading {id}",
        "no_runs": "no runs yet: use New scan",
        "run_exit": "exit {code}",
        "no_findings": "no findings",
        "theme": "Theme",
        "theme_title": "Switch between the light and dark theme",
        "open_assistant": "Open assistant",
        "resize_runs": "Resize the runs list",
        "resize_chat": "Resize the assistant",
        # notes and context buttons
        "note_label": "Your note",
        "note_placeholder": "note",
        "note_save": "Save note",
        "note_saved": "Saved",
        "status_accepted": "accepted",
        "status_false_positive": "false positive",
        "ask_finding": "Ask the assistant about this finding",
        "ask_group": "Ask the assistant about this group",
        # toolbar, diff and tasks
        "compare": "Compare with the previous run",
        "triage": "Triage",
        "fix_guides": "Fix guides",
        "no_previous": "There is no previous run.",
        "compared_with": "Compared with {base}",
        "diff_summary": "{entered} entered, {left} left, {changed} changed severity",
        "diff_entered": "entered",
        "diff_left": "left",
        "diff_changed": "changed",
        "task_busy": "{message} (task {id})",
        # new scan form
        "scan_title": "New scan",
        "scan_tools": "Tools (default: all)",
        "scan_fail_on": "fail on {level}",
        "scan_fail_default": "Fail on (default)",
        "scan_no_verification": "No verification",
        "scan_html": "HTML report",
        "scan_run": "Run scan",
        # the assistant column
        "assistant": "Assistant",
        "collapse": "Collapse",
        "close": "Close",
        "send": "Send",
        "placeholder": "Ask about this run",
        "new_chat": "New conversation",
        "chat_fallback_title": "conversation {id}",
        "chip_remove": "remove this context item",
        "chip_group": "group: ",
        "too_many": "at most 5 context items",
        "no_excerpt": "this finding has no code excerpt",
        "stopped_prefix": "Stopped: ",
        "continue_new_cap": "Continue with a new ceiling",
        "continued": "continuing with a new ceiling",
        "who_you": "you",
        "who_agent": "agent",
        "who_tool": "tool",
        "who_result": "result",
        "who_box": "box",
        "who_candidate": "candidate",
        "who_error": "error",
        "who_stopped": "stopped",
        "who_info": "info",
        "who_session": "session",
        "who_memory": "memory",
        "state_idle": "idle",
        "state_busy": "working",
        "state_opening": "opening a session",
        "state_blocked": "stopped",
        "meter_unknown_cost": "cost: unknown",
        "meter_cost_of": "{cost} of {max}",
        "meter_steps": "{n} of {max} steps",
        "meter_minutes": "{n} of {max} min",
        "session_asks": "the agent asks for a test session",
        "session_ask_card": (
            "The agent asks for a live test session: the target and an attack box on an "
            "isolated network."
        ),
        "session_ceilings": "Ceilings: {budget}, {minutes} min, {steps} steps ({driver}, {model})",
        "no_budget": "no budget",
        "session_unavailable": "unavailable: {reason}",
        "session_confirmed": "confirmed, starting",
        "session_denied": "denied by the user",
        "session_open": "open",
        "session_failed": "could not open: {reason}",
        "session_closing": "closing: {reason}",
        "session_closed": "closed ({reason}): {reproduced} reproduced, {discarded} discarded",
        "session_reproduced": "reproduced {severity} {title}",
        "session_discarded": "discarded {title}: {reason}",
        "confirm": "Confirm",
        "deny": "Deny",
        "close_session": "Close the test session",
        "pref_proposed": "proposed: {text}",
        "pref_saved": "saved #{n}",
        "pref_denied": "denied #{n}",
        "pref_not_saved": "not saved: {reason}",
        "pref_ask": "The agent proposes to remember: {text}",
        "save": "Save",
        "discard": "Discard",
        "note_by_assistant": "suggested by the assistant: {label}",
        # suggested actions
        "badge_test_finding": "test",
        "badge_fix_guide": "guide",
        "badge_mark_note_accepted": "note: accepted",
        "badge_mark_note_false_positive": "note: false positive",
        "badge_rescan": "new scan",
        "action_dismiss": "Dismiss",
        "action_state_running": "running...",
        "action_state_done": "done",
        "action_state_dismissed": "dismissed",
        "action_state_expired": "expired",
        "details": "Details",
        "box_exit": "[exit {code}]",
        "badge_unknown": "?",
        "action_state_invalid": "invalid: not in this run",
        "untrusted_chat": (
            "This conversation was not created by this Assay: it is read-only and its actions "
            "cannot run."
        ),
        "untrusted_tag": "untrusted, read-only",
        "srv_unknown_chat": "unknown conversation",
        "srv_unknown_action": "unknown action",
        "srv_unknown_run": "unknown run",
        "srv_unknown_finding": "unknown finding",
        "srv_no_session": "no open test session",
        "srv_no_proposal": "no such proposal waiting",
        "srv_reply_busy": "a reply is in flight",
        "srv_task_busy": "a task is running",
        "srv_session_busy": "a test session is already in use",
        "srv_nothing_waiting": "nothing is waiting for that",
        "srv_stopped": "the conversation is stopped: {reason}",
        "srv_empty_message": "the message is empty",
        "srv_finding_gone": "the finding is no longer in this run",
        "srv_untrusted": (
            "this conversation was not created by this Assay (untrusted, read-only); start a "
            "new one"
        ),
        "srv_no_claude": (
            "install Claude Code and log in, or add a hunt block to ~/.assay/config.yaml; the "
            "chat needs a driver whose tools assay controls"
        ),
        # proposed patches
        "patch_title": "Proposed fix (not applied)",
        "copy": "Copy",
        "copied": "copied",
        "copy_manual": "copy with Ctrl-C",
        "code_cut": "(cut)",
    },
    "pt-BR": {
        "app_title": "Painel do Assay",
        "runs": "Execuções",
        "loading": "carregando {id}",
        "no_runs": "nenhuma execução ainda: use Novo scan",
        "run_exit": "saída {code}",
        "no_findings": "sem achados",
        "theme": "Tema",
        "theme_title": "Alternar entre o tema claro e o escuro",
        "open_assistant": "Abrir assistente",
        "resize_runs": "Redimensionar a lista de execuções",
        "resize_chat": "Redimensionar o assistente",
        "note_label": "Sua nota",
        "note_placeholder": "nota",
        "note_save": "Salvar nota",
        "note_saved": "Salvo",
        "status_accepted": "aceito",
        "status_false_positive": "falso positivo",
        "ask_finding": "Perguntar ao assistente sobre este achado",
        "ask_group": "Perguntar ao assistente sobre este grupo",
        "compare": "Comparar com a execução anterior",
        "triage": "Triagem",
        "fix_guides": "Guias de correção",
        "no_previous": "Não há execução anterior.",
        "compared_with": "Comparado com {base}",
        "diff_summary": "{entered} entraram, {left} saíram, {changed} mudaram de severidade",
        "diff_entered": "entrou",
        "diff_left": "saiu",
        "diff_changed": "mudou",
        "task_busy": "{message} (tarefa {id})",
        "scan_title": "Novo scan",
        "scan_tools": "Ferramentas (padrão: todas)",
        "scan_fail_on": "falhar em {level}",
        "scan_fail_default": "Falhar em (padrão)",
        "scan_no_verification": "Sem verificação",
        "scan_html": "Relatório HTML",
        "scan_run": "Rodar scan",
        "assistant": "Assistente",
        "collapse": "Recolher",
        "close": "Fechar",
        "send": "Enviar",
        "placeholder": "Pergunte sobre esta execução",
        "new_chat": "Nova conversa",
        "chat_fallback_title": "conversa {id}",
        "chip_remove": "tirar este item de contexto",
        "chip_group": "grupo: ",
        "too_many": "no máximo 5 itens de contexto",
        "no_excerpt": "este achado não tem trecho de código",
        "stopped_prefix": "Parou: ",
        "continue_new_cap": "Continuar com novo teto",
        "continued": "continuando com novo teto",
        "who_you": "você",
        "who_agent": "agente",
        "who_tool": "ferramenta",
        "who_result": "resultado",
        "who_box": "caixa",
        "who_candidate": "candidato",
        "who_error": "erro",
        "who_stopped": "parou",
        "who_info": "informação",
        "who_session": "sessão",
        "who_memory": "memória",
        "state_idle": "parado",
        "state_busy": "trabalhando",
        "state_opening": "abrindo sessão",
        "state_blocked": "interrompido",
        "meter_unknown_cost": "custo: desconhecido",
        "meter_cost_of": "{cost} de {max}",
        "meter_steps": "{n} de {max} passos",
        "meter_minutes": "{n} de {max} min",
        "session_asks": "o agente pede uma sessão de teste",
        "session_ask_card": (
            "O agente pede uma sessão de teste ao vivo: o alvo e uma caixa de ataque numa "
            "rede isolada."
        ),
        "session_ceilings": "Tetos: {budget}, {minutes} min, {steps} passos ({driver}, {model})",
        "no_budget": "sem orçamento",
        "session_unavailable": "indisponível: {reason}",
        "session_confirmed": "confirmada, iniciando",
        "session_denied": "negada pelo usuário",
        "session_open": "aberta",
        "session_failed": "não abriu: {reason}",
        "session_closing": "fechando: {reason}",
        "session_closed": "fechada ({reason}): {reproduced} reproduzidos, {discarded} descartados",
        "session_reproduced": "reproduzido {severity} {title}",
        "session_discarded": "descartado {title}: {reason}",
        "confirm": "Confirmar",
        "deny": "Negar",
        "close_session": "Fechar a sessão de teste",
        "pref_proposed": "proposta: {text}",
        "pref_saved": "salva #{n}",
        "pref_denied": "negada #{n}",
        "pref_not_saved": "não salva: {reason}",
        "pref_ask": "O agente propõe lembrar: {text}",
        "save": "Salvar",
        "discard": "Descartar",
        "note_by_assistant": "sugerido pelo assistente: {label}",
        "badge_test_finding": "testar",
        "badge_fix_guide": "tutorial",
        "badge_mark_note_accepted": "nota: aceito",
        "badge_mark_note_false_positive": "nota: falso positivo",
        "badge_rescan": "novo scan",
        "action_dismiss": "Dispensar",
        "action_state_running": "executando...",
        "action_state_done": "feito",
        "action_state_dismissed": "dispensado",
        "action_state_expired": "expirou",
        "details": "detalhes",
        "box_exit": "[saída {code}]",
        "badge_unknown": "?",
        "action_state_invalid": "inválida: não está nesta execução",
        "untrusted_chat": (
            "Esta conversa não foi criada por este Assay: é somente leitura e suas ações não "
            "podem ser executadas."
        ),
        "untrusted_tag": "não confiável, somente leitura",
        "srv_unknown_chat": "conversa desconhecida",
        "srv_unknown_action": "ação desconhecida",
        "srv_unknown_run": "execução desconhecida",
        "srv_unknown_finding": "achado desconhecido",
        "srv_no_session": "nenhuma sessão de teste aberta",
        "srv_no_proposal": "nenhuma proposta esperando",
        "srv_reply_busy": "uma resposta está em andamento",
        "srv_task_busy": "uma tarefa está em andamento",
        "srv_session_busy": "uma sessão de teste já está em uso",
        "srv_nothing_waiting": "nada está esperando por isso",
        "srv_stopped": "a conversa parou: {reason}",
        "srv_empty_message": "a mensagem está vazia",
        "srv_finding_gone": "o achado não está mais nesta execução",
        "srv_untrusted": (
            "esta conversa não foi criada por este Assay (não confiável, somente leitura); "
            "comece uma nova"
        ),
        "srv_no_claude": (
            "instale o Claude Code e faça login, ou adicione um bloco hunt em "
            "~/.assay/config.yaml; o chat precisa de um driver cujas ferramentas o assay controla"
        ),
        "patch_title": "Correção proposta (não aplicada)",
        "copy": "Copiar",
        "copied": "copiado",
        "copy_manual": "copie com Ctrl-C",
        "code_cut": "(cortado)",
    },
}


UI["en"].update(SHELL_EN)
UI["pt-BR"].update(SHELL_PT)
UI["en"].update(VIEWS_EN)
UI["pt-BR"].update(VIEWS_PT)
UI["en"].update(LOGS_EN)
UI["pt-BR"].update(LOGS_PT)
UI["en"].update(HUNT_EN)
UI["pt-BR"].update(HUNT_PT)
UI["en"].update(FIXES_EN)
UI["pt-BR"].update(FIXES_PT)
UI["en"].update(ATTACKMAP_EN)
UI["pt-BR"].update(ATTACKMAP_PT)
UI["en"].update(HISTORY_EN)
UI["pt-BR"].update(HISTORY_PT)
UI["en"].update(NOISE_EN)
UI["en"].update(EVIDENCE_EN)
UI["pt-BR"].update(EVIDENCE_PT)
UI["en"].update(ALERTS_EN)
UI["pt-BR"].update(ALERTS_PT)
UI["en"].update(WALL_EN)
UI["en"].update(ENTERPRISE_EN)
UI["en"].update(DETAILS_EN)
UI["pt-BR"].update(WALL_PT)
UI["pt-BR"].update(ENTERPRISE_PT)
UI["pt-BR"].update(DETAILS_PT)
UI["pt-BR"].update(NOISE_PT)
# grounding S4: the evidence chip; the status and confidence are shown as their own codes
UI["en"].update(
    {
        "ev_chip": "Evidence: {status} (advisory)",
        "ev_confidence": "Confidence: {level}",
        "ev_gaps": "Gaps",
        "ev_none": "Evidence not computed for this run",
        "ev_note": "Computed by code from the scan; it never changes the state, severity or gate.",
        **{f"gap_{k}": v for k, v in GAP_WORDS["en"].items()},
    }
)
UI["pt-BR"].update(
    {
        "ev_chip": "Evidência: {status} (consultiva)",
        "ev_confidence": "Confiança: {level}",
        "ev_gaps": "Lacunas",
        "ev_none": "Evidência não calculada para esta execução",
        "ev_note": (
            "Calculada por código a partir do scan; nunca muda o estado, a severidade nem o gate."
        ),
        **{f"gap_{k}": v for k, v in GAP_WORDS["pt-BR"].items()},
    }
)


UI["en"].update(ATTACK_WORDS["en"])  # exploit-narrative S3
UI["pt-BR"].update(ATTACK_WORDS["pt-BR"])


def ui_strings(lang: str) -> dict[str, str]:
    """The table of `lang`; the default language for one that is not offered."""
    return UI[lang if lang in LANGS else DEFAULT_LANG]


def chat_text(lang: str, key: str, **values: object) -> str:
    """One string with its `{fields}` filled (used where the server writes text, e.g. a note)."""
    return ui_strings(lang)[key].format(**values)
