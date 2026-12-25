"""The texts of the History view (findings-history), in `en` and `pt-BR`. `assay.web.i18n` merges
them; both languages keep the same keys and `{fields}`. Pure data."""

from __future__ import annotations

HISTORY_EN: dict[str, str] = {
    "nav_history": "History",
    "history_title": "History",
    "history_hint": (
        "How findings change from run to run. Advisory and read-only: nothing here changes "
        "the gate, and no finding is left out."
    ),
    "hist_runs_title": "Run by run",
    "hist_col_new": "New",
    "hist_col_fixed": "Fixed",
    "hist_col_persistent": "Persistent",
    "hist_col_unverified": "Not re-checked",
    "hist_col_suppressed": "Suppressed",
    "hist_col_noise": "Noise",
    "hist_col_rejected": "Rejected",
    "hist_col_severity": "By severity",
    "hist_first_run": "first run of the window: nothing to compare with",
    "hist_open_run": "Open the overview of the run of {date}",
    "hist_unverified_hint": (
        "Absent from this run, but the tool that found it did not run here: not counted as fixed."
    ),
    "hist_trunc": "Older runs are not shown: this is the latest {n}.",
    "hist_scoped": "{n} partial (scoped) runs are left out of the history.",
    "hist_unreadable": "{n} runs could not be read and are not shown.",
    "hist_trunc_one": "Older runs are not shown: this is the latest run.",
    "hist_scoped_one": "1 partial (scoped) run is left out of the history.",
    "hist_unreadable_one": "1 run could not be read and is not shown.",
    "hist_skipped": (
        "{n} findings of the run of {run} could not be read: none of them is counted as fixed."
    ),
    "hist_skipped_one": (
        "1 finding of the run of {run} could not be read: it is not counted as fixed."
    ),
    "hist_incl_suppressed": "includes {n} suppressed",
    "hist_counts_hint": (
        "The severity counts include suppressed findings; the Overview leaves them out, so its "
        "numbers can be lower."
    ),
    "hist_showing": "Showing {shown} of {total} findings",
    "hist_show_every": "Show all {total}",
    "hist_findings_title": "Findings across runs",
    "hist_pill_all": "All",
    "hist_status_open": "Open",
    "hist_status_fixed": "Fixed",
    "hist_status_unverified": "Not re-checked",
    "hist_status_rejected": "Rejected",
    "hist_th_status": "Status",
    "hist_th_severity": "Severity",
    "hist_th_title": "Finding",
    "hist_th_where": "Where",
    "hist_th_first": "First seen",
    "hist_th_last": "Last seen",
    "hist_th_runs": "In runs",
    "hist_th_presence": "Presence",
    "hist_runs_of": "{n} of {total}",
    "hist_presence_label": "Present in {n} of {total} runs, oldest to newest",
    "hist_b_suppressed": "suppressed",
    "hist_b_expired": "suppression expired",
    "hist_b_noise": "likely noise",
    "hist_b_rejected": "rejected",
    "hist_b_reappeared": "came back",
    "hist_b_before": "older than the window",
    "hist_none": "No finding was seen in these runs",
    "hist_filter_empty": "No finding has this status",
    "hist_show_all": "Show all",
    "hist_open_finding": "Open the finding page of the last run it was in",
}

HISTORY_PT: dict[str, str] = {
    "nav_history": "Histórico",
    "history_title": "Histórico",
    "history_hint": (
        "Como os achados mudam de uma execução para outra. Apenas informativo e somente leitura: "
        "nada aqui muda o gate, e nenhum achado fica de fora."
    ),
    "hist_runs_title": "Execução por execução",
    "hist_col_new": "Novos",
    "hist_col_fixed": "Corrigidos",
    "hist_col_persistent": "Persistentes",
    "hist_col_unverified": "Não reverificados",
    "hist_col_suppressed": "Suprimidos",
    "hist_col_noise": "Ruído",
    "hist_col_rejected": "Rejeitados",
    "hist_col_severity": "Por severidade",
    "hist_first_run": "primeira execução da janela: nada para comparar",
    "hist_open_run": "Abrir o resumo da execução de {date}",
    "hist_unverified_hint": (
        "Ausente desta execução, mas a ferramenta que o achou não rodou aqui: "
        "não conta como corrigido."
    ),
    "hist_trunc": "As execuções mais antigas não aparecem: estas são as {n} mais recentes.",
    "hist_scoped": "{n} execuções parciais (por escopo) ficam de fora do histórico.",
    "hist_unreadable": "{n} execuções não puderam ser lidas e não aparecem.",
    "hist_trunc_one": "As execuções mais antigas não aparecem: esta é a execução mais recente.",
    "hist_scoped_one": "1 execução parcial (por escopo) fica de fora do histórico.",
    "hist_unreadable_one": "1 execução não pôde ser lida e não aparece.",
    "hist_skipped": (
        "{n} achados da execução de {run} não puderam ser lidos: nenhum deles conta como corrigido."
    ),
    "hist_skipped_one": (
        "1 achado da execução de {run} não pôde ser lido: ele não conta como corrigido."
    ),
    "hist_incl_suppressed": "inclui {n} suprimidos",
    "hist_counts_hint": (
        "As contagens por severidade incluem achados suprimidos; o Resumo os deixa de fora, então "
        "os números dele podem ser menores."
    ),
    "hist_showing": "Mostrando {shown} de {total} achados",
    "hist_show_every": "Mostrar todos os {total}",
    "hist_findings_title": "Achados ao longo das execuções",
    "hist_pill_all": "Todos",
    "hist_status_open": "Abertos",
    "hist_status_fixed": "Corrigidos",
    "hist_status_unverified": "Não reverificados",
    "hist_status_rejected": "Rejeitados",
    "hist_th_status": "Estado",
    "hist_th_severity": "Severidade",
    "hist_th_title": "Achado",
    "hist_th_where": "Onde",
    "hist_th_first": "Visto pela primeira vez",
    "hist_th_last": "Visto por último",
    "hist_th_runs": "Em execuções",
    "hist_th_presence": "Presença",
    "hist_runs_of": "{n} de {total}",
    "hist_presence_label": "Presente em {n} de {total} execuções, da mais antiga à mais nova",
    "hist_b_suppressed": "suprimido",
    "hist_b_expired": "supressão expirada",
    "hist_b_noise": "provável ruído",
    "hist_b_rejected": "rejeitado",
    "hist_b_reappeared": "voltou",
    "hist_b_before": "anterior à janela",
    "hist_none": "Nenhum achado apareceu nestas execuções",
    "hist_filter_empty": "Nenhum achado com este estado",
    "hist_show_all": "Mostrar todos",
    "hist_open_finding": "Abrir a página do achado na última execução em que apareceu",
}
