"""The texts of the likely-noise group, the reasons and the undo control (false-positive-reduction
S3), in `en` and `pt-BR`. `assay.web.i18n` merges them; both languages keep the same keys and
`{fields}`. The signal names come from `assay.noise.text`. Pure data."""

from __future__ import annotations

from assay.noise.text import LABELS

NOISE_EN: dict[str, str] = {
    "noise_card_title": "Noise reduction",
    "noise_card_sub": "shown {m} of {total}",
    "noise_card_hint": (
        "Likely noise is collapsed, never removed: every finding stays, with its reasons."
    ),
    "noise_show": "Show likely noise",
    "noise_hint_likely_real": "likely real",
    "noise_hint_needs_review": "needs review",
    "noise_hint_likely_noise": "likely noise",
    "noise_group_line": "{hint} ({n})",
    "noise_group": "Likely noise ({n})",
    "noise_group_open": "Show the {n} findings grouped as likely noise",
    "noise_group_close": "Hide the {n} findings grouped as likely noise",
    "noise_group_hint": "Grouped by code-computed signals; each finding keeps its reasons.",
    "noise_empty": "Nothing was grouped as noise",
    "noise_count": "{m} shown, {n} collapsed as likely noise",
    "noise_badge": "likely noise",
    "noise_badge_real": "marked real",
    "noise_why": "Why this was grouped as noise",
    "noise_signals": "Signals for this finding",
    "noise_floor": "Never grouped as noise: {floor}",
    "noise_dup": "Also reported as finding {id}",
    "noise_mark_real": "Mark as real",
    "noise_undo": "Undo",
    "noise_marked_real": "Marked real by you",
    "noise_saving": "Saving",
    "noise_failed": "Could not save your mark: {reason}",
    "noise_note": "Your mark is kept in your home folder, never in the scanned repository.",
    "model_verdict": "Model verdict (advisory): {verdict}, {model}",
}
NOISE_PT: dict[str, str] = {
    "noise_card_title": "Redução de ruído",
    "noise_card_sub": "exibidos {m} de {total}",
    "noise_card_hint": (
        "O provável ruído fica agrupado, nunca é removido: todo achado continua, com seus motivos."
    ),
    "noise_show": "Mostrar provável ruído",
    "noise_hint_likely_real": "provavelmente real",
    "noise_hint_needs_review": "precisa de revisão",
    "noise_hint_likely_noise": "provável ruído",
    "noise_group_line": "{hint}: {n}",
    "noise_group": "Provável ruído ({n})",
    "noise_group_open": "Mostrar os {n} achados agrupados como provável ruído",
    "noise_group_close": "Ocultar os {n} achados agrupados como provável ruído",
    "noise_group_hint": "Agrupado por sinais calculados em código; cada achado tem seus motivos.",
    "noise_empty": "Nada foi agrupado como ruído",
    "noise_count": "{m} exibidos, {n} agrupados como provável ruído",
    "noise_badge": "provável ruído",
    "noise_badge_real": "marcado como real",
    "noise_why": "Por que foi agrupado como ruído",
    "noise_signals": "Sinais deste achado",
    "noise_floor": "Nunca agrupado como ruído: {floor}",
    "noise_dup": "Também relatado como o achado {id}",
    "noise_mark_real": "Marcar como real",
    "noise_undo": "Desfazer",
    "noise_marked_real": "Marcado como real por você",
    "noise_saving": "Salvando",
    "noise_failed": "Não foi possível salvar sua marca: {reason}",
    "noise_note": "Sua marca fica na sua pasta pessoal, nunca no repositório analisado.",
    "model_verdict": "Parecer do modelo (consultivo): {verdict}, {model}",
}
for _code, _label in LABELS["en"].items():
    NOISE_EN[f"noise_sig_{_code}"] = _label
for _code, _label in LABELS["pt-BR"].items():
    NOISE_PT[f"noise_sig_{_code}"] = _label
