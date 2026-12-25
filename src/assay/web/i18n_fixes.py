"""The texts of the Upgrades view (osv-native S3), in `en` and `pt-BR`. Pure data, merged into the
dashboard tables by `assay.web.i18n`."""

from __future__ import annotations

FIXES_EN: dict[str, str] = {
    "nav_fixes": "Upgrades",
    "fixes_title": "Upgrades",
    "fixes_hint": (
        "Dependency upgrades ranked by the advisories they close. Advice only: nothing is edited."
    ),
    "fixes_empty": "No dependency upgrades needed for this run",
    "fixes_col_package": "Package",
    "fixes_col_installed": "Installed",
    "fixes_col_fix": "Fix",
    "fixes_col_closes": "Fixes",
    "fixes_col_major": "Major",
    "fixes_col_via": "Via",
    "fixes_no_fix": "no fix",
    "fixes_major": "major",
    "fixes_unfixed": "{n} with no fix",
    "fixes_summary": "{upgrades} upgrades close {closed} of {total} advisories",
    "fixes_load_failed": "The upgrades of this run could not be loaded.",
}

FIXES_PT: dict[str, str] = {
    "nav_fixes": "Atualizações",
    "fixes_title": "Atualizações",
    "fixes_hint": (
        "Atualizações de dependências ordenadas pelos avisos que fecham. Apenas sugestão: nada "
        "é editado."
    ),
    "fixes_empty": "Nenhuma atualização de dependência necessária nesta execução",
    "fixes_col_package": "Pacote",
    "fixes_col_installed": "Instalada",
    "fixes_col_fix": "Correção",
    "fixes_col_closes": "Corrige",
    "fixes_col_major": "Salto maior",
    "fixes_col_via": "Trazido por",
    "fixes_no_fix": "sem correção",
    "fixes_major": "versão maior",
    "fixes_unfixed": "{n} sem correção",
    "fixes_summary": "{upgrades} atualizações fecham {closed} de {total} avisos",
    "fixes_load_failed": "Não foi possível carregar as atualizações desta execução.",
}
