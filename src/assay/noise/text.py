"""The words of the noise block in `en` and `pt-BR` (S3, criterion 26). The block itself keeps its
English `reason` (a record); readers show `signal_text`. Short labels name a signal code in a
chip or a group line; the long texts are the reason of a signal in the reader's language. Pure
data and two pure functions."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

LABELS: dict[str, dict[str, str]] = {
    "en": {
        "test_file": "test file",
        "bundled_file": "bundled or generated file",
        "tooling_copy": "agent worktree copy",
        "other_version_only": "other version only",
        "repeat_info_rule": "repeated info rule",
        "history_repeat": "same line in history",
        "placeholder_value": "placeholder value",
        "low_entropy": "low entropy",
        "first_party_mutable_ref": "first-party mutable reference",
        "rule_marked_noise": "rule you marked as noise",
        "no_fix_available": "no fix available",
        "dev_only": "development only",
        "transitive_only": "transitive only",
        "corroborated": "corroborated",
        "verified": "verified",
        "install_time_file": "install-time file",
        "poc_replayed": "proof replayed",
        "exact_advisory_match": "exact advisory match",
        "critical_severity": "critical severity",
        "rule_marked_real": "rule you marked as real",
        "real_format": "real credential format",
        "model_verdict": "model verdict (advisory)",
    },
    "pt-BR": {
        "test_file": "arquivo de teste",
        "bundled_file": "arquivo empacotado ou gerado",
        "tooling_copy": "cópia em worktree de agente",
        "other_version_only": "só outra versão",
        "repeat_info_rule": "regra informativa repetida",
        "history_repeat": "mesma linha no histórico",
        "placeholder_value": "valor de exemplo",
        "low_entropy": "entropia baixa",
        "first_party_mutable_ref": "referência mutável de origem confiável",
        "rule_marked_noise": "regra que você marcou como ruído",
        "no_fix_available": "sem correção disponível",
        "dev_only": "só desenvolvimento",
        "transitive_only": "só transitiva",
        "corroborated": "corroborado",
        "verified": "verificado",
        "install_time_file": "arquivo de instalação",
        "poc_replayed": "prova reproduzida",
        "exact_advisory_match": "alerta com a versão exata",
        "critical_severity": "severidade crítica",
        "rule_marked_real": "regra que você marcou como real",
        "real_format": "formato de credencial real",
        "model_verdict": "parecer do modelo (consultivo)",
    },
}

# the reason of each code in pt-BR; `en` shows the recorded reason itself (it can carry a version
# or a number)
REASONS_PT: dict[str, str] = {
    "test_file": "nos testes, stubs ou docs da própria dependência, ou em um caminho de teste",
    "bundled_file": "em arquivo empacotado, minificado ou gerado, ou em pasta de logs",
    "tooling_copy": "em um worktree de agente de código, cópia do repositório",
    "other_version_only": (
        "a versão travada não está no registro de malware; só desenvolvimento, "
        "transitiva, fixada por hash"
    ),
    "repeat_info_rule": "regra informativa repetida em muitas URLs",
    "history_repeat": "a mesma linha foi vista em outro commit",
    "placeholder_value": "valor de exemplo, placeholder ou chave de teste conhecida",
    "low_entropy": "entropia abaixo do limite de uma credencial real",
    "first_party_mutable_ref": "referência mutável a uma origem de primeira parte",
    "rule_marked_noise": "você marcou a maioria dos achados desta regra como ruído",
    "no_fix_available": "nenhuma versão corrigida é conhecida",
    "dev_only": "dependência de desenvolvimento",
    "transitive_only": "dependência transitiva",
    "corroborated": "outra fonte relata o mesmo achado",
    "verified": "a ferramenta verificou esta credencial",
    "install_time_file": "roda na instalação (setup, .pth ou gancho de instalação)",
    "poc_replayed": "a prova de conceito foi reproduzida",
    "exact_advisory_match": "a versão travada está em um alerta de malware",
    "critical_severity": "a ferramenta classifica como crítico",
    "rule_marked_real": "você marcou a maioria dos achados desta regra como reais",
    "real_format": "o valor tem o formato de uma credencial real de um provedor",
    "model_verdict": "parecer do modelo (apenas consultivo), com os motivos que ele deu",
}


def signal_text(lang: str, signal: Mapping[str, Any]) -> str:
    """The reason of one signal in `lang`; the recorded reason for `en` or an unknown code."""
    reason = str(signal.get("reason", ""))
    if lang == "en":
        return reason
    return REASONS_PT.get(str(signal.get("code")), reason)


def localize(block: Mapping[str, Any], lang: str) -> dict[str, Any]:
    """The block with a `text` beside the `reason` of each signal."""
    out = dict(block)
    out["signals"] = [{**s, "text": signal_text(lang, s)} for s in block.get("signals", [])]
    return out
