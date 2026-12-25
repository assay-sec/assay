# Assay

**Um comando que roda os scanners de segurança que você já conhece, e um código de saída em que dá para confiar.**

O Assay roda Trivy, Gitleaks, TruffleHog, Semgrep, zizmor, OSV e uma checagem da cadeia de suprimentos em um
repositório, junta o que eles encontram em um único `findings.json` e diz o que **não** foi verificado. Quando
um scanner quebra ou não roda, o resultado é *incompleto*, nunca um verde silencioso.

```bash
uv tool install "assay-sec[all]"    # o comando é `assay`; [all] inclui o painel, o MCP e a IA
assay install                       # scanners em versões fixas, conferidos por sha256, em ~/.assay/tools/
assay scan /path/to/repo            # resultados em <repo>/.assay/runs/<horário UTC>/
echo $?                             # 0 passou, 1 gate falhou, 2 erro de uso, 3 incompleto, 4 o Assay quebrou
```

O pacote no PyPI é o [`assay-sec`](https://pypi.org/project/assay-sec/); o `assay` de lá é outro projeto.

Precisa de Python 3.12, [uv](https://docs.astral.sh/uv/) e git, no macOS ou no Linux. No Windows não foi
testado. Tudo roda na sua máquina ou no seu runner de CI: não há servidor, conta nem telemetria. Nenhum código
é enviado para fora, a menos que você ligue um [recurso de IA](ai.md) com um modelo remoto.

## Por onde começar

| Você quer | Leia |
| --- | --- |
| instalar e entender o primeiro scan | [Primeiros passos](getting-started.md) |
| reprovar um pull request só pelo que ele introduz | [GitHub Actions](integrations/github-actions.md) |
| usar GitLab CI, Bitbucket, Jenkins ou outro pipeline | [Qualquer pipeline](integrations/cli.md) |
| saber o que cada scanner faz, e a licença dele | [Scanners](scanners.md) |
| aceitar um risco ou marcar um falso positivo | [Supressões](suppressions.md) |
| entregar o scan a um agente de código | [Qualquer cliente MCP](integrations/mcp-clients.md) |
| achar um comando ou uma chave | [Comandos](commands.md), [Referência](reference.md) |

As páginas mais longas de referência (referência completa, arquitetura, alertas, dados de vulnerabilidades e
parte das integrações) ainda estão só em inglês, e aparecem assim neste site.

## O painel

O `assay web` é um painel local: as execuções, o que atualizar primeiro e o log ao vivo de um scan em andamento.
[Mais sobre o painel](getting-started.md#11-the-web-dashboard-assay-web).

![A visão geral de um scan no painel](images/dashboard.png)

![O log ao vivo](images/live-log.png)

## Situação

Beta, versão 0.1.0. O `assay hunt`, em que um agente de IA ataca a aplicação em execução dentro de um sandbox, é
**experimental** e não tem recall medido. O que está provado e o que não está fica no
[README](../README.md#status).
