# Integrações {#integrations}

O `assay` se integra por fora: a CLI e seus códigos de saída, o `findings.json`, o SARIF, o servidor
MCP, a imagem Docker e a GitHub Action. Nada aqui importa o `assay` como biblioteca, e o `assay`
nunca importa quem o integra. Todo recurso é primeiro um comando; o modo web, o MCP e a
Action são clientes dele.

## Qual página {#which-page}

| Você quer | Leia | Status |
| --- | --- | --- |
| copiar um arquivo de pipeline pronto | [`examples/ci/`](../../examples/ci/): GitHub Actions, GitLab CI, Bitbucket Pipelines, Jenkins | testado com fakes e uma imagem local; ainda não rodou em servidores reais |
| encontrar o relatório nos Artifacts e os achados na visão de segurança do GitHub, GitLab ou Bitbucket | [Onde os resultados aparecem](results.md) | regras das plataformas lidas na documentação delas; GitLab e Bitbucket ainda não rodaram em servidores reais |
| colocar um scan em qualquer pipeline que execute um comando (GitLab, CircleCI, Buildkite, um script shell) | [CLI em qualquer pipeline](cli.md) | funciona; os comandos são os executados nos testes deste repositório |
| aplicar o gate em um pull request e preencher o Code Scanning | [GitHub Actions](github-actions.md) | executado uma vez em um GitHub real (teste); forks e `upload-sarif` não confirmados |
| reprovar um pull request apenas pelo que ele introduz e escrever o comentário dele | [GitHub Actions](github-actions.md#pull-request-feedback-fail-only-for-what-the-pr-introduces-and-comment), [`--baseline` e `pr-comment`](cli.md#other-commands-a-pipeline-may-call) | executado uma vez em um GitHub real (teste); forks e `upload-sarif` não confirmados |
| comentar nas linhas que um pull request introduziu (comentários inline), configurado por um bloco `comment:` | [GitHub Actions: a referência de `comment:` e `post-comment`](github-actions.md#the-comment-config-reference), [flags do `pr-comment`](cli.md#assay-pr-comment) | testado contra fakes e executado uma vez em um GitHub real (teste); forks e `upload-sarif` não confirmados |
| aplicar o gate em um build do Jenkins e mostrar o SARIF no Warnings NG | [Jenkins](jenkins.md) | o Jenkinsfile ainda não rodou em um Jenkins real |
| chamar o `assay` a partir de um pipeline de codificação com agentes ou de um orquestrador (subprocesso, JSON, códigos de saída) | [Orquestradores](orchestrators.md) | funciona para os comandos que existem hoje |
| fazer scan na sua máquina quando você faz push ou commit | [Triggers locais](triggers.md) | o git hook funciona; watch, schedule e retenção estão planejados no mesmo recurso |
| deixar um cliente MCP conduzir um scan | [Claude Code](claude-code.md), [qualquer cliente MCP](mcp-clients.md) | funciona |
| escolher o modelo que faz hunt, triagem ou escreve guias de correção | [Provedores do hunter](providers.md) | claude-code, compatível com openai e Ollama comprovados; codex e cursor experimentais |
| ler o `findings.json`, o id do achado, o SARIF ou as ferramentas MCP | [Referência](reference.md) | a promessa de compatibilidade |

A imagem Docker é `ghcr.io/assay-sec/assay`. Você também pode construí-la
(`docker build -f docker/assay/Dockerfile -t assay:local .`) ou instalar a partir de um checkout; as três opções estão
na [página da CLI](cli.md#install).

## Códigos de saída {#exit-codes}

| Código | Significado |
| --- | --- |
| `0` | aprovado: scan completo, gate aprovado |
| `1` | gate reprovado: um achado não rejeitado no limite ou acima, ou uma credencial verificada |
| `2` | erro de uso ou de configuração (nenhum `findings.json` é gravado) |
| `3` | incompleto: o gate não reprovou, mas uma ferramenta ficou `failed`, nenhuma ferramenta rodou, ou um pull request alterou arquivos que o scan nunca lê |
| `4` | erro interno: o próprio Assay quebrou |

O `130` também existe: a execução foi interrompida (Ctrl-C ou SIGINT) em `scan`, `hunt` e `chat`. `1`
vence `3`: um gate reprovado é informado mesmo quando uma ferramenta também falhou. O `assay doctor` usa `0` e
`1` com significado próprio (todas as ferramentas obrigatórias instaladas ou não), `assay install` e `assay report`
usam `3` para uma falha parcial. Os códigos de cada comando estão no `--help` dele.

## Tabela de decisão: o que eu executo? {#decision-table-what-do-i-run}

| Situação | Comando | Custa dinheiro | Precisa de Docker | Precisa de rede |
| --- | --- | --- | --- | --- |
| Gate de pull request | `assay scan . --fail-on high --sarif findings.sarif` | não | não (só no estágio dinâmico) | sim: OSV, registries, banco de dados do Trivy, regras do Semgrep |
| Apenas segredos, rápido | `assay scan . --tools gitleaks,trufflehog --no-verification` | não | não | não |
| Gate mais relatórios para arquivar | `assay scan . --report html,txt,json` | não | não | sim |
| Relatório com um guia de correção por problema | `assay scan . --html --fix-guide` | **sim por padrão**: usa o runtime `claude-code` a menos que você configure outro driver | não | o provedor do modelo |
| Vereditos de supply chain | `assay scan . --triage` | sim (precisa de um bloco `hunt` ou de `--driver`) | não | o provedor do modelo |
| Procurar o que as ferramentas não viram | `assay scan . --hunt --trust-repo-recipe` | sim (precisa de um bloco `hunt` e de uma receita `run`) | sim | o provedor do modelo |
| Conferir a máquina antes de um job | `assay doctor --json` | não | informa | não |
| Gate de pull request sobre o que ele introduz | `assay scan . --baseline BASE_RUN --fail-on high` | não | não (só no estágio dinâmico) | sim, como o scan |
| Comentário de pull request (markdown) | `assay pr-comment RUN --baseline BASE_RUN --out comment.md` | não | não | não |
| Comentários inline para um pull request | `assay pr-comment RUN --baseline BASE_RUN --inline --diff pr.diff --review-json review.json` | não | não | não |
| Tendência ou diff entre execuções | `assay trends --json`, `assay diff A B --json` | não | não | não |
| Navegar pelos resultados, conversar com o hunter | `assay web`, `assay chat` | o chat pode | não | apenas local; **não é para CI** |
