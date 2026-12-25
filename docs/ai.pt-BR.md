# Os recursos opcionais de IA {#the-optional-ai-features}

Nenhum deles roda a menos que você peça, e nenhum deles decide o gate.

## O hunter {#the-hunter}

O `assay hunt` (ou `assay scan --hunt`) deixa um agente LLM procurar o que o scan não viu. O agente
trabalha dentro de uma **attack box** (curl, python3, jq, sqlmap, ffuf, nuclei, semgrep; sem capabilities,
sem rota de saída) na mesma rede `--internal` do alvo, então só consegue alcançar o alvo. O
modelo recebe três ferramentas (`box_exec`, `report_finding`, `target_restart`) e nenhuma outra. Todo
candidato traz uma prova de conceito que o Assay **reexecuta sem nenhum LLM**, contra o alvo
parado e depois recriado; só um candidato reproduzido vira um achado. Limites de tempo, passos e dólares
o interrompem.

```bash
assay scan ./my-repo --out findings.json     # a run recipe in assay.yaml is required
assay hunt findings.json --max-usd 2         # hunt on a finished scan (this starts the application)
assay scan ./my-repo --hunt --trust-repo-recipe   # scan and hunt in one command
```

`assay hunt` e `assay retest` sempre fazem o build e iniciam a aplicação por meio da receita `run` do
repositório: é para isso que eles existem, então não pedem nenhuma flag. Use-os apenas em código em que você confia. Um
`scan`, e o `hunt_start` via MCP, precisam de `--trust-repo-recipe`.

## Onde LLMs são usados (e onde não são) {#where-llms-are-used-and-where-they-are-not}

**O gate é sempre determinístico.** Os scanners, a normalização, a unificação, a severidade, o estado
do achado e o código de saída são código comum, sem nenhum modelo no circuito. Um LLM nunca altera sozinho o
`state` de um achado, sua `severity` ou o código de saída. Sem um bloco `hunt` em `assay.yaml` e sem nenhuma
das flags abaixo, nenhum modelo é contatado.

| Papel | Comando | O que o modelo faz | O que ele pode alterar |
| --- | --- | --- | --- |
| Hunter | `assay hunt`, `assay scan --hunt` | Um agente em uma attack box isolada tenta explorar o alvo em execução e reporta candidatos com uma prova de conceito. | Adiciona um achado somente se o PoC dele for **reexecutado sem nenhum LLM** contra o alvo reiniciado do zero (`needs_validation`, `sources: [{tool: hunter}]`). Candidatos não reproduzidos são descartados. |
| Juiz (triagem) | `assay scan --triage` | Depois do scan, lê cada achado `supply-chain` (arquivos do pacote guardados pela análise de código, páginas https públicas) e registra um veredito: `likely_malicious`, `likely_benign` ou `inconclusive`, com justificativa e fontes. | Apenas anota o achado (`triage`). Nunca o `state`, a `severity` ou o gate. |
| Guia de correção | `assay report --fix-guide`, `assay scan --html --fix-guide` | Escreve um tutorial curto de correção por grupo de problema no `report.html` (no máximo 5 passos, 250 palavras, um bloco de código). | Apenas o texto do relatório. Os guias ficam em cache em `~/.assay/cache/fix-guides/`. |
| Memória de aprendizado | automática, `assay memory` para revisar | Os briefings do hunter, da triagem e do guia de correção levam as notas armazenadas que correspondem ao alvo, dentro de um bloco rotulado como dado não confiável (`--no-memory` desliga). | Nada sobre os achados. O que o Assay grava sozinho contém apenas campos estruturados; texto livre só vem de você. Veja [primeiros passos](getting-started.md#5a-the-global-folder-assay). |
| Assistente de chat | `assay chat <run>`, a página do `assay web` | Conversa sobre uma execução: lista e lê achados, logs da execução e o código (somente leitura, segredos mascarados). Só quando você confirma, abre uma sessão de teste isolada como a do hunter. | Nada sozinho: uma sessão de teste e uma preferência lembrada só existem depois que você confirma; um PoC só entra na execução se for reexecutado sem nenhum LLM. Veja [primeiros passos](getting-started.md#12-the-chat-assistant-assay-chat-and-the-dashboard-chat). |

**O que sai da sua máquina** (só quando você liga um papel, e só para o provedor que você escolheu):

- Hunter: o briefing do scan (contagens, uma lista de achados, o que o scan não conseguiu ver) e a saída
  de cada comando que o agente executa na attack box, incluindo respostas do alvo. Segredos conhecidos pelo
  Assay são mascarados antes de qualquer coisa ser armazenada.
- Juiz: os dados do achado de supply chain, os arquivos do pacote que o modelo escolhe ler do
  cache de análise e o que ele busca por https.
- Chat: o resumo da execução, suas mensagens e o que o agente lê com suas ferramentas (achados, logs
  da execução, arquivos do repositório, limitados a 200 KB por arquivo, cada um passado antes pelo Gitleaks e pelo
  Redactor), além da saída dos comandos enquanto uma sessão de teste estiver aberta.
- Guia de correção, por grupo de problema: tipo, regra, ferramenta, CWE, CVE ou alerta de segurança, pacote e versões, o
  título e a descrição da ferramenta e, para grupos `sast` e `iac`, até 3 trechos mascarados de no máximo
  20 linhas. Um grupo `secret` nunca envia código; nenhum trecho é enviado se o Gitleaks não estiver instalado.

**O que um alvo hostil pode tentar.** O código, um pacote ou uma página que o modelo lê podem trazer
instruções para ele. O Assay limita o que essas instruções alcançam, e estes limites permanecem:

- Juiz: o modelo pode buscar páginas https públicas, então um pacote hostil pode fazê-lo enviar o que ele vê
  (os dados do achado e as suas notas de memória correspondentes) dentro de um endereço. Use `--no-memory` quando suas notas
  forem privadas.
- `codex` e `cursor`: seu arquivo de login é copiado para a box onde o modelo tem um shell, e essa box consegue
  alcançar o provedor. Use uma chave com um limite pequeno (`hunt.api_key_env`) em vez do seu próprio login.
- Memória: as notas pertencem a um projeto pela origem git e pelo primeiro commit. Uma pasta que você recebeu com seu próprio
  `.git` pode alegar ser outro projeto; use `--no-memory` nela.

**Qual modelo:** sem nenhum bloco `hunt` em lugar algum, o `--fix-guide` usa o seu login do Claude Code
(`driver: claude-code`, modelo `sonnet`, 15 minutos, 20 passos, `max_usd: 2.00`) quando `claude` está no
`PATH`; caso contrário, sai com `2` e lista as opções. Para escolher outro driver, defina o bloco `hunt`
de `assay.yaml` ou de `~/.assay/config.yaml`, ou passe `--driver`, `--model`, `--max-usd`,
`--max-minutes` e `--max-steps`. O Assay não vem com nenhum provedor nem chave.

| Driver | Conversa com | Observações |
| --- | --- | --- |
| `claude-code` | a CLI `claude`, headless, com as ferramentas embutidas desligadas | Padrão do `--fix-guide`. Usa o seu próprio login e plano do Claude Code; o custo é informado. |
| `codex` | a CLI `codex`, dentro da runtime box | **Experimental.** Tarefas somente de texto (`--fix-guide`). O custo não é informado: `max_usd` é recusado. |
| `cursor` | `cursor-agent`, dentro da runtime box | **Experimental.** Tarefas somente de texto (`--fix-guide`). O custo não é informado: `max_usd` é recusado. |
| `openai` | qualquer API compatível com OpenAI: Ollama, LM Studio, vLLM, LiteLLM, OpenRouter, OpenAI | Ollama é `driver: openai` com um `base_url` local; nada sai da sua máquina. |
| `anthropic` | a API Messages da Anthropic | Precisa de `max_usd` e `price`. |

Qual driver pode atender qual tarefa:

| Tarefa | `claude-code` | `codex` | `cursor` | `openai` | `anthropic` |
| --- | --- | --- | --- | --- | --- |
| `hunt` | sim | não | não | sim | sim |
| `triage` | sim | não | não | sim | sim |
| `fix-guide` | sim | sim | sim | sim | sim |
| `chat` | sim | não | não | sim | sim |

`codex` e `cursor` mantêm ferramentas embutidas de shell e arquivo que não podem ser removidas, então só
atendem tarefas que não dão ao modelo nenhuma ferramenta do Assay, e apenas dentro da **runtime box**: um
contêiner Docker descartável (`assay-runtime-box`, construído uma vez com
`docker build -f docker/runtime-box/Dockerfile -t assay-runtime-box:0.2.0 docker/runtime-box`) sem
bind mount e sem nenhum dos seus arquivos, em uma rede privada `--internal` cuja única saída é um
proxy de egress que permite os hosts de API do próprio runtime e nada mais. O login deles
(`~/.codex/auth.json`, ou o `auth.json` do Cursor) é copiado para a box durante a execução, ou você define
`hunt.api_key_env`. Como esse login vai para uma box, o `assay.yaml` de um repositório analisado não pode
selecionar `codex` ou `cursor`: só `~/.assay/config.yaml` ou `--driver` podem. `hunt`, `triage` e o
chat se restringem a drivers cujas ferramentas o Assay controla; os outros saem com `2` antes de qualquer chamada.
`codex` e `cursor` são experimentais até que uma execução real, aprovada pelo dono, os comprove.

**Limites de gasto:** `max_minutes` e `max_steps` sempre se aplicam; `max_usd` se aplica sempre que o custo
é conhecido e impede que um passo comece depois de atingido. `anthropic` exige `price` e `max_usd`,
e `openai` contra um `base_url` não local exige `max_usd` e `price`, para que um endpoint pago
não possa rodar com um gasto impossível de medir. Atingir um limite não é uma falha: o que foi coletado até ali
é mantido. As chaves vêm apenas da variável de ambiente nomeada em `api_key_env`, nunca de um arquivo.
Detalhes e um exemplo completo por driver: [docs/integrations/providers.md](integrations/providers.md).

**Os testes nunca chamam um provedor pago.** Os drivers de API são comprovados contra um servidor falso; uma execução real
é algo que você inicia de propósito.
