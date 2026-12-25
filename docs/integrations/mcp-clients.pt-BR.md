# Qualquer cliente MCP {#any-mcp-client}

Qualquer cliente MCP que consiga iniciar um servidor stdio pode usar o `assay`: um agente de código, um pipeline de codificação com agentes ou um orquestrador.

```json
{
  "mcpServers": {
    "assay": {
      "command": "assay",
      "args": ["mcp"]
    }
  }
}
```

Com uma imagem Docker construída localmente (sem instalação local):

```json
{
  "mcpServers": {
    "assay": {
      "command": "docker",
      "args": ["run", "-i", "--rm",
               "-v", "/path/to/target:/src",
               "-v", "/var/run/docker.sock:/var/run/docker.sock",
               "assay:local", "mcp"]
    }
  }
}
```

## Raízes permitidas {#allowed-roots}

Uma chamada de ferramenta vem de um modelo, então o servidor só lê dentro das suas raízes: o diretório de trabalho em que
foi iniciado, mais todos os caminhos da variável de ambiente `ASSAY_MCP_ROOTS` (separados como no `PATH`,
`:` no Linux e no macOS). Os caminhos são resolvidos, incluindo links simbólicos, antes da verificação.

- `scan_start`: um `target` local (um caminho ou uma URL `file://`) fora das raízes é um erro `invalid`
  que nomeia a regra. `options.config` precisa resolver para dentro do alvo. `out` e `sarif` não são
  opções: o servidor grava a execução em `<target>/.assay/runs/<UTC timestamp>/`.
- `hunt_start`: `findings_path` precisa ser um `findings.json` em um diretório de execução
  (`.assay/runs/<id>/`) dentro de uma raiz, e um `target.source` local nesse arquivo também precisa estar dentro de uma
  raiz.

No exemplo com Docker abaixo, o diretório de trabalho é o alvo montado, então nada mais é
necessário; para fazer scan de mais de uma pasta, monte-as e passe `-e ASSAY_MCP_ROOTS=/src:/other`.

## Protocolo {#protocol}

1. `scan_start(target, ref?, options?)` retorna `{run_id, findings_path}` na hora; o scan roda em
   segundo plano. Um scan por vez por servidor (caso contrário, `busy`).
2. Consulte `scan_status(run_id)` até `status` ser `done` ou `failed`; `exit_code` é então o código da CLI.
3. Leia `findings_list`, `finding_get` e `coverage_get`. Antes de a execução terminar, elas respondem
   `running`.

Os erros voltam como erros de ferramenta no formato `<code>: <message>`, com os códigos `invalid`, `busy`,
`unknown_run`, `running`, `no_findings`, `unknown_finding`, e para hunts `unknown_session` e `failed`. As entradas e saídas completas estão na
[referência](reference.md#mcp-tools).

## Fazendo hunt com o seu próprio agente {#hunting-with-your-own-agent}

O mesmo servidor permite que o seu agente faça hunt em uma sessão que o `assay` controla (precisa de uma receita `run` no
`assay.yaml` do alvo; sem bloco `hunt`, sem provedor e sem chave).

Um hunt faz o build e inicia o código do repositório, e quem chama uma ferramenta é um modelo. Por isso as
ferramentas de hunt recusam até que você inicie o servidor com `assay mcp --trust-repo-recipe`; use-o apenas em
código em que você confia.

1. `hunt_start(findings_path)` retorna `{session_id, brief}`. O briefing resume o scan e
   o que ele não conseguiu ver.
2. Chame `box_exec(session_id, command, timeout_s?)` para executar comandos em uma attack box que alcança
   apenas o alvo (`$TARGET_URL`), `report_finding(session_id, ...)` com uma prova de conceito `sh`
   para cada falha, e `target_restart(session_id)` para reiniciar o alvo.
3. `hunt_finish(session_id)` reexecuta cada PoC sem modelo, incorpora os reproduzidos ao
   `findings.json` e retorna `{reproduced, discarded, findings_path, exit_code}`. Só um
   PoC reproduzido vira um achado.

Uma sessão de hunt por vez (`busy` traz o `session_id` aberto). Depois de 10 minutos ociosos, ou passado
`hunt.max_minutes`, a sessão termina sozinha como se você tivesse chamado `hunt_finish`; uma chamada posterior
responde `unknown_session`. Fechar o cliente ou parar o `assay mcp` remove os contêineres,
a rede e os volumes. O hunt precisa de um daemon Docker que o servidor consiga alcançar.

## Códigos de saída {#exit-codes}

| Código | Significado |
| --- | --- |
| `0` | aprovado: scan completo, gate aprovado |
| `1` | gate reprovado: um achado não rejeitado no limite ou acima, ou uma credencial verificada |
| `2` | erro de uso ou de configuração (nenhum `findings.json` é gravado) |
| `3` | incompleto: o gate não reprovou, mas uma ferramenta ficou `failed`, nenhuma ferramenta rodou, ou um pull request alterou arquivos que o scan nunca lê |
| `4` | erro interno: o assay quebrou (defina `ASSAY_DEBUG=1` para ver o traceback); o resultado do gate é desconhecido |
