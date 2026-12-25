# Claude Code {#claude-code}

Registre o `assay mcp` como um servidor MCP stdio; o Claude Code passa então a iniciar scans e ler achados como
ferramentas (`scan_start`, `scan_status`, `findings_list`, `finding_get`, `coverage_get`).

```bash
# from a checkout of this repository
claude mcp add assay -- uv run --project /path/to/assay assay mcp

# or with a locally built Docker image (the target is mounted at /src)
claude mcp add assay -- docker run -i --rm \
  -v "$PWD:/src" -v /var/run/docker.sock:/var/run/docker.sock \
  assay:local mcp
```

Sintaxe: `claude mcp add [options] <name> <commandOrUrl> [args...]`; tudo depois de `--` é o
comando do servidor. Escopo: `-s local` (padrão), `-s project` (`.mcp.json` compartilhado) ou `-s user`.
Confira com `claude mcp list`.

Depois peça: "Run assay on this repository and summarize the high findings." O Claude chama
`scan_start`, consulta `scan_status` até `done`, depois `findings_list` com `min_severity: high`.
As entradas e saídas das ferramentas estão na [referência](reference.md#mcp-tools). Na variante com Docker,
os caminhos que o Claude passa são caminhos dentro do contêiner (`/src`).

## Os arquivos de agentes no seu repositório {#the-agent-files-in-your-repository}

O estágio `agent-config` lê o que o Claude Code e outros agentes carregam de um repositório: `.mcp.json`,
`.claude/settings.json` e `settings.local.json` (permissões, hooks, `enableAllProjectMcpServers`),
`.claude/skills`, `.claude/agents`, `.claude/commands`, `CLAUDE.md` e `AGENTS.md`. Ele nunca os executa.
O `assay inventory` os lista (um AI-BOM, `--format cyclonedx` para CycloneDX 1.6). Os achados são consultivos
(`medium` e `low`), exceto uma credencial literal, texto oculto com caracteres Unicode tag ou `curl | sh` em um hook ou comando MCP (`high`). As
ferramentas MCP `findings_list` e `finding_get` retornam achados `kind: agent-config` como quaisquer outros.

## Códigos de saída {#exit-codes}

O `scan_status` retorna o código da CLI como `exit_code` quando a execução está `done` ou `failed`.

| Código | Significado |
| --- | --- |
| `0` | aprovado: scan completo, gate aprovado |
| `1` | gate reprovado: um achado não rejeitado no limite ou acima, ou uma credencial verificada |
| `2` | erro de uso ou de configuração (nenhum `findings.json` é gravado) |
| `3` | incompleto: o gate não reprovou, mas uma ferramenta ficou `failed`, nenhuma ferramenta rodou, ou um pull request alterou arquivos que o scan nunca lê |
