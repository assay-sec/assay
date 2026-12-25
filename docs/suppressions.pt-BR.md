# Supressões: aceite um risco ou marque um falso positivo {#suppressions-accept-a-risk-or-mark-a-false-positive}

Uma nota (`assay notes`) nunca altera o gate. Uma supressão altera: o achado deixa de contar para o
`--fail-on` até a data que você escolher, e continua listado em todos os lugares (resumo no terminal, `report.html`,
SARIF, `assay pr-comment`, `assay overview`, o dashboard). Uma supressão expirada volta a contar,
e avisa isso.

## Comandos {#commands}

```bash
assay suppress add (--finding ID | --rule RULE | --path GLOB) --status accepted|false_positive \
    --reason "why, 10 to 500 characters" [--until YYYY-MM-DD|never] [--owner NAME] \
    [--repo DIR] [--suppressions FILE] [--yes] [--json]
assay suppress list [--repo DIR] [--suppressions FILE] [--json]
assay suppress remove <sup-id> [--repo DIR] [--suppressions FILE]
assay suppress expire-check [--within N] [--repo DIR] [--suppressions FILE] [--json]
assay scan <target> --suppressions FILE
```

- Código de saída `0`; `2` para qualquer recusa (mensagem em stderr); `expire-check` sai com `1` quando uma supressão
  expirou. Entradas que expiram dentro de `--within` dias (padrão 14, de 1 a 365) são listadas e
  não causam falha.
- O motivo é obrigatório. `accepted` sem `--until` expira em 90 dias; `never` é recusado para
  esse status; `--until` vai de hoje até 365 dias à frente. Um `false_positive` em um único achado pode não ter
  validade.
- `--rule` e `--path` cobrem muitos achados, então sempre precisam de validade, nunca cobrem um
  achado `critical` (só `--finding` cobre, por no máximo 90 dias) e mostram quantos achados da
  última execução eles correspondem. `--path` aceita o glob no estilo gitignore de `paths.exclude`. Um glob é recusado pelo significado, não por
  uma lista: depois que `*` e `/` repetidos são colapsados, ele precisa de um segmento de caminho com um
  caractere literal diferente de `.`, então `*`, `**`, `**/*`, `**/**`, `***`, `*/**`, `**/`, `*.*` e `.`
  são todos recusados, enquanto `vendor/**` e `*.min.js` são aceitos.
- `reason`, `owner` e o título de um achado são impressos com escape. Um caractere de controle (ESC, NUL, uma
  quebra de linha) em `reason` ou `owner` é recusado no `add` (código de saída 2, HTTP 422); caracteres de
  override bidirecional são descartados.
- As gravações usam um lock exclusivo (`<file>.lock`, liberado pelo sistema quando quem o detém morre), então
  a CLI e o dashboard nunca perdem as atualizações um do outro.
- Uma credencial verificada (`secret`, `confirmed`) nunca é suprimida: rotacione-a.
- `add` pergunta `[y/N]` em um terminal e precisa de `--yes` sem um.

## O que um scan faz {#what-a-scan-does}

O gate deixa de fora os achados suprimidos e o motivo termina com ` (N suppressed)`. O `findings.json`
mantém todos os achados com seu `state`, adiciona `finding.suppression` (`id`, `status`, `reason`,
`owner`, `until`, `state`: `active`, `expiring` ou `expired`) e `run.suppressions` (contagens e
`source`). Uma supressão expirada faz o achado voltar a contar e o motivo ganha
`; N expired suppression(s): sup-... (until DAY)`. Com `--baseline`, uma expiração é apenas um aviso
em stderr: um PR não é reprovado por um achado que ele não introduziu. O `--hunt` aplica o mesmo
snapshot de supressões aos achados que o hunt adiciona e respeita as marcações registradas no seu gate
final. Uma supressão adicionada enquanto um scan está rodando vale a partir do próximo scan.

O SARIF recebe `result.suppressions` (`kind: external`, `status: accepted`, o motivo cortado em 200
caracteres) para uma supressão ativa; uma expirada recebe `properties.suppression_expired: true`.
O `assay pr-comment` mostra `Suppressed: <n>`, as que expiram em breve e as expiradas, e um
objeto `suppressed` em `--json`. `assay hook run`, `assay watch` e `assay schedule run` reportam
`suppressed` e `expired` e mantêm o comportamento fail-open.

## O arquivo {#the-file}

`~/.assay/suppressions/<slug>-<sha256 of the repository real path, 12 hex>.json` (`$ASSAY_HOME`
quando definido), modo `0600`, um arquivo por repositório:

```json
{"version": 1, "repo": "/abs/path", "entries": [
  {"id": "sup-1a2b3c4d5e", "scope": {"finding": "<id>"}, "status": "accepted",
   "reason": "internal tool only", "owner": "ana", "created": "2026-11-20",
   "until": "2027-02-18", "via": "cli"}]}
```

As entradas são ordenadas por `id` (derivado do escopo, então adicionar o mesmo escopo de novo a substitui),
as datas não têm hora, então o arquivo gera diffs limpos. No máximo 500 entradas e 256 KiB. Edite à mão se
quiser: um arquivo ilegível, outra `version` ou um `repo` que não corresponde significam que nenhuma
supressão se aplica (fail closed) e geram um aviso, e uma entrada inválida é ignorada sozinha.

### Um achado que mudou de lugar (`snippet_fp`) {#a-moved-finding-snippet_fp}

Uma supressão `--finding` para um achado `sast` ou `iac` também armazena `snippet_fp`, `path` e
`rule` (a segunda chave do achado, veja `docs/architecture.md`). Quando um scan posterior não tem achado
com o id da entrada (uma edição acima deslocou a linha, então o id mudou), mas tem exatamente um achado
ativo com o mesmo `path`, chave de regra e `snippet_fp`, esse achado é correspondido: todas as regras acima
continuam valendo (validade, as exclusões de critical e de credencial verificada, o gate) e a marcação
diz `matched_by: snippet_fp` (`id` nos demais casos). Se vários achados compartilham o trecho, nenhum é
correspondido, eles contam como `untouched` e o stderr diz `suppression <id> is ambiguous`. Nada é
armazenado para um segredo ou um CWE de credencial (798, 259, 321), e um achado ativo com o id da própria
entrada sempre vence, então uma cópia colada de código suprimido não herda a supressão.
O `--baseline` usa a mesma segunda chave: um achado cuja linha se moveu conta como persistente, uma vez por
achado da base, a menos que sua severidade tenha subido (`run.baseline.moved` os conta).

## A regra de confiança {#the-trust-rule}

O repositório analisado é uma entrada não confiável. Um scan lê supressões apenas do arquivo acima ou
de `--suppressions FILE`, e nunca do alvo: um `.assay/suppressions.json`,
`.assay-ignore` ou `.assayignore` no repositório não é aberto, apenas notado com um aviso. O pull request
de um fork não consegue silenciar os próprios achados.

## CI {#ci}

Mantenha o arquivo fora do checkout (um cofre de segredos, um repositório separado, um caminho no runner) e passe-o
explicitamente:

```bash
assay scan . --baseline base/findings.json --suppressions /etc/assay/team-suppressions.json
```

`--suppressions FILE` é recusado (código de saída 2) quando seu caminho real, seguindo links simbólicos, está dentro
do alvo. Ele é usado como está, sem a verificação de `repo`, e `run.suppressions.source` é `file`.
Execute `assay suppress expire-check --suppressions FILE` em um job agendado para encontrar entradas expiradas.

## Quem pode gravar uma supressão {#who-can-write-a-suppression}

Apenas um comando que você executa ou, no dashboard (`assay web`), o seu próprio clique na página do achado
(`PUT`/`DELETE /api/suppressions`, protegido pelas mesmas verificações de Host, Origin e cookie das notas). O assistente de chat, o servidor MCP,
o hunter, a triagem e o `assay hook run` nunca criam, alteram ou apagam uma; um teste garante isso.
Um agente com um shell pode executar `assay suppress add` como qualquer comando, então a confirmação ou o
`--yes` fica com quem o chamou: não dê `--yes` a uma ferramenta em que você não confia para decidir.
