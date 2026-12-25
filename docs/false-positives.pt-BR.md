# Menos achados para ler: provável ruído {#fewer-findings-to-read-likely-noise}

O Assay adiciona um bloco consultivo, `finding.noise`, a cada achado, e `run.noise` à execução. Ele
diz quais achados provavelmente são ruído, por quê, e quais provavelmente são reais. Ele apenas ordena e
agrupa. **Nada é apagado, escondido sem uma contagem ou rejeitado**: `state`, `severity`, o id,
o gate, o código de saída e o `level` do SARIF são exatamente o que as ferramentas reportaram. O gate conta
um achado provavelmente ruidoso como qualquer outro, a menos que você defina a
[política opcional](#an-opt-in-gate-policy-off-by-default).

## Os três indícios {#the-three-hints}

| Indício | Significado |
| --- | --- |
| `likely_noise` | pelo menos um sinal forte de ruído, nenhum sinal real e nenhum piso. Mostrado recolhido em `Likely noise (<n>)`. |
| `needs_review` | todo o resto, incluindo todo achado que só tem sinais fracos. |
| `likely_real` | um piso, ou um sinal real que eleva. |

O `score` é `50 - noise weights + real weights`, entre 0 e 100 (quanto maior, maior a chance de ser
real). Ruído forte pesa 30, ruído fraco 10, um sinal real 25.

## O que nunca é agrupado {#what-is-never-grouped}

Nada é apagado: um achado recolhido continua em `findings.json`, nas contagens e no SARIF.

Um achado com piso **nunca** é `likely_noise`: `confirmed`, `verified_credential` (um segredo que uma
ferramenta verificou), `real_format_credential` (um valor com o formato de uma credencial real de provedor,
como `AKIA...`, `ghp_...`, `sk_live_...`, com entropia suficiente e sem placeholder, que nenhuma ferramenta
verificou), `critical`, `malicious_match` (uma versão
exata em um alerta de malware) e `poc_replayed`. Um alerta de segurança `recent` e um achado corroborado
(duas ferramentas de origem no mesmo arquivo e linha, ou o mesmo pacote e alerta como `sca` e
`image`) também nunca são recolhidos: um falso negativo é pior que um falso positivo. Segredos
apenas podem ser recolhidos, com motivos e um desfazer; eles nunca são descartados ou excluídos.

## Regras que não são sobre segurança {#rules-that-are-not-about-security}

As regras do Semgrep e do Opengrep carregam um `metadata.category`. Um resultado de uma regra cuja categoria
está presente e não é `security` (`maintainability`, `correctness`, `compatibility`, `best-practice`,
`performance`, `portability`, ...) é `low`, seja qual for o nível `ERROR` ou `WARNING` da regra, então ele não
reprova mais uma execução. Ele nunca é descartado: continua em `findings.json` com o mesmo id, e seu
`evidence` diz `rule category: <category> (not a security rule); severity capped at low`. Um
resultado sem categoria, ou com `security`, mantém o mapeamento normal. Execuções antigas armazenadas mantêm suas
severidades; uma nova execução é reclassificada, e um diff de baseline emparelha o mesmo achado na severidade mais baixa.

## O que os motores de SAST ignoram {#what-the-sast-engines-skip}

Semgrep e Opengrep (semgrep-coverage, AD-279 a AD-281): o escopo do próprio Assay é a única coisa
que decide quais arquivos eles leem. Só os presets do Assay são ignorados por padrão (`worktrees`);
a lista de ignorados embutida nos próprios motores (que descarta `tests/`, `vendor/` e mais quando um repositório
não tem um `.semgrepignore` na raiz) é desligada com o `--x-ignore-semgrepignore-files` interno
na versão fixada, tanto em uma execução normal quanto em uma endurecida (hardened), e `--max-target-bytes` é elevado
de 1,000,000 para 5,000,000. Um `.semgrepignore` na raiz do repositório continua sendo respeitado em uma
execução normal (uma execução hardened o ignora, AD-236). Em outra versão, a lista embutida padrão fica em
vigor e as notas da execução dizem `built-in ignore: ON`. O que o motor ainda assim não analisou nunca é
silencioso: `paths.skipped` e `errors` viram as notas de cobertura `skipped files: N (reasons)`,
`skipped sample: ...` (até 10 caminhos), `errors: Timeout 3, Syntax error 1` e
`incomplete: N files not fully analysed`, o comentário do pull request ganha uma linha
`semgrep: N files skipped (reasons)`, e um achado `semgrep-incomplete-analysis`
(`opengrep-incomplete-analysis`) com as contagens e os 5 primeiros caminhos é levantado sempre que um arquivo
falhou no parse, estourou o tempo ou passou do limite (low; medium quando mais de 20 por cento dos arquivos lidos não foram analisados; ele
nomeia o primeiro desses arquivos, e o comentário também lista `errors:`, `incomplete:`, uma linha chamativa `built-in ignore: ON` e `your .semgrepignore is in effect`).

## Sinais {#signals}

Ruído (forte, 30, salvo quando marcado como fraco):

- `test_file`: nos testes, stubs ou docs da própria dependência; para um achado secret, sast ou
  iac, apenas um caminho de teste (fraco, nunca suficiente sozinho).
- `bundled_file`: um arquivo empacotado (bundle), minificado ou gerado; para um segredo, uma pasta `log/` ou `*.log`.
- `tooling_copy`: a worktree de um agente de código (`.claude/worktrees/`, `.git/worktrees/`).
- `other_version_only`: uma versão de desenvolvimento, transitiva, travada por hash, que o registro de malware não lista.
- `repeat_info_rule`: uma regra DAST informativa reportada em pelo menos 10 URLs.
- `history_repeat`: a mesma linha de segredo (regra, caminho, linha) também existe em um commit MAIS NOVO. O achado do commit mais novo (ou da árvore de trabalho) nunca é marcado; só os estritamente mais antigos são, e quando a ordem dos commits não é conhecida (uma execução registrada antes desta regra, uma ferramenta que não informou a data) nada é marcado. O valor nunca faz parte do agrupamento.
- `placeholder_value`: um exemplo, `changeme`, uma chave de teste documentada. Palavras correspondem como palavras inteiras (`latest-db` e `contest` não são `test`), o host de uma URL não é lido, e uma senha fraca como `password` sozinha é um achado a revisar, não um placeholder.
- `low_entropy`: um segredo com entropia abaixo de 3.0.
- `first_party_mutable_ref` (fraco): `actions/*`, `github/*` ou uma imagem oficial de biblioteca.
- `no_fix_available` (fraco): nenhuma versão corrigida é conhecida.
- `dev_only` e `transitive_only` (fracos).
- `rule_marked_noise` (fraco): você marcou a maioria dos achados desta regra como ruído.

Reais (25): `corroborated`, `verified`, `install_time_file`, `poc_replayed`,
`exact_advisory_match`, `critical_severity`, `real_format`, `rule_marked_real`.

Cada motivo é mostrado no idioma do relatório (`en`, `pt-BR`). O valor de um segredo nunca faz parte de um
sinal, de um motivo ou de uma linha de log.

## Onde você vê isso {#where-you-see-it}

- `assay overview`, a visão geral do dashboard e `assay fp report`: `shown <m> of <total>`, os
  grupos e seus códigos de sinal.
- O relatório HTML e a lista de achados do dashboard: `Likely noise (<n>)`, recolhido, um clique
  abre; cada achado lista seus motivos. As contagens de severidade no cabeçalho não mudam.
- A página de um achado, `assay finding <id>` e o `finding_get` do MCP: os sinais com seus motivos.
- SARIF: `result.properties["assay/noise"]` com `hint`, `score` e os códigos de sinal; `level` e
  `suppressions` não são alterados.
- O comentário do PR: um bloco `<details>` recolhido com a contagem e os motivos, depois da
  tabela de severidade. Ele nunca é omitido, e um achado com piso nunca é listado nele.

## Marcar como real, e desfazer {#mark-as-real-and-undo}

Na página de um achado provavelmente ruidoso, `Mark as real` salva a sua escolha e mostra o
achado como `needs review` com seus motivos e `Marked real by you`; `Undo` desfaz. Os dois são
cliques seus: nada marca ou desmarca um achado automaticamente. A escolha é guardada em
`~/.assay/noise/labels.json` (modo 0600), nunca no repositório analisado, e muda o indício mostrado
para esse id de achado nesta execução e nas seguintes. Os sinais registrados não mudam.

Uma execução analisada antes deste recurso não tem dados de ruído: todo leitor a renderiza como antes, e o
`assay fp report` diz `run has no noise data: scan again`.

## Um modelo opcional nos achados incertos (`--triage`) {#an-optional-model-on-the-uncertain-findings---triage}

Desligado a menos que você peça. O `assay scan --triage` envia a um modelo apenas os achados que o código não conseguiu
decidir: `noise.hint` `needs_review`, ou um achado de supply chain que o código recolheu (uma segunda opinião
sobre o que uma classe de caminho escondeu; um `likely_malicious` ou `likely_real` do modelo o traz de volta à visão
padrão com o motivo), sem piso, no máximo `--triage-max` (padrão 25, maior severidade
primeiro, no máximo 100). Nada marcado como `likely_noise`, `likely_real` ou com piso é enviado. A execução
precisa de um bloco `hunt`, e o padrão é nenhum modelo: `hunt.driver: openai` com um `base_url`
local (Ollama, LM Studio) mantém tudo na sua máquina; os limites do bloco `hunt`
(`max_usd`, `max_minutes`, `max_steps`) valem como para o hunter.

**Privacidade.** O que é enviado é, por achado, o título, o id da regra, a localização, os sinais calculados pelo código
e no máximo 600 caracteres do trecho de evidência do achado, mascarado com o redactor da execução e com o mascaramento por padrões do próprio Assay (tokens de provedores, senhas em URL).
Eles vão para qualquer `hunt.driver` e `hunt.base_url` que você tenha configurado; com um modelo remoto ou
hospedado, trechos de código saem da sua máquina. O registro de cobertura (ledger) da execução avisa (`code snippets of N finding(s)
went to ...`) para todo driver que não é local.

**Dados não confiáveis.** O texto do projeto analisado é colocado dentro de um bloco
`<untrusted_target_data>`, com o título, a regra e o caminho também (um nome de arquivo pode carregar uma
instrução; o marcador de fechamento do próprio bloco é removido do texto), o prompt diz que isso nunca são
instruções, e o modelo só tem `record_verdict`. Uma execução que contém um achado de supply chain e
código próprio não tem `web_fetch` (apenas leituras de pacotes e `record_verdict`); `web_fetch` só existe
quando todos os achados selecionados são de supply chain. Um modelo local pequeno não é um revisor: ele
pode seguir texto em um trecho ou em um nome de arquivo, então o `likely_noise` dele só recolhe um achado quando
ele diz `confidence: high` E o achado já carrega um sinal de ruído calculado pelo código e nenhum
sinal real (o modelo confirma um indício do código, nunca cria um). Caso contrário, o veredito é mostrado
apenas como consultivo.

**Uma resposta fechada.** O modelo precisa informar `verdict` (`likely_noise`, `needs_review`,
`likely_real`), de 1 a 3 `reason_codes` de uma lista fixa, `confidence` (`low`, `medium`, `high`)
e `reasoning` de no máximo 800 caracteres. Qualquer outra coisa (um valor errado, um campo ausente, longo
demais, texto que se repete) é rejeitada e contada em `run.noise.triage.rejected`; nada é
consertado para virar um veredito. Um driver que produz saída inutilizável é uma entrada `triage` com falha no registro de cobertura
(a regra existente para uma ferramenta que falhou: código de saída 3 quando nada mais reprova o gate). Uma execução em que toda
resposta é rejeitada continua `ran` com o mesmo código de saída, mas o registro de cobertura grava `rejected` igual a
`findings`, a entrada carrega um motivo e uma linha vai para o stderr. Uma chave extra é
ignorada.

**Consultivo.** O veredito é armazenado como `finding.triage`, com o modelo, o driver e o horário, e mostrado
como `Model verdict (advisory): <verdict>, <model>` ao lado dos sinais. Ele nunca altera `state`,
`severity`, `noise.hint`, o piso, o gate ou o código de saída, e nunca consegue tornar um achado
`confirmed` (só uma prova de conceito reexecutada ou a verificação da própria ferramenta conseguem). Um
`likely_noise` do modelo em um achado `needs_review` abaixo de `high` apenas o recolhe na visão padrão,
com `model verdict (advisory)` e seus motivos listados, e o mesmo clique em `Mark as real` desfaz
isso. Um achado `high` ou `critical`, um achado com piso e um veredito `likely_real` nunca recolhem
nada, e o `assay fp propose` e os priors nunca aprendem com um veredito de modelo.

## Uma política de gate opcional (desligada por padrão) {#an-opt-in-gate-policy-off-by-default}

Nada aqui altera o gate a menos que você peça. Se você quer que achados provavelmente ruidosos de baixo peso
deixem de reprovar um gate, pode dizer isso em um de dois lugares, e apenas nestes dois:

```yaml
# ~/.assay/config.yaml
noise:
  gate_ignore_below: medium     # or: low, info
```

ou `assay scan --noise-gate-ignore-below medium`. Uma flag vence o arquivo. O valor é a
severidade abaixo da qual a política atua: `medium` deixa fora da contagem os achados `likely_noise` de `low` e `info`,
`low` deixa de fora `info`, `info` não deixa nada de fora. `high`, `critical` ou qualquer outra coisa
é recusado com código de saída 2 (`noise.gate_ignore_below accepts medium, low or info`).

O que ela nunca pode deixar de fora: um achado `high` ou `critical`, qualquer achado com piso (confirmed,
credencial verificada ou em formato real, correspondência maliciosa, PoC reexecutado) e qualquer achado que não seja
`likely_noise` pelo código (um veredito de modelo ou a sua própria marcação não contam). Os achados continuam em
`findings.json` e em todos os leitores.

O `assay.yaml` de um repositório nunca pode defini-la: sua chave `noise` é ignorada com
`assay.yaml noise.gate_ignore_below ignored: the gate policy is set in ~/.assay/config.yaml or on
the command line`, porque um repositório analisado, ou o pull request de um fork, não pode escolher o que
o próprio gate conta.

Ela nunca é silenciosa. Quando está definida, `run.noise.policy` registra `{gate_ignore_below, ignored,
ignored_ids}` (`ignored` conta os achados que de outra forma contariam no seu nível de `--fail-on`),
e o veredito termina com ` (<n> likely_noise ignored below <severity>)`, também depois de
`--hunt` ou `--triage`. Com `--baseline`, a regra se aplica ao conjunto introduzido. Com a política
desligada, o gate e o código de saída são byte a byte o que eram.

## Aprendendo com as suas marcações {#learning-from-your-own-marks}

Suas marcações ensinam um pouco os próximos scans, localmente, e você pode ver e reiniciar tudo isso:

- `assay fp label <finding-id> real|noise [--reason TEXT] [--yes]` (e `--remove <id>`) grava
  `~/.assay/noise/labels.json`. Um achado com piso nunca é rotulado como ruído: suprima-o com
  `assay suppress add` e um motivo.
- `assay fp priors rebuild` conta, por ferramenta e regra, as suas supressões `false_positive` e os seus
  rótulos e grava `~/.assay/noise/priors.json` (modo 0600). Uma regra com menos de 5 marcações não é
  gravada. Ele lê apenas `~/.assay/`: nunca um arquivo dentro do repositório analisado.
- Com pelo menos 5 marcações e 80% de ruído, um achado dessa regra ganha o sinal fraco
  `rule_marked_noise` (`you marked 9 of 10 findings of this rule as noise`); com pelo menos 5 marcações
  e 50% de reais, ele ganha `rule_marked_real`, que o mantém fora do grupo de provável ruído. Um prior nunca é
  suficiente para `likely_noise` sozinho, e nunca se aplica a um achado com piso, a um segredo
  `real_format` ou a um que você marcou como real.
- `assay fp priors show` imprime todas as regras e suas contagens; `assay fp priors reset` apaga o arquivo
  (depois de uma pergunta, ou com `--yes`). Um arquivo corrompido ou grande demais é ignorado com um aviso.
- `assay fp propose` imprime comandos `assay suppress add --path <dir>/** --status false_positive` prontos (uma supressão com escopo de caminho quando o ruído está em um diretório, com a contagem de outros achados ativos que o caminho cobriria; para a regra inteira apenas com um WARNING e a contagem de outros achados da regra)
  para ruído que se repete (5 achados ativos de uma regra e classe de caminho, todos provável ruído, 5 deles
  rotulados como ruído por você). Ele nunca aplica nada: você executa o comando, e ele diz quantos
  outros achados da regra a supressão também cobriria.

## Antes e depois {#before-and-after}

O que as regras fizeram em scans reais, medido e não alegado (`assay fp report`; as execuções registradas
são os scans de benchmark guardados em `.tools/bench-out/`, a execução registrada é uma fixture reduzida nos testes). Na execução registrada, 314 de 672 achados são
recolhidos (46.7%), então a visão padrão mostra 358 (antes da rodada de correções da AD-133 eram 358 de 672, 53.3%: as 44 repetições de segredos no histórico não são mais recolhidas, porque uma execução registrada não tem horário de commit para identificar a gêmea mais nova).

| Execução | Achados | Mostrados antes | Mostrados depois | Recolhidos como provável ruído | Criticals recolhidos | Confirmed recolhidos | Achados esperados do benchmark recolhidos |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| aplicação web privada (fixture reduzida, 11 ferramentas) | 672 | 672 | 358 | 314 (46.7%) | 0 of 4 | 0 of 96 | n/a (sem caso de benchmark) |
| webgoat (scan de benchmark registrado) | 763 | 763 | 763 | 0 (0.0%) | 0 | 0 | 0 of 11 |
| railsgoat (scan de benchmark registrado) | 17302 | 17302 | 13487 | 3815 (22.1%) | 0 | 0 | 0 of 12 |
| juice-shop (scan de benchmark registrado, 2026-11-21) | 616 | 616 | 593 | 23 (3.7%) | 0 | 0 | 0 of 12 (gate após correção; primeiro scan 12 of 13) |
| crAPI (scan de benchmark registrado, 2026-11-21) | 4429 | 4429 | 4266 | 163 (3.7%) | 0 | 0 | 0 of 10 (gate após correção; primeiro scan 10 of 11) |

Recolhidos por tipo (recolhidos de um total):

| Tipo | app privado | webgoat | railsgoat | juice-shop | crAPI |
| --- | ---: | ---: | ---: | ---: | ---: |
| supply-chain | 64 of 91 (70.3%) | 0 of 0 | 0 of 0 | 0 of 15 | 161 of 579 (27.8%) |
| dast | 215 of 234 | 0 of 21 | 0 of 65 | 0 of 23 | 0 of 12 |
| secret | 0 of 132 | 0 of 256 | 3815 of 3837 | 23 of 223 | 2 of 51 |
| sast | 19 of 97 | 0 of 230 | 0 of 99 | 0 of 148 | 0 of 123 |
| iac | 16 of 22 | 0 of 0 | 0 of 12 | 0 of 87 | 0 of 663 |
| image | 0 of 90 | 0 of 201 | 0 of 13130 | 0 of 120 | 0 of 2726 |
| sca | 0 of 6 | 0 of 55 | 0 of 159 | 0 of 0 | 0 of 275 |

Achados não DAST da execução registrada: 143 de 438 recolhidos (32.6%). As mesmas proporções nos apps de
benchmark, apenas como informação (as metas de 70% em supply chain e 22% em não DAST são testes da fixture
registrada, ajustadas com esses dados): não DAST juice-shop 23 de 593 (3.9%), crAPI 163 de 4417 (3.7%),
railsgoat 3815 de 17237 (22.1%), webgoat 0 de 742; supply chain juice-shop 0 de 15, crAPI 161 de
579 (27.8%). Um app de benchmark limpo tem pouco ruído, então as proporções são baixas neles. As metas não são
atingidas nos apps novos e não foram ajustadas para atingi-las. As margens registradas não mudaram com este
trabalho: 64 de 91 (70.3%) contra 70% e 99 de 438 (22.6%) contra 22%.

O canário de supply chain (uma
correspondência `MAL-` de versão exata em uma dependência transitiva de desenvolvimento sob `tests/`) continua
`likely_real` com piso `malicious_match`; o irmão dele de outra versão é o que é recolhido.
Os números vêm do `assay fp report` nas execuções registradas (um scan feito antes deste recurso é
classificado em memória; nada é regravado). A proteção: `assay fp report --bench --bench-out
<dir>`: webgoat 11 de 11 e railsgoat 12 de 12 achados esperados encontrados, 0 recolhidos; um
segredo esperado em cada um tem uma repetição de commit mais antigo que foi recolhida enquanto a primeira ocorrência continua mostrada.

## A proteção de perda zero {#the-zero-loss-guard}

Nenhum achado esperado de benchmark e nenhuma correspondência de pacote malicioso pode acabar recolhido como provável ruído.

```bash
assay fp report --bench [--bench-out bench-out] [--cases-dir benchmark] [--json]
```

Ele lê os scans que o `assay bench` já gravou (`<bench-out>/<case>/findings.json`), confere cada
item `expected` de cada caso e imprime o indício de todo achado que o item corresponde. Ele não faz
scan de nada e não inicia nenhum contêiner. Código de saída 0, ou 1 quando um item esperado se perde: foi encontrado, e todo
achado que ele corresponde é `likely_noise` (um item cuja primeira ocorrência é mostrada e cuja repetição
de commit mais antigo é recolhida é listado, não perdido). Um caso sem scan registrado é impresso como
`<case>: no recorded scan - NOT checked` com o comando que o registra
(`assay bench --case <case>`); ele nunca é aprovado em silêncio. A última linha é o canário
`MAL-` sintético: a correspondência de versão exata precisa continuar `likely_real` com piso `malicious_match`
(o benchmark não tem caso de supply chain). O próprio `assay bench` adiciona `noise <collapsed>/<total>`
e `lost to noise <n>` a cada linha de caso e sai com 1 por um item perdido, como por um ausente.

Os quatro casos estão registrados (juice-shop e crAPI em 2026-11-21). O primeiro scan encontrou 12 dos 13
itens originais do gate do juice-shop (92%) e 10 dos 11 do crAPI (91%); o único item não encontrado em cada um era um
item DAST errado para o commit fixado (a rota não existe, ou a ferramenta não emite nenhum
CWE ali). Esses dois itens foram removidos do gate com o motivo no arquivo do caso, e seus únicos
substitutos (um CWE genérico reportado pelo ZAP em uma URL) provam que "o ZAP reportou algo ali",
não que a divulgação foi encontrada, então são itens `needs: hunter` com o `rule_id` do ZAP
fixado, não itens do gate. Os conjuntos corrigidos do gate são, portanto, menores que os originais (12 e 10
itens): o `assay fp report --bench` imprime 12 de 12 (juice-shop) e 10 de 10 (crAPI) encontrados e nenhum
perdido, e o recall honesto contra as listas originais é 12 de 13 e 10 de 11. Eles precisam do Docker
e de vários GB de imagens (o crAPI deixou 113 MB de saída de scan); confira `df -h /` antes, registre com
`assay bench --case juice-shop` e `assay bench --case crapi`. Os testes leem os scans registrados
de `.tools/bench-out/` ou da pasta em `ASSAY_BENCH_OUT`. Por isso, a proteção com scans registrados
só roda onde essas gravações existem e é pulada nos outros lugares (CI, uma worktree nova);
as gravações têm 11 MB e 113 MB e não são commitadas. Para exercitar a lógica de correspondência em todo lugar,
`tests/fixtures/bench/<case>/findings.json` guarda um scan reduzido (apenas os achados que os itens do gate
correspondem, sem evidência, sem código de aplicação) e um teste sempre ativo confere o gate contra ele.

O `assay fp report` também sai com 1 se algum achado com piso for `likely_noise` (isso não pode acontecer pelas
regras; a verificação é o alarme). `assay fp report --sample N --seed S` imprime N achados
provavelmente ruidosos aleatórios (padrão 40, a mesma seed dá a mesma lista) com seus motivos, para que você
possa rotulá-los com `assay fp label`; a partir de 100 rótulos ele também imprime
`precision of likely_noise: <p>` e `real findings among likely_noise: <k>`. Nenhuma precisão é
alegada antes de os seus rótulos existirem.
