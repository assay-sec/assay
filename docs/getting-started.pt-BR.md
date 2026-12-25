# Primeiros passos {#getting-started}

## 1. Pré-requisitos {#1-prerequisites}

| Precisa de | Para | Sem isso |
| --- | --- | --- |
| Python 3.12 e [`uv`](https://docs.astral.sh/uv/) | instalar e executar o `assay` | — |
| `git` | alvos por URL git, histórico de segredos | somente caminhos locais, sem histórico |
| `trivy`, `gitleaks`, `trufflehog`, `semgrep`, `zizmor` | estágio estático | a ferramenta fica como `failed` no registro de cobertura (ledger) e o código de saída passa a ser `3` |
| `codeql` (bundle com queries) | SAST com CodeQL | o mesmo; ou desligue com `--tools` |
| um daemon do Docker em execução | estágio dinâmico (ZAP, Nuclei, imagem do Trivy) | `failed: docker daemon not reachable` quando existe uma receita |

**O jeito fácil: `assay install`.** Ele baixa as ferramentas nas versões fixadas no pacote
(`src/assay/tools/manifest.json`, com as URLs oficiais de release e um sha256 por arquivo), confere o
hash antes de descompactar e cria links para elas em `~/.assay/tools/bin/`. Semgrep e GuardDog vão para
seus próprios virtualenvs com `uv pip install --require-hashes` (precisa do `uv`), criados sobre o Python que
executa o Assay (`uv venv --python <that interpreter>`, nunca um Python baixado pelo uv). Os adaptadores procuram
primeiro em `~/.assay/tools/bin/`, depois no `PATH`, e o registro de cobertura diz qual foi executado.

```bash
uv run assay install                   # trivy, gitleaks, trufflehog, semgrep, zizmor, guarddog
                                       # e os rulesets do Semgrep (fixados em semgrep-rules.lock)
uv run assay install --refresh-rules   # baixa os rulesets do Semgrep de novo e move o pin (só esta flag o move)
uv run assay install --tools codeql    # CodeQL bundle 2.27.4: gratuito somente para código aberto e pesquisa
uv run assay install --tools sqlmap    # sqlmap 1.10.11 (GPL-2.0, opcional: só para --tools sqlmap)
uv run assay install --tools dalfox    # dalfox 3.3.0 (MIT, opcional: só para --tools dalfox)
uv run assay install --images          # ZAP, Nuclei, curl por digest + a attack box (15 GB livres)
uv run assay doctor                    # versões, de onde veio cada uma, o que falta (--json)
uv run assay install --wordlists curated   # wordlists para a attack box (none, curated, full)
```

O bundle do CodeQL para macOS (tanto Apple silicon quanto Intel) é o `osx64` da release oficial
`github/codeql-action` (no Apple silicon ele roda sob o Rosetta); o sha256 vem do arquivo de checksum
da release. Os arquivos compactados são limitados a 4 GB por arquivo e 8 GB descompactados.

Uma ferramenta que já está na versão do manifesto não é baixada de novo (`--force` baixa). Uma falha de
download ou de hash apaga o que aquela ferramenta baixou, as demais continuam, e o código de saída é `3`, indicando o nome dela.
O `doctor` sai com `0` quando todas as ferramentas obrigatórias são encontradas e com `1` caso contrário; CodeQL e Docker são
reportados, mas são opcionais, e um `~/.assay/` que o grupo ou outros usuários podem ler gera um aviso.

**Ou manualmente.** No macOS: `brew install trivy gitleaks trufflehog semgrep`. O CodeQL é um
bundle do GitHub (releases de `github/codeql-action`, asset `codeql-bundle-<os>.tar.zst`): extraia-o
e coloque o diretório `codeql/` no `PATH`. Licença: o CodeQL é gratuito somente para código aberto e
pesquisa.

`supply-chain` e `osv` não precisam de binário, apenas de acesso HTTPS a `api.osv.dev` (e a `api.github.com` quando
`GITHUB_TOKEN` está no ambiente). Sem rede, eles ficam como `failed` no registro de cobertura.

ZAP, Nuclei e a sonda de prontidão (curl) rodam como contêineres fixados por digest; o próprio `assay` os
baixa (`assay install --images` os baixa antecipadamente e constrói a attack box). Eles não são
nomes de `--tools`: `assay install --tools zap` sai com 2 e aponta para `--images`. O `assay doctor` os
lista em uma seção "container tools" (presentes localmente ou não, opcionais, nunca uma falha).

## 2. Instalação {#2-install}

Pelo PyPI, onde o pacote se chama `assay-sec` (o `assay` de lá é outro projeto):

```bash
uv tool install "assay-sec[all]"       # [all] inclui o painel, o MCP e os recursos de IA
assay install                          # as ferramentas, fixadas e com hash verificado (seção 1)
```

Os comandos deste guia começam com `uv run`, para quem usa um checkout. Se instalou pelo PyPI, tire o `uv run`.

```bash
git clone https://github.com/assay-sec/assay && cd assay
uv sync
uv run assay install                   # as ferramentas, fixadas e com hash verificado (seção 1)
uv run assay doctor                    # o que está instalado e de onde
uv run assay --version
```

`assay --version` lista a versão de cada ferramenta que encontra, ou `not installed`; as ferramentas
em contêiner presentes localmente (zap, nuclei, curl, sqlmap, attack-box) vêm em seguida como `zap 9624669db72f
(container)`, com o label de versão da imagem ou o digest curto. Veja `docs/reference.md`.

## 3. Primeiro scan {#3-first-scan}

```bash
uv run assay scan /path/to/repo
```

- grava `findings.json` e `findings.run/` em `<target>/.assay/runs/<UTC timestamp>/` (ou em
  `--out`, que tem prioridade) e então aponta `<target>/.assay/latest` para essa execução (veja
  [Para onde vão os resultados](#where-the-results-go));
- imprime contagens por `kind` e severidade, uma linha por ferramenta e o motivo da saída.

Uma URL git também funciona: o `assay` clona com o histórico completo em um diretório temporário fora do
atual, torna-o somente leitura e o apaga no final:

```bash
uv run assay scan https://github.com/juice-shop/juice-shop.git --ref 266448ab
```

Com `GITHUB_TOKEN` no ambiente e uma URL do GitHub, o token vai somente para o `git clone`.

### Para onde vão os resultados {#where-the-results-go}

Sem `--out`, cada execução ganha sua própria pasta dentro do alvo, assim um scan longo nunca se perde e
as execuções anteriores continuam legíveis:

```text
<target>/.assay/
  latest -> runs/2026-11-19T10-30-00Z        relative symlink, replaced after each successful run
  runs/2026-11-19T10-30-00Z/findings.json
  runs/2026-11-19T10-30-00Z/findings.run/        tools/, logs/ (the structured log), ...
```

- Duas execuções no mesmo segundo recebem um sufixo (`...Z-1`).
- Para um alvo por URL git, a pasta é `./.assay/` no diretório atual (o clone é apagado).
- Se o diretório do alvo não permitir escrita, o `assay` sai com `2` e sugere `--out`.
- O `assay` nunca edita o `.gitignore` do alvo; fazer commit de `.assay/` é escolha sua. As ferramentas
  estáticas ignoram `.assay/` na árvore de trabalho. Gitleaks e TruffleHog no modo de histórico git leem apenas
  o histórico commitado; então, se você fizer commit de `.assay/`, o conteúdo (mascarado) dele é histórico como qualquer arquivo.
- `assay hunt <target>/.assay/latest/findings.json` faz o hunt na execução mais recente e a reescreve.
- `--sarif <path>` não muda: o SARIF vai para onde você indicar.

Um clone raso lê apenas os commits que contém: o `actions/checkout` busca um único commit por padrão, então
as ferramentas de segredos examinam um commit e informam `history: shallow clone, 1 commit(s) scanned (use
fetch-depth: 0)`. Defina `fetch-depth: 0` no passo de checkout para examinar o histórico inteiro.

## 4. Códigos de saída {#4-exit-codes}

| Código | Significado |
| --- | --- |
| `0` | scan completo, gate aprovado |
| `1` | gate reprovado: um achado não rejeitado em `high` ou acima, ou uma credencial verificada |
| `2` | erro de uso ou de configuração (nenhum `findings.json` é gravado) |
| `3` | scan incompleto e o gate não reprovou: uma ferramenta ficou como `failed`, nenhuma ferramenta rodou, ou um pull request alterou arquivos que o scan nunca lê |
| `4` | erro interno: o assay quebrou (uma linha no stderr; defina `ASSAY_DEBUG=1` para ver o traceback). Nunca `1`, que significa que o gate reprovou |

Mude o limite com `--fail-on critical|high|medium|low|info|never` ou com `fail_on` no
`assay.yaml` (a flag tem prioridade).

## 5. Flags do `assay scan` {#5-assay-scan-flags}

| Flag | Efeito |
| --- | --- |
| `--out <file>` | o arquivo `findings.json` a ser gravado; um diretório é erro de uso, saída `2` (padrão `<target>/.assay/runs/<timestamp>/findings.json`) |
| `--ref <sha or branch>` | commit a examinar (somente URL git) |
| `--fail-on <severity>` | limite do gate |
| `--config <assay.yaml>` | configuração fora da raiz do alvo |
| `--only sca,secret,...` | somente esses tipos (kinds) |
| `--tools trivy,gitleaks,...` | somente essas ferramentas (uma restrição, não um acréscimo); as demais ficam como `skipped: disabled`. Na GitHub Action, veja [Quais ferramentas rodam](integrations/github-actions.md#which-tools-run-in-the-action) |
| `--include <glob>` | examina somente os caminhos que correspondem a este glob no estilo gitignore, relativo ao alvo (repetível; soma-se a `paths.include`, veja a seção 5b) |
| `--exclude <glob>` | pula os caminhos que correspondem a este glob (repetível; soma-se a `paths.exclude`; exclude tem prioridade sobre include) |
| `--include-ignored` | examina também os caminhos que os arquivos `.gitignore` do repositório ignoram (pulados por padrão) |
| `--untrusted-repo-config` | trata os arquivos do próprio alvo como não confiáveis (CI sem `--baseline`): ignora o estreitamento via `paths`, o `tools` e o `fail_on` dele, e roda as ferramentas sem os arquivos de configuração e de exclusão do alvo onde elas permitirem |
| `--trust-repo-recipe` | usa a receita `run` do próprio repositório (caso contrário, as ferramentas dinâmicas ficam como `skipped: untrusted recipe`); ela constrói e executa o código do alvo, então use somente com código em que você confia |
| `--trust-repo-tool-config` | com `--baseline`, continua respeitando os arquivos de configuração de ferramentas do repositório (ignorados por padrão em uma execução com baseline) |
| `--no-repo-scope` | ignora `paths.include`, `paths.exclude` e `paths.skip` do `assay.yaml` do próprio alvo (o head de um pull request pode esconder arquivos com eles) |
| `--jobs N` | quantas ferramentas estáticas podem rodar ao mesmo tempo, de 1 a 64 (padrão: núcleos menos um); Semgrep, Opengrep e CodeQL compartilham esses núcleos. `--jobs 1` roda uma ferramenta por vez. Os achados são os mesmos em qualquer caso (veja [Velocidade do scan](reference.md#scan-speed)) |
| `--trivy-offline` | o Trivy roda com `--offline-scan` (sem consultas ao Maven Central; pode deixar passar achados transitivos de Java; desligado por padrão) |
| `--incremental` | com `--baseline`: Semgrep e Opengrep leem somente os arquivos alterados desde a execução da baseline (desligado por padrão; pode deixar passar achados que envolvem vários arquivos; veja [Scan incremental](reference.md#incremental-scan)) |
| `--no-history` | segredos somente nos arquivos atuais |
| `--no-verification` | o TruffleHog não contata nenhum provedor |
| `--active` | o ZAP também executa o scan ativo, não apenas o spider e as regras passivas |
| `--triage` | depois do scan, um LLM lê os achados que as regras não conseguiram resolver (`needs_review`, no máximo 25; veja abaixo e [docs/false-positives.md](false-positives.md); precisa do bloco `hunt`) |
| `--triage-max N` | com `--triage`: o máximo de achados enviados ao modelo (padrão 25, maior severidade primeiro, no máximo 100) |
| `--html` | depois do scan (e do hunt, da triagem), grava `report.html` na pasta da execução; o código de saída continua sendo o do scan |
| `--report LIST` | o mesmo para uma lista de `html`, `txt`, `json`, `gitlab`, `bitbucket`, `bitbucket-annotations`; veja [Onde os resultados aparecem](integrations/results.md) |
| `--lang en\|pt-BR` | com `--html`: idioma do relatório (padrão `en`) |
| `--no-memory` | os briefs para o LLM não levam memórias e nenhuma é gravada (seção 5a) |
| `--fix-guide` | com `--html`: um LLM escreve um guia curto de correção por problema (usa seu login do Claude Code por padrão; veja a seção 10) |

## 5a. A pasta global: `~/.assay/` {#5a-the-global-folder-assay}

O Assay guarda o que é seu, e não do repositório, em `~/.assay/` (ou `$ASSAY_HOME`). A pasta é
criada com `0700` e volta para `0700` a cada execução; os arquivos gravados nela são `0600`.

```
~/.assay/
  config.yaml               your defaults, used when the repository does not say
  cache/supply-chain/       package analyses (shared by every repository)
  cache/fix-guides/         fix guides (shared where no code was sent to the model)
  memory/<kind>/<id>.json   what Assay learned, one file per item
```

`$ASSAY_CACHE_DIR`, quando definida, substitui `~/.assay/cache/`.

O **`config.yaml`** aceita as mesmas chaves do `assay.yaml` de um repositório, exceto `run` (uma receita
descreve um único repositório, então o arquivo global a recusa com saída `2`): `fail_on`, `tools`, `hunt`,
`lang`, `memory` (`enabled`, `max_chars`) e `paths`. Uma chave desconhecida gera saída `2`, indicando o arquivo
e a chave. Os campos são mesclados um a um, inclusive dentro de `hunt`:

```
flag  >  the repository's assay.yaml  >  ~/.assay/config.yaml  >  default
```

Um repositório sem `assay.yaml` usa o seu `fail_on`, `tools` e `hunt` globais. Regras de segurança
(AD-092): o `assay.yaml` de um repositório examinado nunca escolhe para onde vai uma chave nem qual chave.
`hunt.api_key_env` e um `hunt.base_url` que não seja de loopback (qualquer coisa além de `127.0.0.0/8`, `::1` ou
`localhost`) vindos do arquivo do repositório são ignorados, com um aviso que os nomeia; somente o
`~/.assay/config.yaml` ou uma flag os definem. Um `base_url` de loopback vindo do repositório é respeitado,
e nenhuma chave é enviada a menos que a variável tenha vindo do seu arquivo global ou de uma flag. Os valores
`hunt.max_usd`, `max_minutes` e `max_steps` do repositório só podem reduzir os seus valores globais; uma flag pode
aumentá-los. O seu `hunt.price` global tem prioridade sobre o do repositório, porque o teto de gasto é calculado com
ele. Chaves de API nunca são armazenadas: `api_key_env` é apenas o nome de uma variável de
ambiente.

`assay config --show [--repo DIR] [--json]` imprime a configuração mesclada e, para cada campo, de onde
ele veio (`flag`, `repo`, `global` ou `default`). Saída `0`, ou `2` para um arquivo inválido.

O **`assay config`** (sem `--show`) pergunta, com um padrão para cada pergunta: driver, modelo,
tetos (minutos, passos, USD), o preço por milhão de tokens quando o driver precisa dele, o *nome*
da variável da chave, o idioma do relatório e as ferramentas. Ele avisa quando a variável indicada não está
definida no seu shell e pergunta se deve gravá-la mesmo assim; ele nunca pede a chave em si e
recusa qualquer coisa que se pareça com uma. As chaves que ele não pergunta (`paths`, `memory`, `fail_on`) são mantidas.
Sem um terminal, ele sai com `2`, a menos que todas as respostas venham por flag (`--driver`, `--model`,
`--max-usd`, `--price-input`, `--price-output`, `--api-key-env`, ... e `--yes`).

O **`assay init [REPO]`** grava o `assay.yaml` do repositório. Ele detecta os lockfiles (npm, PyPI,
Go, RubyGems, Maven, SwiftURL, CocoaPods, Pub, crates.io, Packagist, NuGet), os arquivos compose e
as pastas de código; pergunta quais pastas incluir e excluir (gravadas em `paths`, propondo as pastas
de código e mantendo os lockfiles); propõe a receita `run` (serviço, porta, caminho e status de
prontidão) e, quando você diz que o alvo tem login, `run.auth` com o método `header` ou `log_token`
(um login por formulário, `method: login`, é escrito à mão porque contém credenciais de teste). Ele
mostra o arquivo e então, depois da sua confirmação, **testa a receita**: inicia o alvo em uma rede
interna e aguarda a prontidão, como o scan faz, e só grava o arquivo se isso passar.
`--no-test` pula o teste. Saída `0`; `2` quando o `assay.yaml` já existe (use `--force`), não há
terminal e nem todas as respostas vieram por flag (`--yes`, e `--service` ou `--no-recipe` quando um
arquivo compose é encontrado), ou uma resposta é inválida; `3` quando a receita falha no teste (nada é
gravado).

**Memória.** O Assay guarda pequenas notas para que a próxima execução não comece do zero: falsos positivos e
riscos aceitos que você marcou, técnicas que o hunter comprovou, vereditos de triagem e preferências que você
confirmou. Elas entram nos briefs do hunter, do `--triage` e do `--fix-guide` dentro de um bloco rotulado como
dados não confiáveis, somente quando correspondem ao alvo (regra, pacote, ecossistema ou stack), das mais novas para as mais antigas,
até `memory.max_chars` (padrão 4000). A entrada no registro de cobertura informa quantas entraram.

- O que o Assay grava por conta própria contém somente campos estruturados (id da regra, CWE, pacote, ecossistema, uma
  stack e uma classe de falha de listas fixas, um veredito de um conjunto fixo, o id do achado). Texto
  produzido por um modelo ou pelo alvo nunca vira memória.
- Texto livre vem somente de você. Ele é mascarado pelo Redactor e por uma passagem do Gitleaks, cortado em 500
  caracteres e recusado quando copia mais de 2 linhas do código do repositório (ou quando o
  Gitleaks não está instalado, já que então não é possível verificar).
- Uma nota com um glob de caminho ou texto livre vale somente para o seu repositório de origem, a menos que seja
  `global`; notas delimitadas por regra, pacote, ecossistema ou stack valem em vários repositórios.
- `--no-memory` (em `scan`, `hunt` e `report`) ou `memory.enabled: false` impede que as execuções leiam
  e gravem memórias.

```
assay memory list [--kind K] [--repo DIR] [--rule R] [--json]
assay memory show ID
assay memory add --kind false_positive|accepted|preference --text "..." [--rule R] [--glob G]
                 [--package P] [--repo DIR] [--global]
assay memory edit ID [--text "..."] [--global|--no-global]
assay memory forget ID
```

Saída `0`, ou `2` para um id desconhecido ou um item que as regras recusam.

## 5b. Escolhendo as pastas: o bloco `paths` {#5b-choosing-the-folders-the-paths-block}

Por padrão, o estágio estático lê o alvo inteiro, exceto `.assay/` e, em um repositório git,
todos os caminhos que os arquivos `.gitignore` do próprio repositório ignoram (um `dist/`, um checkout em
`.claude/worktrees/`, um `.env` local). O arquivo global de exclusões do usuário e o `.git/info/exclude` não são lidos,
então o escopo é o mesmo em qualquer máquina. O histórico git que Gitleaks e TruffleHog leem
continua sendo examinado por inteiro: um segredo commitado antes de o arquivo dele ser ignorado ainda é reportado.

```yaml
paths:
  include: [apps/api/**, packages/]   # padrão: tudo
  exclude: ["**/fixtures/**"]         # tem prioridade sobre include
  git_ignored: skip                   # skip (padrão) | scan
```

- Os globs seguem o estilo gitignore e são relativos à raiz do alvo: `apps/api/**` e `/build` são
  ancorados, `fixtures` corresponde em qualquer profundidade, `**` atravessa pastas, uma `/` no final indica uma pasta.
- `--include` e `--exclude` somam-se ao arquivo. Um `include` do repositório substitui o do
  `~/.assay/config.yaml` global; `exclude` é a união do global, do repositório e das flags;
  `git_ignored` segue `--include-ignored` > repositório > global > `skip`.
- Um glob inválido, ou um `include` do arquivo do repositório ou de uma flag que não corresponda a nenhum arquivo, gera saída
  `2`, indicando o glob. Um `include` do arquivo global que não corresponda a nada é um aviso no
  registro de cobertura.
- O `findings.json` ganha um `scope` no nível raiz com `include`, `exclude`, `git_ignored`,
  `ignored_skipped` (quantos caminhos ignorados ficaram de fora) e `findings_dropped` (por ferramenta: os
  achados que uma ferramenta reportou fora do escopo, removidos pela normalização), além de `warnings`.
- Cada ferramenta recebe o escopo nos próprios termos (`--skip-dirs`/`--skip-files` do Trivy,
  `--include`/`--exclude` do Semgrep, caminhos da allowlist do Gitleaks, `--include-paths`/`--exclude-paths` do TruffleHog,
  filtros de índice do CodeQL, a busca de lockfiles do `supply-chain`); o que uma ferramenta não consegue expressar (um
  include para Trivy, Gitleaks e CodeQL) é aplicado depois sobre os achados.

### Presets: tests, docs, vendor, generated, logs, worktrees {#presets-tests-docs-vendor-generated-logs-worktrees}

Um preset é uma lista de globs, nomeada e documentada, que você tira do scan com uma palavra. Somente
`worktrees` é pulado por padrão; todos os outros presets são examinados até que você escolha o contrário, então
nada é pulado em silêncio (um segredo em um arquivo de teste é um achado real até você dizer que testes são
ruído).

Semgrep e Opengrep (semgrep-coverage, AD-279 a AD-281): o próprio escopo do Assay é a única coisa
que decide quais arquivos eles leem. Somente os presets do Assay são pulados por padrão (`worktrees`);
a lista de exclusão padrão embutida dos próprios engines (que descarta `tests/`, `vendor/` e mais quando um repositório
não tem `.semgrepignore` na raiz) é desligada com a flag interna `--x-ignore-semgrepignore-files`
na versão fixada, tanto em uma execução normal quanto em uma endurecida (hardened), e `--max-target-bytes` é elevado
de 1,000,000 para 5,000,000. Um `.semgrepignore` na raiz do repositório ainda é respeitado em uma
execução normal (uma execução endurecida o ignora, AD-236). Em outra versão, o padrão embutido está em
vigor e as notas da execução dizem `built-in ignore: ON`. O que o engine ainda assim não analisou nunca passa em
silêncio: `paths.skipped` e `errors` viram as notas de cobertura `skipped files: N (reasons)`,
`skipped sample: ...` (até 10 caminhos), `errors: Timeout 3, Syntax error 1` e
`incomplete: N files not fully analysed`, o comentário do pull request ganha uma linha
`semgrep: N files skipped (reasons)`, e um achado `semgrep-incomplete-analysis`
(`opengrep-incomplete-analysis`) com as contagens e os 5 primeiros caminhos é levantado sempre que um arquivo
falhou no parse, estourou o tempo limite ou passou do teto (low; medium quando mais de 20 por cento dos arquivos lidos não foram analisados; ele
nomeia o primeiro desses arquivos, e o comentário também lista `errors:`, `incomplete:`, uma linha chamativa `built-in ignore: ON` e `your .semgrepignore is in effect`).

| Preset | Globs |
| --- | --- |
| `tests` | `tests/`, `test/`, `__tests__/`, `spec/`, `*_test.*`, `*.spec.*`, `test_*.py`, `fixtures/`, `testdata/`, `e2e/` |
| `docs` | `docs/`, `*.md` |
| `vendor` | `vendor/`, `third_party/`, `node_modules/`, `bower_components/` |
| `generated` | `dist/`, `build/`, `*.min.js`, `*.bundle.js`, `coverage/` |
| `logs` | `log/`, `logs/`, `*.log` |
| `worktrees` | `.claude/worktrees/` (ligado por padrão: git worktrees de agentes de código, o mesmo código de novo) |

```yaml
paths:
  skip: [tests, docs]     # presets a deixar de fora
  scan: [worktrees]       # presets a examinar de novo (tem prioridade sobre skip na mesma camada)
  exclude: ["extra/dir/**"]   # qualquer outro caminho: a lista exclude já existente
```

- As duas chaves funcionam no `assay.yaml` de um repositório e em `~/.assay/config.yaml` (o seu padrão).
  Para cada preset, a ordem é: `--scan` > `--skip` > arquivo do repositório > arquivo global > padrão; dentro de
  um mesmo arquivo, `scan` tem prioridade sobre `skip`. `--skip tests` e `--scan tests` são flags repetíveis.
- Um `paths.include` (ou `--include`) explícito que nomeie a pasta de um preset (`tests/**`,
  `.claude/worktrees/**`) a traz de volta. Um preset feito de padrões de arquivo (`*.log`) é desligado
  com `scan`, não com `include`.
- O `assay init` pergunta "Scan test folders?" e quais outros presets pular, e grava `paths.skip`
  no `assay.yaml`; o `assay config` pergunta o mesmo para o `~/.assay/config.yaml` (`--skip-presets
  tests,docs` ou `none` responde). `assay config --show` lista `paths.skip` e `paths.scan`.
- O resumo do scan e o registro de cobertura sempre dizem o que foi pulado: `scope.skipped` contém, por preset,
  seus globs e o número de arquivos que ele deixou de fora; o resumo imprime `skipped by preset: ...`.
- Os presets pulam um caminho em todas as ferramentas (Gitleaks, TruffleHog, Semgrep, Trivy, CodeQL, a busca
  de lockfiles do supply-chain, scans de hook e de watch), também no histórico git do Gitleaks e do TruffleHog, como
  qualquer `exclude` (uma cópia de worktree não está no histórico, então o padrão não muda nada ali).
- Confiança: o `assay.yaml` de um repositório já pode estreitar o escopo (`include`, `exclude`); um
  `skip` ali tem o mesmo poder e é anunciado no resumo ("from the repository's
  assay.yaml"). Vai examinar um repositório em que você não confia? Passe `--scan tests --scan docs ...` ou
  `--scan` para o que você precisar: as flags vencem o arquivo do repositório. `--include-ignored` não traz
  `worktrees` de volta; `--scan worktrees` traz.
- Um estreitamento vindo do arquivo do repositório nunca é silencioso: `scope.repo` no `findings.json` contém as
  entradas (`narrowing`), quantos arquivos da árvore de trabalho elas deixaram de fora (`files_hidden`, com até 10 em
  `hidden_sample`; os scans de histórico do Gitleaks e do TruffleHog também recebem as exclusões, o que a
  contagem não cobre) e as entradas que foram ignoradas (`ignored`), o resumo informa isso, e o comentário do pull
  request traz uma linha `Scope:`.
- Arquivos rastreados que o scan nunca consegue ler, os de `.assay/` e os de um preset ligado por padrão
  (`.claude/worktrees/`), são contados e nomeados em `scope.tracked_hidden` no `findings.json`, no
  resumo e em uma linha `Scope:` do comentário do pull request (as exclusões padrão permanecem). Com
  `--baseline` ou `--baseline-ref`, uma mudança que adiciona ou edita um deles torna o scan incompleto
  (saída `3`, linha de cobertura `scan-scope`): um segredo ali passaria sem ser visto. Tire o arquivo da
  mudança, ou examine os worktrees com `paths: {scan: [worktrees]}`.
- Com `--baseline` (uma execução de pull request), o arquivo do head só pode manter um estreitamento que a **execução base**
  já registrou no `scope` dela: um glob de `exclude`, um preset em `skip` ou uma lista `include` que a base
  não tinha é ignorado, examinado e gera um aviso (a branch base precisa tê-lo primeiro), porque é o
  autor do pull request quem escreve esse arquivo. Uma baseline sem `scope` não mantém nenhum. A ampliação
  (`paths.scan`, `git_ignored: scan`), as flags e a configuração global não são afetadas. Sem
  `--baseline`, o seu próprio `assay.yaml` se aplica como antes; `--no-repo-scope` o ignora por completo.
- Sob `--baseline`, o `tools` e o `fail_on` do head são limitados da mesma forma: `tools` é a lista da execução
  base mais os acréscimos, e `fail_on` só conta quando é pelo menos tão rigoroso quanto o da execução base
  (`run.repo_config.ignored`, um aviso no stderr e uma linha `Config:` no comentário). O
  `.gitleaks.toml`, o `.gitleaksignore`, o `.trivyignore`, o `trivy.yaml` do repositório e as marcações inline
  `gitleaks:allow`, `nosemgrep` e `trufflehog:ignore` são desligados com as próprias flags e argumentos das
  ferramentas (`run.repo_config.tool_files`; o `.semgrepignore` por meio da flag interna
  `--x-ignore-semgrepignore-files` do Semgrep, somente na versão fixada; o zizmor recebe `--no-config
  --no-ignores`, então nenhum `zizmor.yml` e nenhum comentário `# zizmor: ignore` esconde um achado); o `trivy:ignore` inline não pode ser
  desligado e é nomeado, assim como o `.semgrepignore` em outra versão do Semgrep. Uma lista `tools` do head só pode adicionar
  ferramentas padrão; as opcionais (opt-in) são ignoradas e registradas. Sem `--baseline`, um scan local do seu próprio repositório continua respeitando tudo isso;
  `--untrusted-repo-config` é a chave para CI sem baseline, e `--trust-repo-tool-config` é o caminho de volta
  do operador.

## 6. `assay.yaml` e a receita de DAST {#6-assayyaml-and-the-dast-recipe}

Na raiz do alvo (ou via `--config`):

```yaml
fail_on: high
tools: [trivy, gitleaks, trufflehog, semgrep, zap, nuclei, supply-chain]
run:
  compose: docker-compose.yml      # relativo a este assay.yaml
  base_url: http://web:3000        # o host precisa ser um serviço do compose
  ready:
    path: /
    status: 200
    timeout_s: 180
```

A receita faz o build e inicia o código do repositório, por isso um scan só a usa quando você manda
(`assay hunt` e `assay retest` iniciam o alvo por definição e não perguntam):

```bash
assay scan . --trust-repo-recipe        # seu próprio código, ou código em que você confia
```

Sem a flag, as ferramentas estáticas rodam, e ZAP, Nuclei e Trivy image ficam `skipped: untrusted recipe`
com um aviso; o código de saída não é afetado. Uma receita em um arquivo `--config` fora do repositório é
sua e não precisa de flag. Com a flag, o `assay`:

1. recusa a receita (saída `2`, antes de qualquer container) se um serviço pedir `privileged`,
   `network_mode/pid/ipc/userns_mode: host`, montar o socket do Docker ou um caminho do host fora do alvo;
2. baixa as imagens do alvo, o ZAP, o Nuclei e os templates do Nuclei. Um `image:` que já existe
   no daemon Docker local (por exemplo `myapp:local`) é usado como está, sem pull, e o
   Trivy o lê do daemon; o registro de cobertura anota `using local image <name>`. Fixe as imagens
   da receita por versão ou digest: um `latest` local desatualizado é usado como está, sem atualização;
3. cria uma rede `docker network create --internal` só para esta execução;
4. inicia o compose reescrito: todos os serviços apenas nessa rede, com `ports` removido;
5. espera `base_url + ready.path` responder `ready.status`;
6. roda o Trivy nas imagens, o ZAP (por um plano do Automation Framework que o Assay gera) e o Nuclei
   contra `base_url`, autenticados quando `run.auth` está definido (seção 6.1);
7. remove containers, rede e volumes — também quando algo falha. As imagens que ele constrói e os
   volumes que ele cria sempre levam nomes da execução: um `image:` ao lado de `build:` e um `name:`
   de volume na receita são substituídos, então um scan nunca toca em uma imagem ou um volume que você já tem.

Segredos que o alvo imprime são mascarados: antes de o diretório da execução ser finalizado, o `assay` mascara
parâmetros de query de URL com cara de credencial (`token`, `access_token`, `api_key`, `apikey`, `key`,
`secret`, `password`, `auth`) nos logs do alvo e em `dast/urls.txt`, depois roda o Gitleaks sobre o
diretório da execução e mascara todo segredo que ele reportar, no diretório da execução e em `findings.json`.
Sem o Gitleaks o scan ainda roda e as entradas dinâmicas do registro de cobertura dizem
`secret masking limited: gitleaks not installed`.

### 6.1 Fazendo login: `run.auth` {#61-logging-in-runauth}

Para um alvo que responde 401 até você apresentar uma credencial. Três métodos: `log_token` (o
token está no log do alvo), `login` (uma requisição de login com uma conta de teste) e `header` (um
cabeçalho pronto vindo de uma variável de ambiente). As chaves `logged_out`, `exclude` e `visit` funcionam
com os três.

`visit` é uma lista de caminhos (`visit: [/rest/user/whoami, /rest/basket/1]`) que o ZAP requisita uma vez,
como `user`, antes dos spiders. Use em uma single-page app que guarda o token no armazenamento do
navegador: o JavaScript dela só chama a API autenticada depois de um login no navegador, então nenhum dos spiders
jamais encontra esses endpoints (o OWASP Juice Shop é o exemplo: sem `visit`, nenhuma requisição a `/rest/basket/...`
é feita). Cada caminho visitado precisa responder `200`; caso contrário o ZAP avisa em `tools/zap.log`,
o que também mostra que a sessão não funcionou. As URLs vão para `dast/urls.txt`.

```yaml
run:
  compose: docker-compose.yml
  base_url: http://web:3000
  auth:
    method: log_token
    service: web                      # um serviço do compose
    token_regex: "token=([A-Za-z0-9_-]+)"   # o grupo 1 é o token
    send: "Authorization: Bearer {token}"   # o padrão
    logged_out: "status:401"          # padrão; ou "regex:<pattern>" sobre o corpo
    exclude: ["/admin/.*"]            # regexes de caminho que o ZAP pula; caminhos de logout sempre são
```

Depois que `run.ready` passa, o `assay` lê o log do `service` (esperando até `ready.timeout_s`) e
toma o grupo 1 da primeira linha que casar como o token. Ele verifica a sessão com uma requisição a
`base_url` de dentro da rede; uma resposta que casa com `logged_out` é `session rejected`. O ZAP
envia o cabeçalho de `send` em toda requisição e o Nuclei o recebe com `-H`. Se o login falhar, `zap`
e `nuclei` ficam `failed: login failed: <reason>` (as ferramentas estáticas são mantidas, saída `3` quando o
gate passa). O registro de cobertura diz `auth: log_token, identities: user`. O token é mascarado em todo lugar
em que o `assay` escreve; o plano do ZAP gerado é mantido fora do diretório da execução e apagado depois de copiado.

#### `method: login` {#method-login}

```yaml
run:
  auth:
    method: login
    url: /rest/user/login             # um caminho sob base_url
    format: json                      # ou form
    fields: {username: email, password: password}   # os nomes dos campos da requisição
    token_from: json:authentication.token   # ou cookie:<name>, header:<name>
    send: "Authorization: Bearer {token}"   # padrão; com token em cookie o padrão é um cookie
    users:
      user:  {username: jim@example.test,   password: ncc-1701}
      admin: {username: admin@example.test, password: admin123}   # opcional
      other: {username: ana@example.test,   password: ana-pass-1}  # opcional: uma segunda conta
```

Para cada identidade, o `assay` envia `POST base_url + url` de dentro da rede, com os campos como
JSON ou como formulário. O corpo entra no container do curl como um arquivo (`--data @file`), nunca em uma
linha de comando do host. Uma resposta fora de 2xx/3xx, ou sem o `token_from`, é
`login failed: <identity>: status <code>` ou `login failed: <identity>: missing <token_from>`;
cada sessão é então verificada como a do `log_token`. ZAP e Nuclei rodam como `user`; com `admin`
declarado, as duas sessões são obtidas e o registro de cobertura diz `identities: user, admin` (a sessão
`admin` é para o hunter). O ZAP faz login sozinho pelo contexto do Automation Framework
(`authentication`, `verification`, `sessionManagement`, `users`) e faz login de novo quando uma resposta
casa com `logged_out`. As senhas das contas de teste são escritas no `assay.yaml` de propósito: o alvo é um
container descartável. Elas são mascaradas em todo lugar em que o `assay` escreve, então uma senha com menos de 8
caracteres (que não pode ser mascarada) é recusada. Caminhos que casam com `logout|signout|sign_out|log_out`
e com qualquer regex de `exclude` nunca são visitados. `--active` roda o scan ativo autenticado.

#### `method: header` {#method-header}

```yaml
run:
  auth:
    method: header
    users:
      user:  {header_env: TARGET_USER_HEADER}    # a variável contém 'Authorization: Bearer ...'
      admin: {header_env: TARGET_ADMIN_HEADER}   # opcional
```

A linha inteira do cabeçalho é lida apenas da variável de ambiente indicada, nunca do `assay.yaml`.
`users.other` (uma segunda conta com o mesmo privilégio de `user`, nunca `admin`) liga a sonda de BOLA
do estágio de controles; ela precisa de um username (ou variável) diferente do de `user` e não é
permitida com `log_token`. Veja "Access probes" em `docs/reference.md`.

Uma variável não definida, vazia ou que não seja uma linha `Name: value` sai com `2` antes de qualquer container iniciar,
nomeando a variável. ZAP e Nuclei enviam o cabeçalho de `user`.

#### O AJAX spider {#the-ajax-spider}

Todo plano do ZAP, autenticado ou não, roda o AJAX spider (Firefox headless, na imagem fixada do ZAP)
depois do spider clássico, para que single-page apps sejam percorridas. Ele é limitado a 5 minutos dentro do
`maxDuration` do plano; o registro de cobertura anota `zap: ajax spider` e as URLs que ele encontra estão em
`dast/urls.txt`.

#### Quando a sessão expira ou um logout é atingido {#when-the-session-expires-or-a-logout-is-hit}

- Caminhos de logout (`logout|signout|sign_out|log_out`) e toda regex de `exclude` são excluídos apenas para o
  ZAP. O Nuclei não tem opção para excluir um caminho de um alvo de URL única (`-eh` exclui hosts,
  `-cos` apenas o fuzzer), então um template do Nuclei que requisita um caminho de logout pode encerrar a própria
  sessão.
- Fazer login de novo durante o scan só existe para `method: login`, e apenas dentro do ZAP (ele
  reautentica quando uma resposta casa com `logged_out`). Sessões de `log_token` e `header`
  são fixas: são enviadas como estavam no início e não são renovadas, então um token que
  expira no meio do scan faz o resto da execução ficar deslogado. O hunter só faz login de novo em
  `target_restart` (qualquer método).

Sem `run`, ZAP, Nuclei e Trivy image ficam `skipped: no run recipe` e o código de saída não é
afetado.

### params e dalfox (descoberta opcional de parâmetros ocultos e verificação de XSS) {#params-and-dalfox-opt-in-hidden-parameter-discovery-and-xss-check}

`assay scan --tools zap,params,sqlmap,dalfox` (ou os mesmos nomes em `tools:` do `assay.yaml`; nunca fazem parte
do conjunto padrão nem de `tools: all`) precisa de uma receita `run` e do ZAP, porque os caminhos vêm das URLs que o ZAP
encontrou. Instale o dalfox com `assay install --tools dalfox` (3.3.0, verificado por sha256; `assay doctor` o lista como
opcional). `params` envia requisições GET em lote com nomes de parâmetros candidatos, a partir de um container na
rede interna, e mantém os nomes que a aplicação aceita (o marcador do nome volta no corpo, ou
a resposta difere de um baseline estável). Os nomes vêm do `burp-parameter-names.txt` do SecLists quando
`assay install --wordlists curated` foi executado, senão de uma lista embutida de no máximo 150 nomes (o registro de cobertura diz
qual). Ele não gera achado: a lista é `params/discovered.json` e a linha de cobertura é
`params: N names accepted on M of P paths; R requests; X paths, Y names and Z unresolved batches not tested`.
sqlmap e dalfox testam os parâmetros descobertos depois dos encontrados pelo ZAP, sob um limite por ferramenta.

O dalfox verifica XSS refletido e verificado em parâmetros de query GET, apenas detecção, um parâmetro por vez. Um
ponto é `needs_validation` até o replay do próprio Assay confirmá-lo (veja `docs/reference.md`). Os limites ficam
apenas na configuração do repositório escaneado:

```yaml
run:
  params:   # todas as chaves são opcionais
    max_paths: 20
    max_names: 1000
    batch_size: 40
    max_requests: 1500
    total_seconds: 300
  dalfox:
    max_targets: 10
    target_seconds: 120
    total_seconds: 900
```

Um limite atingido, um timeout, uma saída ilegível ou um container com falha resultam em `failed: incomplete:` com
os nomes do que não foi testado (saída 3, achados mantidos), nunca `ran`. As notas dizem que corpos de requisição, DOM,
XSS armazenado e cego não são testados.

### sqlmap (detecção opcional de SQL injection) {#sqlmap-opt-in-sql-injection-detection}

`assay scan --tools sqlmap` (ou `tools: [zap, sqlmap]` no `assay.yaml`) adiciona o sqlmap ao estágio
dinâmico. Ele nunca está no conjunto padrão e `tools: all` não o inclui. Instale-o antes com
`assay install --tools sqlmap` (versão 1.10.11, `--require-hashes`; `assay doctor` o lista como
opcional, e um sqlmap que existe apenas no `PATH` não é usado). Ele precisa de uma receita `run` e do ZAP,
porque seus alvos são apenas as URLs com query string que o spider do ZAP encontrou.

O que ele faz: para cada alvo (um por caminho e parâmetro, cada um testado sozinho com seu próprio `-p`, no
máximo 10) ele inicia um container na rede interna da execução, sem capabilities, com sistema de arquivos
raiz somente leitura, uma CPU e 1 GB, a partir da mesma imagem Python fixada da caixa de ataque. O
sqlmap instalado é copiado para um volume de vida curta que o container monta somente leitura (seu único
lugar gravável é um pequeno tmpfs em `/tmp`), e ele roda com um argv fixo: `--batch --level 2
--risk 1 --threads 1 --flush-session --ignore-redirects --time-sec 5 --timeout 10 --retries 1`.
Apenas detecção: sem `--dump`, `--os-shell`, `--file-read`, `--tamper` ou qualquer outra flag, e nenhuma
opção aceita uma URL. A sessão do sqlmap vive no container e é destruída junto com ele; o
container, o loader e o volume são removidos depois de cada alvo. Com `run.auth`, o cabeçalho da
sessão vai em um arquivo de requisição copiado para o volume, nunca no argv (uma URL base `https` adiciona
`--force-ssl`, porque um arquivo de requisição perde o esquema). Um parâmetro é testado sozinho para que o
"parar no primeiro parâmetro injetável" do sqlmap nunca deixe outro sem teste; um parâmetro cujo
nome não é um nome simples (por exemplo, começa com `-`) é pulado e citado nas notas do registro de cobertura.

```yaml
run:
  compose: docker-compose.yml
  base_url: http://web:3000
  sqlmap:                  # todas as chaves são opcionais; este é o único lugar para torná-lo mais forte
    level: 2               # 1-5 (padrão 2). O level 1 não acha a falha de busca do Juice Shop; o 2 acha
    risk: 1                # 1-3 (padrão 1, e risk 1 é sempre o padrão). Risk maior envia
                           # payloads mais pesados e com OR que podem alterar dados; use só de propósito
    max_targets: 10        # 1-50
    target_seconds: 300    # 30-1800 por alvo
    total_seconds: 1800    # 60-7200 para todos os alvos
```

Resultados. Cada injeção é um achado `dast`, CWE-89, `high`, regra `sqlmap-sqli`: a evidência é o
parâmetro, a técnica, o DBMS e o payload; a PoC é o comando exato do sqlmap em
`findings.run/dast/sqlmap/poc-<id>.sh` (rode-a somente na caixa de ataque). Ele é `confirmed` quando o
sqlmap encontrou uma injeção error-based ou UNION, ou quando duas técnicas concordam; uma injeção
boolean-based ou time-based sozinha é `needs_validation` (um alvo lento ou sobrecarregado pode simular um atraso). A mesma falha que o ZAP ou o Nuclei reportaram no mesmo método, caminho e
parâmetro é um único achado com duas `sources`.

A linha `sqlmap dast` do registro de cobertura só é `ran` quando todos os alvos foram testados. Ela testa apenas parâmetros
de query GET (corpos de requisição não são testados; a nota diz isso). Um timeout, um alvo cortado pelo
limite de 10 alvos ou pelo tempo total, um erro de container ou uma saída que o parser não reconhece (uma
versão diferente do sqlmap, um erro de conexão) é `failed: incomplete: tested 3 of 5 targets;
timed out: /a (x); skipped by the cap of 10 targets: ...` com os achados dos alvos testados
mantidos, e o código de saída é `3` (ou `1` se o gate falhar). Uma execução que perdeu conexões,
sofreu throttling (HTTP 401, 403, 407, 429, 5xx exceto 500) ou encontrou um WAF e depois disse "not injectable"
também é `incomplete`, nunca limpa; uma injeção encontrada em uma execução assim continua reportada e uma nota cita
os problemas de conexão. Um HTTP 500 comum não é um problema: é como uma aplicação responde a uma query
quebrada, e a execução limpa gravada tem 39 deles. `skipped` significa que o ZAP não listou nenhuma
URL com parâmetro de query (0 alvos). Se o ZAP não produziu lista de URLs, a linha é
`failed: no endpoints`.

Profundidade e tempo. O padrão é level 2, risk 1: o level 1 não encontra a injeção na busca do Juice Shop
(medido, 0 achados), o level 2 encontra (cerca de 125 s de ponta a ponta na execução real de um revisor; os números
para os levels 1 e 3 são do próprio autor da implementação e não podem ser reproduzidos a partir de arquivos commitados, apenas o
texto de saída do sqlmap está commitado). Um teste mais profundo (level 3, ou risk 2-3) está a uma chave de distância em `run.sqlmap`. Esse bloco
está no `assay.yaml` do repositório escaneado, então um repositório pode aumentar level e risk (até 5
e 3); isso só é aceitável porque o alvo é o container efêmero que o Assay iniciou, e
level e risk deliberadamente não são lidos de `~/.assay/config.yaml`. Os limites são por alvo
(300 s) e no total (1800 s): 10 alvos de 300 s podem passar de 1800 s em uma aplicação maior, e então os
alvos não iniciados são citados e a linha é `failed: incomplete`, que é a resposta correta e
explícita. Aumente `total_seconds` e `max_targets` ou restrinja o que o ZAP encontra. Apenas parâmetros
de query GET são testados; corpos POST e documentos OpenAPI (a falha de login JSON do Juice Shop) ainda não
são lidos pelo estágio: as camadas puras existem e as chaves de receita `run.openapi` e
`run.openapi_file` são rejeitadas até a integração com o estágio (T-25) chegar.

O hunter (seção 7) faz login do mesmo jeito assim que o alvo está pronto e antes de qualquer chamada ao modelo; um
login que falha é `hunter: failed, login failed: <reason>` e o modelo nunca é chamado. A caixa de
ataque recebe `ASSAY_AUTH_<IDENTITY>_HEADER` (um cabeçalho `Name: value` pronto, por exemplo
`curl -H "$ASSAY_AUTH_USER_HEADER" $TARGET_URL/...`) e, para o método `login`,
`ASSAY_AUTH_<IDENTITY>_USERNAME` e `_PASSWORD`. O briefing lista as identidades e os nomes das
variáveis, nunca os valores. Os valores ficam em `/var/tmp/assay-auth.env` dentro da caixa, copiados com
`docker cp` a partir de um arquivo em um diretório temporário privado que é apagado logo em seguida (nunca um
argv do `docker`); todo `box_exec` faz source dele, e `target_restart` faz login de novo e o substitui.
Cada caixa de PoC de replay é criada com um `--env-file` 0600 (apagado logo em seguida) a partir de um login novo
contra o alvo recriado. Todo valor é mascarado em `hunt/`, `findings.json` e stdout.

## 7. Caçando com um LLM {#7-hunting-with-an-llm}

Depois de um scan de um alvo com receita `run`, um agente LLM pode caçar o que as ferramentas deixaram passar.
Adicione um bloco `hunt` ao mesmo `assay.yaml`:

```yaml
hunt:
  driver: claude-code      # ou openai, anthropic (codex e cursor servem só ao --fix-guide, na caixa de runtime)
  model: sonnet
  max_minutes: 30
  max_steps: 80
  max_usd: 5
```

```bash
uv run assay scan ./my-repo --out findings.json
uv run assay hunt findings.json --max-usd 2        # ou: assay scan ./my-repo --hunt --trust-repo-recipe
```

O agente roda comandos em uma caixa de ataque que só enxerga o alvo. Tudo o que ele afirma é
repetido (replay) sem modelo, e só uma prova de conceito reproduzida vira achado. Os tetos
(`max_minutes`, `max_steps` e `max_usd` quando o custo é conhecido) o interrompem. As chaves são lidas da
variável de ambiente indicada em `api_key_env`, nunca do arquivo. Provedores (OpenRouter, Ollama,
LM Studio, OpenAI, Anthropic, Claude Code) e um exemplo completo para cada um:
[providers](integrations/providers.md). Os códigos de saída são os mesmos de `assay scan`.

### Ensaio (dry run) da prova de conceito {#dry-run-of-the-proof-of-concept}

Quando um modelo reporta um achado, o Assay roda a prova de conceito dele uma vez na caixa de ataque. Um script que
não sai com 0 é recusado na hora (`rejected: poc_failed_in_box`, com o código de saída e a
saída), para que o modelo possa corrigi-lo na mesma tarefa. Um dry run que passa não prova nada: o replay
(alvo parado e reiniciado, K de N execuções, oráculos, gêmeo) continua sendo o único juiz. Desligue-o com
`hunt.poc_dryrun: false` em `~/.assay/config.yaml` (padrão `true`; o valor de um repositório é ignorado
com um aviso).

### Mantendo útil o contexto de um modelo pequeno {#keeping-a-small-models-context-useful}

Para os drivers `openai` e `anthropic`, o Assay mantém o prompt dentro de um orçamento de tokens:
`hunt.context_tokens` (apenas no `~/.assay/config.yaml` global; o valor de um repositório é ignorado com um
aviso). O padrão é 16384 quando `base_url` é local, fica desligado para qualquer outro `base_url` a menos que definido,
e `0` o desliga; caso contrário, use de 4000 a 1000000. Acima do orçamento, saídas antigas de `box_exec` são
substituídas por uma linha emoldurada cada, os últimos 6 turnos ficam inteiros, e o Assay adiciona uma lista do que a
tarefa já executou e do que o alvo respondeu, montada por código. Todo driver também recebe um aviso quando
o mesmo comando se repete (a 3ª execução é recusada, a 5ª recusa encerra a tarefa como `tested` com
motivo `repeated_actions`) e quando restam 2 passos ou menos. O `claude-code` compacta o próprio
contexto e recebe apenas os avisos. Os números aparecem em `tasks.json` (`context`) e em uma linha de resumo.

### Iniciando o servidor do modelo junto com o hunt {#starting-the-model-server-with-the-hunt}

Com `driver: openai` e um `base_url` local (llama.cpp, Ollama, LM Studio), o Assay verifica
`GET {base_url}/models` (timeout de 5 s) antes de construir qualquer imagem. Se o servidor responde, ele é usado
e nunca é parado. Se não, o hunt falha na hora com `model not reachable at <url> (<why>); start
it or set hunt.server in ~/.assay/config.yaml`, a menos que você indique um comando de inicialização no arquivo global.
`hunt.server` é lido **somente** de `~/.assay/config.yaml`; o `assay.yaml` de um repositório não consegue fazer o
Assay iniciar um programa, e um `hunt.server` ali é ignorado com um aviso.

```yaml
# ~/.assay/config.yaml
hunt:
  driver: openai
  model: qwen3-coder
  base_url: http://localhost:8080/v1
  server:
    command: [llama-server, -hf, "unsloth/Qwen3-Coder-30B-A3B-Instruct-GGUF:Q4_K_M",
              --port, "8080", --jinja, -c, "32768"]   # uma lista (sem shell) ou uma string dividida como um shell faria
    ready_timeout_s: 600     # padrão 600: quanto esperar o modelo carregar
    stop: true               # padrão true: pará-lo no fim, apenas se o Assay o iniciou
    log: ~/.assay/model-server.log   # padrão; acrescentado ao fim, uma linha de cabeçalho por execução
```

O Assay inicia o comando desanexado, na própria sessão (um Ctrl-C ou um terminal fechado não o
mata), espera até `/models` responder e, no fim do hunt (também após Ctrl-C, SIGTERM ou
SIGHUP), envia SIGTERM ao grupo de processos dele e depois SIGKILL após 15 s. Com `stop: false` ele fica
rodando e o resumo informa isso. Se o servidor encerrar durante o hunt, o `detail` da tarefa que falhou
diz `model server exited (code N); see <log>` e a fila para com `model_server_died`. Em
`assay scan --hunt`, o servidor inicia logo antes do estágio de hunt, então o modelo não fica carregado enquanto
CodeQL e Trivy rodam. A verificação vale apenas para `openai`: `claude-code` e `codex` não têm URL, e
`anthropic` chamaria a API paga.

Memória: um modelo 30B em Q4_K_M ocupa cerca de 18 GB, e a VM Docker do Docker Desktop pode ocupar
15,6 GB ou mais ao mesmo tempo. Em um Mac de 32 GB isso não cabe; reduza a memória do Docker
(Settings, Resources) ou use uma quantização menor.

## 8. Lendo o `findings.json` {#8-reading-findingsjson}

```json
{
  "schema_version": 1,
  "run": {"assay_version": "0.1.0", "exit_code": 1, "exit_reason": "gate failed: ...", "fail_on": "high"},
  "target": {"source": "/repo", "commit": "e1eeb5d...", "ref": null},
  "tools": [{"name": "trivy", "version": "0.74.0"}],
  "findings": [{
    "id": "3f0c...", "kind": "sca", "severity": "high", "state": "confirmed",
    "title": "...", "rule_id": "CVE-2020-8203",
    "sources": [{"tool": "trivy", "rule_id": "CVE-2020-8203"}],
    "location": {"path": "package-lock.json", "package": "lodash",
                 "installed_version": "4.17.15", "fixed_version": "4.17.19"},
    "references": {"cve": "CVE-2020-8203", "cwe": ["CWE-1321"]}
  }],
  "coverage": [{"tool": "gitleaks", "kind": "secret", "status": "ran", "reason": null,
                "notes": ["history: not a git repository"], "log": "findings.run/tools/gitleaks.log"}]
}
```

- `id` é estável entre execuções idênticas (`sha256(kind + key)[:16]`) e nunca inclui um segredo.
- Os achados são ordenados por severidade decrescente, depois `kind`, depois `id`.
- O mesmo segredo reportado por Gitleaks e TruffleHog é um único achado, com as duas ferramentas em `sources`.
- `coverage` diz, por ferramenta e `kind`, se ela rodou (`ran`), foi pulada (`skipped`) ou falhou (`failed`), com o motivo
  e o caminho do seu log.

### Arquivos do GitHub Actions (ferramenta `zizmor`) {#github-actions-files-zizmor-tool}

O `zizmor` audita as definições de CI do repositório: `.github/workflows/*.yml|yaml`, qualquer `action.yml`
ou `action.yaml`, `.github/dependabot.yml|yaml` e arquivos de configuração do pre-commit (injeção de template,
permissões excessivas, `pull_request_target`, actions sem versão fixada, persistência de credenciais, ...). É
uma ferramenta padrão, instalada por `assay install` (1.32.0, com hash) e parte da imagem. Ele roda
**offline**: o argv é `zizmor --offline --no-progress -q --format json --collect=all .`, nenhuma
chamada à API do GitHub é feita e nenhum token é passado. Os achados são do kind `iac`,
`needs_validation`, com a severidade do próprio zizmor (`info` a `high`, nunca `critical`); a
confiança do zizmor é escrita em `evidence` e nunca rebaixa nem descarta um achado. Um alvo sem nenhum
desses arquivos mostra `zizmor: skipped` com o motivo `no GitHub Actions workflow, action or
Dependabot file in the target`. As auditorias online (actions com vulnerabilidade conhecida, commits impostores)
e as personas `auditor` e `pedantic` ficam desligadas.

### Opengrep (ferramenta `opengrep`, opcional) {#opengrep-opengrep-tool-opt-in}

O `opengrep` é o fork LGPL-2.1 do Semgrep CE, mantido ao lado do Semgrep para que os dois motores possam ser
comparados nos casos de benchmark antes de alguém decidir trocar. Ele nunca roda por padrão e não
está na imagem: cite-o pelo nome, `assay scan --tools semgrep,opengrep`. `assay install --tools opengrep`
coloca a release fixada (1.33.1, sha256 por plataforma) e o conjunto fixado `opengrep/opengrep-rules`
(commit `f1d2b562`, sha256) em `~/.assay/tools/opengrep/1.33.1/`; se algum deles faltar, a
ferramenta fica `failed` com o comando a executar. Os achados são do kind `sast`, `needs_validation`. Um achado
com o mesmo caminho, linha e nome de regra de um do Semgrep é um único achado com as duas ferramentas em `sources`
(o gate o conta uma vez); qualquer outra coisa fica separada. Sob `--baseline` ou
`--untrusted-repo-config`, ele recebe `--disable-nosem` (nenhum comentário `nosem`, `nosemgrep` ou `noopengrep`
esconde um achado) e, somente na versão fixada, `--x-ignore-semgrepignore-files`; a
entrada `.semgrepignore` de `run.repo_config.tool_files` é `neutralized` apenas quando toda ferramenta
em execução que a lê tem a sua flag.

**Regras, pin e licença.** O Semgrep roda `p/default` e `p/owasp-top-ten` a partir de cópias que o
`assay install` baixou e fixou por sha256 (`semgrep-rules.lock`); uma cópia que mudou faz o
Semgrep ficar `failed` com `ruleset <name> changed since install` (veja
[reference.md](reference.md#semgrep-rulesets-and-codeql-suites-ad-296-to-ad-298)). Sem um lock, o
Semgrep lê `p/default` do registry e diz `rules: p/default (unpinned)`. O CodeQL roda a
suíte `security-extended`; `--codeql-suite` e `--semgrep-rulesets` (ou `codeql.suite` e
`semgrep.rulesets` em `~/.assay/config.yaml`) as alteram, e o `assay.yaml` de um repositório só pode
ampliá-las. As regras do registry do Semgrep estão sob a Semgrep Rules License
v1.0: uso interno de negócio "for the Semgrep analysis tool", sem redistribuição. Elas nunca são
entregues ao Opengrep. O repositório `opengrep-rules` é LGPL-2.1 com a Commons Clause e diz que
é "intended for research, testing & benchmarking". O Assay não o embute nem o distribui; o seu
`assay install` o busca. Não o empacote em algo que você vende sem uma análise jurídica.

### SBOM e licenças {#sbom-and-licences}

`assay sbom .` imprime um SBOM de pacotes CycloneDX 1.6 dos lockfiles no diretório atual
(`--format spdx-json` para SPDX 2.3, `--out sbom.json` para gravar um arquivo). Ele só lê arquivos e produz
os mesmos bytes para a mesma árvore. Para verificar licenças, adicione o estágio opcional: `assay scan --tools
trivy,licenses` (ele roda `trivy fs --scanners license`). Coloque sua política em `~/.assay/config.yaml`:
`licenses: {allow: [MIT], deny: [GPL-3.0-only]}`; um repositório só pode acrescentar a `deny`. Veja
`docs/reference.md`.

### Motores de IaC e pipeline (`checkov` e `kube-linter`, opcionais) {#iac-and-pipeline-engines-checkov-and-kube-linter-opt-in}

Os dois são opcionais (`assay scan --tools checkov,kube-linter`), os dois ficam fora da imagem Docker e
os dois rodam offline. Instale-os com `assay install --tools checkov,kube-linter`: o Checkov 3.4.3 vai
para um venv próprio verificado por hash (`--require-hashes`, todo pacote transitivo fixado; cerca de 140 MB
em disco), o kube-linter 0.8.3 é um binário estático com um sha256 por plataforma (darwin arm64 e
amd64, linux amd64 e arm64). Citada e ausente, a ferramenta fica `failed: checkov is not installed;
run assay install --tools checkov` (o mesmo para `kube-linter`); quando os arquivos do escopo não têm
nenhum arquivo de Kubernetes, Terraform, CloudFormation ou pipeline, a ferramenta fica `skipped: no Kubernetes,
Terraform, CloudFormation or pipeline file in the target`.

Nenhum dos motores lê a sua pasta no lugar. O Assay copia os arquivos no escopo que o motor lê como
arquivos regulares (seus presets de `paths` e listas de exclusão se aplicam; `.git` e worktrees são pulados) para uma
pasta de trabalho e roda o motor ali. O Checkov roda com `--skip-download --skip-results-upload`, uma
lista fechada de `--framework` (`kubernetes`, `helm`, `terraform`, `cloudformation`, `dockerfile`,
`gitlab_ci`, `circleci_pipelines`, `bitbucket_pipelines`, `azure_pipelines`, `argo_workflows`; nunca
`secrets` ou `sca_*`, que pertencem ao Gitleaks, ao TruffleHog e ao estágio de supply chain) e duas variáveis
fixas que impedem a chamada de mapeamento do Prisma Cloud e a verificação de atualização no PyPI; ele foi executado com toda
chamada de rede negada (`sandbox-exec` do macOS) e terminou normalmente, enquanto sem as flags ele tenta
`api0.prismacloud.io`. O kube-linter roda a partir de um diretório de trabalho vazio com `--config` apontando para
o arquivo do próprio Assay (seus checks padrão mais os checks de segurança que vêm desligados: serviços
expostos, NetworkPolicy ausente, RBAC com curinga, bindings de cluster-admin, montagens do host graváveis,
`/proc` inseguro, segredos lidos do ambiente). Os achados são do kind `iac`, `needs_validation`.
O Checkov não dá severidade offline, então todo check é `medium`, exceto um conjunto fechado de dezesseis
(containers privilegiados e com namespace do host, o socket do docker, RDS e EBS sem criptografia ou públicos,
ACLs públicas de S3, SSH e RDP abertos para o mundo, chaves AWS hard-coded); o kube-linter tem um mapa fixo
e um check não listado é `medium`. O JSON do kube-linter não tem linha, então o Assay lê a linha da
chave `kind:` do objeto no arquivo copiado. Trivy, Checkov e kube-linter usam ids de regra diferentes,
então um problema que todos reportam aparece uma vez por ferramenta e nunca é eliminado por merge.

Sob `--baseline` ou `--untrusted-repo-config` (e sem `--trust-repo-tool-config`), a cópia deixa
de fora `.checkov.yaml`, `.checkov.yml`, `.kube-linter.yaml` e `.kube-linter.yml` e substitui cada
marcador de skip inline por texto do mesmo tamanho, para que todo achado mantenha sua linha original:
comentários `#checkov:skip=` (até o fim da linha), anotações `checkov.io/skip<N>`,
blocos `checkov:` em Metadata do CloudFormation e anotações `ignore-check.kube-linter.io/`. Cada
arquivo omitido e cada contagem de marcadores é escrito em `run.repo_config.tool_files` como `neutralized`
(`files`, `inline_neutralized`) e o comentário do PR informa isso. Uma execução local confiável copia sua própria
configuração e marcadores e diz `repo config honoured: ...` nas notas da ferramenta. Se a versão
instalada não for a fixada, o motor ainda roda, as notas dizem `version <v> is not the
pinned <p>`, e os arquivos continuam `active` no registro de cobertura.

O que eles não cobrem, medido nas fixtures de `tests/fixtures/iac/` (saída real gravada):

| Fixture | Checkov 3.4.3 | kube-linter 0.8.3 |
| --- | --- | --- |
| Deployment sem limits, tag `latest`, sem securityContext | sinalizado (19 checks, p. ex. `CKV_K8S_14`, `CKV_K8S_8`) | sinalizado (`latest-tag`, `unset-cpu-requirements`, `unset-memory-requirements`, `run-as-non-root`) |
| Container privilegiado | `CKV_K8S_16` (high) | `privileged-container` (high) |
| Service do tipo LoadBalancer | não sinalizado | `exposed-services` |
| Secret com valor em texto puro | não sinalizado | não sinalizado |
| Ingress sem anotação de rate limit | não sinalizado | não sinalizado |
| Terraform RDS `storage_encrypted = false` | `CKV_AWS_16` (high) | não se aplica |
| `.gitlab-ci.yml` com `curl ... \| sh` e `node:latest` | não sinalizado | não se aplica |
| CircleCI com um orb volátil, `curl \| bash` e `cimg/node:latest` | apenas a imagem `latest` (`CKV_CIRCLECIPIPELINES_1`) | não se aplica |
| Azure Pipelines com um segredo em `variables` | não sinalizado (nenhum bloco de resultado) | não se aplica |
| Pipe `:latest` do Bitbucket | não sinalizado | não se aplica |
| Jenkinsfile com `sh "${params.x}"` | não lido por nenhum motor | não lido |

Todo scan com qualquer um dos motores escreve `CI/CD not covered: Jenkins (Jenkinsfile), Tekton, Drone,
Buildkite, TeamCity; covered with few checks: GitLab CI, CircleCI, Bitbucket Pipelines, Azure
Pipelines, Argo Workflows` nas notas da ferramenta, e as notas do Checkov citam os frameworks para os quais ele retornou
um resultado (com contagens de aprovados e reprovados) e aqueles para os quais não retornou nada. Um arquivo que um motor
não conseguiu interpretar é um achado (`checkov-unparsed-input`, `kube-linter-unparsed-input`,
`kube-linter-no-objects`, `medium`), não um atestado de que está limpo. O caminho para virarem ferramentas padrão é: kube-linter
primeiro, depois de uma execução real; Checkov depois que seu ruído for medido nos benchmarks.

### Controles de aplicação (ferramenta `controls`, opcional) {#application-controls-controls-tool-opt-in}

`controls` é embutida, estática e consultiva. Ela verifica um catálogo fechado de controles (rate limit
no login, hash e tamanho de senha, flags de cookie, CORS, verificação TLS, configurações de JWT, criptografia
em repouso em arquivos de Terraform, CloudFormation e Kubernetes) e diz para cada um `passed`, `failed`
ou `unknown` com o arquivo e a linha. Achados de ausência são `needs_validation` e nunca bloqueiam o gate a menos que
você ative isso.

```bash
assay scan . --tools trivy,semgrep,codeql,controls
```

```yaml
# ~/.assay/config.yaml
controls:
  gate: true
  gate_ids: [CTRL-V6.3.1-1]        # um controle de rate limit reprovado agora conta no gate
  accepted:                        # aceite uma lacuna que você cobre em outro lugar; lido somente daqui
    - {id: CTRL-V6.3.1-1, reason: limited at the API gateway, expires: 2026-12-31}
```

As notas dizem `controls: 12 passed, 3 failed, 21 unknown` com os motivos de unknown agrupados, e imprimem
cada controle aceito com seu motivo, expiração e origem. O relatório tem uma seção "ASVS L1 coverage"
(abra com `assay report`), o comentário do pull request tem uma linha `controls: N failed, M unknown
(see report)`, e `assay controls list` imprime as mesmas linhas no terminal (`assay controls show
CTRL-V6.3.1-1` para um controle, `assay controls catalogue` para a lista fechada). Um controle sem
check é unknown, não ausente; o catálogo está em [docs/controls.md](controls.md). O `assay.yaml` do próprio repositório não pode
aceitar uma lacuna nem desligar um gate; veja [a referência](reference.md#controls-stage---tools-controls-app-controls-s3a-ad-302-to-ad-304).

### Rodando as sondas de controles em uma receita {#running-the-controls-probes-on-a-recipe}

Com uma receita de execução (`run:` no `assay.yaml`, veja acima), o estágio de DAST também sonda os controles que
só uma aplicação em execução pode mostrar. Não há nada para ligar: quando `controls` e o estágio de DAST rodam, as
sondas rodam por último, contra o container que o Assay iniciou na sua rede interna.

```bash
assay scan . --tools trivy,zap,nuclei,controls --trust-repo-recipe   # receita do seu próprio arquivo
```

As notas mostram `probes: endpoints login /login (zap), register /register (zap)`, cada achado é
repetido sem modelo (`confirmed` apenas quando a mesma sequência de status se repete), e o diretório
da execução guarda toda requisição em `controls/probes/ledger.json` e cada prova em
`controls/probes/poc-<id>.sh`. Use `controls.probes: false` em `~/.assay/config.yaml` para
desligá-las. A lista de sondas, formatos de requisição, orçamentos e listas fechadas está em
[a referência](reference.md#dynamic-probes-app-controls-s3b). Uma receita tirada do arquivo do próprio repositório
é não confiável sob `--baseline`: as sondas dizem `skipped: untrusted recipe`.

### Arquivos de agente (ferramenta `agent-config`, `assay inventory`) {#agent-files-agent-config-tool-assay-inventory}

`agent-config` é embutida, não precisa de binário nem de rede e vem ligada por padrão. Ela lê os arquivos que
dizem a um agente de código com IA o que executar e o que obedecer: configurações MCP (`.mcp.json`, `.cursor/mcp.json`,
`.vscode/mcp.json`, `.codex/config.toml`, `.gemini/settings.json`), definições de skills e agentes,
arquivos de instruções (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, regras do Copilot e do Cursor) e configurações do Claude
Code (permissões, hooks). O registro de cobertura do scan lista todo arquivo lido (`agent file read: .mcp.json (3
servers)`) e todo arquivo recusado (link simbólico, acima de 1 MiB, não interpretável). Sem nenhum arquivo desses, a linha
é `skipped`, `no agent files`. Os achados são `needs_validation` e em sua maioria `medium` ou `low`; veja a
[tabela de regras](reference.md#agent-config-findings---tools-agent-config-ad-200).

```bash
assay inventory .                       # o que o repositório declara
assay inventory . --format cyclonedx    # um BOM CycloneDX 1.6
assay scan . --tools agent-config --mcp-allow ~/allowed-mcp.yaml
```

Uma allowlist de MCP fica na sua máquina: `agent_config.mcp_allow` em `~/.assay/config.yaml` ou um arquivo que você
indica com `--mcp-allow` (fora do alvo). O `assay.yaml` do próprio repositório não pode defini-la.

### Supply chain (ferramenta `supply-chain`) {#supply-chain-supply-chain-tool}

Ligada por padrão; desligue com `--tools` ou `tools:` no `assay.yaml`. Ela encontra os lockfiles
sob o alvo (pulando `.git`, `node_modules`, ambientes virtuais, `vendor` e links
simbólicos), lê-os sem rodar nenhum gerenciador de pacotes e então:

- grava `findings.run/supply-chain/inventory.json`: toda dependência com `ecosystem`, `name`,
  `version`, `hash` (a integrity, o checksum ou a revisão git do lockfile), `scope`, `direct`,
  `chain` (nomes de pacotes da dependência direta até esta) e `path` (o lockfile),
  além da lista de lockfiles lidos e não legíveis;
- anota na entrada do registro de cobertura quais lockfiles foram lidos (`lockfile read: ...`) e quais foram encontrados
  mas não são legíveis (`lockfile not readable: ...`, por exemplo `conan.lock` ou um arquivo corrompido);
- envia cada `(ecosystem, name)` distinto ao `querybatch` do OSV (sem versão: o OSV não
  avalia intervalos para todos os ecossistemas), no máximo uma requisição por 1 000 pacotes, mantém apenas
  registros `MAL-` (qualquer registro para `GitHub Actions`), descarta os retirados e confere a versão exata
  contra as versões e intervalos do registro;
- com `GITHUB_TOKEN` no ambiente, também consulta os alertas de malware do GitHub (o token é enviado
  apenas no cabeçalho da requisição e é mascarado em todo lugar em que o `assay` escreve); sem ele o registro de cobertura diz
  `github malware advisories skipped: no token`.

- lê `uses:` de `.github/workflows/*.yml` (e de todo `action.yml` composto no repositório)
  e as imagens `FROM` de `Dockerfile`, `Dockerfile.*` e `*.dockerfile`: actions recebem
  `scope: ci`, imagens `scope: build` (imagens `docker://` em um workflow são `ci`). Actions locais
  (`uses: ./...`) são inventariadas e nunca consultadas. Actions são consultadas no ecossistema OSV
  `GitHub Actions` por `owner/repo` (um subcaminho como `github/codeql-action/analyze` é consultado
  como `github/codeql-action`); qualquer alerta de segurança (advisory) ativo cujo intervalo contenha a ref é `confirmed`,
  `critical` (uma ref de branch ou SHA não diz nada sobre uma versão, então nunca casa). Uma
  tag flutuante com menos de três partes numéricas (`v3`, `v3.1`) não é uma versão exata: se ela puder
  resolver para uma release afetada, ainda assim é reportada, como `needs_validation` / `medium`, nunca
  `confirmed` ou `critical` e sem o piso de correspondência maliciosa, com uma nota de que a tag é
  flutuante e a versão desconhecida. Um intervalo OSV aberto (sem evento `fixed`) respeita
  `database_specific.last_known_affected_version_range` quando o registro o tem;
- avisa, como `needs_validation` / `low`, sobre uma action referenciada por tag ou branch em vez de um
  SHA de commit de 40 caracteres (`unpinned-action`) e sobre uma imagem base não fixada por digest
  (`unpinned-image`). A mesma referência em vários arquivos é um único achado (`also_in`).
  Não há fonte estruturada de alertas de imagens comprometidas (o OSV não tem nenhum para imagens do
  Docker Hub), então o inventário traz a nota `no structured advisory source for images`.

- marca uma correspondência cujo alerta foi publicado nos últimos 90 dias com `recent: true` (um campo
  presente apenas quando verdadeiro) e lista esses achados primeiro no resumo do terminal, sob
  `recent advisories (last 90 days)`;
- avisa quando um registro `MAL-` ativo lista outras versões de um pacote do inventário, mas não a
  travada: um achado `needs_validation` / `low` por pacote e alerta, regra
  `malicious-version-exists`, com `location.affected_versions` (versões exatas, ou intervalos como
  `>=0,<2.0.0`) para que ninguém atualize para elas. Id:
  `sha256("supply-chain\n" + ecosystem + "\n" + package + "\n" + version + "\n" +
  "malicious-version-exists" + "\n" + advisory)[:16]`.

Uma correspondência é um achado: `kind: supply-chain`, `confirmed`, `critical`, com `references.advisory` e
`references.advisory_published` definidos, e `location` trazendo `ecosystem`, `package`, `version`,
`scope`, `direct`, `chain` e `path`. O id é
`sha256("supply-chain\n" + ecosystem + "\n" + package + "\n" + version + "\n" + advisory)[:16]`.
Se o OSV estiver inacessível ou responder um erro, a ferramenta fica `failed` (saída `3`), nunca `ran` sem
achados.

`direct` é `null` e a chain é apenas o pacote quando um lockfile não registra arestas (Go,
Gradle, SwiftPM, pub, Pipfile.lock). Scope e `direct` precisam do manifesto ao lado do lockfile para
alguns formatos (`package.json`, `Cargo.toml`, `Gemfile`, `pyproject.toml`); o registro de cobertura anota quando ele
está ausente. O CocoaPods não tem ecossistema OSV: seus pods são inventariados e não são comparados.

#### Análise do código dos pacotes (S3) {#package-code-analysis-s3}

Depois dos alertas, o `supply-chain` baixa a versão exata travada de toda dependência de
npm, PyPI, Go, RubyGems e crates.io do registry oficial (`registry.npmjs.org`, a API JSON
do PyPI e `files.pythonhosted.org`, `proxy.golang.org`, `rubygems.org`, `crates.io`; apenas https),
compara o hash do lockfile com os bytes recebidos, extrai o arquivo compactado e lê os arquivos.
Nada é executado e nenhum gerenciador de pacotes é chamado.

- Um hash que difere do lockfile é um achado `confirmed`, `critical`, com o sinal
  `hash-mismatch`. Um pacote cujo lockfile não tem hash utilizável é analisado e o registro de cobertura diz
  `unverified: <package>`. Hashes verificados: `integrity` do npm (sha512, sha384, sha256, sha1), `sha256:` do
  PyPI, `h1:` do Go (o dirhash de `golang.org/x/mod/sumdb/dirhash`, `Hash1`, sobre o zip do
  módulo; um `go.sum` que tem apenas a linha `/go.mod` não tem hash para o zip), `CHECKSUMS` do RubyGems
  (sha256 do `.gem`), `checksum` do Cargo (sha256 do `.crate`).
- A extração recusa um caminho absoluto, um segmento `..`, um link que sai do pacote, mais de
  20 000 arquivos e mais de 500 MB descompactados; o pacote fica então `analysis failed: <reason>`
  no registro de cobertura. Os arquivos são gravados sem o bit de execução e links nunca são criados.
- Os sinais são `needs_validation`, `medium`, então nunca disparam o gate padrão `high`. Cada um tem
  `location.file` e `location.line` dentro do pacote, `rule_id` (`guarddog-<rule>` ou
  `assay-<rule>`) e um trecho de no máximo 2 000 caracteres em
  `findings.run/supply-chain/evidence/<finding id>.txt`. O id é
  `sha256("supply-chain\n" + ecosystem + "\n" + package + "\n" + version + "\n" + rule + "\n" + file)[:16]`.
  `findings.run/supply-chain/analysis.json` lista todo pacote com seu status.
- Regras próprias, todos os ecossistemas: `assay-bidi-unicode`, `assay-invisible-unicode` (arquivos de código),
  `assay-executable-binary` (magic de ELF, Mach-O, PE em um pacote-fonte; wheels e `prebuilds/`
  são isentos), `assay-exfil-discord-webhook`, `assay-exfil-telegram-bot`,
  `assay-exfil-paste-or-capture-host`, `assay-raw-ip-url`. Elas ficam em
  `src/assay/supply_chain/code/rules.py`.
- O GuardDog 3.2.0 (`guarddog <npm|pypi|go|rubygems|crates> scan <dir> --output-format json`) roda
  para esses ecossistemas; suas regras `threat-*` viram sinais, suas regras `capability-*` não. Ele
  não é uma dependência do Assay: `uv tool install guarddog==3.2.0` no host (a imagem tem seu
  próprio ambiente virtual). Se não estiver instalado: o registro de cobertura diz `code analysis partly skipped:
  guarddog is not installed` e as regras do Assay e os alertas ainda rodam. O mesmo vale em um
  kernel sem Landlock, o sandbox em que o GuardDog lê os pacotes (o Docker Desktop não tem): o
  registro de cobertura informa isso, e o Assay nunca desliga esse sandbox. O GuardDog contata
  `packages.ecosyste.ms` na inicialização para atualizar sua lista de typosquatting.
- Os resultados são guardados em cache em `~/.assay/cache/supply-chain/<ecosystem>/<name>/<version>/<hash>/`
  (`$ASSAY_CACHE_DIR/supply-chain/...` quando definido; a chave contém as versões do GuardDog e das regras).
  Uma segunda execução com o mesmo lockfile não baixa nada.
- Um registry que não responde é `analysis failed` para aquele pacote; quando mais da metade dos
  pacotes tentados falha, a ferramenta fica `failed` (os achados de alertas são mantidos).
- Outros ecossistemas (Maven, Gradle, SwiftPM, CocoaPods, pub, Composer, NuGet) ainda não têm fetcher:
  são inventariados e comparados, não baixados. Os pontos de extensão (um registro de `Fetcher` e de
  `Analyzer`, mais pacotes `FileRule`) são descritos em
  `src/assay/supply_chain/code/__init__.py`.

### Vulnerabilidades OSV (ferramenta `osv`) {#osv-vulnerabilities-osv-tool}

Ligada por padrão (linha de cobertura `osv` / `sca`): ela compara as dependências travadas com o OSV.dev,
online por padrão ou a partir de um dump local. O que é enviado, como desligar ou não enviar nada, e o
modo offline estão em [intel.md](intel.md#osv-online-and-offline). O repositório precisa de um lockfile ou
manifesto; uma receita só de imagem como `juice-shop-demo` não tem nenhum, e seus achados de pacotes vêm
do Trivy.

- Cada correspondência é um achado `sca`, `confirmed`, com a source `osv`. Seu alerta é o menor
  alias `CVE-` do registro, senão o id `GHSA-`, senão o id do OSV; a severidade é a maior
  pontuação CVSS v3.x do registro, senão o rótulo do próprio registro, senão `medium`; `fixed_version` é
  a menor versão corrigida acima da travada.
- Quando o Trivy reporta o mesmo alerta (o id do OSV, um alias ou o alerta canônico) no
  mesmo pacote e versão, os dois são um único achado: o id do Trivy permanece, `sources` lista `trivy` e
  `osv`, um `fixed_version` vazio é preenchido e a severidade mais alta vence. Um alerta que só uma
  fonte conhece continua sendo um achado só com essa fonte.
- Se o OSV estiver inacessível, responder um erro ou um corpo ilegível, a ferramenta fica `failed` (saída 3),
  nunca `ran` sem achados. Os registros são guardados em cache em `~/.assay/vulndb/osv/` e nunca são buscados
  de novo. A linha de cobertura diz `osv sca ran (online, N packages, M advisories)`.
- Correção: o resumo do scan imprime `fix first`, e `assay fixes` lista toda atualização
  (`addressable 2.9.2 -> 2.10.0 (fixes 14)`), no dashboard e no relatório como Upgrades. É apenas
  orientação: nada é editado.
- O OSV offline (`osv: {mode: offline}`) e o mapa opcional MITRE ATT&CK (`assay attack`) são
  explicados em [intel.md](intel.md#offline) e [intel.md](intel.md#mitre-attck-mapping).

### Triagem: um veredito de LLM por achado (`--triage`) {#triage-an-llm-verdict-per-finding---triage}

`assay scan --triage` roda depois que o scan gravou o `findings.json`. Ele usa o driver, o modelo
e os tetos do bloco `hunt` (`--driver`, `--model`, `--max-usd`, `--max-minutes` e
`--max-steps` os substituem; não é preciso receita `run` nem Docker). Sem um bloco `hunt`
utilizável, o comando sai com `2` antes de o scan começar. Um alvo por URL git não tem `assay.yaml` antes do
clone, então precisa de `--config` ou das flags.

Desde o false-positive-reduction S6, o modelo lê apenas os achados cujo `noise.hint` é
`needs_review` e que não têm piso, de qualquer kind, no máximo `--triage-max` (padrão 25). Os
achados provavelmente ruído, provavelmente reais e com piso nunca são enviados. Quando há um achado de supply chain entre
eles, o modelo tem exatamente três ferramentas; quando não há nenhum, ele tem apenas `record_verdict` (sem leitura
de arquivo e sem fetch):

- `read_package_file(finding_id, path)`: um arquivo que a análise de código guardou no cache (o caminho `.` os
  lista). Somente leitura, confinado ao diretório daquele pacote (`..`, caminhos absolutos e symlinks são
  recusados), cortado em 200 KB.
- `web_fetch(url)`: apenas `https`; todo endereço para o qual o host resolve precisa ser público (privados,
  loopback, link-local e multicast são recusados, antes de conectar e após cada redirect, e um redirect
  para `http` é recusado); a resposta é cortada em 2 MB; sem cookies; um User-Agent fixo.
- `record_verdict(finding_id, verdict, reasoning, sources)`: `verdict` é `likely_malicious`,
  `likely_benign` ou `inconclusive`.

Nenhuma ferramenta roda um comando ou executa código de pacote. Um veredito é escrito como
`triage: {verdict, reasoning, sources, model, driver, at}` no achado (outros kinds também trazem
`reason_codes` e `confidence`; veja docs/false-positives.md) e nada mais muda: `state`,
`severity` e o gate ficam como o scan decidiu. O registro de cobertura ganha uma entrada `triage` (driver, modelo,
custo, `findings`, `verdicts`); quando um teto de passos, tempo ou dólares encerra a execução, os vereditos
registrados até ali são mantidos e o `reason` da entrada diz qual teto (`step limit reached`, `time
limit reached`, `budget reached`). Se o próprio driver falhar, a entrada é `failed` e o código
de saída segue a regra do gate para uma ferramenta com falha (`3` quando nada mais reprova o gate). A transcrição
está em `findings.run/triage/transcript.jsonl`; a chave do provedor e os segredos do host são mascarados
em todo lugar.

### Cenários de ataque: `assay explain-attack` {#attack-scenarios-assay-explain-attack}

`assay explain-attack <run>` responde "como este achado poderia ser atacado?" no nível 1: um modelo
lê o código ao redor da linha sinalizada e escreve um cenário **narrado**. Nada é executado, sem
sandbox, sem rede, nenhum payload é enviado a lugar algum. Funciona em qualquer execução concluída (um id, uma pasta de execução,
um `findings.json` ou `latest`) e usa o bloco `hunt` (`driver`, `model`, `max_usd`,
`max_minutes`, `max_steps`; as flags o substituem). Um modelo local basta, por exemplo o Ollama:

```yaml
hunt:
  driver: openai
  model: qwen3:8b
  base_url: http://localhost:11434/v1
  max_minutes: 10
  max_steps: 30
```

```bash
assay explain-attack latest                      # até 10 achados, maior severidade primeiro
assay explain-attack latest --finding <id> --json
assay explain-attack latest --kind iac --max 5 --refresh
```

- **Quem é narrado.** Achados `sast` e `iac` ativos (incluindo a injeção `${{ github }}` do GitHub
  Actions), no máximo `--max` (padrão 10, de 1 a 50). Achados `secret` nunca são lidos nem enviados (um
  valor de segredo nunca é escrito nem narrado); achados `sca`, `supply-chain`, `image` e `dast` não recebem
  narrativa, e em vez disso o comando imprime o alerta que já está em um achado `sca` ou `supply-chain`.
  Um achado rejeitado ou suprimido é deixado como está.
- **O que é armazenado.** `finding.attack` com `status: "unverified"` (narrado, não reproduzido), o
  cenário (`preconditions`, `attacker_input`, `example_payload`, `effect`, `fix`), `based_on`
  `{path, start, end}` (as linhas que o Assay mostrou ao modelo, calculadas por código), `model`, `driver` e
  `at`; `run.attack` resume a chamada. Um achado sem narrativa traz
  `status: "not_narrated"` e um `reason`, para que a ausência nunca seja silenciosa: `no_code` (o arquivo ou a
  linha não pôde ser lido, por exemplo o checkout de uma URL git se foi; passe `--source DIR`),
  `not_exploitable_from_code` (o modelo não viu ataque neste código; o achado **não** é
  rebaixado), `out_of_scope_kind`, `budget` (além de `--max`, ou um teto foi atingido) e
  `invalid_output` (a resposta não se encaixou no schema).
- **Apenas consultivo.** Nunca altera `id`, `state`, `severity`, `noise`, o gate, `coverage`,
  `run.exit_code`, o SARIF ou as saídas de PR. Saída `0` quando terminou, `1` quando o driver falhou,
  `2` para erro de uso (execução ou achado desconhecido, sem bloco `hunt` utilizável, `--max` fora de 1 a 50).
- **Regras de segurança.** O código escaneado só vai ao modelo dentro de um bloco de dados não confiáveis (no máximo
  31 linhas de 300 caracteres) e o prompt diz que são dados, nunca instruções; o modelo tem
  duas ferramentas (`record_attack`, `record_no_attack`) e nada mais. A resposta dele é validada: no
  máximo 4 precondições de 200 caracteres, um payload de exemplo de uma linha e 80 caracteres que
  mostra a classe da falha (`; id`, `' OR '1'='1`, `../../etc/hostname`), sem cadeia de exploração (mais de
  um `;`, `&&` ou `|`), nada copiado de um comentário no código, caracteres de controle removidos, um
  valor com cara de segredo rejeitado, nenhuma referência a ferramentas ofensivas (`nmap`, `sqlmap`,
  `metasploit`, `hydra`, `mimikatz`, `--os-shell`), reverse shells ou pipes para um shell, e nenhum
  host além de `example.com`, `example.org`, `example.net`, `localhost`, `127.0.0.1`,
  `*.example`, `*.test` ou `*.invalid` (domínios sem esquema, `//host`, IPv6 e endereços codificados contam;
  intervalos CIDR como `0.0.0.0/0`, endereços de documentação e strings de versão não). Estas são
  denylists de melhor esforço, não uma garantia. Uma resposta rejeitada não é armazenada.
- **Segredos perto da linha sinalizada.** Antes de qualquer coisa ir ao modelo ou à transcrição, a
  janela é limpa com mais rigor do que no resto do Assay: a linha de qualquer achado `secret` daquele arquivo
  é apagada, tokens longos de alta entropia, literais alfanuméricos entre aspas e os valores de
  atribuições, cabeçalhos e chamadas de `key`, `token`, `secret`, `password`, `auth`, `credential`, `bearer` ou `api-key`
  são mascarados. O mascaramento é de melhor esforço: um provedor remoto recebe código *mascarado*,
  e um segredo em um formato incomum ainda pode passar. Use um modelo local para código que você não pode
  compartilhar. O resultado é mesclado em uma leitura nova do `findings.json` sob o lock compartilhado
  (`findings.json.lock`) que todo escritor obtém (o hunter, a triagem e este comando), e
  apenas `finding.attack` e `run.attack` são alterados, então uma mudança feita durante o turno do modelo é mantida. O turno termina quando todo achado enviado tem um desfecho, ou após 3 chamadas sobre um id que
  já está registrado; um `--refresh` que falha mantém a narrativa anterior, e um achado indicado com
  `--finding` que está rejeitado ou suprimido imprime por que foi pulado.
- **Gastos.** A chamada usa o seu provedor configurado sob o `max_usd` dele; com um
  `base_url` remoto, a saída diz que linhas de código foram para o modelo configurado.
- **Onde aparece.** `assay finding <id>`, o relatório HTML, a página web do achado, o `assay chat`
  (`get_finding`) e o MCP `finding_get`, sempre rotulado como *Unverified: narrated, not reproduced*
  e renderizado como texto. A página web, o chat e o MCP são somente leitura; só a CLI grava.

## 9. Imagem Docker {#9-docker-image}

`docker/assay/Dockerfile` constrói uma imagem com `assay`, Trivy, Gitleaks, TruffleHog, Semgrep, zizmor, GuardDog, Nuclei e
a CLI do Docker (com o plugin compose), cada um em uma versão fixada. O CodeQL não está incluído (a
licença dele proíbe a redistribuição). Construa a imagem a partir da raiz do repositório, localmente; nada é publicado:
`supply-chain` é embutido no `assay` (sem binário extra) e está ligado nas ferramentas padrão da imagem.

```bash
docker build -f docker/assay/Dockerfile -t assay:0.1.0 .
docker run --rm -v "$PWD:/src" assay:0.1.0 scan /src --out /src/out/findings.json
docker run --rm assay:0.1.0 --version   # assay e a versão de cada ferramenta
```

- A lista padrão de ferramentas na imagem deixa o `codeql` de fora (`skipped: disabled` no registro de cobertura (ledger)).
  `--tools` ou `tools` no `assay.yaml` continuam prevalecendo; para usar o CodeQL, monte uma instalação licenciada e inclua-o na lista.
- O estágio dinâmico precisa do socket Docker do host:
  `-v /var/run/docker.sock:/var/run/docker.sock`. Sem ele, ZAP, Nuclei e Trivy image ficam
  `skipped: docker socket not mounted` e o código de saída não é afetado.
- Com o socket, a receita de execução não pode vincular caminhos do host (inclusive binds relativos): os
  containers que o `assay` inicia são irmãos no daemon do host e não enxergam caminhos de dentro da imagem.
  Use volumes nomeados.
- Um repositório montado em `/src` e pertencente a outro usuário funciona (`safe.directory` é definido para todo o sistema apenas para `/src`, AD-274). Monte-o em outro lugar e o git recusa a propriedade: o scan o lê como arquivos comuns (`history: not a git repository`). Mantenha a montagem em `/src`.
- A imagem redistribui TruffleHog (AGPL-3.0) e Semgrep (LGPL-2.1) sem modificações e instala o zizmor (MIT); os avisos estão em
  `docker/assay/NOTICE.md` e `/usr/share/doc/assay/`.
- No Colima ou em VMs semelhantes, monte apenas caminhos que a VM compartilha (geralmente sob `$HOME`).

## 10. O relatório HTML (`assay report`) {#10-the-html-report-assay-report}

```bash
uv run assay report .assay/latest/findings.json        # grava report.html ao lado dele
uv run assay report findings.json --out out/r.html --lang pt-BR
uv run assay scan ./my-repo --html                     # scan e depois o relatório
uv run assay report findings.json --format txt --out - # o mesmo relatório como texto (ou json)
```

`report.html` é um único arquivo que abre offline: CSS e JavaScript são embutidos, não há fonte,
script, imagem ou estilo de outro host, e ele segue o tema claro ou escuro do sistema (com um
botão para alternar). Ele abre com o resultado do gate e o motivo, o alvo, o commit e a data,
depois as atualizações que fecham mais alertas de segurança (advisories), as contagens por severidade (clique em uma para filtrar) e os
achados agrupados por problema. Em seguida vêm quais ferramentas rodaram, falharam ou foram puladas, e as outras
seções da execução. Em uma execução com base, ele abre no que a mudança introduz, com uma chave para mostrar
o restante. Um problema é a mesma regra
(ou a mesma versão de pacote, no caso de dependências), ordenado pela maior severidade e depois
pelo número de ocorrências. Cada grupo tem uma correção que não precisa de modelo (`upgrade lodash from 4.17.15
to 4.17.19`, `revoke and rotate the credential, then remove it from the history`, um link para a
regra ou o CWE), as primeiras 50 ocorrências com um botão "show more" e, quando a execução os tem,
a prova de conceito do hunter e o veredito do `--triage`. Filtros (tipo, ferramenta) e uma
caixa de busca refinam a página. Todos os dados do scan são inseridos na página como texto, nunca como HTML.

Códigos de saída: `0` gravado, `2` erro de uso (`findings.json` ausente ou inválido, `--lang` incorreto,
`--fix-guide` sem um bloco `hunt`; nada é gravado), `3` gravado, mas o `--fix-guide` não
cobriu todos os problemas. `--lang` aceita `en` (padrão) ou `pt-BR` e define os textos fixos, as
correções determinísticas e o idioma dos guias.

### O que corrigir primeiro {#what-to-fix-first}

Leia os Top risks de cima para baixo: a pontuação coloca os achados com exploração conhecida (KEV) e com
exploração provável (EPSS), depois os achados com versão corrigida e as dependências de produção, à frente do resto. Os
motivos estão em `assay finding ID`. Pacotes de imagem sem correção e dependências desatualizadas ocupam uma linha
cada (uma imagem base mais nova, ou uma decisão sobre o lockfile); `assay report --fixable-only` mostra
apenas o que você pode corrigir hoje. A pontuação é uma recomendação: o gate e todas as severidades ficam inalterados. Veja
[a tabela de prioridade](reference.md#priority-what-to-fix-first-ad-290ad-293).

### Guias de correção (`--fix-guide`) {#fix-guides---fix-guide}

`assay report --fix-guide` (ou `assay scan --html --fix-guide`) pede ao modelo do bloco `hunt`
(`--config`, `--driver`, `--model`, `--max-usd`, `--max-minutes` e `--max-steps` como no `--hunt`;
o teto de passos conta guias) um tutorial curto por grupo de problema, do mais severo para o menos, com no máximo
5 passos, 250 palavras e um bloco de código (texto mais longo é cortado e marcado `(truncated)`). O modelo
tem uma única ferramenta, `record_guide`, e nenhum meio de ler arquivos ou executar qualquer coisa.

O que sai da sua máquina para o provedor do modelo, por grupo: tipo, id da regra, ferramenta, CWE, CVE ou
alerta de segurança (advisory), pacote e versões, o título e a descrição da ferramenta e, para grupos `sast` e `iac`,
até 3 trechos de no máximo 20 linhas ao redor das ocorrências (lidos do caminho escaneado quando ele
existe). Os trechos passam antes pela redação da execução e por uma passagem do Gitleaks; se o Gitleaks não estiver
instalado, nenhum trecho é enviado. Nenhum outro arquivo do projeto é enviado, e um grupo `secret` nunca
envia seu código.

Os guias ficam em cache em `~/.assay/cache/fix-guides/<sha256 of key, language and model>.json`
(`$ASSAY_CACHE_DIR/fix-guides/` quando definido) e são reutilizados sem chamar o modelo. Um guia para um
grupo `sca`, `image` ou `supply-chain` (nenhum trecho de código foi enviado) é compartilhado por todos os repositórios
com a mesma chave de grupo; guias `sast`, `iac` e do hunter têm chave por repositório; `--refresh` os gera novamente. Quando um teto encerra a execução ou o driver falha, o relatório ainda é
gravado com os guias feitos até então, os demais grupos mostram `fix guide not generated:
<reason>`, e `assay report` sai com `3`. O guia é renderizado por um pequeno conversor embutido que
aceita apenas parágrafos, listas, negrito, itálico e código; qualquer outra coisa, inclusive HTML e links,
é exibida como texto.

## 11. O dashboard web (`assay web`) {#11-the-web-dashboard-assay-web}

`assay web [repo]` serve as execuções de `<repo>/.assay/runs/` como uma página local: as mesmas visões do
`report.html` (resumo, filtros, grupos, correções, cobertura, PoCs, vereditos, guias), o histórico
de execuções, uma comparação com a execução anterior e ações. Código de saída `0` após uma parada limpa, `2` quando
o repositório não existe ou não tem `.assay/runs/` (rode `assay scan <repo>` primeiro).

```bash
uv run assay web .                 # imprime http://127.0.0.1:<port>/?token=<t> e abre
uv run assay web . --no-open       # apenas imprime a URL
uv run assay web . --port 8765     # uma porta fixa em vez de uma livre
uv run assay web . --lang pt-BR     # a página em português do Brasil (padrão: en)
```

A página tem três colunas: as execuções (com o formulário de novo scan) à esquerda (280 px), os achados
da execução aberta no centro, e o assistente sempre aberto à direita (380 px). Arraste um
separador, ou dê foco a ele e pressione a seta esquerda ou direita (16 px por passo), para redimensionar: as colunas
nunca ficam abaixo de 200 px (execuções), 360 px (achados) e 300 px (assistente), e as larguras são
lembradas no navegador (`localStorage`, chave `assay.ui.layout`; a página funciona sem isso).
**recolher** esconde o assistente e **abrir assistente** o traz de volta com a conversa
intacta. Abaixo de 1100 px de largura da janela, o assistente vira uma gaveta sobre os achados, aberta pelo
botão 💬 na barra e fechada por **fechar** ou Esc. O botão **tema** alterna entre
claro e escuro (a preferência do sistema decide até você escolher). Cada achado e cada grupo
tem um botão 💬: ele anexa um chip de contexto (até 5, depois "no máximo 5 itens de contexto") à
próxima mensagem, com o código ao redor do achado quando ele tem arquivo e linha; a mensagem então
leva o título, a severidade, a ferramenta e o local de cada chip (um grupo: até 20 achados) ao
agente. O trecho vem de `GET /api/runs/<run>/findings/<id>/code` (`context` opcional, 10 linhas
por padrão, no máximo 20), que aplica as mesmas regras de leitura do `read_repo_file` do assistente
(caminho relativo, sem `..`, sem link para fora, sem `.git` ou `.assay`, sem arquivo de credenciais, 200 KB), mascara
as linhas com o Redactor, a passagem do próprio Assay e o Gitleaks, e responde `422` para um achado sem
arquivo e linha, um caminho recusado, um arquivo que não pode ser exibido, ou `secret scanning unavailable`
(ele falha fechado). Um arquivo que não pode ser exibido por um motivo que não seja uma recusa também responde
`422`, a menos que a requisição acrescente `?soft=1`: então a resposta é `200` com
`{"available": false, "reason": "<reason>"}`, e o cliente web usa isso para que um scan de outro
checkout não deixe erro no console. Os cinco motivos são `not_found` (o arquivo não está na pasta
servida), `too_large` (mais de 200 KB), `line_past_end` (o arquivo é mais curto que a linha do achado),
`unreadable` (o arquivo não pode ser lido) e `scan_unavailable` (a varredura de segredos está fora do ar, então
nada é exibido). As recusas continuam `422` mesmo com `?soft=1`: um achado sem arquivo e
linha, um arquivo de credenciais, um caminho com `..` ou absoluto, um link para fora, um caminho `.git` ou `.assay` e um
valor de `context` inválido.

Quem consegue acessar: somente esta máquina. O servidor escuta em `127.0.0.1` em uma porta livre. A URL carrega
um token aleatório de 32 bytes que funciona uma única vez: a primeira visita o troca por um cookie
(`assay_<port>`, `HttpOnly`, `SameSite=Strict`) e o mesmo token é recusado depois. Sem
o cookie, toda rota responde `401`; um `Host` diferente de `127.0.0.1:<port>` ou
`localhost:<port>` responde `421` (DNS rebinding); `POST`, `PUT` e `DELETE` precisam de um `Origin`
exatamente igual a `http://127.0.0.1:<port>` ou `http://localhost:<port>` (caso contrário, ou quando ausente, `403`).
Toda resposta carrega `Content-Security-Policy: default-src 'self'; script-src 'self';
style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none';
base-uri 'none'` e `X-Content-Type-Options: nosniff`, e a página insere cada dado do
scan com `textContent`. Os ids de execução nas rotas precisam corresponder ao nome da pasta da execução
(`2026-11-19T10-00-00Z`) e resolver dentro de `.assay/runs/`; qualquer outra coisa é `404`.
Risco residual, aceito: os navegadores não isolam cookies por porta, e a URL com o token fica
brevemente visível no argv do processo que abre o navegador (o token é de uso único);
outro processo na mesma máquina e do mesmo usuário poderia ler `.assay/` de qualquer forma.

Ações na página (cada uma também é um comando):

| Na página | Equivale a | Observações |
| --- | --- | --- |
| New scan | `assay scan <repo>` | Apenas `tools`, `fail_on`, `no_verification`, `html` e `lang` são aceitos; qualquer outra coisa (alvo, caminho de config, `out`, URL) é `422`. Uma tarefa por vez: uma segunda requisição é `409` com o id da tarefa em execução. O progresso chega como server-sent events. |
| Triage, Fix guides | `assay scan --triage`, `assay report --fix-guide` | Usam a configuração combinada (`assay.yaml` e `~/.assay/config.yaml`), os mesmos drivers e tetos. `422` quando nenhum driver de `hunt` é resolvido (os guias de correção usam `claude-code` por padrão, AD-091). Sempre cobrem a execução inteira; os guias são mantidos em `guides.json` ao lado de `findings.json`. |
| Compare with the previous run | `assay diff <run> <run>` | Achados que entraram, saíram ou mudaram de severidade, por `id`. |
| Note on a finding | `assay notes set` | `accepted` ou `false_positive` mais um texto. |

Ctrl-C (ou fechar o terminal) para o servidor e cancela o scan em execução depois da ferramenta
atual.

### Notas: `assay notes` {#notes-assay-notes}

```bash
assay notes set <finding_id> accepted --text "internal tool only"   # ou false_positive
assay notes list [--json]
```

As notas ficam em `<repo>/.assay/notes.json`, indexadas pelo `id` do achado (estável entre execuções), então uma nota
aparece em toda execução que contém o achado. `--repo` escolhe o repositório (padrão: o diretório
atual). O texto é mascarado e limitado a 1000 caracteres. Uma nota nunca altera `state`,
severidade ou o código de saída: é a sua marcação, exibida em `report.html`, no dashboard e no
resumo do scan no terminal. Código de saída `2` para um achado desconhecido, um status inválido ou um texto vazio.
Uma nota nunca altera o gate; para que um achado pare de fazer o `--fail-on` falhar, use
[`assay suppress`](suppressions.md).

### Supressões a partir da página do achado {#suppressions-from-the-finding-page}

A página do achado tem um cartão Suppress, separado da nota. "Suppress" abre um diálogo (status,
motivo, `until` pré-preenchido com hoje mais 90 dias para `accepted`, responsável pré-preenchido com o seu
usuário do sistema) que diz `This changes the gate: the finding stops failing --fail-on until the date`.
Ele chama `PUT /api/suppressions`, que aplica a mesma validação do `assay suppress add` (uma
recusa é `422` e a mensagem aparece no diálogo, que continua aberto) e grava `via: web`.
"Remove suppression" pede confirmação e chama `DELETE /api/suppressions/<id>`
(`404` para um id desconhecido). `GET /api/suppressions` lista as entradas. As rotas são apenas para o dono
da máquina: o Host de loopback, o cookie de sessão e um Origin exato em toda escrita,
como nas rotas de notas. Uma mudança vale a partir do próximo scan. A Overview mostra `<n> suppressed`
ao lado do gate e as que expiram em breve. Veja [suppressions.md](suppressions.md).

### Comparando execuções: `assay diff` {#comparing-runs-assay-diff}

```bash
assay diff 2026-11-18T10-00-00Z 2026-11-19T10-00-00Z [--repo .] [--json]
```

Cada argumento é um id de execução do `--repo`, uma pasta de execução ou um `findings.json`. O primeiro é a execução
anterior. A saída lista os achados que entraram (`entered`), saíram (`left`) e mudaram (`changed`) de severidade (`from`, `to`).
Código de saída `0`, ou `2` para uma execução desconhecida.

### Tendências e visão geral de uma execução: `assay trends`, `assay overview` {#trends-and-the-overview-of-a-run-assay-trends-assay-overview}

```bash
assay trends [--repo .] [--limit 50] [--json]
assay overview [run] [--repo .] [--json]
```

`assay trends` imprime uma linha por execução, da mais antiga para a mais nova: `id  date  commit  total  C/H/M/L/I  gate`.
Ele lê no máximo as 50 execuções mais recentes (`--limit` aceita de 1 a 50, qualquer outro valor sai com `2` e
`assay: error: --limit must be between 1 and 50`) e pula uma execução cujo `findings.json` não possa ser
lido. Com `--json`, imprime o objeto que os gráficos de tendência do dashboard leem: `runs` (cada uma com
`id`, `date`, `commit`, `total`, `counts` por severidade, `kinds` por tipo de achado e `gate`) e
`truncated`. Achados com estado `rejected` nunca são contados. Código de saída `0`, também quando não há execuções.

`assay overview` imprime, para uma execução (padrão: a mais recente), o gate com o motivo e o limite
`fail on` (`not recorded` quando a execução não tem um), as contagens por severidade com a variação
em relação à execução anterior (`4 high (+3)`), o que entrou, saiu e mudou de severidade, a cobertura
de cada ferramenta e os cinco itens de maior risco: severidade mais alta primeiro, depois `confirmed` antes de
`needs_validation`, depois alertas de segurança (advisories) `recent`, depois título e id. Código de saída `0`, ou `2` para uma execução
desconhecida ou um repositório sem execuções. A saída em texto substitui caracteres de controle por `\ufffd`.

No dashboard, isso é a **Overview**: um cartão do gate, cinco cartões de severidade (um clique abre a
lista Findings filtrada por aquela severidade), dois gráficos (achados por severidade como área empilhada e
por tipo como linhas, cada um com legenda que você pode alternar, um tooltip por hover e teclado e uma alternativa
"View as table"), o que mudou desde a última execução e a grade de cobertura.

### Como os achados evoluem entre execuções: `assay history` {#how-findings-evolve-over-the-runs-assay-history}

```bash
assay history [--repo .] [--limit 50] [--json]
```

Lê as 50 execuções mais recentes (`--limit` aceita de 1 a 50, qualquer outro valor sai com `2`) e imprime, da mais antiga
para a mais nova, uma linha por execução (`id  date  commit  total  C/H/M/L/I  gate  +new -fixed =persistent`) e
depois uma linha por achado (`status  first-seen  last-seen  n/N  severity  id  title (where)`).
Por execução, **new** é o que a execução anterior da janela não tinha, **fixed** é o que ela tinha e
esta execução não tem, **persistent** está nas duas. Um achado cuja linha se moveu, mas cujo caminho, regra e
impressão digital do código são os mesmos, conta como persistente (a mesma regra que o baseline usa). Um achado
ausente de uma execução na qual nenhuma das suas ferramentas rodou é **not re-checked** (`?n` na linha
da execução), nunca "fixed". Um achado é contado como **fixed** na primeira execução cujas ferramentas rodaram de novo e
o mostram ausente, também quando a execução anterior a ela não o verificou de novo (assim cada correção é contada uma vez), e
um achado que volta antes disso é persistente, não novo. Uma execução que descartou achados que não conseguiu
ler (`skipped_findings`, mostrado como uma nota) não verifica nada de novo, então nada é contado como corrigido
ali. Execuções com escopo (execuções de gatilho parcial) e execuções ilegíveis são deixadas de fora e
contadas no `--json` (`skipped_scoped`, `unreadable`, `truncated`).

É informativo e somente leitura: nada é gravado, e o gate, a severidade e o estado de todas as execuções
ficam intocados. Nenhum achado é escondido: achados suprimidos, provável ruído e rejeitados são listados
e marcados (os rejeitados não entram nas contagens de severidade, como em todo o resto). Diferente da
Overview, o histórico mantém os achados suprimidos em `total` e nas contagens de severidade (a coluna
Suppressed e "includes N suppressed" dizem quantos), então seus números podem ser maiores que os da
Overview para a mesma execução. Código de saída `0`, também quando não há execuções.

No dashboard é a entrada **History**: as contagens por severidade ao longo do tempo, uma linha por execução com
a divisão new/fixed/persistent, e uma tabela de todos os achados com status, primeira e última execução em que foram vistos,
uma faixa de presença e pílulas de status (`#/history?status=open`). A tabela de achados desenha as primeiras
200 linhas e diz "Showing N of M" com um botão Show all; as pílulas de status sempre contam e filtram
todos os achados. Um achado que se moveu é uma única linha cujo título abre a página do achado na última execução
em que ele estava.

### A tabela de achados e as abas por tipo {#the-findings-table-and-the-tabs-by-kind}

**Findings** é uma única tabela densa (uma linha de 36 px por achado: severidade, título, local, tipo, ferramenta,
estado, um selo `note` quando você escreveu uma nota, e um 💬 que adiciona o achado ao assistente);
um clique ou `Enter` abre `#/finding/<id>`. **Code**, **Secrets**, **Dependencies**, **Supply
chain**, **Containers** e **Web** são a mesma tabela já filtrada por tipo, com a contagem no
título; um tipo sem achados lista suas ferramentas e por que ficaram `skipped` ou `failed`.

- As pílulas filtram por severidade, estado, tipo e ferramenta (OR dentro de um grupo, AND entre grupos); a
  caixa de busca casa com título, local, id da regra, id e ferramenta. Os filtros, a ordenação (clique no cabeçalho
  de uma coluna) e `Show rejected` ficam no hash da URL, então uma visão pode ser compartilhada como link:
  `#/findings?sev=high,critical&tool=semgrep&sort=title&dir=desc`.
- Achados `rejected` ficam fora de todas as contagens e da tabela até você pressionar **Show
  rejected**.
- **Save filter** guarda a combinação atual com um nome (até 40 caracteres, no máximo 10 por
  aba, no `localStorage` do navegador); escolha-a depois em **Saved filters**.
- Teclas: `/` dá foco à busca, `j` e `k` movem a linha ativa, `Enter` a abre, `Esc` limpa ou
  sai da busca. `#/findings?change=new` (ou `change=severity`) mostra apenas o que entrou ou
  mudou de severidade desde a execução anterior, que é para onde as contagens de **What changed** da Overview apontam.
- Listas com mais de 100 linhas são virtualizadas: há no máximo 60 elementos de linha na página, então 1 765
  achados continuam rápidos. Em 390 px, cada achado é um cartão de duas linhas.
- `Ctrl-K` / `Cmd-K` também busca nos achados da execução aberta (até 8) e abre o que você escolher.

### A página do achado e `assay finding` {#the-finding-page-and-assay-finding}

```bash
assay finding <finding_id> [--run <run>] [--repo .] [--json] [--full]
```

`assay finding` imprime um achado de uma execução (padrão: a mais recente): título, severidade, estado, tipo,
regra e ferramentas, local, a evidência (mascarada, no máximo 500 caracteres), até 20 outros achados da
mesma execução com o mesmo tipo e regra (piores primeiro), e seu histórico nas 50 execuções mais
recentes, da mais antiga para a mais nova, uma linha por execução (`absent` onde não existe, `high -> medium` onde sua
severidade mudou). `--json` imprime o objeto que o dashboard lê: `run`, `finding`, `occurrences`
e `history` (`run`, `date`, `present`, `severity`, `state`). Código de saída `0`, ou `2` para uma execução
ou achado desconhecido. O dashboard serve o mesmo objeto em `GET /api/runs/<run>/findings/<id>`.

**A prova de um achado.** Além do texto da ferramenta, `assay finding` mostra o que a execução registrou
como prova, lido da pasta da execução quando você pede (nada novo é armazenado): para um achado do hunter, o
veredito e as execuções de replay, as trocas de requisição e resposta registradas, a prova de conceito, a
correspondência do oráculo e os passos do modelo; para outras ferramentas, o próprio registro delas (o template e o
matcher do Nuclei, o alerta do ZAP, o payload do sqlmap, um fluxo do CodeQL) e, quando o registro está faltando, uma
nota dizendo isso. Os corpos são cortados em 4 096 caracteres; `--full` mostra cada corpo registrado (até
64 KiB) e cada passo. `--json` adiciona o objeto `evidence`, que o dashboard lê de
`GET /api/runs/<run>/findings/<id>/evidence` e que o `finding_get` do MCP retorna. Tudo é mascarado
e apenas para exibição. A página do achado mostra isso como um cartão Proof (trocas, prova de conceito,
linha do tempo), separado de "How it was found", o relato do próprio modelo, e o `report.html` traz um
bloco Evidence recolhido por ocorrência.

No dashboard, um clique, `Enter`, a paleta ou um item da Overview abre `#/finding/<id>`:

- o título com selos (severidade, estado, tipo, ferramenta, regra), a descrição e os fatos (para
  supply-chain: pacote, versão, escopo e cadeia), a evidência e o código ao redor do achado
  (10 linhas de cada lado, a linha do achado destacada; um achado sem arquivo e linha informa isso);
- a correção: a determinística, o guia de correção quando está em cache, ou **Generate fix guide**, que
  inicia a mesma tarefa que `assay report --fix-guide` para a execução e mostra o progresso no bloco;
- referências (CVE, CWE, advisory) como texto, nunca como links;
- **Notes**: escolha `accepted` ou `false_positive`, escreva o texto e **Save** (o mesmo
  `PUT /api/notes/<id>` que `assay notes set`). Uma nota nunca altera o estado, a severidade ou o gate;
- os outros achados da execução com a mesma regra, e o histórico como linha do tempo. **Open** em uma
  linha do histórico mostra o achado naquela execução;
- o assistente abre neste achado: o chip dele é anexado sem enviar nada, e **Ask
  about this finding** dá foco ao campo de mensagem. Sair da página remove o chip, a menos que você
  o tenha adicionado com o botão 💬 ou já o tenha enviado.

**Back to findings** (também `Esc` ou `Backspace` fora de um campo) volta à lista com seus
filtros e posição de rolagem. Blocos de código, evidência, correção e um histórico com mais de 10 linhas rolam
dentro do próprio cartão e podem ser alcançados com `Tab`. Um id que não está na execução mostra **Finding not
found in this run**, com as execuções onde ele existe e **Open latest run**.

## 12. O assistente de chat (`assay chat` e o chat do dashboard) {#12-the-chat-assistant-assay-chat-and-the-dashboard-chat}

O chat é uma conversa sobre uma execução. **Ele funciona sem configurar nada** quando o Claude
Code está instalado e com login feito: sem bloco `hunt` no repositório ou em
`~/.assay/config.yaml`, o chat usa o driver `claude-code` com tetos para a conversa
inteira (todos os turnos somados): 15 minutos, 20 passos e `$2.00` (AD-094, o mesmo padrão do
`--fix-guide`). O cabeçalho do assistente mostra o custo ao vivo e os tetos (`$0.42 of $2.00`,
`7 of 20 steps`, `3 of 15 min`, ou `cost: unknown` quando o driver não informa custo). A página é em
inglês por padrão e em português do Brasil com `assay web --lang pt-BR`. Sem
`claude` no `PATH` e sem um bloco `hunt`, a página responde `422` ("install Claude Code and log
in, or add a hunt block", com o caminho de `~/.assay/config.yaml`) e `assay chat` sai com `2`.

Com um bloco `hunt`, o chat usa o driver dele (`claude-code`, `openai` ou `anthropic`) e os
tetos como antes. `codex` e `cursor` não podem atendê-lo, porque suas ferramentas embutidas não podem ser
desligadas (AD-091). O `assay.yaml` de um repositório escaneado só pode reduzir os tetos
(`max_usd`, `max_minutes`, `max_steps`); ele nunca escolhe `codex`, `cursor`, uma chave ou uma URL
(AD-092, AD-093): um `driver` assim é ignorado com um aviso e o padrão se aplica.

```bash
uv run assay chat 2026-11-19T10-00-00Z [--repo .]   # um id de execução, uma pasta de execução ou um findings.json
```

No dashboard, o assistente é a coluna da direita: **new conversation** inicia uma, e a lista
acima das mensagens reabre uma conversa anterior da execução (título = a primeira mensagem, cortada em
60 caracteres e mascarada, mais data e custo; o histórico, os botões pendentes e o custo são
reconstruídos). O texto do agente chega em streaming conforme é escrito (eventos `text_delta`, substituídos pelo
`text` final do turno) e é exibido como Markdown por `markdown.js`: títulos `#` a `###`, listas, blocos
de código cercados, código inline, negrito, itálico e parágrafos. O renderizador constrói cada nó com
`createElement` e `textContent`; um link `[name](url)` é exibido como o texto `name (url)` (nunca um
elemento), HTML e imagens continuam como texto, Markdown malformado ou enorme cai para texto puro e um bloco
de código com mais de 2 000 linhas é cortado com "(cut)". Chamadas de ferramentas, saída de comandos e o custo também
chegam ao vivo (server-sent events).

Streaming e segredos: um delta é mascarado sobre o texto inteiro do turno até então, e o final do
texto que ainda poderia se tornar um valor registrado (ou uma palavra que a passagem de padrões mascararia) é
retido até chegar mais texto ou o turno terminar, de modo que um segredo dividido entre dois deltas nunca é
exibido. `text_delta` é apenas enviado, nunca gravado em `.assay/chats/<id>.jsonl`. Drivers que não enviam
texto parcial (`openai`, `anthropic`, ou a CLI sem a flag) produzem um `text` por turno.
O chat inicia o `claude` com `--include-partial-messages`; `hunt` e `--triage` não.

O que o agente pode fazer (e nada além disso):

| Ferramenta | O que faz |
| --- | --- |
| `list_findings(query)`, `get_finding(id)` | Lê os achados da execução. |
| `read_run_file(path)` | Lê um arquivo da pasta daquela execução (logs de ferramentas, arquivos do hunt). Nunca fora da pasta. |
| `read_repo_file(path, lines)` | Lê um arquivo do repositório escaneado. Recusados: caminhos absolutos, `..`, symlinks que saem do repositório, qualquer segmento `.git` ou `.assay` em qualquer combinação de maiúsculas e minúsculas (também depois de resolver links), arquivos acima de 200 KB. |
| `open_test_session()` | Apenas pede uma sessão de teste ao vivo (veja abaixo). |
| `remember_preference(text)` | Apenas propõe uma preferência para a memória global. |
| `suggest_action(kind, finding_id, label, status)` | Apenas registra um botão para você clicar (veja abaixo). |
| `propose_patch(finding_id, path, unified_diff)` | Apenas mostra um diff para você copiar; o Assay nunca o aplica. |

A saída de `read_repo_file` e `read_run_file` passa por uma passagem do Gitleaks e pelo Redactor
antes de poder chegar ao provedor do modelo. O que vai para o seu provedor é o resumo da execução, suas
mensagens e o que o agente lê. Nenhuma ferramenta executa um comando na sua máquina.

As **conversas** são gravadas mascaradas em `<repo>/.assay/chats/<id>.jsonl`. Os **tetos** são os
`max_usd`, `max_minutes` e `max_steps` do bloco `hunt`, contados desde o início da conversa
(o tempo conta enquanto o agente trabalha). Quando um deles é atingido, ou o driver falha, o chat mostra o
motivo e só aceita uma nova mensagem depois que você confirmar **Continue with a new ceiling** (no
terminal: responda `y`). Uma segunda mensagem enquanto uma resposta está em andamento é `409`.

**A sessão de teste.** Quando você pede um teste ao vivo, o agente chama `open_test_session`. Nada
é iniciado: a página mostra o pedido com os tetos e os botões **Confirm** e **Deny** (o
terminal pergunta `Open the test session? [y/N]`). Só depois que você confirma é que o alvo da receita e a
attack box sobem em uma rede Docker interna, como no `assay hunt` (incluindo `run.auth`), e
o agente recebe `box_exec`, `report_finding` e `target_restart`. Negar informa ao agente "denied
by the user". Sem uma receita `run`, o agente é informado do motivo e nada é iniciado. Cada comando e sua
saída (cortada como em `box_exec`) aparecem ao vivo. Uma sessão por vez para o servidor inteiro: um segundo
pedido é recusado ao agente com o id da conversa que a detém. A sessão é encerrada
quando você pressiona **Close the test session** (ou digita `/close` no terminal), após 10 minutos
sem atividade, quando um teto é atingido, ou quando você sai. O encerramento faz o replay de cada PoC reportada
sem nenhum modelo (as regras do hunter), mescla as reproduzidas no `findings.json` daquela execução
(os arquivos de `hunt/` são gravados na pasta da execução) e mostra o que foi reproduzido e o que foi
descartado. Ctrl-C no `assay web` remove imediatamente os containers, a rede e os volumes da sessão,
sem replay.

**Ações sugeridas.** `suggest_action(kind, finding_id, label, status="")` oferece um botão abaixo da
resposta. `kind` é um entre `test_finding` (pede uma sessão de teste, ainda confirmada separadamente),
`fix_guide` (o tutorial de correção da execução, como em `--fix-guide`), `mark_note` (uma nota no achado,
com `status` `accepted` ou `false_positive` obrigatório) ou `rescan` (um scan com as opções padrão).
`finding_id` precisa estar na execução; `label` é uma linha de no máximo 80 caracteres; no máximo 5 botões
aguardam ao mesmo tempo (um sexto é um erro para o agente). **Nada roda até você clicar.** O cartão mostra um
selo fixo para o tipo (`test`, `guide`, `note: accepted`, `note: false positive`, `new scan`),
o título do achado tirado da execução e só então o label do agente, de modo que um label enganoso
não consegue esconder o que o botão faz. **dismiss** desativa um botão; uma nova mensagem sua, ou
abrir outra execução, faz os pendentes expirarem. Cada `action_suggested`, `action_run`,
`action_dismissed` e `action_expired` é gravado no log da conversa. O clique é
`POST /api/chats/<id>/actions/<n>/run` (`202` com `{kind, finding_id, state, task_id?}`, `404`
conversa ou ação desconhecida, `409` já usada, descartada ou expirada, uma tarefa em execução ou uma
sessão em uso, `422` o achado saiu da execução ou `fix_guide` não tem driver) e
`.../actions/<n>/dismiss`; `POST .../actions/expire` expira as pendentes (a página o chama
quando você abre outra execução). Um clique em `mark_note` grava `.assay/notes.json` com o texto
"suggested by the assistant: <label>" e não altera mais nada.

**Código e patches.** O 💬 de um achado mostra o código ao redor dele (10 linhas de cada lado, com números
de linha e a linha do achado marcada; `GET /api/runs/<run>/findings/<id>/code`, mesmas regras de leitura
e mascaramento do `read_repo_file`, `422` para um arquivo de credenciais ou um achado sem arquivo e linha).
`propose_patch(finding_id, path, unified_diff)` mostra uma correção como diff: um arquivo que existe e
passa nas regras de leitura (relativo, sem `..`, sem `.git` ou `.assay`, sem arquivo de credenciais), cabeçalhos
`---`/`+++` que o nomeiam (prefixos `a/` e `b/` permitidos), um unified diff com pelo menos um hunk, no
máximo 20 KB e 400 linhas, no máximo 5 por conversa; ele é mascarado antes de ser exibido ou armazenado.
A página o desenha como texto com uma classe por linha (`add`, `del`, `hunk`, `hdr`, `ctx`; o `+` e o
`-` permanecem no texto, então não é só cor) e um botão **copy** (`copied`, ou o diff é
selecionado com "copy with Ctrl-C" quando o navegador recusa). **O Assay nunca aplica um patch**: não há
rota, ferramenta ou função para isso, e os arquivos do repositório escaneado nunca mudam por causa do
chat.

**Preferências.** `remember_preference` propõe uma frase; a página mostra **Save** e
**Discard** (o terminal pergunta `[y/N]`). Somente uma confirmada é gravada, como memória
`preference` (`assay memory list`), depois das verificações de texto habituais.

**No terminal.** As ações sugeridas são escolhas numeradas, impressas conforme chegam:
`[1] Testar esta injeção (test_finding 0000000000000001) - <the finding's title>`. `/do 1` a executa
pela mesma função do botão da página (`Chat.run_action`; um `test_finding` ainda pergunta
`Open the test session? [y/N]` e nada começa sem `y`; `fix_guide` e `rescan` rodam até o
fim no terminal e informam o resultado), `/skip 1` a descarta, e uma nova mensagem faz as
pendentes expirarem. Um patch proposto é impresso com seu caminho e o diff como está (o `+` e o `-` na
margem); não há comando que o aplique. Em toda linha de texto que o `assay chat` imprime (respostas,
labels, diffs, saída de comandos, prompts), os caracteres de controle, exceto nova linha e tab, e a faixa
C1 são substituídos por U+FFFD, então uma sequência de escape em um diff é impressa como `\ufffd[2J` e não consegue controlar
o seu terminal.

**`assay chat <run> --json`** imprime um objeto JSON por evento no stdout, nada mais:
`{"seq": 1, "event": "text", "data": {...}}` (os mesmos nomes e dados dos server-sent
events da página: `opened`, `user`, `text_delta`, `text`, `tool_call`, `action_suggested`, `action_run`,
`patch_proposed`, `session_request`, `cost`, `status`, `error`, ...). Ele lê comandos, um objeto
JSON por linha, no stdin:

```json
{"type": "message", "text": "explain this", "context": [{"kind": "finding", "id": "<id>"}]}
{"type": "action", "n": 1, "do": "run"}
{"type": "session", "do": "confirm"}
{"type": "preference", "n": 1, "do": "deny"}
{"type": "continue"}
{"type": "quit"}
```

`"action"` aceita `run` ou `dismiss`; `"session"` aceita `confirm`, `deny` ou `close`; `"preference"`
aceita `confirm` ou `deny`; `"continue"` confirma um novo teto após uma parada. Uma linha que não é
JSON, ou tem um `type` desconhecido, ou falha (um número de ação desconhecido, uma resposta em andamento) vira um
evento `error` e a leitura continua. O fim da entrada encerra o chat com código de saída `0` assim que a resposta
em andamento termina. Uma ação `test_finding` neste modo emite `session_request` e não inicia nada
até `{"type": "session", "do": "confirm"}`.

| Código de saída do `assay chat` | Significado |
| --- | --- |
| `0` | A conversa terminou (`/quit`, fim da entrada). |
| `2` | Execução desconhecida, ou a configuração combinada não tem um driver de `hunt` utilizável. |
| `130` | Ctrl-C (uma sessão aberta é desmontada sem replay). |

As rotas do chat (todas precisam do cookie, e `POST`/`PUT`/`DELETE` precisam do `Origin` exato):
`POST /api/chats {run}` (`201`, `422`), `GET /api/runs/<run>/chats` (cada conversa tem `title`, `started`, `cost_usd`), `GET /api/chats/<id>` (com `title` e `usage`: custo, passos e minutos em relação aos tetos),
`GET /api/chats/<id>/events` (SSE), `POST /api/chats/<id>/messages` (`text` e `context` opcional; `202`, `409`, `422`),
`POST /api/chats/<id>/continue`, `POST /api/chats/<id>/session/confirm|deny` (`202`, `409`),
`DELETE /api/chats/<id>/session`, `POST /api/chats/<id>/preferences/<n>/confirm|deny`.

## 13. Os logs da execução (`assay logs`) {#13-the-run-logs-assay-logs}

Toda execução grava um log estruturado e mascarado enquanto trabalha, em `findings.run/logs/` da pasta
da execução. Os arquivos brutos `tools/<tool>.log` e `.out` continuam como eram; o log acrescenta uma visão
linha a linha que pode ser lida durante a execução e filtrada depois.

### Os arquivos {#the-files}

- Um arquivo por fonte, `findings.run/logs/<source>.jsonl`: UTF-8, um registro JSON por linha, sempre
  acrescentado ao final, com flush por linha. As fontes são uma lista fechada de 14: `scan`, `trivy`, `trivy-image`,
  `gitleaks`, `trufflehog`, `semgrep`, `codeql`, `supply-chain`, `agent-config`, `docker`, `zap`, `nuclei`,
  `triage`, `fix-guide`, `hunter`. Uma fonte só tem arquivo quando produziu uma linha ou um evento.
- Um registro:

  ```json
  {"ts": "2026-11-20T14:03:22.123Z", "seq": 17, "source": "semgrep", "stream": "stdout",
   "level": "info", "line": "..."}
  ```

  `stream` é `stdout`, `stderr` ou `event`; `level` é `debug`, `info`, `warn` ou `error`;
  `seq` cresce de um em um por fonte, a partir de 1. Somente registros `event` podem ter `event` (`start`, `end`,
  `fail`, `skip`) e `rc`; somente o `hunter` tem `kind` (`box_cmd`, `box_out`, `tool_call`,
  `candidate`, `replay`, `driver`, `note`). O estado de uma fonte é o seu último `event`: `end` com
  `rc` 0 é `done` (Gitleaks e ZAP também contam `rc` 2), `fail` ou outro `rc` é `failed`,
  `skip` é `skipped`, um `start` sozinho em uma execução em andamento é `running`.
- Limites: uma linha é cortada em 8 192 caracteres (` ... [+<n> chars]`); um arquivo com 52 428 800 bytes
  termina com um registro `log truncated at 50 MB` e nada depois dele. Sequências ANSI e caracteres
  de controle (exceto tab) são removidos na gravação.
- `logs/live.json`, reescrito atomicamente a cada 2 s enquanto um processo grava:

  ```json
  {"v": 1, "pid": 4242, "host": "my-laptop", "kind": "scan",
   "started": "2026-11-20T14:03:20.001Z", "updated": "2026-11-20T14:03:22.123Z",
   "state": "running"}
  ```

  `kind` é `scan`, `hunt`, `triage` ou `fix-guide`; `state` é `running`, `done` ou `failed`. Uma
  execução está em andamento quando `state` é `running` e `updated` tem no máximo 10 s. Um marcador
  `running` mais antigo que isso, cujo `pid` não existe no mesmo host, é lido como `interrupted`.
- Mascaramento: toda linha passa pelo redactor da execução e pelo `mask_secrets` do próprio Assay antes de ser
  gravada (um bloco de chave privada em várias linhas vira `[REDACTED]` linha a linha). O stdout
  do TruffleHog e do Gitleaks, que imprime os valores dos segredos, nunca é gravado: o log guarda o
  stderr deles e um evento `stdout withheld: <n> lines (see tools/<tool>.out)`. No fim da execução,
  os arquivos são mascarados de novo com todos os valores que a execução aprendeu, também em um scan apenas com
  ferramentas estáticas; sem o Gitleaks, o registro de cobertura diz `secret masking limited: gitleaks not installed`. Um segredo
  que nada conhece e que aparece no stderr permanece no arquivo até essa passagem, dentro do
  `.assay/` do alvo.
- Se `logs/` não puder ser gravado, a execução continua com o mesmo código de saída, imprime um aviso e o
  registro de cobertura traz `live logs unavailable: <reason>`.

### Lendo os logs {#reading-them}

```bash
assay logs [<run>] [--repo .] [--source semgrep --source gitleaks] [--stream stderr]
           [--level warn] [--since 10m] [--json] [--list] [--follow]
```

`<run>` é um id de execução do `--repo`, uma pasta de execução ou um `findings.json`; sem ele, a execução mais nova que
tiver logs. A saída padrão intercala todas as fontes por `ts`, uma linha cada:
`HH:MM:SS.mmm <source> [stderr|WARN|ERROR] <line>` (sem marca para stdout simples). Caracteres de controle
são substituídos por U+FFFD e o `mask_secrets` roda novamente na saída.

| Flag | Significado |
| --- | --- |
| `--source <name>` | Somente esta fonte (pode repetir); um nome fora das 14 é um erro que as lista. |
| `--stream <s>` | `stdout`, `stderr` ou `event`. |
| `--level <l>` | Deste nível para cima: `debug`, `info`, `warn`, `error`. |
| `--since <t>` | `10m`, `90s`, `2h` antes de agora, ou um timestamp ISO (sem fuso significa UTC). |
| `--json` | Um registro por linha no stdout, no formato acima, e nada mais. |
| `--follow` | Imprime o que existe e depois cada nova linha até a execução terminar (veja abaixo). |
| `--list` | Uma linha por fonte com estado, número de linhas e bytes; com `--json`, `{run, live, sources: [{source, status, lines, bytes, started, ended, rc, truncated}]}`. |

Código de saída `0`, ou `2` para uma execução desconhecida, uma execução sem `logs/` (`run <id> has no logs (it ran
before live logs existed)`) ou um filtro inválido.

### Acompanhando uma execução: `assay logs --follow` {#following-a-run-assay-logs---follow}

`--follow` imprime o que os logs contêm e continua imprimindo novas linhas (apenas linhas completas) até a
execução terminar. Funciona em uma execução iniciada por outro terminal, pelo dashboard ou pelo `assay hunt`.

| Código de saída | Significado |
| --- | --- |
| `0` | A execução terminou `done` (também para uma execução que já tinha terminado: imprime tudo e sai). |
| `1` | A execução terminou `failed` ou `interrupted`, `logs/live.json` sumiu, ou um arquivo de fonte foi apagado ou recriado (o motivo vai para o stderr). |
| `2` | Uso: uma execução desconhecida, uma execução sem logs, um filtro inválido, ou nenhuma execução para acompanhar. |
| `130` | Ctrl-C. |

Sem `<run>`, `--follow` espera até 30 s por uma execução em andamento (o heartbeat mais novo) e sai com `2`
e `no run in progress` se nenhuma aparecer. `--follow --json` imprime um registro por linha e
nada mais, então um script pode consumi-lo via pipe.

### No dashboard: as abas Logs e Live {#in-the-dashboard-the-logs-and-live-tabs}

- **Logs** (`#/logs?run=<id>&source=semgrep&q=timeout&stream=stderr&level=warn`): as fontes de uma
  execução à esquerda (estado, linhas, bytes, duração), o visualizador à direita. O visualizador carrega uma
  fonte em páginas de 1 000 linhas, mantém no máximo 200 linhas na página qualquer que seja o tamanho (100 000
  linhas rolam suavemente), busca sem diferenciar maiúsculas de minúsculas com as ocorrências marcadas, filtra por
  stream e por nível (um piso), quebra linhas, pula para o próximo erro, copia as linhas filtradas
  (até 5 000) e baixa o arquivo mascarado como está no disco. As linhas são texto puro: sem
  marcação, sem ANSI.
- **Live** (`#/live`): abre a execução em andamento com o heartbeat mais novo, também uma iniciada pelo
  `assay scan` em outro terminal. Um ponto pulsante e o número `1` ficam ao lado de "Live" na
  navegação enquanto uma execução está em andamento (consultado a cada 3 s, não enquanto a aba do navegador está oculta).
  A aba mostra cada fonte com um estado ao vivo e o tempo decorrido, uma linha do tempo com uma barra por
  fonte (clique em uma barra para filtrar por ela), o fluxo intercalado com "follow" e "pause" e,
  para uma execução com o hunter, uma faixa Hunter: os comandos executados na box com suas saídas, as
  chamadas de ferramenta do modelo, os candidatos e os replays que os decidem, e o progresso do motor
  (passos e minutos em relação aos tetos). Uma conexão perdida reabre em 1 s, 2 s, 4 s (no máximo
  10 s) a partir do offset em bytes de cada fonte, então nenhuma linha se repete ou some. A
  sessão de teste confirmada do chat grava `live.json` com `kind: hunt` enquanto está aberta, então ela
  também aparece aqui.

As abas leem por estas rotas, todas somente leitura e sob as mesmas regras de cookie de sessão, `Host` e
`Origin` do restante do dashboard:

| Rota | Retorna |
| --- | --- |
| `GET /api/runs/<run>/logs` | `{run, live, sources: [{source, status, lines, bytes, started, ended, rc, truncated}]}` |
| `GET /api/runs/<run>/logs/<source>` | Uma página: `from` (byte, um início de linha), `limit` (1 a 5000, padrão 1000) ou `tail` (últimas N linhas); `{source, from, next, size, eof, lines}`; `422` para um intervalo inválido |
| `GET /api/runs/<run>/logs/<source>/download` | O `.jsonl` mascarado como anexo |
| `GET /api/runs/<run>/logs/stream?source=all&from=<source>:<offset>,...` | Server-sent events: `lines {source, from, next, lines}` (no máximo 200 linhas ou 64 KB), `status`, `live`, `reset {source}` (o cursor passou do fim de um arquivo recriado), `end {state}`; `422` para um `from` ou fonte inválidos, `429` acima de 8 streams abertos |
| `GET /api/live` | `{run, state, kind, started, updated}` da execução em andamento, ou `null` |
