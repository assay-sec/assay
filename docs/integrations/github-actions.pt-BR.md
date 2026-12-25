# GitHub Actions {#github-actions}

## Início rápido {#quick-start}

Copie [`examples/ci/github-actions.yml`](../../examples/ci/github-actions.yml) para
`.github/workflows/assay.yml`. A cada pull request, ele:

- apenas lê o código (dependências vulneráveis, secrets, SAST, arquivos de infraestrutura, cadeia de suprimentos);
  nunca compila nem inicia a sua aplicação e não precisa do socket do Docker;
- também faz o scan do commit de onde o pull request partiu, e falha somente pelo que o pull request
  introduz, de modo que a primeira execução não falha por anos de achados antigos;
- escreve um comentário e o mantém atualizado.

| Você quer | Defina |
| --- | --- |
| também iniciar a aplicação e testá-la (ZAP, Nuclei, scan de imagem) | `dast: "true"` e uma [receita `run`](../getting-started.md#6-assayyaml-and-the-dast-recipe) em `assay.yaml` |
| falhar também por achados antigos | `new-only: "false"` |
| outro limite, ou apenas relatar | `fail-on: critical`, ou `fail-on: never` |
| apenas algumas ferramentas | `tools: trivy,gitleaks` |
| comentários nas linhas alteradas | `comment-inline: "true"` e `review-file: assay-review.json`, e passe `review-file: ${{ steps.assay.outputs.review }}` para o `post-comment` |
| o relatório para baixar (HTML, texto, JSON) nos Artifacts da execução | `upload-report: "true"` |
| os achados na aba Security | `upload-sarif: "true"` e a permissão `security-events: write`; um repositório privado também precisa do GitHub Code Security ([detalhes](results.md#github)) |

`dast: "true"` compila e inicia o código da branch, por isso roda somente para quem já pode
fazer push no repositório: em `push`, `merge_group`, `schedule`, `workflow_dispatch` e `release`, e
em um pull request de uma branch do mesmo repositório. Um pull request de um fork e qualquer outro
evento continuam estáticos, com um aviso no log. O commit base recebe as mesmas ferramentas que o pull request, então
o DAST roda duas vezes ali.

A action baixa `ghcr.io/assay-sec/assay` na versão da tag. Para rodar uma imagem que você compilou, veja
[Como usar uma imagem compilada localmente](#using-a-locally-built-image).

## Situação {#status}

Situação: a action e os workflows abaixo foram executados uma vez em um runner real do GitHub (o "teste"
de 2026-11-22), em um repositório privado, em quatro execuções de um pull request descartável. A maior parte do que esta página
diz sobre o comportamento do GitHub está confirmada (tabela abaixo); o restante ainda está **não confirmado** e é
listado depois dela. Os inputs `dast` e `new-only` vieram depois do teste.

### Verificado em um runner real {#verified-on-a-real-runner}

| O quê | Resultado |
| --- | --- |
| Build da imagem | `docker/assay/Dockerfile` compila dentro do job em `ubuntu-latest` |
| Scan completo do próprio repositório do Assay | 5 min 44 s, 434 achados; o exit `1` do gate chegou ao job |
| Login do bot | `github-actions[bot]`: o `bot-login` padrão do `post-comment` está correto |
| Gate somente de novos | com `baseline`, o job reportou `gate failed (new-only vs base): 1 new finding(s) at or above high` em vez de falhar pelo repositório inteiro |
| Upsert do comentário | o comentário é publicado com o marcador e **atualizado, não duplicado**, por um segundo push (mesmo id de comentário, um comentário inline, uma review) |
| Comentário inline | caiu na linha alterada correta |
| `paths.exclude` no head do PR | um `assay.yaml` no head excluindo o arquivo plantado foi ignorado e reportado (`Scope: ignored from the repository's assay.yaml: exclude ...`); o achado continuou aparecendo |
| Check run | publicado como `neutral` com "Advisory: this check does not block the merge"; 54 annotations (mais que as 50 por requisição, então o `PATCH` de acréscimo funciona) no nível `warning` (o padrão consultivo) |
| Permissões | `checks: write` é a que o `post-check` precisa; o token do job mostrou Checks: write, Contents: read, PullRequests: write |
| Severidade | um secret médio (`github-pat`) não faz `--fail-on high` falhar, por design |
| Todas as ferramentas padrão, incluindo DAST (segundo teste) | com `tools: ""`, `no-verification: "true"` e uma receita `run` em `config`, Trivy (sca, iac, image), Gitleaks, TruffleHog, Semgrep, supply chain, agent config, ZAP (baseline e AJAX spider) e Nuclei rodaram todos dentro do job: o Assay, em seu contêiner, controla os contêineres das ferramentas pelo socket do Docker do runner. 17 min no total, 1009 achados, 18 do DAST; o disco foi de 15 GB para 5.8 GB livres. O workflow e a aplicação vulnerável estão em [`examples/action-full-trial/`](../../examples/action-full-trial/README.md) |

O teste também encontrou quatro defeitos, já corrigidos: o número da linha era mascarado quando o
nome do arquivo continha `secret`, `token` ou `password`; a ordem da lista New; a assimetria
do scan de histórico entre o clone base e o workspace (a receita agora roda
`git fetch "$GITHUB_WORKSPACE" '+refs/remotes/origin/*:refs/remotes/origin/*'` depois do clone base,
e `--history-refs all|head` existe); e `review-file` sem `diff-file` agora é rejeitado cedo.

Ainda **não confirmado** (não executado no GitHub):

- sqlmap em um runner (opt-in; sua árvore não está na imagem);
- um pull request de um fork (permissões do token, a proteção contra fork do `post-comment`);
- remover `pull-requests: write` (a mensagem 403);
- `fail-on: never`;
- `upload-sarif: "true"`: o Code Scanning em um repositório privado precisa do GitHub Advanced Security,
  que estava desligado no teste;
- se uma conclusão `neutral` em um check **obrigatório** deixa o merge passar;
- o Check run nas receitas `workflow_run` e `pull_request_target`;
- a action com a imagem baixada de `ghcr.io`.

## Opção A: a composite action {#option-a-the-composite-action}

```yaml
name: security
on: pull_request
permissions:
  contents: read
  security-events: write
jobs:
  assay:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: assay-sec/assay@v0.1.0
        with:
          fail-on: high
```

- `fetch-depth: 0` permite que o scan de secrets leia o histórico.
- `security-events: write` é exigida pelo upload para o Code Scanning. O Code Scanning em um repositório
  privado precisa do GitHub Advanced Security; em um público é gratuito. Sem ele, defina
  `upload-sarif: "false"` e arquive o arquivo em vez disso.
- Um pull request de um fork roda com um token somente de leitura, então o upload para o Code Scanning pode falhar
  ali (não confirmado: não executado em um fork); para forks, defina `upload-sarif: "false"` e arquive o arquivo.

### Inputs {#inputs}

| Input | Padrão | Efeito |
| --- | --- | --- |
| `fail-on` | `high` | limite do gate: `critical`, `high`, `medium`, `low`, `info`, `never` |
| `upload-sarif` | `false` | defina `true` para enviar o SARIF ao Code Scanning (exige `security-events: write`), também quando o gate falha |
| `upload-report` | `false` | `true` grava `report.html`, `report.txt` e `report.json` em `assay-report/`, mostra o texto no resumo do job e envia os três, junto com `findings.json` e `findings.sarif`, como um artifact da execução, também quando o gate falha. Todos que podem ler o repositório podem baixá-lo |
| `report-name` | `assay-report` | nome desse artifact; dois jobs de uma mesma execução precisam de dois nomes |
| `dast` | `false` | `true` também inicia a aplicação e roda ZAP, Nuclei e o scan de imagem: monta o socket do Docker e usa a receita `run` do repositório. Ignorado, com um aviso, para um pull request de um fork e para qualquer evento que não seja `push`, `merge_group`, `schedule`, `workflow_dispatch`, `release` e os eventos de pull request do mesmo repositório |
| `new-only` | `true` | em um pull request (ou em uma merge queue), faz primeiro o scan do commit base com `assay scan --baseline-ref` e aplica o gate somente ao que a mudança introduz. Precisa de `fetch-depth: 0`. Sem efeito em outros eventos ou quando `baseline` está definido |
| `config` | vazio | caminho do `assay.yaml` relativo ao workspace (vazio usa o que está na raiz do alvo) |
| `tools` | vazio | ferramentas separadas por vírgula, por exemplo `trivy,gitleaks` (vazio usa o conjunto padrão da imagem) |
| `baseline` | vazio | `findings.json` da execução base, relativo ao workspace: o gate passa a cobrir somente o que o pull request introduz (`assay scan --baseline`). Um caminho absoluto ou com `..` faz o step falhar com exit `2` |
| `no-repo-scope` | vazio | `true` passa `--no-repo-scope`: ignora `paths.include`, `paths.exclude` e `paths.skip` do `assay.yaml` do repositório escaneado. Com `baseline` definido, somente as entradas que a execução base registrou são mantidas, mesmo quando este input está vazio (veja [Modelo de ameaças](#threat-model)); um valor diferente de `true` ou `false` faz o step falhar com exit `2` |
| `untrusted-repo-config` | vazio | `true` passa `--untrusted-repo-config`, para uma execução sem `baseline`: o estreitamento por `paths`, `tools` e `fail_on` do repositório são ignorados, e Gitleaks, Semgrep, Trivy e TruffleHog iniciam sem os arquivos de configuração e de ignore do repositório onde eles permitem isso (veja [Modelo de ameaças](#threat-model)). Com `baseline` definido, isso já é o padrão. Um valor diferente de `true`/`false` faz o step falhar com exit `2` |
| `trust-repo-recipe` | vazio | `true` passa `--trust-repo-recipe`: usa a receita `run` do próprio `assay.yaml` do repositório ou de um arquivo `config:` dentro do workspace. Sem isso, essa receita não é usada e as ferramentas dinâmicas ficam `skipped: untrusted recipe`. Ele compila e executa o código do pull request com o socket do Docker: veja [Modelo de ameaças](#threat-model). Um valor diferente de `true`/`false` faz o step falhar com exit `2` |
| `trust-repo-tool-config` | vazio | `true` passa `--trust-repo-tool-config`: com `baseline`, continua respeitando o `.gitleaks.toml`, o `.trivyignore` e similares do repositório. Somente o autor do workflow pode defini-lo. Junto com `untrusted-repo-config: true`, o step falha com exit `2` antes do scan |
| `comment-file` | vazio | onde o `assay pr-comment` grava o comentário do pull request (markdown), relativo ao workspace. A action o grava e nunca o publica |
| `comment-config`, `comment-mode`, `comment-inline`, `comment-max-inline`, `comment-min-severity`, `diff-file`, `review-file` | vazio | as configurações de comentário e de comentários inline, veja [abaixo](#the-actions-comment-inputs-and-outputs) |
| `rdjson-file` | vazio | onde o `assay scan --rdjson` grava os achados no formato `rdjson` do reviewdog, relativo ao workspace (um caminho absoluto ou `..` falha com exit `2` antes do scan). Com `baseline`, contém somente os achados novos. A action nunca executa o reviewdog, veja [reviewdog](#reviewdog-post-the-findings-with-reviewdog) |
| `check-file`, `check-name`, `check-blocking`, `check-min-severity`, `check-max-annotations` | vazio | o corpo do Check run, veja [Check runs](#check-runs-annotations-on-the-pull-request-post-check) |
| `history-refs` | vazio | `all` (o mesmo que vazio) ou `head`: quais refs o scan de secrets lê, veja [As mesmas refs nos scans de base e de head](#same-refs-in-the-base-and-head-scans). Em um pull request com `new-only`, vazio significa `head` e `all` falha com exit `2`. Outro valor faz o step falhar com exit `2` |
| `no-verification` | vazio | `true` passa `--no-verification`: o TruffleHog não contata um provedor para verificar as credenciais que encontra. A verificação envia a credencial encontrada ao seu provedor, então use `true` para pull requests não confiáveis e para execuções de teste. Vazio ou `false` mantém a verificação ligada (o padrão); outro valor faz o step falhar com exit `2` |
| `trivy-offline` | vazio | `true` passa `--trivy-offline`: o Trivy não consulta o Maven Central. Use quando um projeto Java terminar incompleto (exit `3`) porque o Maven Central respondeu 429; dependências Java transitivas podem então passar despercebidas. Outro valor faz o step falhar com exit `2` |
| `docker-socket` | `false` | defina `true` para montar `/var/run/docker.sock` no contêiner do scanner (necessário somente para estágios dinâmicos / builds de contêiner; deixe `false` para execuções somente estáticas e pull requests não confiáveis) |
| `image` | `ghcr.io/assay-sec/assay:0.1.0` | imagem a executar |

### Outputs {#outputs}

| Output | Valor |
| --- | --- |
| `findings` | caminho do `findings.json` no workspace (vazio quando o scan não gravou nenhum) |
| `sarif` | caminho do `findings.sarif` no workspace (vazio quando o scan não gravou nenhum) |
| `report` | a pasta `assay-report` no workspace (vazio sem `upload-report`) |
| `rdjson` | caminho do arquivo `rdjson` no workspace (vazio quando nenhum foi gravado) |
| `exit-code` | o código de saída do scan: 0 passou, 1 gate falhou, 2 uso, 3 incompleto, 4 erro interno |
| `comment` | caminho do arquivo de comentário no workspace (vazio quando nenhum foi gravado) |
| `review` | caminho do arquivo de comentários inline (`review.json`) no workspace (vazio quando nenhum foi gravado) |
| `comment-exit-code` | código de saída do `assay pr-comment`, somente quando ele falhou |
| `check` | caminho do corpo do Check run (`check.json`) no workspace (vazio quando nenhum foi gravado) |
| `check-exit-code` | código de saída do `assay pr-check`, somente quando ele falhou |

A action não tem input para o idioma do relatório, hunting, triagem ou configurações de modelo. Para esses, use o
workflow simples com `run:`.

### Como funciona {#how-it-works}

A action é `composite`, não `docker`, para poder montar o socket do Docker do runner quando `dast`
pede. Ela executa `docker run -v $GITHUB_WORKSPACE:/src <image> scan /src --out /src/findings.json
--sarif /src/findings.sarif --fail-on <fail-on> --static-only` (mais `--baseline-ref` em um pull
request, e `--config` e `--tools` quando definidos; com `dast: "true"` o socket substitui
`--static-only`), registra o código de saída, envia o SARIF com
`github/codeql-action/upload-sarif@1bd86f2fdb4b86187fa4059f16f31a3202acc9ea` (v4.39.4, fixado no commit; categoria `assay`) em um step que roda
`always()`, e um último step sai com o código de saída do scan. Assim, um gate que falha ainda preenche o Code Scanning. Os arquivos
são gravados no workspace como root.

`upload-report: "true"` arquiva os relatórios, o `findings.json` e o SARIF. Para guardar também a saída bruta
das ferramentas, arquive-a em um step posterior (ele roda mesmo quando o gate falha):

```yaml
      - uses: assay-sec/assay@v0.1.0
        id: assay
      - if: always()
        uses: actions/upload-artifact@v4
        with:
          name: assay
          path: |
            findings.json
            findings.sarif
            findings.run/
```

### Quais ferramentas rodam na Action {#which-tools-run-in-the-action}

`tools:` é uma **restrição, não um acréscimo**. Um `tools:` vazio roda o conjunto padrão da imagem
(`ASSAY_DEFAULT_TOOLS` em `docker/assay/Dockerfile`: trivy, gitleaks, trufflehog, semgrep, zap, nuclei,
supply-chain, agent-config, zizmor). Uma lista como `tools: trivy,gitleaks` roda somente essas, e toda ferramenta que você
não listou aparece na cobertura como `skipped: disabled`. **Um `tools:` vazio é o padrão
recomendado.** A imagem deixa o **CodeQL de fora de propósito**: seu bundle é grande e sua licença é gratuita somente
para open source e pesquisa, então ele nunca roda a menos que você o nomeie e o forneça.

| Ferramenta | Roda por padrão na imagem | O que mais precisa | Cobertura quando não roda |
| --- | --- | --- | --- |
| Trivy (SCA, IaC) | sim | nada | `skipped: disabled` quando não está em `tools` |
| Gitleaks | sim | nada | `skipped: disabled` quando não está em `tools` |
| TruffleHog | sim | a verificação envia a credencial encontrada ao seu provedor; defina `no-verification: "true"` para pull requests não confiáveis e execuções de teste | `skipped: disabled` quando não está em `tools` |
| Semgrep | sim | nada | `skipped: disabled` quando não está em `tools` |
| zizmor (auditoria de workflows do GitHub Actions, kind `iac`) | sim | nada: roda offline (`--offline`), sem chamada à API do GitHub e sem token, e somente quando o repositório tem `.github/workflows/*.yml`, `action.yml` ou um arquivo do Dependabot | `skipped: no GitHub Actions workflow, action or Dependabot file in the target`, ou `skipped: disabled` quando não está em `tools` |
| Opengrep (opt-in, kind `sast`) | não | nomeie-o em `tools` e use uma imagem ou um runner onde `assay install --tools opengrep` foi executado; licença das regras em [primeiros passos](../getting-started.md) | `skipped: disabled` (o padrão), ou `failed: opengrep is not installed` / `failed: opengrep rules are not installed; run assay install --tools opengrep` |
| Checkov, kube-linter (opt-in, kind `iac`) | não | nomeie-os em `tools` e use um runner onde `assay install --tools checkov,kube-linter` foi executado (o Checkov é um venv de 140 MB, por isso não estão na imagem) | `skipped: disabled` (o padrão), `skipped: no Kubernetes, Terraform, CloudFormation or pipeline file in the target`, ou `failed: checkov is not installed; run assay install --tools checkov` |
| supply-chain, agent-config | sim | nada | `skipped: disabled` quando não está em `tools` |
| ZAP, Nuclei, scan de imagem do Trivy | não: `dast: "true"` (estágio dinâmico) | uma receita run (`run:` em `assay.yaml`); com os inputs detalhados em vez de `dast`, `docker-socket: "true"` e também `trust-repo-recipe: "true"` ou um config fora do workspace | `skipped: static scan only (--static-only)`, `skipped: no run recipe`, `skipped: untrusted recipe`, ou `skipped: docker socket not mounted` |
| CodeQL | não | nomeie-o em `tools` e coloque o bundle do CodeQL no runner ou em uma imagem customizada; leia antes a nota sobre a licença em [primeiros passos](../getting-started.md) | `skipped: disabled` (o padrão), ou `failed: ...` quando nomeado mas não instalado |

O que a cobertura diz quando uma ferramenta não roda:

- `skipped: disabled`: não está na lista `tools`, desativada pelo `assay.yaml` ou por `--only`. Nada deu
  errado, a ferramenta não foi solicitada. O código de saída não é afetado.
- `skipped: no run recipe`: ZAP, Nuclei e scans de imagem precisam de uma receita que inicie o que será testado.
  Sem ela, são pulados e o código de saída não é afetado.
- `failed: ...`: a ferramenta foi tentada e não pôde rodar (não instalada, tempo esgotado, erro). Isso torna o
  código de saída `3` quando o gate não falhou (veja [Códigos de saída](#exit-codes)).

### Como usar uma imagem compilada localmente {#using-a-locally-built-image}

Para uma alteração sua, ou um registry que o runner alcance, compile a imagem a partir de um checkout deste repositório, uma vez, em um runner que você controla:

```bash
docker build -f docker/assay/Dockerfile -t assay:local .
```

e aponte o input `image` para a tag local:

```yaml
      - uses: assay-sec/assay@v0.1.0
        with:
          image: assay:local
```

Isso funciona em um runner self-hosted que já tem `assay:local`. Em um runner hospedado, `uses:
./path` precisa estar dentro do workspace, que a action então escaneia como `/src`, de modo que o checkout do
próprio Assay também seria escaneado; use a Opção B nesse caso. A imagem precisa ser compilada antes do step
da action, e essa combinação (`image: assay:local` com o `uses: ./` do próprio checkout) é a que o teste executou em `ubuntu-latest`.

## Feedback no pull request: falhe somente pelo que o PR introduz, e comente {#pull-request-feedback-fail-only-for-what-the-pr-introduces-and-comment}

`assay scan --baseline` compara o pull request com uma execução base: o código de saída cobre somente os
achados que o pull request introduz (um id que a base não tinha, uma severidade que subiu, um secret
que se tornou `confirmed`). `assay pr-comment` grava o comentário (gate, achados novos, corrigidos e
inalterados, principais riscos, lacunas de cobertura) em markdown e, quando recebe o diff do pull request, os
comentários inline para os achados novos em linhas alteradas (`review.json`). **O Assay nunca publica
nada e nunca detém um token.** A sub-action separada `post-comment` publica o que os arquivos dizem,
usando somente o `GITHUB_TOKEN` do próprio workflow.

> **Situação: executado uma vez em um GitHub real, parcialmente confirmado.** Os testes usam um `docker` falso e um
> `gh` falso; o teste real (veja [Verificado em um runner real](#verified-on-a-real-runner)) confirmou o login
> do bot do Actions, o upsert e um comentário inline em uma linha alterada. As permissões do token em
> pull requests de fork, os limites de taxa (rate limits) e as mensagens de falha ainda vêm da documentação e estão
> **não confirmados**.

### Referência da configuração `comment:` {#the-comment-config-reference}

O comentário é apenas apresentação: nenhum valor de `comment` muda o `findings.json`, o gate ou qualquer
código de saída. Defina as chaves com flags do `assay pr-comment`, um bloco `comment:` em um arquivo YAML ou os
inputs da action.

| Chave | Padrão | Intervalo | Efeito |
| --- | --- | --- | --- |
| `mode` | `always` | `always`, `on-failure`, `never` | `never` não grava nada. `on-failure` com o gate aprovado grava um corpo silencioso de 4 linhas que apenas atualiza um comentário existente; um gate que falhou ou ficou incompleto grava o corpo completo |
| `title` | `Assay` | 1 a 60 de `A-Za-z0-9 _.:/()-` | o título `## <title>: <gate>` |
| `id` | `assay` | `^[a-z0-9][a-z0-9-]{0,31}$` | o marcador `<!-- assay-pr-comment:<id> -->` (o padrão `assay` grava `<!-- assay-pr-comment -->`); dê a cada um de dois comentários no mesmo pull request o seu próprio |
| `max_chars` | `60000` | 1000 a 65536 | o corte, removendo seções inteiras |
| `min_severity` | `info` | `critical` a `info` | a menor severidade nas listas; as contagens continuam completas |
| `include` | todas as seções | `new`, `fixed`, `changed`, `top`, `gaps`, `suppressed`, `noise`, `intel` | as seções exibidas; o marcador, o gate, o motivo e as contagens sempre aparecem |
| `only_new` | não definido | `true`, `false` | não definido mantém Top risks sobre todos os achados ativos; `true` limita Top risks e o bloco de ruído ao que o pull request introduziu (Top risks deixa de fora o que New lista); `false` amplia o bloco de ruído |
| `collapse_noise` | `true` | booleano | `false` lista o provável ruído nas seções normais |
| `links` | `true` | booleano | `false` grava os ids de intel como texto puro |
| `inline` | `false` | booleano | comentários inline para achados novos em linhas alteradas (precisa de um diff) |
| `max_inline` | `10` | 1 a 25 | o teto de comentários inline; o restante é contado em `left_out.over_cap` |
| `inline_min_severity` | `high` | `critical` a `info` | a menor severidade comentada inline |
| `inline_scope` | `added` | `added`, `diff` | somente linhas que o pull request adicionou, ou linhas adicionadas e de contexto |
| `group_by_rule` | `true` | booleano | um comentário por regra e arquivo, na linha mais baixa, listando os outros locais |

Uma chave desconhecida, um tipo errado ou um valor fora do intervalo resulta em exit `2`, nomeando o arquivo e a chave.

**Quem pode definir o quê (a regra de confiança).** O `assay.yaml` do repositório escaneado é o do head do
pull request, e o autor dele o controla. Por isso, o bloco `comment:` ali só pode tornar o comentário
**mais verboso**: um `min_severity` ou `inline_min_severity` menor, ou seções extras em `include`.
Qualquer outra chave vinda dele (`mode: never`, um limite mais alto, `inline: true`, um teto maior) é ignorada
com um aviso no stderr, `repository config: comment.<key> ignored: only the user config, a flag or
--comment-config can set it`. Um pull request, portanto, não consegue esconder o que introduziu nem inundar a
review com comentários.

| Fonte, da mais forte para a mais fraca | Confiável | Observações |
| --- | --- | --- |
| uma flag ou input da action | sim | uma flag fixa a sua chave: o repositório não consegue alterá-la |
| `--comment-config FILE` (input `comment-config`) | sim | somente o seu bloco `comment:` é lido, então uma cópia do `assay.yaml` da branch base funciona |
| `~/.assay/config.yaml` | sim | não está presente dentro do contêiner da action |
| o `assay.yaml` do repositório | somente para ser mais verboso | veja acima |
| o padrão | | |

`assay config --show` lista todas as chaves `comment.*` e de onde cada uma veio.

**Exemplos.**

Somente resumo (o padrão, nada a definir), mas silencioso quando o gate passa:

```yaml
comment:
  mode: on-failure
```

Comentários inline com um teto de 5, somente para `critical` e `high`, em um arquivo que o workflow obtém da
branch base:

```yaml
comment:
  inline: true
  max_inline: 5
  inline_min_severity: high
  inline_scope: added
```

Config da **ref base**, de modo que o pull request não consiga mudar **o arquivo** (o workflow abaixo faz
isso com `git show` e depois passa `comment-config: .assay/base-assay.yaml`; veja o
[modelo de ameaças](#threat-model) para saber o que isso não cobre):

```bash
git show "$BASE_SHA:assay.yaml" > .assay/base-assay.yaml 2>/dev/null || : > .assay/base-assay.yaml
assay pr-comment .assay/findings.json --comment-config .assay/base-assay.yaml --out comment.md
```

### Os inputs e outputs de comentário da action {#the-actions-comment-inputs-and-outputs}

| Input | Flag que ele passa | Efeito |
| --- | --- | --- |
| `comment-file` | `--out` | onde o markdown é gravado |
| `comment-config` | `--comment-config` | o arquivo de configuração confiável (nunca um arquivo que o pull request controla) |
| `comment-mode` | `--mode` | `always`, `on-failure` ou `never` |
| `comment-inline` | `--inline` / `--no-inline` | `true` ou `false` |
| `comment-max-inline` | `--max-inline` | 1 a 25 |
| `comment-min-severity` | `--min-severity` | `critical`, `high`, `medium`, `low` ou `info` |
| `diff-file` | `--diff` | o diff do pull request, obtido com `git diff` |
| `review-file` | `--review-json` | onde os comentários inline são gravados. Precisa de `diff-file`, exceto em um pull request com `new-only`: sem ele, o step falha antes do scan com `::error::review-file needs diff-file` e exit `2` |

Inputs vazios não adicionam flag. Um caminho absoluto, com `..` ou que contenha um caractere de controle
(incluindo quebra de linha), ou um valor fora da lista, faz o step falhar com exit `2` antes de o scan rodar.
Outputs: `comment` e `review` (caminhos no workspace, vazios quando nada foi gravado) e
`comment-exit-code` (definido somente quando o `assay pr-comment` falhou). A action não tem input de token e
nunca chama a API do GitHub.

### Publicação: a sub-action `post-comment` {#posting-the-post-comment-sub-action}

```yaml
      - uses: assay-sec/assay/post-comment@v0.1.0
        if: always()
        with:
          comment-file: ${{ steps.assay.outputs.comment }}
          review-file: ${{ steps.assay.outputs.review }}
          commit-id: ${{ github.event.pull_request.head.sha }}
```

Ela precisa de `permissions: pull-requests: write` e somente de `gh`, `jq` e o token do workflow (`github-token`,
padrão `${{ github.token }}`, passado ao único step que publica por meio do ambiente dele e nunca
impresso). Ela não faz checkout de nada, não executa nenhuma imagem Docker nem código do pull request, e lê
somente os dois arquivos que recebe (arquivos regulares dentro do workspace, sem symlinks).

| Input | Padrão | Efeito |
| --- | --- | --- |
| `comment-file`, `review-file` | vazio | os arquivos a publicar; relativos ao workspace, ou absolutos dentro dele (os outputs da action são absolutos) |
| `github-token` | `${{ github.token }}` | a única credencial |
| `pr-number` | o número do pull request do evento | precisa ser composto de dígitos, senão nada é publicado |
| `commit-id` | o head sha do evento | o commit ao qual os comentários inline são anexados (senão, o `commit_id` do arquivo) |
| `head-repo` | o repositório head do evento | proteção contra fork, veja abaixo |
| `bot-login` | `github-actions[bot]` | de quem os comentários podem ser editados (padrão confirmado em um runner real) |
| `id` | `assay` | o id do marcador da nota de falha |
| `exit-code`, `comment-exit-code` | vazio | os outputs da action; um exit `2` sem arquivo de comentário publica a nota de falha |

- **Resumo**: lista os comentários de issue do pull request, encontra aquele cuja primeira linha é o marcador
  **e** cujo autor é `bot-login` (padrão `github-actions[bot]`, confirmado em um runner real: defina o input
  se os seus comentários vierem de outro login) e o edita; caso contrário, cria um. Um corpo silencioso
  (`<!-- assay-quiet -->` na linha 2) apenas edita um comentário existente.
- **Comentários inline**: um `POST` por comentário, com upsert pelo marcador `<!-- assay-inline:<id> -->`
  mais o caminho e a linha: nada acontece quando o mesmo comentário já está lá, um corpo editado recebe
  patch, um comentário que mudou de lugar (ou está desatualizado) é criado de novo. **Comentários inline
  obsoletos nunca são apagados, ocultados ou respondidos.** Um `422` ou `403` em um comentário é um aviso e não
  faz o step falhar. As requisições são espaçadas (`ASSAY_POST_DELAY`, um segundo entre gravações) para ficar longe
  do rate limit secundário do GitHub.
- **Arquivos inválidos**: sem marcador na primeira linha, mais de 65 536 caracteres, um caractere de controle
  (NUL, ESC, ...) em um corpo, mais de 25 comentários inline, um `side` diferente de `RIGHT`, uma `line`
  que não é um inteiro de 1 a 10 000 000 ou um corpo sem o seu marcador resulta em exit `1` com
  `invalid comment file: <reason>` e nenhuma chamada de API. Isso verifica o **formato**, não se o
  conteúdo é verdadeiro: veja o [modelo de ameaças](#threat-model).
- **Permissão ausente**: um `403` no resumo resulta em exit `1` com `post-comment needs
  pull-requests: write`; o mesmo vale para uma execução em que toda gravação inline foi recusada com `403` (um
  token somente de leitura só com `review-file`). O texto que a API devolve é impresso em uma única linha com `::`
  neutralizado, para que não possa iniciar um comando de workflow.
- **Forks**: quando `head-repo` (padrão `github.event.pull_request.head.repo.full_name`) não é este
  repositório, ou está vazio, a API nunca é chamada; o step grava um aviso e acrescenta o comentário
  ao resumo do job.
- **Um pull request que quebra a config**: se o `assay.yaml` do head for um YAML inválido, estiver aninhado
  tão profundamente que o parser desista, ou tiver mais de 1 MiB, `assay scan` e `assay pr-comment` saem com `2`
  (eles falham fechados, nunca com um traceback) e o job **falha de forma visível**; o step de comentário reporta
  `assay pr-comment failed with exit 2`. Passe `exit-code` e `comment-exit-code` para a sub-action
  e, sem arquivo de comentário, ela publica ou atualiza uma nota curta e fixa, `Assay: could not build the comment`,
  com um link para a execução, sob o mesmo marcador: **ela substitui um comentário anterior de "passed"**
  (um step de comentário que falhou com qualquer código diferente de zero, ou um exit `2` do scan, a publica). A nota
  é montada somente a partir de valores confiáveis, nunca lê a config do head e não nomeia uma causa:
  o log da execução nomeia. Um diff apenas grande demais **não** é uma falha: veja
  [`--diff`](cli.md#inline-comments---diff---base---review-json).
- **Um `assay.yaml` que é symlink** no head é seguido, como qualquer outra leitura da config do repositório
  por `assay scan` e `assay config` (dentro do contêiner ele só alcança os arquivos do
  contêiner, e somente a primeira linha de um erro de YAML é impressa). A regra de `comment:` acima se aplica a
  ele sem mudanças.

### Um workflow completo: resumo e comentários inline {#a-full-workflow-summary-and-inline-comments}

O [início rápido](#quick-start) faz isso com `new-only`, em menos linhas. Use o workflow abaixo quando
precisar do seu próprio scan base, por exemplo um `findings.json` mantido como artifact e compartilhado por muitos
pull requests.

O commit base é escaneado com `--fail-on never` em um clone real separado (não um `git worktree`,
cujo arquivo `.git` aponta para fora da pasta montada no contêiner, de modo que o scan de histórico
seria silenciosamente pulado); ele fica em `$RUNNER_TEMP`, fora do workspace escaneado. A execução base é
copiada para `.assay/`, que o Assay nunca escaneia. É feito checkout do commit head do pull request, não do
merge commit, para que os números de linha dos achados sejam os do `commit_id` no qual os comentários são
publicados. O diff é o diff de três pontos a partir da base, o mesmo que o GitHub mostra. Um scan base que falhe
com qualquer código diferente de 0 ou 3 interrompe o job.

```yaml
name: pr-feedback
on: pull_request
permissions:
  contents: read
  security-events: write
  pull-requests: write
jobs:
  assay:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          fetch-depth: 0
      - name: Scan the base commit and prepare the inputs
        env:
          IMAGE: ghcr.io/assay-sec/assay:0.1.0
          BASE_SHA: ${{ github.event.pull_request.base.sha }}
          HEAD_SHA: ${{ github.event.pull_request.head.sha }}
        run: |
          # Um clone real, não `git worktree add`: o arquivo .git de uma worktree aponta para um caminho do host
          # que o contêiner não enxerga, e o scan base perderia o histórico do git.
          git clone --quiet --no-hardlinks "$GITHUB_WORKSPACE" "$RUNNER_TEMP/base"
          # `git clone` copia somente as branches do workspace, não as refs de rastreamento remoto, e
          # Gitleaks e TruffleHog leem todas as refs. Sem esta linha, o scan do head vê o histórico
          # de todas as branches remotas e o scan base apenas o desta, então um secret que existe só em
          # outra branch é reportado como novo em todo pull request.
          git -C "$RUNNER_TEMP/base" fetch --quiet "$GITHUB_WORKSPACE" \
            '+refs/remotes/origin/*:refs/remotes/origin/*'
          git -C "$RUNNER_TEMP/base" checkout --quiet "$BASE_SHA"
          code=0
          docker run --rm -v "$RUNNER_TEMP/base:/src" -v /var/run/docker.sock:/var/run/docker.sock \
            "$IMAGE" scan /src --out /src/findings.json --fail-on never || code=$?
          # 3 significa que uma ferramenta do scan base não pôde rodar: o scan do PR então conta os achados
          # dessa ferramenta como novos. Qualquer outra falha (2: uso) precisa parar o job, não se esconder.
          if [ "$code" -ne 0 ] && [ "$code" -ne 3 ]; then
            echo "::error::base scan failed with exit $code"
            exit "$code"
          fi
          mkdir -p .assay/base
          cp "$RUNNER_TEMP/base/findings.json" .assay/base/findings.json
          # O arquivo de config do comentário vem do commit base. O pull request não consegue mudar esse
          # arquivo, mas com `on: pull_request` pode mudar ESTE workflow (veja o modelo de ameaças).
          git show "$BASE_SHA:assay.yaml" > .assay/base-assay.yaml 2> /dev/null || : > .assay/base-assay.yaml
          git diff --no-color --no-ext-diff --no-textconv --src-prefix=a/ --dst-prefix=b/ -M \
            "$BASE_SHA...$HEAD_SHA" > .assay/pr.diff
      - uses: assay-sec/assay@v0.1.0
        id: assay
        with:
          fail-on: high
          baseline: .assay/base/findings.json
          comment-file: .assay/comment.md
          comment-config: .assay/base-assay.yaml
          comment-inline: "true"
          comment-max-inline: "10"
          diff-file: .assay/pr.diff
          review-file: .assay/review.json
      - name: Post the comment
        if: always()
        uses: assay-sec/assay/post-comment@v0.1.0
        with:
          comment-file: ${{ steps.assay.outputs.comment }}
          review-file: ${{ steps.assay.outputs.review }}
          commit-id: ${{ github.event.pull_request.head.sha }}
          exit-code: ${{ steps.assay.outputs.exit-code }}
          comment-exit-code: ${{ steps.assay.outputs.comment-exit-code }}
```

- **Texto não confiável**: o título, o nome da branch e o corpo do pull request nunca são usados em um script
  `run:` acima; os valores chegam aos scripts somente por `env:`. Mantenha assim no seu próprio workflow.
- **Falhas do step de comentário**: o step de comentário roda mesmo quando o gate falhou. Se o próprio `assay pr-comment`
  falhar (exit 2), o job falha mesmo que o gate tenha passado; isso é deliberado, um comentário
  ausente não deve passar despercebido.
- **Arquivos obsoletos**: antes do scan, a action apaga `findings.json`, `findings.sarif` e os arquivos de
  comentário, review e check, para que um arquivo commitado pelo pull request nunca seja lido como o
  resultado de um scan que falhou. Quando o código de saída do scan é `2` (ou qualquer coisa além de `0`, `1` e `3`)
  ou o step de comentário falhou, o `post-comment` ignora os dois arquivos e publica a nota fixa.
- **Qual comentário é editado**: pelo marcador na primeira linha e pelo login do autor, nunca
  `gh pr comment --edit-last`, que edita o último comentário do mesmo usuário, não necessariamente
  o do Assay. Um segundo comentário por pull request (um monorepo) precisa do seu próprio `id`.
- **Custo**: dois scans por execução. Manter o `findings.json` da branch padrão como artifact e
  passá-lo como `baseline` evita o segundo scan; como armazená-lo fica a cargo do workflow.
- **Base incompleta**: uma ferramenta que falhou ou foi pulada na base faz seus achados contarem como novos, e
  o `assay scan` avisa isso no stderr.
- **Tamanho**: o comentário é cortado em 60 000 caracteres por padrão (`max_chars`, até os 65 536 do GitHub)
  removendo seções inteiras; o resultado completo permanece em `findings.json`. Cada corpo inline é cortado em
  1 500 caracteres. Somente achados `sast`, `iac` e `secret` com uma linha no alvo podem ser
  inline; o restante fica no resumo. Um diff com mais de 5 000 arquivos ou 20 MB custa apenas os comentários
  inline (o resumo diz `Inline comments skipped: ...`). Faça o scan da raiz do repositório: os caminhos no
  diff são relativos a ela.

### As mesmas refs nos scans de base e de head {#same-refs-in-the-base-and-head-scans}

Gitleaks e TruffleHog leem o histórico de **todas as refs** que o repositório tem, não apenas os
commits por trás de `HEAD`. Com `fetch-depth: 0`, o scan do head, portanto, vê todas as branches remotas. Um
scan base em um `git clone` simples vê somente as branches do workspace, então um secret que existe
apenas no histórico de outra branch (uma fixture antiga, uma branch obsoleta) seria "novo" em todo pull
request. O workflow acima faz fetch das refs de rastreamento remoto no clone base para que os dois scans
leiam as mesmas refs; mantenha essa linha `git fetch` quando adaptá-lo.

Se você não puder dar as mesmas refs aos dois scans, `history-refs: head` (CLI: `--history-refs head`)
faz as ferramentas de secrets lerem somente os commits alcançáveis a partir de `HEAD`. É opt-in porque deixa
de ler outras branches e tags: o registro de cobertura (ledger) anota `history: HEAD only` para cada ferramenta e o
comentário do pull request diz isso, enquanto o padrão anota `history: all refs`. Use-o tanto no
scan base quanto no do head, nunca em apenas um deles.

### Pull requests de forks {#pull-requests-from-forks}

Um pull request de fork roda com um token somente de leitura e sem secrets, então nada pode ser publicado: a
sub-action pula a publicação e grava o comentário no resumo do job (até 1 MiB). **Para forks, a
orientação fornecida é somente o resumo do job.** O gate é o status do check do job, não o
comentário.

Não contorne isso:

- `pull_request_target` que **faz checkout ou executa o código do fork** dá a esse código um token de escrita
  e os seus secrets.
- **Não recomendado, falsificável: publicar um arquivo de comentário que o workflow de um fork produziu** (o
  padrão `workflow_run` mais artifact). A sub-action só verifica o *formato* dos arquivos (o
  marcador na linha 1, no máximo 65 536 caracteres, no máximo 25 itens, `side`, `line`, `path`). Qualquer texto
  depois do marcador passa. Um arquivo de comentário feito pelo próprio código do fork pode, portanto, carregar o marcador
  verdadeiro e **sobrescrever o comentário real do Assay como `github-actions[bot]`** com um `Assay:
  passed` forjado, um link de phishing ou menções com `@`, e colocar 25 comentários inline em qualquer caminho e linha desse
  diff. A validação não é uma mitigação. Este projeto não distribui nenhuma receita desse tipo.
- Tudo o que o workflow de um fork produz é entrada não confiável vinda do fork, seja o que for que a sub-action verifique sobre o formato.
- Se você precisar mesmo assim de um comentário em pull requests de fork, monte-o **no lado confiável**: um workflow `workflow_run`
  (ou `pull_request_target`) que obtenha o número do pull request do payload do evento,
  execute o próprio Assay sobre a configuração e os resultados da **ref base**, e nunca leia, baixe ou
  execute nada que a execução do fork tenha produzido. Isso **não foi testado aqui e não está confirmado**.

### Modelo de ameaças {#threat-model}

O que o autor de um pull request pode e não pode fazer com o comentário do Assay, por gatilho.

| Gatilho | Quem controla o arquivo de workflow | O que o autor pode fazer | O que protege você |
| --- | --- | --- | --- |
| `on: pull_request`, branch no mesmo repositório | o pull request (ele pode editar `.github/workflows/`) | mudar `comment-config:`, remover o step de comentário, publicar um comentário diferente como o bot do próprio workflow, ou fazer o job falhar | proteção de branch com reviews obrigatórias e CODEOWNERS em `.github/`, ou um workflow obrigatório de um repositório que o autor não pode editar; o status do check, não o comentário, como gate |
| `on: pull_request`, de um fork | o pull request do fork, mas seu token é somente de leitura | nada é publicado (a sub-action pula); o resumo do job mostra o comentário | o token somente de leitura |
| `pull_request_target` obtendo a config da ref base e **nunca fazendo checkout do código do fork** | a branch base | não consegue mudar o workflow nem a config; ainda pode adicionar achados alterando código somente se você o escanear, então escaneie-o em um job separado sem privilégios | o workflow fica na branch base |

- "O pull request não consegue mudar a config base" é verdade para o **arquivo** `base-assay.yaml` (ele é
  lido com `git show` a partir do commit base). Com `on: pull_request`, **não** é verdade para o
  gatilho: o arquivo de workflow é o do pull request, então o autor pode editar a linha do `git show`, o
  input `comment-config:` ou o job inteiro. A regra de confiança do bloco `comment:` (um `assay.yaml`
  do head só pode tornar o comentário mais verboso) protege contra uma config de repositório
  **sem** mudança de workflow: um fork, ou um autor que não pode editar workflows. Para se proteger contra
  um autor que pode, exija review para `.github/workflows/` (proteção de branch, CODEOWNERS ou um
  workflow obrigatório), ou execute o job de publicação a partir de um workflow `pull_request_target` que leia a
  config da ref base e nunca faça checkout do código do pull request.
- Um `assay.yaml` do head pode **esconder arquivos** com `paths.exclude`, `paths.skip` ou um
  `paths.include` mais restrito, o que passaria o gate sem nenhum achado. Com `baseline` definido, uma entrada de estreitamento
  que a **execução base** (produzida a partir da ref base) não registrou é ignorada, escaneada e nomeada no
  stderr, em `findings.json` `scope.repo.ignored` e na linha `Scope:` do comentário. Sem uma
  baseline, o arquivo se aplica, mas os arquivos que ele escondeu são contados em `scope.repo` e no comentário; defina
  `no-repo-scope: true` para recusá-lo, ou aponte `config:` para uma cópia do `assay.yaml` da ref base (então o
  arquivo do próprio repositório não é lido). Assim como na config do comentário, um autor que pode editar o
  workflow pode remover esses inputs: exija review para `.github/workflows/`.
- Um `assay.yaml` do head também pode reduzir a cobertura ou o gate com as duas chaves que estreitam um resultado,
  `tools:` (`[semgrep]` desativa as outras ferramentas) e `fail_on:` (`never` rebaixa o gate). As outras
  chaves não: `hunt` é limitado pela AD-092, `comment` pela regra acima, `memory` e `lang` mudam
  somente a apresentação. A receita `run` tem sua própria regra, abaixo. Com `baseline` definido, o
  `tools` do head é a lista da execução base (`run.options.tools` do `findings.json` dela) mais os
  acréscimos do head, e o `fail_on` do head só conta quando é pelo menos tão estrito quanto o da execução base
  (`run.fail_on`); caso contrário, é usado o valor da base. Cada mudança é um aviso no stderr, uma entrada em
  `findings.json` `run.repo_config.ignored` e uma linha `Config:` do comentário que nenhuma configuração
  de comentário remove. Sem uma baseline, o arquivo se aplica como antes, a menos que
  `untrusted-repo-config: true` ignore ambos.
- **A receita `run` é código que o pull request controla.** Ela nomeia um arquivo compose cujo `build`
  executa o Dockerfile do pull request, com internet, pelo socket do Docker do runner, antes que exista
  qualquer isolamento. Por isso, o Assay não
  usa uma receita que venha do repositório escaneado: seu próprio `assay.yaml`, ou um arquivo `config:`
  dentro do workspace. ZAP, Nuclei e sqlmap ficam `skipped: untrusted recipe`, e isso aparece no
  stderr, em `run.repo_config.ignored` (`key: run`), no resumo e em uma linha `Config:` do
  comentário. Uma receita é confiável quando vem de um arquivo `--config` fora do alvo escaneado.
  `trust-repo-recipe: "true"` permite que o autor de um workflow use a receita do repositório mesmo assim; o registro de cobertura
  então diz `honored: --trust-repo-recipe`. **Defina-o somente em um workflow cujo código você confia**:
  ele compila e inicia o código do pull request com o socket do Docker, portanto é execução de código
  no nível do host em um runner self-hosted e em qualquer receita `pull_request_target` ou `workflow_run`, e
  nunca para pull requests de fork. A forma segura de ter DAST em pull requests é um job separado na
  branch base (um `push` para a branch padrão ou um agendamento) que escaneie com a própria receita,
  enquanto o scan do pull request permanece estático. Qualquer que seja a receita, o Assay recusa um arquivo compose que
  nomeie uma chave fora da sua lista de permissões, um context de `build`, `dockerfile`, `env_file` ou
  `file` de `secrets`/`configs` fora da pasta escaneada, `device_cgroup_rules`, `cgroup_parent`,
  `runtime`, `sysctls`, `gpus` e endereços `host-gateway` (exit `2`).
- Uma ferramenta que rodou na baseline e não rodou agora (por exemplo, DAST depois que um pull request
  apaga a receita) nunca transforma os achados da baseline em "Fixed": eles permanecem abertos e são
  contados como `N finding(s) of <tool> not re-checked: <tool> did not run in this scan`. Um achado
  no nível de `fail-on` ou acima entre eles faz o gate falhar (exit `1`), e o comentário traz uma
  linha `Not re-checked:`. Veja [Achados que não foram reverificados](#findings-that-were-not-re-checked)
  para evitar ou reconhecer isso.
- A configuração de ferramentas e os arquivos de ignore do próprio repositório são lidos pelas próprias ferramentas. Com
  `baseline` definido, ou com `untrusted-repo-config: true`, o Assay inicia cada ferramenta de modo que eles não
  possam estreitar um resultado. O Gitleaks recebe `--config` (regras padrão, nunca o
  `.gitleaks.toml` do repositório) e `--ignore-gitleaks-allow`. O Gitleaks 8.30.1 também lê um `.gitleaksignore`
  na raiz da pasta que escaneia, seja o que for que `--gitleaks-ignore-path` diga, então um scan da árvore
  de trabalho roda através de um symlink no diretório de trabalho aleatório da execução (fingerprints no arquivo do repositório
  nomeiam um caminho que o autor não tem como saber) a partir de um cwd vazio, e um scan de histórico lê `<repo>/.git`
  (sem arquivo de worktree ali). Em uma worktree vinculada, onde `.git` é um arquivo, um scan de histórico não pode
  ser isolado e o `.gitleaksignore` é listado como `active`. O Semgrep recebe `--disable-nosem` e, na
  versão do Semgrep fixada em `tools/manifest.json` (1.176.0), também sua opção INTERNA
  `--x-ignore-semgrepignore-files`, que ignora todo `.semgrepignore`, na raiz e aninhado. Essa
  opção "not part of the Semgrep API and may change or disappear without notice"; o Assay
  só a passa quando `semgrep --version` é igual à versão fixada (um teste `-m real` falha quando a versão
  fixada muda, para que as duas sejam reverificadas juntas), e o Semgrep imprime um aviso inofensivo sobre ela
  no stderr. Em qualquer outra versão ela não é passada e todo `.semgrepignore` (raiz e aninhados,
  no máximo 20000 diretórios pesquisados, `semgrepignore_truncated` quando cortado) é listado como `active`.
  O Trivy recebe `--ignorefile` e `--config` (arquivos vazios, então `.trivyignore` e `trivy.yaml`
  não são lidos); `.trivyignore.yaml` e `trivy-secret.yaml` nunca são lidos por esta execução (listados
  como `not_read`, nada foi desligado); o TruffleHog não lê config e recebe `--no-ignore-tag`.
  Todo arquivo desse tipo encontrado é listado em `run.repo_config.tool_files` e em uma linha `Config:`.
  `trust-repo-tool-config: true` mantém os arquivos respeitados e informa isso.
- **O que está fechado e o que resta.** Fechado sob uma baseline: o `tools` e o `fail_on` do head
  (um head só pode adicionar ferramentas do conjunto padrão; as opt-in, como `sqlmap`, são ignoradas e
  listadas em `run.repo_config.ignored` e `additions`), `.gitleaks.toml`, `.gitleaksignore`,
  `gitleaks:allow` inline, `nosemgrep`, `trufflehog:ignore`, `.trivyignore`, `trivy.yaml`,
  `zizmor.yml` (quatro nomes) e comentários `# zizmor: ignore` (`--no-config --no-ignores`), e
  `.semgrepignore` no Semgrep fixado. Resta: comentários `#trivy:ignore:` inline de
  achados de misconfiguration (o Trivy não tem flag; são contados em `tool_files.inline` e nomeados em uma
  linha `Config: cannot be ignored`, os achados que eles escondem não são recuperados, então revise mudanças
  nesses comentários); `.semgrepignore` em um Semgrep que não seja o fixado; `.gitleaksignore` em um
  scan de histórico de worktree vinculada. Uma baseline gravada por um Assay mais antigo não registra ferramentas nem
  `fail_on`: a regra então falha fechada (ferramentas padrão, `high` como piso) e informa isso em
  `run.repo_config.baseline_gaps`. O CodeQL, os estágios supply-chain e agent-config e o
  arquivo de supressões não leem nenhum arquivo de supressão pertencente ao repositório (as supressões ficam em
  `~/.assay`, AD-108). O Assay não compara o conteúdo de arquivos com a ref base (o binário não tem nenhuma,
  AD-148): em vez disso, ele ignora os arquivos do head, então uma cópia da ref base passada com `config:` ainda
  substitui inteiramente o `assay.yaml` do repositório.
- Alguns arquivos do head ficam ocultos pelas próprias regras do Assay, seja o que for que a config diga: qualquer coisa sob `.assay/`
  e, por padrão, `.claude/worktrees/`. São arquivos rastreados da árvore, então o scan os conta
  em `scope.tracked_hidden` e o comentário traz uma linha `Scope:` nomeando até 10 deles; as
  exclusões padrão não mudam. Escaneie as cópias das worktrees com `--scan worktrees`.
- A contagem de arquivos que um `exclude` do head escondeu cobre a árvore de trabalho; os scans de histórico do
  Gitleaks e do TruffleHog recebem as mesmas exclusões, então achados de histórico podem ficar ocultos além dessa contagem.
- A regra se aplica ao `assay.yaml` do próprio repositório. Um arquivo passado com `config:` é confiável: seu
  `paths` não é filtrado nem por `baseline` nem por `no-repo-scope`.
- O comentário é apresentação. Ele nunca muda o `findings.json`, o código de saída ou o status do check,
  e nunca esconde um achado: um `mode: never` em uma config do head é ignorado.
- O próprio texto do Assay para o comentário (títulos, caminhos, regras) vem do código escaneado, é mascarado e
  escrito como code spans de uma linha sem caracteres de controle, e o marcador só aparece na
  linha 1.
- O binário do Assay nunca fala com o GitHub; somente a sub-action fala, com o token do workflow.

### Achados que não foram reverificados {#findings-that-were-not-re-checked}

Com `baseline`, uma ferramenta que rodou na execução base e não rodou na execução do head não tem como dizer
se os achados da base ainda estão lá, então o Assay os mantém abertos em vez de chamá-los de
"Fixed". No nível de `fail-on` ou acima, eles fazem o gate falhar com exit `1`, e o comentário diz
`Not re-checked:`. Não há opção que silencie isso: a base e o head precisam ser comparáveis.

| Sintoma | Causa | O que fazer |
| --- | --- | --- |
| Exit `1`, `N finding(s) of zap not re-checked: zap did not run in this scan` (ou `nuclei`, `sqlmap`) | A execução base fez DAST com a própria receita; a execução do head está `skipped: untrusted recipe` porque a receita vem do pull request e `trust-repo-recipe` não está definido | Rode base e head da mesma forma: adicione `--untrusted-repo-config` (ou remova a receita `run`) à execução base para que o DAST não esteja na base, ou defina `trust-repo-recipe: "true"` no head somente em um workflow que você confia (veja [Modelo de ameaças](#threat-model)) |
| O mesmo, e o pull request apaga ou renomeia a aplicação ou o arquivo compose dela | O head não tem receita, `skipped: no run recipe` | Se a aplicação realmente deixou de existir, gere a base novamente sem essa ferramenta (`--tools` sem ela, ou `--untrusted-repo-config`) e execute de novo; os achados então saem da comparação dos dois lados. Caso contrário, restaure a receita |
| O mesmo, e o job do head está em um runner sem Docker | O head diz `skipped: docker socket not mounted` (ou o Docker está fora do ar) | Mesmo caso: dê o socket ao runner do head, ou rode os dois scans sem DAST |
| Achados de DAST em todo comentário de pull request, nenhum jamais corrigido | O DAST roda somente na base | Prefira um job separado: escaneie com DAST em um job na branch base (um `push` para a branch padrão ou um agendamento) com a própria receita, e mantenha o scan do pull request estático (base e head ambos sem a receita) |

Regras práticas: a lista de ferramentas e o ambiente da execução base e da execução do head precisam coincidir;
a execução base do workflow acima tem o socket do Docker, então, com uma receita `run` no
repositório, adicione `--untrusted-repo-config` à linha `assay scan` dela quando o head não for confiar
na receita. A execução do head é a que é verificada: a base só precisa ser um `findings.json`.

### Check runs: annotations no pull request (`post-check`) {#check-runs-annotations-on-the-pull-request-post-check}

O scan também pode aparecer como um **Check run** do pull request, com uma annotation por achado novo
em seu arquivo e linha. É uma segunda forma de reportar, ao lado do comentário: a mesma regra vale, então
**o Assay nunca fala com a API do GitHub**. `assay pr-check` grava o corpo do check como um arquivo
JSON (`check-file` na action) e a sub-action separada `post-check` o publica somente com o
`GITHUB_TOKEN` do próprio workflow. As annotations não se limitam às linhas do diff (um achado em uma
linha que o pull request não tocou ainda é mostrado, no arquivo).

**Consultivo por padrão.** A conclusão é `success` somente quando o gate passou **e** o pull
request não estreitou o scan; um gate que falhou ou ficou incompleto é `neutral`, então o check nunca bloqueia
um merge por si só e nunca muda a severidade, o gate ou um código de saída. Para optar pelo bloqueio, defina
`check-blocking: "true"` na action **e** `blocking: "true"` na sub-action: só então um
gate que não passou é publicado como `failure`: um gate que falhou, um incompleto (exit `3`) e a
nota `Assay: could not build the check` (o scan ou o step de check falhou). Sem `blocking` na
sub-action, um `failure` no arquivo é publicado como `neutral`. Annotations de achados `critical` e `high`
têm nível `failure` somente nesse opt-in; caso contrário, `warning` (`medium`) e `notice` (`low`,
`info`); o nível nunca muda a conclusão.

> `neutral` é visivelmente não verde na aba Checks, mas se o GitHub permite que um pull request com um
> check obrigatório `neutral` faça merge **não está confirmado** (o teste não tornou o check obrigatório): a documentação de status checks lista
> `neutral` ao lado de `success` e `skipped` como conclusões que não bloqueiam. É por isso que quem
> precisa impedir o merge em um scan incompleto ou que quebrou usa `blocking` (`failure`), nunca o
> padrão.

**Um escopo estreitado nunca é `success`.** O resumo sempre imprime as mesmas linhas `Scope:` do
comentário do pull request (o que o `assay.yaml` do próprio repositório esconde ou ignora, e os arquivos rastreados
que nenhuma configuração consegue escanear); nenhuma opção as remove, e com qualquer uma delas a conclusão de um gate
aprovado é `neutral`, não `success`. Com `blocking` continua `neutral`: o gate em si passou.
Lacunas de cobertura (ferramentas `failed` ou `skipped`) são sempre listadas no resumo, e uma lacuna que o resumo
não consiga listar nunca é `success`.

**Nada é escondido em silêncio.** Todo achado ativo é anotado ou contado. O resumo do check
lista as contagens do que não foi anotado, sob estas chaves `left_out` do `check.json`:

| chave `left_out` | Significado |
| --- | --- |
| `not_new` | já está na execução da baseline (com `baseline`; sem uma, todo achado ativo é elegível) |
| `suppressed` | suprimido por uma supressão |
| `noise` | `likely_noise` sem um piso (um achado que nunca pode ser ruído é sempre anotado) |
| `below_threshold` | abaixo de `check-min-severity` (padrão `medium`) |
| `no_path` | sem arquivo (por exemplo, um achado de DAST ou de imagem): permanece nas contagens do resumo |
| `unsafe_path` | um caminho que um check não consegue anotar (absoluto, `..`, `.`, uma barra invertida, um caractere de controle, mais de 512 caracteres) |
| `over_cap` | acima de `check-max-annotations` (padrão 200, no máximo 1 000): o resumo diz `N more finding(s) are not annotated (over the cap of C)` |

A API do GitHub aceita no máximo **50 annotations por requisição**. O `post-check` cria o check com as
primeiras 50 e acrescenta o restante com `PATCH` em páginas de 50, na ordem do arquivo (a ordem é severidade,
caminho, linha). Uma página que a API recusa (`422` ou `403`) é um `::warning::`, as páginas seguintes ainda são enviadas, e
o resumo do check é atualizado com `N annotation(s) could not be posted`. Toda execução cria um
check **novo** (não há atualização de um anterior, então uma reexecução nunca duplica annotations).

**O pull request não configura o check.** O `assay pr-check` não lê nenhum arquivo de configuração do
repositório escaneado nem do seu home: o nome, a conclusão, o limite e o teto vêm
somente das flags que o workflow passa, então um `assay.yaml` hostil em um pull request não consegue renomear
o check, esconder um achado ou tornar a conclusão verde. O commit head é obtido do input
`commit-id`, nunca do arquivo, e o arquivo é validado antes de qualquer chamada de API
(`invalid check file: <reason>` é exit `1`). O nome do check vem do input `name` do
`post-check` (padrão `Assay`, a mesma regra de `check-name`: passe o mesmo valor para os dois), nunca
do arquivo. Antes do scan, a action apaga `findings.json`, `findings.sarif` e os arquivos de comentário,
review e check, para que um arquivo que um pull request commitou ali nunca seja lido como o resultado de um
scan que falhou; e quando o código de saída do scan é `2` (ou qualquer coisa além de `0`, `1` e `3`), ou
o step de check falhou, o `post-check` ignora qualquer arquivo e publica a nota fixa.

Inputs da action: `check-file` (onde o `check.json` é gravado, relativo ao workspace),
`check-name` (padrão `Assay`), `check-blocking`, `check-min-severity`, `check-max-annotations`;
outputs `check` e `check-exit-code`. Inputs do `post-check`: `check-file`, `github-token`,
`pr-number`, `commit-id`, `head-repo`, `blocking`, `name`, `exit-code`, `check-exit-code`. Sem um
arquivo e com um scan que falhou (exit `2`, `3` ou qualquer outro) ou um `pr-check` que falhou, é publicado um check intitulado
`Assay: could not build the check`: `neutral`, ou `failure` com `blocking`. Em um pull request de fork, nada é publicado
(`fork pull request: the token is read-only, the check was not posted`) e o resumo vai para o
resumo do job (até 1 MiB). A sub-action precisa de `permissions: checks: write`; sem isso, o step
falha com `post-check needs checks: write`.

**O step falha de forma visível quando o check não pode ser criado.** Um arquivo ruim, uma permissão ausente ou um
erro de API é exit `1`: um check que silenciosamente não aparece é pior do que um step vermelho. Uma gravação que
falha com um `5xx`, um `429` ou um `403` cuja mensagem diz rate limit é repetida duas vezes (após 1 s e
2 s, `ASSAY_POST_DELAY` escala o atraso); depois disso, o step falha e um rate limit é reportado como
`post-check hit the GitHub API rate limit`, não como uma permissão ausente. Um workflow que queira que o
check continue puramente consultivo também no job define `continue-on-error: true` no step `post-check`.
Um runner morto entre a criação e as páginas deixa um check com suas primeiras 50 annotations e
nenhuma nota; isso é aceito. Sem `blocking`, um step que falha ainda assim nunca muda o gate.

```yaml
name: pr-checks
on: pull_request
permissions:
  contents: read
  checks: write
jobs:
  assay:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - id: assay
        uses: assay-sec/assay@v0.1.0
        with:
          fail-on: high
          check-file: assay-check.json
          check-min-severity: medium
      - if: ${{ always() && github.event.pull_request.head.repo.full_name == github.repository }}
        uses: assay-sec/assay/post-check@v0.1.0
        with:
          check-file: ${{ steps.assay.outputs.check }}
          name: Assay
          exit-code: ${{ steps.assay.outputs.exit-code }}
          check-exit-code: ${{ steps.assay.outputs.check-exit-code }}
```

O teste confirmou isso em um runner real: 54 annotations foram publicadas (mais que 50 por requisição, então
o `PATCH` de acréscimo funciona) e o check ficou `neutral`. As receitas `workflow_run` e
`pull_request_target` não foram executadas.

### reviewdog: publique os achados com o reviewdog {#reviewdog-post-the-findings-with-reviewdog}

O [reviewdog](https://github.com/reviewdog/reviewdog) não é um scanner: ele publica diagnósticos em pull
requests (GitHub, GitLab, Bitbucket, Gitea). O Assay grava a entrada nativa dele,
`rdjson` ([Reviewdog Diagnostic Format](https://github.com/reviewdog/reviewdog/tree/master/proto/rdf)),
de modo que o reviewdog pode ser usado no lugar de `post-comment` e `post-check`. O próprio Assay continua sem
publicar nada: ele roda `assay scan --rdjson` (ou `assay rdjson` sobre uma execução concluída) e o reviewdog faz a
publicação com o próprio token.

```yaml
      - id: assay
        uses: assay-sec/assay@v0.1.0
        with:
          baseline: .assay/base/findings.json   # somente achados novos, como no comentário
          rdjson-file: assay.rdjson
      - name: Install reviewdog (pinned, checksum verified)
        run: |
          v=0.21.3
          f="reviewdog_${v}_Linux_x86_64.tar.gz"
          curl -fsSLO "https://github.com/reviewdog/reviewdog/releases/download/v${v}/${f}"
          echo "7029c2faf54e1237454cae8f1adf876c965b3d13d054f1a392206459091af4a1  ${f}" | sha256sum -c -
          tar -xzf "$f" reviewdog
          sudo install reviewdog /usr/local/bin/reviewdog
      - if: ${{ always() && steps.assay.outputs.rdjson != '' && github.event.pull_request.head.repo.full_name == github.repository }}
        env:
          REVIEWDOG_GITHUB_API_TOKEN: ${{ github.token }}
        run: |
          reviewdog -f=rdjson -name=assay -reporter=github-pr-review \
            -filter-mode=file -fail-level=none < "${{ steps.assay.outputs.rdjson }}"
```

O que o arquivo contém, e o que o reviewdog faz com ele:

- Um diagnóstico por achado que tenha um arquivo. Um achado sem linha é um diagnóstico no nível do arquivo;
  o `-filter-mode=added` padrão do reviewdog descarta tudo o que estiver em uma linha que o pull request não
  mudou. `-filter-mode=file` mantém os diagnósticos no nível do arquivo e tudo o que estiver em um arquivo alterado, e
  `nofilter` mantém tudo, mas com `-reporter=github-pr-review` ambos são apenas parciais: um
  comentário fora do diff do pull request não pode ser publicado inline e o reviewdog o reporta como uma
  annotation de check (conforme a tabela de filtros no README do reviewdog v0.21.3). O reporter
  `bitbucket-code-report` funciona somente com `nofilter`.
  Achados sem arquivo (achados de imagem e de DAST), achados suprimidos e rejeitados
  ficam de fora e são contados pelo `assay rdjson` (stderr ou `--json`). Achados de provável ruído são
  gravados como `INFO` com " (likely noise)" na mensagem. Severidade: critical e high são
  `ERROR`, medium `WARNING`, low e info `INFO`.
- Com `baseline` definido, o arquivo contém somente o que o pull request introduz, o mesmo conjunto que o gate
  e o comentário usam, então o filtro do reviewdog e a baseline do Assay não se contradizem.
  Sem uma baseline, todo achado mantido é gravado; o reviewdog então filtra apenas pelo diff.
- `-fail-level` é o gate do próprio reviewdog (padrão `none`). Ele é separado do `fail-on` do Assay:
  o step da Action ainda sai com o código do gate. Defina os dois somente se quiser que ambos falhem.
- A linha de comando é `reviewdog -f=rdjson` (ou `-f=rdjsonl` para a saída `--format rdjsonl` do
  `assay rdjson`), `-reporter` um de `github-pr-review`, `github-pr-check`, `github-check`,
  `github-annotations`, `gitlab-mr-discussion`, `bitbucket-code-report` e outros listados no
  README do reviewdog.

**Confiança.** A regra de config base do `post-comment` (a config do comentário precisa vir da branch
base) não se aplica ao reviewdog: o Assay entrega a ele dados do `findings.json` e o reviewdog não tem nenhuma
configuração do Assay a ser adulterada. O que o pull request ainda pode mudar é o que o Assay
escaneou, e as [regras de config do head](#threat-model) do scan se aplicam como antes. O reviewdog é um
programa de terceiros que roda com o seu token, então **fixe a versão**: uma versão exata, um checksum
verificado (como acima, do `checksums.txt` da release) e, se você usar a action
`reviewdog/action-setup`, um SHA de commit completo. Em um pull request de um fork, o token é somente de leitura e o reviewdog
não pode publicar comentários de review; use `-reporter=github-check` ou `local` nesse caso, ou o
padrão `workflow_run` de [pull requests de forks](#pull-requests-from-forks). Ainda não foi executado contra um
repositório real: o arquivo é validado contra o JSON Schema oficial nos testes; a
publicação pelo reviewdog em si vem da documentação do reviewdog.

**GitLab.** Use a CLI em um job de pipeline (veja [CLI em qualquer pipeline](cli.md)):

```bash
assay scan . --baseline base/findings.json --rdjson assay.rdjson --fail-on never
REVIEWDOG_GITLAB_API_TOKEN="$TOKEN" reviewdog -f=rdjson -name=assay \
  -reporter=gitlab-mr-discussion -filter-mode=file < assay.rdjson
```

`CI_API_V4_URL` é lida pelo reviewdog a partir do ambiente do GitLab CI. Gitea e Bitbucket
(`bitbucket-code-report`) usam o mesmo arquivo.

## Opção B: steps `run:` simples {#option-b-plain-run-steps}

Esse caminho faz cache das ferramentas, não precisa de imagem publicada e expõe todas as flags. É o que se deve usar para
`--html`, `--triage`, `--hunt` e configurações de modelo.

```yaml
name: security
on: pull_request
permissions:
  contents: read
  security-events: write
jobs:
  assay:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/cache@v4
        with:
          path: |
            ~/.assay/tools
            ~/.assay/cache
            ~/.cache/trivy
          key: assay-${{ runner.os }}-${{ hashFiles('**/package-lock.json', '**/poetry.lock', '**/go.sum', '**/uv.lock') }}
          restore-keys: assay-${{ runner.os }}-
      - name: Install assay
        run: |
          pipx install uv
          git clone --depth 1 https://github.com/assay-sec/assay.git "$RUNNER_TEMP/assay"
          uv sync --project "$RUNNER_TEMP/assay"
          uv run --project "$RUNNER_TEMP/assay" assay install
          uv run --project "$RUNNER_TEMP/assay" assay doctor
      - name: Scan
        id: scan
        run: |
          set +e
          uv run --project "$RUNNER_TEMP/assay" assay scan . \
            --out "$RUNNER_TEMP/out/findings.json" --sarif "$RUNNER_TEMP/out/findings.sarif" \
            --fail-on high --html
          echo "code=$?" >> "$GITHUB_OUTPUT"
          if [ -f "$RUNNER_TEMP/out/findings.sarif" ]; then echo "sarif=yes" >> "$GITHUB_OUTPUT"; fi
      - uses: github/codeql-action/upload-sarif@1bd86f2fdb4b86187fa4059f16f31a3202acc9ea # v4.39.4
        if: always() && steps.scan.outputs.sarif == 'yes'
        with:
          sarif_file: ${{ runner.temp }}/out/findings.sarif
          category: assay
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: assay
          path: ${{ runner.temp }}/out
      - name: Apply the gate
        run: exit ${{ steps.scan.outputs.code }}
```

Observações:

- Clone uma tag ou commit fixado em vez da branch padrão para um job reproduzível, e fixe
  actions de terceiros pelo SHA do commit (o próprio scan de cadeia de suprimentos do Assay sinaliza referências por tag).
- `fail-on` é `--fail-on`; mapeie o exit `3` para um aviso substituindo o último step por um script que
  trate `3` como sucesso.
- Em um runner self-hosted que já tem Docker, o `assay scan` roda o estágio dinâmico quando o
  repositório tem uma receita `run`; os runners hospedados `ubuntu-latest` têm Docker.
- Para `--hunt`, `--triage` ou `--fix-guide`, grave a config global a partir de secrets do repositório ou da organização
  com flags (`assay config ... --api-key-env NAME --yes`) e exponha o secret como essa
  variável de ambiente somente nesse step. Não faça isso em execuções `pull_request` de forks, cujos
  secrets não estão disponíveis e cujo código não é confiável. Veja
  [CLI: como escanear código não confiável](cli.md#scanning-untrusted-code-in-ci-what-a-repository-cannot-decide).

## Códigos de saída {#exit-codes}

| Código | Significado |
| --- | --- |
| `0` | passou: scan completo, gate aprovado |
| `1` | gate falhou: um achado não rejeitado no limite ou acima, ou uma credencial verificada |
| `2` | erro de uso ou de configuração (nenhum `findings.json` é gravado) |
| `3` | incompleto: o gate não falhou, mas uma ferramenta ficou `failed`, nenhuma ferramenta rodou, ou um pull request mudou arquivos que o scan nunca lê |
| `4` | erro interno: o assay quebrou (defina `ASSAY_DEBUG=1` para ver o traceback); o resultado do gate é desconhecido |

O step falha com qualquer código diferente de zero, depois do upload do SARIF.
