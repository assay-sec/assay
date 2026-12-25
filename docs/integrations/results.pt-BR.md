# Onde os resultados aparecem {#where-the-results-show}

Um scan grava todos os arquivos. O que você faz com eles depende da plataforma.

| Plataforma | Relatório para baixar | Visão de segurança nativa | No pull request |
| --- | --- | --- | --- |
| GitHub | Artifacts da execução (`upload-report: "true"`) | aba Security, Code scanning (`upload-sarif: "true"`): repositórios públicos, ou privados com GitHub Code Security | comentário, comentários inline ou um Check |
| GitLab | artifacts do job | aba Security do pipeline e relatório de vulnerabilidades a partir do SARIF: Ultimate, GitLab 19.2 ou posterior | widget Code Quality: todos os planos |
| Bitbucket Cloud | artifacts do step, guardados por 14 dias | nenhuma que aceite SARIF | relatório Code Insights com anotações: todos os planos |
| Jenkins | artifacts arquivados | SARIF no plugin Warnings NG | veja [Jenkins](jenkins.md) |

As regras de plataforma desta página vêm da documentação oficial (links no final), lida em
2026-12-21. Os templates do GitLab e do Bitbucket foram testados com fakes e **ainda não rodaram em um servidor
real**.

**Quem pode ler um relatório.** Um artifact pode ser baixado por qualquer pessoa que possa ler o repositório ou
o pipeline. Em um repositório público isso significa todo mundo, inclusive os achados que ainda não foram corrigidos.
Os segredos são mascarados em todos os arquivos.

## Os arquivos {#the-files}

```bash
assay scan . --sarif findings.sarif --report html,txt,json   # beside findings.json
assay report findings.json --format txt --out -              # from an existing run, to stdout
```

| `--report` / `--format` | Arquivo | Para |
| --- | --- | --- |
| `html` | `report.html` | pessoas: uma página offline com filtros e uma correção por problema |
| `txt` | `report.txt` | um terminal, um log de job, um e-mail |
| `json` | `report.json` | scripts: uma entrada por problema com sua correção e os locais. O `findings.json` continua sendo o registro completo, com um schema publicado |
| `gitlab` | `gl-code-quality-report.json` | GitLab Code Quality |
| `bitbucket` | `bitbucket-report.json` | o corpo de um relatório Code Insights do Bitbucket |
| `bitbucket-annotations` | `bitbucket-annotations.json` | suas anotações: as 100 mais graves, o que é uma requisição |

O SARIF tem sua própria flag, `--sarif FILE`. Um relatório nunca altera o código de saída do scan. O `--format
json` tem `schema: "assay-report"` e `version: 1`; dentro da versão 1, campos são apenas adicionados.

## GitHub {#github}

### Artifacts {#artifacts}

```yaml
      - uses: assay-sec/assay@<commit-sha> # v0.1.0
        with:
          upload-report: "true"
```

Depois da execução, abra **Actions**, a execução e **Artifacts** no final da página: `assay-report` tem
`report.html`, `report.txt`, `report.json`, `findings.json` e `findings.sarif`. O relatório em texto também
fica na página da execução (job summary). Funciona quando o gate falha, que é quando você precisa. Por quanto
tempo ele é mantido depende da configuração de retenção do repositório. Dois jobs de uma execução precisam de dois nomes:
`report-name: assay-api`.

### Aba Security {#security-tab}

```yaml
permissions:
  contents: read
  security-events: write # to upload
  actions: read # private repositories only
# ...
      - uses: assay-sec/assay@<commit-sha> # v0.1.0
        with:
          upload-sarif: "true"
```

Os achados ficam em **Security**, **Code scanning**.

- Um repositório privado precisa do GitHub Code Security (ou Advanced Security) ativado. Sem ele o
  upload falha, e o job também: use o artifact e o comentário no pull request.
- Em um pull request de um fork o token é somente leitura, então espere que o upload falhe ali. Esse caso
  ainda não está confirmado.
- O GitHub mostra no máximo 5,000 resultados de um arquivo, os mais graves primeiro, e recusa mais de 10 MB
  compactados.

## GitLab {#gitlab}

Copie [`examples/ci/gitlab-ci.yml`](../../examples/ci/gitlab-ci.yml).

- **Artifacts:** abra o job, **Browse**, `assay-report/`. O merge request também traz o link como
  "Assay report".
- **Widget Code Quality:** em todos os planos. O GitLab compara o merge request com a branch de destino, então
  o template também roda na branch padrão. O arquivo também tem os achados antigos, porque o GitLab mostra
  um ausente como corrigido: suprimir um achado aparece ali como uma correção. Um achado sem arquivo no
  repositório (uma imagem, uma aplicação em execução) fica apenas no artifact.
- **Aba Security:** remova o `#` da linha `sarif:`. O GitLab lê achados de segurança apenas de um
  job que teve **sucesso**, também com `allow_failure: true`. Por isso o template tem dois jobs: o `assay`
  grava o resultado, e o `assay-gate` faz o pipeline falhar.

## Bitbucket Cloud {#bitbucket-cloud}

Copie [`examples/ci/bitbucket-pipelines.yml`](../../examples/ci/bitbucket-pipelines.yml).

- **Code Insights:** o pull request mostra um relatório "Assay security scan" com as contagens e até
  100 anotações, os achados mais graves que estão em um arquivo. Em um pull request ele contém apenas o que a mudança introduz. Nenhum token é
  necessário: o Pipelines assina as requisições por meio do seu próprio proxy.
- **Artifacts:** abra o step **Assay**, **Artifacts**.
- O template tem dois steps para que um gate reprovado ainda publique o seu relatório: `Assay` grava o resultado, `Assay
  gate` o publica e faz o pipeline falhar.

Se a imagem for privada, informe as credenciais dela sob `image:` com `name`, `username` e `password`, a partir de
variáveis de repositório protegidas.

## Qualquer outra plataforma {#any-other-platform}

Execute a [CLI](cli.md), guarde o código de saída, arquive os arquivos e saia com esse código no final. Para
comentários nas linhas de uma mudança em outras plataformas, veja
[reviewdog](github-actions.md#reviewdog-post-the-findings-with-reviewdog).

## Fontes {#sources}

- GitHub: [enviando um arquivo SARIF](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/uploading-a-sarif-file-to-github),
  [suporte a SARIF e limites](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning),
  [`actions/upload-artifact`](https://github.com/actions/upload-artifact)
- GitLab: [relatórios SARIF](https://docs.gitlab.com/user/application_security/detect/sarif/),
  [`artifacts:reports`](https://docs.gitlab.com/ci/yaml/artifacts_reports/),
  [Code Quality](https://docs.gitlab.com/ci/testing/code_quality/)
- Bitbucket: [Code Insights](https://support.atlassian.com/bitbucket-cloud/docs/code-insights/),
  [artifacts](https://support.atlassian.com/bitbucket-cloud/docs/use-bitbucket-artifacts-in-step/),
  [definição da API](https://api.bitbucket.org/swagger.json)
