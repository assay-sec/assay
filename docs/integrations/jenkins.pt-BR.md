# Jenkins {#jenkins}

Status: este Jenkinsfile segue o comportamento documentado dos plugins e da CLI, mas **ainda não foi executado
em um Jenkins real**. Duas opções: executar o `assay` a partir de um checkout no agente, ou executar a imagem Docker.

Requisitos: o plugin Warnings Next Generation (`recordIssues` com o parser `sarif`), e Docker
no agente ou Python 3.12 com `uv`.

## Jenkinsfile declarativo, agente Docker {#declarative-jenkinsfile-docker-agent}

Copie [`examples/ci/Jenkinsfile`](../../examples/ci/Jenkinsfile). Ele executa um `docker run`, apenas lê o
código (`--static-only`) e, em um change request, aplica o gate só ao que a mudança introduz
(`--baseline-ref origin/$CHANGE_TARGET`). O código de saída `1` reprova o build, `3` o marca como instável, e
o `recordIssues` mostra o SARIF com `sarif(pattern: ...)`.

Para executar uma imagem que você construiu (veja [a página da CLI](cli.md#install)), defina `ASSAY_IMAGE` com o nome dela, como
`assay:local`.

Observações:

- DAST: em uma branch em que você confia, adicione `-v /var/run/docker.sock:/var/run/docker.sock` ao `docker run`
  e troque `--static-only` por `--trust-repo-recipe`; o repositório precisa de uma receita `run`. Isso faz o build e inicia o código
  da branch com o Docker do agente, então nunca faça isso para change requests de desconhecidos.
- Os arquivos são gravados pelo root dentro do contêiner; adicione `--user "$(id -u):$(id -g)"` se o próximo
  build não conseguir apagá-los (não testado).
- Gitleaks e TruffleHog leem o histórico, então o checkout não pode ser shallow: adicione a
  extensão `CloneOption(shallow: false)` ao `checkout`, ou execute `git fetch --unshallow`.
- Adicione `--html` para gravar `report.html` ao lado de `findings.json`. Isso não faz nenhuma chamada de modelo. Publique-o com
  o plugin HTML Publisher, se você o usar.
- Sem Docker no agente, substitua o `docker run` por uma instalação a partir de um checkout:
  `uv run --project "$HOME/assay" assay scan . --out assay-out/findings.json --sarif
  assay-out/findings.sarif --fail-on high` (veja [a página da CLI](cli.md#install)).
- Mantenha `~/.assay/` em um agente ou volume persistente para que as ferramentas e as análises de supply chain não sejam
  baixadas a cada build. Na imagem elas ficam em `/root`: adicione
  `-v assay-home:/root/.assay -v assay-trivy:/root/.cache`.

## Credenciais para um modelo {#credentials-for-a-model}

Só o hunter, `--triage` e `--fix-guide` usam um modelo. Passe a chave como uma variável de
ambiente e dê ao Assay o *nome* dessa variável na configuração global; nunca escreva a chave no
`assay.yaml`. Execute `config` e `scan` no mesmo contêiner para que a configuração global exista para o scan:

```groovy
withCredentials([string(credentialsId: 'openrouter-key', variable: 'OPENROUTER_API_KEY')]) {
  sh '''
    docker run --rm -e OPENROUTER_API_KEY \
      -v "$WORKSPACE:/src" -v /var/run/docker.sock:/var/run/docker.sock \
      --entrypoint sh assay:local -c '
        assay config --driver openai --model qwen/qwen3-coder \
          --base-url https://openrouter.ai/api/v1 --api-key-env OPENROUTER_API_KEY \
          --max-usd 2 --max-minutes 20 --max-steps 60 \
          --price-input 0.5 --price-output 1.5 --yes &&
        assay scan /src --out /src/assay-out/findings.json --triage --no-memory'
  '''
}
```

`--triage` não precisa de receita `run`; `--hunt` precisa. O `assay.yaml` do próprio repositório não pode escolher a variável
da chave nem um endpoint fora do loopback, então um pull request hostil não consegue redirecionar a sua credencial; veja
[scan de código não confiável](cli.md#scanning-untrusted-code-in-ci-what-a-repository-cannot-decide).
Não execute recursos de modelo em builds de forks não confiáveis.

## O que o Warnings NG mostra {#what-warnings-ng-shows}

O SARIF tem um `result` por achado, com `level` e `properties.security-severity`; veja a
[referência](reference.md#sarif-mapping). `enabledForFailure: true` mantém os problemas visíveis quando o
build já está falhando.

## Códigos de saída {#exit-codes}

| Código | Significado |
| --- | --- |
| `0` | aprovado: scan completo, gate aprovado |
| `1` | gate reprovado: um achado não rejeitado no limite ou acima, ou uma credencial verificada |
| `2` | erro de uso ou de configuração (nenhum `findings.json` é gravado) |
| `3` | incompleto: o gate não reprovou, mas uma ferramenta ficou `failed`, nenhuma ferramenta rodou, ou um pull request alterou arquivos que o scan nunca lê |
| `4` | erro interno: o assay quebrou (defina `ASSAY_DEBUG=1` para ver o traceback); o resultado do gate é desconhecido |
