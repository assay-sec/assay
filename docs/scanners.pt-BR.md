# Scanners {#scanners}

O que um scan executa, o `kind` dos seus achados e o estado em que eles começam.

| Estágio | Ferramenta | `kind` | Estado padrão |
| --- | --- | --- | --- |
| static | Trivy (`fs`) | `sca`, `iac` | `confirmed` (CVE conhecida) / `needs_validation` |
| static | Gitleaks (todo o histórico git) | `secret` | `needs_validation` |
| static | TruffleHog (histórico + verificação no provedor) | `secret` | `confirmed` quando a credencial está ativa |
| static | Semgrep (`p/default` + `p/owasp-top-ten`, fixados na instalação; a imagem Docker baixa `p/default` quando é executada, porque a licença das regras não permite distribuí-las) | `sast` | `needs_validation` |
| static | Opengrep (opcional: `--tools semgrep,opengrep`; o conjunto fixado `opengrep-rules`, não o registry do Semgrep) | `sast` | `needs_validation`; um achado igual ao do Semgrep é agrupado com ele |
| static | Checkov (opcional: `--tools checkov`; offline, em uma cópia higienizada dos arquivos de Terraform, CloudFormation, Kubernetes, Helm, Dockerfile, GitLab CI, CircleCI, Bitbucket, Azure Pipelines e Argo que estão no escopo; cerca de 140 MB) | `iac` | `needs_validation`; severidade `medium`, a menos que a verificação esteja em um pequeno conjunto fechado `high` |
| static | kube-linter (opcional: `--tools kube-linter`; manifestos Kubernetes e charts Helm, um único binário estático) | `iac` | `needs_validation`, severidade a partir de um mapa fixo por verificação |
| static | CodeQL (`security-extended`; apenas linguagens que ele extrai sem build) | `sast` | `needs_validation` |
| static | zizmor (auditoria offline de `.github/workflows`, `action.yml` e arquivos do Dependabot; `skipped` quando o alvo não tem nenhum) | `iac` | `needs_validation`, severidade do zizmor (nunca `critical`) |
| static | `supply-chain` (embutido; lê lockfiles, consulta o OSV, não executa nada) | `supply-chain` | `confirmed`, `critical` quando a versão exata travada é uma release sabidamente maliciosa |
| static | `osv` (embutido; compara as dependências travadas com o OSV por versão exata, não executa nada; uma segunda fonte de SCA ao lado do Trivy, unificada pelos aliases dos alertas de segurança) | `sca` | `confirmed`, severidade do registro OSV |
| static | `agent-config` (embutido; lê os arquivos de agentes de IA do repositório, não executa nada) | `agent-config` | `needs_validation`, `high` apenas para uma credencial literal, texto oculto com caracteres Unicode tag ou `curl \| sh` em um hook ou comando MCP |
| static, opcional | `controls` (embutido; um catálogo fechado de controles de aplicação lidos dos arquivos, `passed`, `failed` ou `unknown` por controle, consultivo; ids do ASVS 5.0.0, veja [o aviso](NOTICE); não executa nada) | `sast` | `needs_validation`, `medium` ou `low`, nunca reprova o gate a menos que você ative |
| dynamic, com `controls` | sondas de controls (embutidas; limite de tentativas de login, senhas fracas, enumeração de usuários, HSTS, `.git`, logout; requisições limitadas ao contêiner que o Assay iniciou, reexecutadas sem modelo, cada requisição em um registro de cobertura (ledger)) | `dast` | `needs_validation`, `confirmed` somente após o replay; consultivo a menos que você coloque o controle no gate |
| dynamic | Trivy (`image`) nas imagens da receita | `image` | `confirmed` |
| dynamic | OWASP ZAP (spider e regras passivas por meio de um plano do Automation Framework; `--active` adiciona o scan ativo) | `dast` | `needs_validation` |
| dynamic | Nuclei | `dast` | `needs_validation` |
| dynamic, opcional | sqlmap (`--tools sqlmap`; apenas detecção, em um contêiner, nos parâmetros GET que o ZAP encontrou) | `dast` | `confirmed` para injeções error-based ou UNION ou duas técnicas concordantes, senão `needs_validation` |
| dynamic, opcional | params (`--tools params`; descoberta de parâmetros GET ocultos em um contêiner; apenas detecção, apenas GET, não gera achado, alimenta o sqlmap e o dalfox) | nenhum | nenhum |
| dynamic, opcional | dalfox (`--tools dalfox`; XSS refletido e verificado em parâmetros de query GET, apenas detecção, em um contêiner) | `dast` | `needs_validation`; `confirmed` somente depois que o replay do próprio Assay vê o payload sem codificação no HTML |

O `supply-chain` faz o inventário das dependências de todo lockfile que consegue ler (npm, yarn, pnpm, bun,
PyPI, Go, RubyGems, Gradle, Maven, SwiftPM, CocoaPods, pub, Cargo, Composer, NuGet), cada uma com
ecossistema, versão exata, hash do lockfile, escopo (`production` ou `development`), `direct` e a
cadeia que a trouxe, e grava a lista em `findings.run/supply-chain/inventory.json`. Em
seguida pergunta ao [OSV](https://osv.dev) (uma requisição `querybatch` a cada 1 000 dependências) se a versão
exata está em um alerta de segurança (advisory) `MAL-` ativo de pacote malicioso, e também consulta os alertas de malware do GitHub
quando `GITHUB_TOKEN` está definido. Uma correspondência é um achado `confirmed`, `critical`, que reprova o gate. Ele
também lê os `uses:` dos workflows do GitHub (ecossistema OSV `GitHub Actions`; avisos `unpinned-action` e `unpinned-image`, `low`). Ele
também baixa a versão travada de cada pacote npm, PyPI, Go, RubyGems e crates.io, confere o
hash do lockfile (uma divergência é `confirmed`, `critical`) e lê o código com o GuardDog e com regras
próprias sem executá-lo (`needs_validation`, `medium`), com cache por versão e hash. Ele
precisa de acesso de rede a `api.osv.dev`; se o OSV não responder, a ferramenta fica `failed` (código de saída `3`). A ferramenta `osv` é online por padrão e pode rodar offline, mas o `supply-chain` sempre precisa da rede; veja [docs/intel.md](intel.md#osv-online-and-offline).

O mesmo estágio também aplica uma **política de dependências** que não precisa de nenhum alerta de segurança: para cada versão
travada de npm, PyPI, RubyGems e Go, ele consulta o registry do próprio pacote (`registry.npmjs.org`,
`pypi.org`, `rubygems.org`, `proxy.golang.org`; uma requisição por pacote, com cache em
`~/.assay/cache/supply-chain/policy/`) e grava um achado `low`, `needs_validation`, que por padrão nunca
reprova o gate: `dependency-recent-release` (publicada há menos de `cooldown_days`,
padrão 7: uma release maliciosa é perigosa antes de existir qualquer alerta), `dependency-deprecated`
(npm), `dependency-yanked` (PyPI, RubyGems) e `dependency-stale` (npm, RubyGems: nenhuma release há
`stale_days`, padrão 1095, somente escopo de produção). Ele só consulta um pacote quando o lockfile
mostra que ele é público (uma fonte privada, git ou desconhecida é contada nas notas, não consultada). O que ele não verificou fica nas notas da ferramenta, nunca em silêncio: um registry
que não respondeu, o estado de retirada no Go, a obsolescência em PyPI e Go, e todo ecossistema sem
API de registry verificada. As chaves são `dependency_policy: {enabled, cooldown_days, stale_days,
max_lookups, total_seconds, private_modules}`, apenas em `~/.assay/config.yaml`; o `assay.yaml` de um repositório só pode aumentar
`cooldown_days` (até 90), e todas as outras chaves são ignoradas com um aviso. `assay dependency-check
<ecosystem> <name> [version]` e a ferramenta MCP `dependency_check` fazem a mesma pergunta antes de uma
dependência ser adicionada (veja [a referência](reference.md#dependency-policy-and-dependency_check)).

O `agent-config` é a cadeia de suprimentos dos agentes de IA que trabalham no repositório. Ele lê, e nunca
executa, baixa ou segue: configurações de servidores MCP (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`,
`.codex/config.toml`, `.gemini/settings.json`), skills e arquivos de agentes (`SKILL.md`, `.claude/skills`,
`.claude/agents`, `.claude/commands`, `.claude/rules`, `.cursor/rules/*.mdc`, instruções do Copilot,
`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`) e as configurações do Claude Code (`.claude/settings.json` e
`settings.local.json`: permissões, hooks, aprovação automática). Ele reporta launchers MCP sem versão fixada
(`npx`, `uvx`, `docker run` sem versão ou digest), remotos inseguros ou por IP direto, wrappers de shell,
credenciais inline (o valor nunca é gravado), raízes amplas de sistema de arquivos, Unicode oculto, frases de
prompt injection, comentários HTML ocultos, beacons, `allowed-tools` amplos e permissões com curinga. Vem ligado
por padrão e fica `skipped` (`no agent files`) quando a árvore não tem nenhum. O `assay inventory` lista o que o
repositório declara e exporta um BOM CycloneDX 1.6. Uma allowlist de MCP mantida na sua máquina
(`~/.assay/config.yaml` `agent_config.mcp_allow`, ou `--mcp-allow FILE`; nunca o repositório)
sinaliza todos os outros servidores. Veja [docs/reference.md](reference.md#agent-config-findings---tools-agent-config-ad-200).

O estágio estático **nunca executa código do alvo**. O estágio dinâmico só roda quando o repositório
traz uma receita (`run` em `assay.yaml`) e você passa `--trust-repo-recipe`: o `assay` inicia o alvo em uma rede Docker `--internal`
sem porta publicada e sem rota para a internet, e aponta o ZAP e o Nuclei apenas para
`run.base_url`.

**sqlmap (opcional).** `assay scan --tools sqlmap` (também `tools: [..., sqlmap]` em `assay.yaml`; nunca
faz parte do conjunto padrão nem de `tools: all`) executa o sqlmap em modo somente detecção, com
`--level 2 --risk 1 --threads 1` (o level 1 não pega a falha do Juice Shop; o risk é sempre 1, a menos que
`run.sqlmap` diga o contrário), contra cada parâmetro de query GET das URLs que o ZAP encontrou, um por vez,
no alvo que o Assay iniciou. Ele nunca faz dump, lê arquivos ou abre um shell: o argv é uma allowlist fechada,
conferida antes de cada execução. Um alvo que ele não conseguiu testar (limite de tempo, limite de 10 alvos, erro de contêiner,
saída que ele não reconhece) faz a linha do registro de cobertura ficar `failed: incomplete: ...`, nunca limpa. Instale
com `assay install --tools sqlmap` (1.10.11, com hash conferido); veja
[docs/getting-started.md](getting-started.md#sqlmap-opt-in-sql-injection-detection).

## Licenças dos scanners {#licences-of-the-scanners}

O CodeQL é gratuito apenas para uso em código aberto e pesquisa (código privado exige uma licença paga do GitHub) e não está
na imagem Docker; as regras do registry do Semgrep têm seus próprios termos. O sqlmap (GPL-2.0) é opcional:
o Assay o executa apenas como um programa separado em um contêiner e nunca copia nem importa o código dele. O dalfox (MIT) é opcional e também roda apenas como um programa separado em um contêiner; o SecLists (MIT) fornece a lista opcional de nomes de parâmetros do `--tools params`. Confira os dois antes de executar o
Assay em código privado de clientes ou como serviço. A imagem redistribui o TruffleHog (AGPL-3.0) e o
Semgrep (LGPL-2.1) sem modificações e instala o zizmor (MIT) a partir do PyPI: veja [o aviso da imagem](../docker/assay/NOTICE.md). O Opengrep e suas regras não estão na imagem. As wordlists opcionais da
attack box do hunter (`assay install --wordlists curated|full`) são baixadas do
[SecLists](https://github.com/danielmiessler/SecLists) (MIT, Daniel Miessler e contribuidores),
fixadas por commit e checksum; nada dele está na imagem.
