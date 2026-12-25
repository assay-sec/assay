"""The teaching texts of the supply-chain rules (finding-details-polish): for every rule Assay's
supply-chain stage can report, how the attack works, how to fix it and how to prevent it, in `en`
and `pt-BR`. Keys are `td_sc_<slug>_attack`, `_fix` and `_prevent`, where the slug is the rule id
without `assay-` and with `_` for `-` (`sc_slug` here and `scSlug` in finding-details-model.js
agree; a test pins both and that every rule in the code is here). The text of a rule is its
family's text plus a sentence about that rule. Sources the text follows: Trojan Source (CVE-2021-42574
and CVE-2021-42694), the npm lifecycle script and ignore-scripts docs, the Composer scripts and
allow-plugins docs, the SwiftPM `unsafeFlags` doc comment (PackageDescription BuildSettings.swift), GuardDog's README rule lists, GitHub's security hardening guide for Actions (full-length commit SHA), Docker's build best
practices (digest pinning), PEP 592 (yanked releases), pip's hash-checking mode, the OpenSSF
malicious-packages repository (OSV `MAL-` records), the GitHub Advisory Database (advisory types: unreviewed, reviewed and malware, all with GHSA ids) and OWASP CI/CD-SEC-03
(dependency chain abuse). A rule whose situations differ (registry, advisory, GuardDog) has one
family per situation, with an empty extra. Pure data."""

from __future__ import annotations

# family -> (attack, fix, prevent), each as (en, pt)
FAMILIES: dict[str, dict[str, tuple[str, str]]] = {
    "unicode": {
        "attack": (
            "The attacker hides the change in characters a reviewer cannot see. Bidirectional "
            "control characters can reorder how code is displayed, so what a reviewer reads "
            "differs from what the compiler runs (Trojan Source, CVE-2021-42574). Other "
            "invisible characters, such as a zero-width space, can hide text from a reader.",
            "O atacante esconde a mudança em caracteres que quem revisa não enxerga. Caracteres de "
            "controle bidirecional podem reordenar a exibição do código, então o que quem revisa "
            "lê difere do que o compilador executa (Trojan Source, CVE-2021-42574). Outros "
            "caracteres invisíveis, como o espaço de largura zero, podem esconder texto de quem "
            "lê.",
        ),
        "fix": (
            "Open the file at the reported line in an editor that shows control characters, find "
            "the character and delete it unless the file really needs it. If the file belongs to a "
            "dependency you do not own, compare it with the source repository and do not use this "
            "version until you know why the character is there.",
            "Abra o arquivo na linha indicada num editor que mostra caracteres de controle, ache o "
            "caractere e apague-o, a menos que o arquivo precise dele de verdade. Se o arquivo é de "
            "uma dependência que não é sua, compare com o repositório de origem e não use esta "
            "versão até saber por que o caractere está ali.",
        ),
        "prevent": (
            "Make these characters visible in editors and code review, fail the build on unexpected "
            "bidirectional or zero-width characters, and review dependency updates as code, not "
            "only by version number.",
            "Deixe esses caracteres visíveis nos editores e na revisão de código, faça o build "
            "falhar diante de caracteres bidirecionais ou de largura zero inesperados e revise a "
            "atualização de uma dependência como código, não só pelo número da versão.",
        ),
    },
    "exfil": {
        "attack": (
            "Code that sends data to a webhook or a request-capture service lets an attacker "
            "collect whatever the package can read, such as environment variables, tokens and "
            "files, without running a server of their own.",
            "Código que envia dados a um webhook ou a um serviço de captura de requisições deixa o "
            "atacante coletar o que o pacote consegue ler, como variáveis de ambiente, tokens e "
            "arquivos, sem manter um servidor próprio.",
        ),
        "fix": (
            "Read the code around the URL. If the package sends data out without a documented "
            "reason, treat it as malicious: remove it and rotate every secret the machine or the "
            "build could read while it was installed. If it is an expected feature, record why and "
            "suppress the finding with a note.",
            "Leia o código em volta da URL. Se o pacote envia dados para fora sem um motivo "
            "documentado, trate-o como malicioso: remova-o e rotacione todo segredo que a máquina ou o "
            "build podia ler enquanto ele esteve instalado. Se é um recurso esperado, registre o "
            "motivo e suprima o achado com uma nota.",
        ),
        "prevent": (
            "Run installs and builds without secrets, block outbound network access from build "
            "steps except to your own registry, and review a new dependency before adding it.",
            "Rode instalações e builds sem segredos, bloqueie o acesso de saída dos passos de build "
            "exceto ao seu registro e revise uma dependência nova antes de adicioná-la.",
        ),
    },
    "obfuscation": {
        "attack": (
            "A payload hidden in an encoded or escaped string cannot be read in a review or found "
            "by a search for suspicious words; the code decodes it and runs it only at run time.",
            "Uma carga escondida numa string codificada ou escapada não se lê numa revisão nem se "
            "acha buscando palavras suspeitas; o código só a decodifica e executa em tempo de "
            "execução.",
        ),
        "fix": (
            "Decode the string somewhere safe (never run it) and read what it does, or move off "
            "this version of the package. If it is a legitimate bundle or generated file, record why and "
            "suppress the finding with a note.",
            "Decodifique a string num lugar seguro (nunca a execute) e leia o que ela faz, ou "
            "troque esta versão do pacote por outra. Se for um bundle ou arquivo gerado legítimo, registre "
            "o motivo e suprima o achado com uma nota.",
        ),
        "prevent": (
            "Prefer dependencies that ship readable source, review changes to dependency code, and "
            "install in an environment with no secrets and no open network access.",
            "Prefira dependências que publicam código legível, revise mudanças no código das "
            "dependências e instale num ambiente sem segredos e sem acesso livre à rede.",
        ),
    },
    "binary": {
        "attack": (
            "A compiled program inside a package that should hold source cannot be read in a "
            "review, so it can do anything, and it runs with the permissions of whatever loads or "
            "starts it.",
            "Um programa compilado dentro de um pacote que deveria ter código-fonte não se lê numa "
            "revisão, então pode fazer qualquer coisa, e roda com as permissões de quem o carrega "
            "ou inicia.",
        ),
        "fix": (
            "Find out what the binary is and why it is there. Prefer a version that builds it from "
            "source, or one that fetches it from a verified release with a checksum. If you cannot "
            "explain it, remove the dependency.",
            "Descubra o que é o binário e por que está ali. Prefira uma versão que o compile do "
            "código-fonte, ou que o baixe de um release verificado com checksum. Se não conseguir "
            "explicá-lo, remova a dependência.",
        ),
        "prevent": (
            "Prefer packages that publish source and provenance, verify the checksum of every "
            "prebuilt artefact, and allow native binaries only from a short list you reviewed.",
            "Prefira pacotes que publicam código-fonte e procedência, confira o checksum de todo "
            "artefato pré-compilado e permita binários nativos só de uma lista curta que você "
            "revisou.",
        ),
    },
    "script": {
        "attack": (
            "Install, build and plugin scripts run on the machine that installs or builds the "
            "package, often a developer laptop or a CI runner that holds secrets, before anyone "
            "has run the package's own code (npm, for one, runs a dependency's preinstall, "
            "install and postinstall scripts when it installs the package). A script that "
            "downloads code and runs it lets the attacker change what runs after publication, "
            "without a new release.",
            "Scripts de instalação, build e plugin rodam na máquina que instala ou compila o "
            "pacote, em geral um notebook de desenvolvimento ou um runner de CI que guarda "
            "segredos, antes de alguém executar o código do próprio pacote (o npm, por exemplo, "
            "roda os scripts preinstall, install e postinstall de uma dependência quando a "
            "instala). Um script que baixa código e o executa deixa o atacante mudar o que roda "
            "depois da publicação, sem uma nova versão.",
        ),
        "fix": (
            "Read the script. If it downloads and runs code you do not control, remove the "
            "dependency or move to a version that does not. Install with scripts disabled where "
            "the ecosystem allows it and enable them only for packages you reviewed.",
            "Leia o script. Se ele baixa e executa código que você não controla, remova a "
            "dependência ou passe para uma versão que não faça isso. Instale com os scripts "
            "desligados onde o ecossistema permite e ligue-os só para pacotes que você revisou.",
        ),
        "prevent": (
            "Turn install scripts off by default (for npm, the ignore-scripts setting), allow them "
            "only for reviewed packages, install in a sandbox with no secrets, and pin and verify "
            "what you install.",
            "Deixe os scripts de instalação desligados por padrão (no npm, a configuração "
            "ignore-scripts), permita-os só para pacotes revisados, instale num sandbox sem "
            "segredos e fixe e verifique o que instala.",
        ),
    },
    "library_code": {
        "attack": (
            "This is ordinary library source code, not an install hook. It does not run when the "
            "package is installed; it runs when your application loads or calls that code. If "
            "that code downloads, loads or executes other code, the attacker can change what "
            "your application runs after publication, with the permissions of your application.",
            "Este é código-fonte comum da biblioteca, não um hook de instalação. Ele não roda "
            "quando o pacote é instalado; roda quando a sua aplicação carrega ou chama esse "
            "código. Se ele baixa, carrega ou executa outro código, o atacante pode mudar o que a "
            "sua aplicação executa depois da publicação, com as permissões da sua aplicação.",
        ),
        "fix": (
            "Read the code and find out whether your application calls it. If the library "
            "downloads, loads or runs code you do not control and you cannot explain why, remove "
            "the dependency or move to a version that does not.",
            "Leia o código e descubra se a sua aplicação o chama. Se a biblioteca baixa, carrega "
            "ou executa código que você não controla e você não sabe explicar por quê, remova a "
            "dependência ou passe para uma versão que não faça isso.",
        ),
        "prevent": (
            "Review the code of a new dependency before adding it, prefer libraries that do not "
            "fetch or load code at run time, run the application with the least network access "
            "and permissions it needs, and pin and verify what you install.",
            "Revise o código de uma dependência nova antes de adicioná-la, prefira bibliotecas que "
            "não buscam nem carregam código em tempo de execução, rode a aplicação com o mínimo de "
            "acesso à rede e de permissões e fixe e verifique o que instala.",
        ),
    },
    "secret": {
        "attack": (
            "Code that reads credential files or keychain data and can reach the network can copy "
            "tokens, SSH keys or cloud credentials off the machine that runs it.",
            "Código que lê arquivos de credencial ou o chaveiro e alcança a rede pode copiar "
            "tokens, chaves SSH ou credenciais de nuvem da máquina que o executa.",
        ),
        "fix": (
            "Treat it as a possible compromise: stop using the version, find the machines and "
            "builds that installed it, and rotate every credential they could read.",
            "Trate como possível comprometimento: pare de usar a versão, ache as máquinas e builds "
            "que a instalaram e rotacione toda credencial que eles podiam ler.",
        ),
        "prevent": (
            "Keep long-lived credentials off build machines, use short-lived tokens, and run "
            "installs without access to ~/.ssh, ~/.aws or the keychain.",
            "Mantenha credenciais de longa duração fora das máquinas de build, use tokens de curta "
            "duração e rode instalações sem acesso a ~/.ssh, ~/.aws nem ao chaveiro.",
        ),
    },
    "hook": {
        "attack": (
            "Some package features run code on the machine of whoever uses the package, or change "
            "how the build compiles and links, before anyone reads that code.",
            "Alguns recursos de pacote rodam código na máquina de quem usa o pacote, ou mudam como "
            "o build compila e liga, antes de alguém ler esse código.",
        ),
        "fix": (
            "Confirm that you want the feature and that the package is the one you meant. If not, "
            "remove the package or the configuration that enables it.",
            "Confirme que você quer o recurso e que o pacote é o que você pretendia. Se não, "
            "remova o pacote ou a configuração que o ativa.",
        ),
        "prevent": (
            "Allow such features only for packages you reviewed and keep the list of allowed ones "
            "short and in version control.",
            "Permita esses recursos só para pacotes que você revisou e mantenha a lista de "
            "permitidos curta e no controle de versão.",
        ),
    },
    "pin": {
        "attack": (
            "A reference that is not fixed can be moved to different content after you reviewed it.",
            "Uma referência que não é fixa pode ser movida para outro conteúdo depois que você a "
            "revisou.",
        ),
        "fix": (
            "Replace the moving reference with an immutable one that you checked.",
            "Troque a referência móvel por uma imutável que você conferiu.",
        ),
        "prevent": (
            "Pin every reference, let Dependabot or Renovate propose updates as pull requests, and "
            "review each update.",
            "Fixe toda referência, deixe o Dependabot ou o Renovate propor atualizações como pull "
            "requests e revise cada uma.",
        ),
    },
    "composer_script": {
        "attack": (
            "Composer runs only the scripts defined in the root package's composer.json, so a "
            "script that a dependency ships does not run when you install it (Composer's "
            "documentation on scripts). A package that ships such a script is still a lead: it "
            "may not be what it claims to be. The real risks are a plugin, which runs code once "
            "it is in allow-plugins, and the scripts of your own root composer.json, which run "
            "in CI with its secrets.",
            "O Composer executa só os scripts definidos no composer.json do pacote raiz, então um "
            "script que uma dependência traz não roda quando você a instala (documentação de "
            "scripts do Composer). Um pacote que traz um script assim continua sendo uma pista: "
            "ele pode não ser o que diz ser. Os riscos reais são um plugin, que executa código "
            "quando está em allow-plugins, e os scripts do seu próprio composer.json raiz, que "
            "rodam no CI com os segredos dele.",
        ),
        "fix": (
            "Read the script in the package's composer.json. If the package is not meant to do "
            "this, replace it. Make sure your own root composer.json does not copy or call the "
            "script and that no plugin of this package is in allow-plugins.",
            "Leia o script no composer.json do pacote. Se o pacote não deveria fazer isso, troque-o. "
            "Confirme que o seu composer.json raiz não copia nem chama o script e que nenhum "
            "plugin deste pacote está em allow-plugins.",
        ),
        "prevent": (
            "Keep allow-plugins to a short list of plugins you reviewed (the default allows "
            "none), review the scripts of your own composer.json like code, and run composer "
            "install in CI without secrets.",
            "Mantenha allow-plugins numa lista curta de plugins que você revisou (o padrão não "
            "permite nenhum), revise os scripts do seu composer.json como código e rode composer "
            "install no CI sem segredos.",
        ),
    },
    "composer_plugin": {
        "attack": (
            "A Composer plugin is code that runs during a Composer run. Composer 2.2 and later "
            "lets only the plugins in allow-plugins execute code, but an allowed plugin runs on "
            "every Composer command of that machine or CI runner, with the secrets it holds.",
            "Um plugin do Composer é código que roda durante uma execução do Composer. A partir do "
            "Composer 2.2 só os plugins em allow-plugins executam código, mas um plugin permitido "
            "roda em todo comando do Composer daquela máquina ou runner de CI, com os segredos "
            "que ele guarda.",
        ),
        "fix": (
            "Check whether the plugin is in your allow-plugins. If not, leave it out and Composer "
            "will not run it. If it is, read the plugin class and remove it unless you need it.",
            "Veja se o plugin está no seu allow-plugins. Se não está, deixe-o de fora e o "
            "Composer não o executará. Se está, leia a classe do plugin e remova-o, a menos que "
            "você precise dele.",
        ),
        "prevent": (
            "Keep allow-plugins to a short list in version control, never set it to true, and "
            "review a plugin before adding it.",
            "Mantenha allow-plugins numa lista curta no controle de versão, nunca o defina como "
            "true e revise um plugin antes de adicioná-lo.",
        ),
    },
    "registry": {
        "attack": (
            "Attackers publish poisoned releases, or lookalike names (typosquatting), and rely on "
            "automatic updates and careless installs to spread them before the registry pulls "
            "them.",
            "Atacantes publicam versões envenenadas, ou nomes parecidos (typosquatting), e contam "
            "com atualizações automáticas e instalações descuidadas para espalhá-las antes de o "
            "registro retirá-las.",
        ),
        "fix": (
            "Check the package's registry page, its source repository and any advisory, then "
            "choose a version you reviewed.",
            "Confira a página do pacote no registro, o repositório de origem e qualquer aviso, e "
            "escolha uma versão que você revisou.",
        ),
        "prevent": (
            "Commit the lockfile, update on purpose through reviewed pull requests, wait a "
            "cooldown before adopting new releases, and watch advisories (OSV, the OpenSSF "
            "malicious-packages database).",
            "Versione o lockfile, atualize de propósito por pull requests revisados, espere um "
            "período de espera antes de adotar versões novas e acompanhe avisos (OSV, a base de "
            "pacotes maliciosos da OpenSSF).",
        ),
    },
    "hash_mismatch": {
        "attack": (
            "The file the registry served has a different hash from the one your lockfile "
            "recorded. Either the package was replaced after you locked it, it was altered on the "
            "way (pip's hash-checking mode exists to catch remote tampering and network issues), "
            "or the lockfile is out of date.",
            "O arquivo que o registro entregou tem um hash diferente do que o seu lockfile "
            "registrou. Ou o pacote foi trocado depois de você travá-lo, ou foi alterado no "
            "caminho (o modo de conferência de hash do pip existe para pegar adulteração remota "
            "e problemas de rede), ou o lockfile está desatualizado.",
        ),
        "fix": (
            "Do not install it. Compare with the source repository and ask the maintainers why "
            "the hash changed; regenerate the lockfile only after you know.",
            "Não instale. Compare com o repositório de origem e pergunte aos mantenedores por que "
            "o hash mudou; gere o lockfile de novo só depois de saber.",
        ),
        "prevent": (
            "Install from a lockfile that holds hashes and make the installer enforce them (for "
            "pip, pip install --require-hashes -r requirements.txt; other ecosystems check the "
            "integrity field of their lockfile). Hashes copied from the same registry at install "
            "time do not protect against tampering at the registry, so review changes to the "
            "lockfile.",
            "Instale a partir de um lockfile que guarda hashes e faça o instalador exigi-los (no "
            "pip, pip install --require-hashes -r requirements.txt; outros ecossistemas conferem "
            "o campo de integridade do lockfile). Hashes copiados do mesmo registro na hora da "
            "instalação não protegem contra adulteração no registro, então revise as mudanças "
            "do lockfile.",
        ),
    },
    "removed": {
        "attack": (
            "The registry no longer serves this version and no advisory covers it. A version "
            "disappears when its author or the registry removes it: a mistake, a retraction or "
            "the takedown of a bad release. The finding does not say which.",
            "O registro não entrega mais esta versão e nenhum aviso a cobre. Uma versão some "
            "quando o autor ou o registro a remove: um engano, uma retratação ou a retirada de "
            "uma versão ruim. O achado não diz qual foi o caso.",
        ),
        "fix": (
            "Look for the package's announcements and advisories, then move to a version that "
            "still exists and that you reviewed.",
            "Procure os comunicados e avisos do pacote e passe para uma versão que ainda exista e "
            "que você revisou.",
        ),
        "prevent": (
            "Commit the lockfile, keep a mirror or cache of what you depend on so a removal does "
            "not break a build, and follow the announcements of the packages you rely on.",
            "Versione o lockfile, mantenha um espelho ou cache do que você usa para que uma "
            "remoção não quebre um build e acompanhe os comunicados dos pacotes de que depende.",
        ),
    },
    "recent": {
        "attack": (
            "This version was published inside the cooldown. A new release has had little time "
            "for users, scanners or the registry to find a problem, so a bad release (for "
            "example from a hijacked account) does the most harm in its first days. Most new "
            "releases are fine.",
            "Esta versão foi publicada dentro do período de espera. Uma versão nova teve pouco "
            "tempo para usuários, scanners ou o registro acharem um problema, então uma versão "
            "ruim (por exemplo de uma conta sequestrada) faz mais estrago nos primeiros dias. A "
            "maioria das versões novas está bem.",
        ),
        "fix": (
            "Read the release notes and the source diff, or stay on the previous version until "
            "the cooldown has passed.",
            "Leia as notas da versão e o diff do código, ou fique na versão anterior até o "
            "período de espera passar.",
        ),
        "prevent": (
            "Adopt new releases only after a cooldown, update through reviewed pull requests and "
            "commit the lockfile.",
            "Adote versões novas só depois de um período de espera, atualize por pull requests "
            "revisados e versione o lockfile.",
        ),
    },
    "deprecated": {
        "attack": (
            "The maintainer marked this version deprecated. This is a maintenance signal, not an "
            "attack: it usually means the version has a known problem or a replacement, and it "
            "gets no more fixes, so new weaknesses stay open.",
            "O mantenedor marcou esta versão como obsoleta. É um sinal de manutenção, não um "
            "ataque: em geral significa que a versão tem um problema conhecido ou uma "
            "substituta, e ela não recebe mais correções, então novas falhas ficam abertas.",
        ),
        "fix": (
            "Read the deprecation message and move to the replacement it names.",
            "Leia a mensagem de obsolescência e passe para a substituta que ela indica.",
        ),
        "prevent": (
            "Read deprecation notices when you update, and plan the move to a replacement before "
            "support ends.",
            "Leia os avisos de obsolescência quando atualizar e planeje a troca por uma "
            "substituta antes de o suporte acabar.",
        ),
    },
    "yanked": {
        "attack": (
            "The maintainer yanked this release, usually because it was broken or had a problem; "
            "it is not by itself a sign of an attack. An installer skips a yanked release unless "
            "it is pinned exactly (PEP 592), so a lockfile keeps installing it.",
            "O mantenedor retirou (yank) esta versão, em geral porque estava quebrada ou tinha um "
            "problema; isso não é, por si só, sinal de ataque. Um instalador ignora uma versão "
            "retirada a menos que ela esteja fixada exatamente (PEP 592), então um lockfile "
            "continua instalando.",
        ),
        "fix": (
            "Read the yank reason and move to a release that is not yanked.",
            "Leia o motivo da retirada e passe para uma versão que não foi retirada.",
        ),
        "prevent": (
            "Update your lockfile on a schedule and treat a yank as a reason to move off the "
            "version.",
            "Atualize o lockfile com regularidade e trate uma retirada como motivo para sair da "
            "versão.",
        ),
    },
    "stale": {
        "attack": (
            "The newest release is old, so the package may be unmaintained. This is a "
            "maintenance problem, not an attack: a new weakness may never be fixed.",
            "A versão mais nova é antiga, então o pacote pode estar sem manutenção. É um problema "
            "de manutenção, não um ataque: uma falha nova pode nunca ser corrigida.",
        ),
        "fix": (
            "Check the project's activity and plan a replacement if nobody maintains it.",
            "Veja a atividade do projeto e planeje uma substituta se ninguém o mantém.",
        ),
        "prevent": (
            "Prefer packages that are actively maintained, review the health of your "
            "dependencies on a schedule and keep a plan to replace what nobody maintains.",
            "Prefira pacotes com manutenção ativa, revise a saúde das suas dependências com "
            "regularidade e tenha um plano para trocar o que ninguém mantém.",
        ),
    },
    "advisory_mal": {
        "attack": (
            "A published malware advisory lists this version as malicious (an OSV MAL- record "
            "from the OpenSSF malicious-packages database, or a GitHub malware advisory): it "
            "holds code written to do harm. Installing or running it can run the attacker's "
            "code on your machine or build.",
            "Um aviso de malware publicado lista esta versão como maliciosa (um registro MAL- do "
            "OSV, da base de pacotes maliciosos da OpenSSF, ou um aviso de malware do GitHub): "
            "ela traz código escrito para causar dano. Instalá-la ou executá-la pode rodar o "
            "código do atacante na sua máquina ou no seu build.",
        ),
        "fix": (
            "Remove or replace it now. A malware advisory has no fixed version to upgrade to. If "
            "it was installed or run, treat the machine or build as compromised and rotate every "
            "secret it could read.",
            "Remova ou troque agora. Um aviso de malware não tem versão corrigida para onde "
            "atualizar. Se foi instalada ou executada, trate a máquina ou o build como "
            "comprometido e rotacione todo segredo que ele podia ler.",
        ),
        "prevent": (
            "Commit the lockfile, update on purpose through reviewed pull requests, wait a "
            "cooldown before adopting new releases, and watch advisories (OSV, the OpenSSF "
            "malicious-packages database).",
            "Versione o lockfile, atualize de propósito por pull requests revisados, espere um "
            "período de espera antes de adotar versões novas e acompanhe avisos (OSV, a base de "
            "pacotes maliciosos da OpenSSF).",
        ),
    },
    "advisory_vuln": {
        "attack": (
            "A published advisory, with a GitHub GHSA- id or an OSV record, covers this version. The "
            "id does not say which kind it is, because GitHub's advisory database has vulnerability "
            "advisories and malware advisories about malicious packages, and every kind has a "
            "GHSA id. Read the advisory's type and summary first. If it is a malware advisory, "
            "treat the version as malicious: do not use it, and if it ran, treat the machine or "
            "build as compromised. A vulnerability is a known weakness that an attacker can use "
            "under some conditions, and for a GitHub Action the advisory can also describe a "
            "compromised release.",
            "Um aviso publicado, com um GHSA- do GitHub ou um registro do OSV, cobre esta versão. O "
            "id não diz de que tipo ele é: a base de avisos do GitHub tem avisos de "
            "vulnerabilidade e avisos de malware sobre pacotes maliciosos, e todo tipo tem um "
            "id GHSA. Leia primeiro o tipo e o resumo do aviso. Se for um aviso de malware, trate "
            "a versão como maliciosa: não a use e, se ela rodou, trate a máquina ou o build como "
            "comprometido. Uma vulnerabilidade é uma falha conhecida que um atacante pode usar "
            "sob certas condições, e numa action do GitHub o aviso pode também descrever uma "
            "versão comprometida.",
        ),
        "fix": (
            "Read the advisory. For a vulnerability, update to the fixed version it names; if "
            "there is none, replace the dependency or apply the workaround the advisory gives. "
            "For a malware advisory there is no safe version: remove the package and rotate the "
            "secrets the machine could read. For an action, pin a commit SHA outside the "
            "affected range.",
            "Leia o aviso. Para uma vulnerabilidade, atualize para a versão corrigida que ele "
            "indica; se não há, troque a dependência ou aplique a solução alternativa do aviso. "
            "Para um aviso de malware não há versão segura: remova o pacote e rotacione os "
            "segredos que a máquina podia ler. Numa action, fixe um SHA de commit fora do "
            "intervalo afetado.",
        ),
        "prevent": (
            "Watch advisories (Dependabot alerts, OSV), update through reviewed pull requests "
            "and pin actions to full commit SHAs.",
            "Acompanhe avisos (alertas do Dependabot, OSV), atualize por pull requests "
            "revisados e fixe actions em SHAs completos de commit.",
        ),
    },
    "guarddog_unicode": {
        "attack": (
            "GuardDog, an open-source scanner, found suspicious Unicode characters (its `unicode` rule). Characters that are invisible or look like others can hide what code does from a reviewer. GuardDog matches patterns, so a hit is a lead, not proof.",
            "O GuardDog, um scanner de código aberto, achou caracteres Unicode suspeitos (a regra `unicode` dele). Caracteres invisíveis ou parecidos com outros podem esconder de quem revisa o que o código faz. O GuardDog casa padrões, então um achado é uma pista, não uma prova.",
        ),
        "fix": (
            "Check whether this behaviour is expected for what the package does; if not, replace the package. If the hit is in a test or documentation file it is likely benign.",
            "Confira se esse comportamento é esperado para o que o pacote faz; se não for, troque o pacote. Se o achado está num arquivo de teste ou de documentação, provavelmente é inofensivo.",
        ),
        "prevent": (
            "Make unusual characters visible in editors and code review, and review dependency updates as code.",
            "Deixe caracteres incomuns visíveis nos editores e na revisão de código e revise atualizações de dependências como código.",
        ),
    },
    "guarddog_obfuscation": {
        "attack": (
            "GuardDog, an open-source scanner, found obfuscated code, such as encoded payloads, base64 followed by execution, or hidden code. Malware hides what it does this way so that a reviewer cannot read it, but minified and generated code looks similar. GuardDog matches patterns, so a hit is a lead, not proof.",
            "O GuardDog, um scanner de código aberto, achou código ofuscado, como cargas codificadas, base64 seguido de execução ou código escondido. Malware esconde o que faz assim para que quem revisa não consiga ler, mas código minificado e gerado parece parecido. O GuardDog casa padrões, então um achado é uma pista, não uma prova.",
        ),
        "fix": (
            "Check whether this behaviour is expected for what the package does; if not, replace the package. If the hit is in a test or documentation file it is likely benign.",
            "Confira se esse comportamento é esperado para o que o pacote faz; se não for, troque o pacote. Se o achado está num arquivo de teste ou de documentação, provavelmente é inofensivo.",
        ),
        "prevent": (
            "Prefer dependencies that ship readable source, review changes to dependency code, and install in an environment with no secrets.",
            "Prefira dependências que publicam código legível, revise mudanças no código das dependências e instale num ambiente sem segredos.",
        ),
    },
    "guarddog_exfil": {
        "attack": (
            "GuardDog, an open-source scanner, found code that reads sensitive data or sends data out, such as serialized environment variables, sensitive local data or a URL on a domain with a suspicious extension. That is how a malicious package copies secrets off a machine, but some packages do it for a stated purpose (telemetry, for one). GuardDog matches patterns, so a hit is a lead, not proof.",
            "O GuardDog, um scanner de código aberto, achou código que lê dados sensíveis ou envia dados para fora, como variáveis de ambiente serializadas, dados locais sensíveis ou uma URL num domínio com extensão suspeita. É assim que um pacote malicioso copia segredos de uma máquina, mas alguns pacotes fazem isso por um motivo declarado (telemetria, por exemplo). O GuardDog casa padrões, então um achado é uma pista, não uma prova.",
        ),
        "fix": (
            "Check whether this behaviour is expected for what the package does; if not, replace the package. If the hit is in a test or documentation file it is likely benign.",
            "Confira se esse comportamento é esperado para o que o pacote faz; se não for, troque o pacote. Se o achado está num arquivo de teste ou de documentação, provavelmente é inofensivo.",
        ),
        "prevent": (
            "Run installs and builds without secrets, block outbound network access from build steps except to your own registry, and review a new dependency before adding it.",
            "Rode instalações e builds sem segredos, bloqueie o acesso de saída dos passos de build exceto ao seu registro e revise uma dependência nova antes de adicioná-la.",
        ),
    },
    "guarddog_exec": {
        "attack": (
            "GuardDog, an open-source scanner, found code that runs a program, downloads and executes a file, or runs at install or start-up, such as a pre or post-install script, an OS command in setup.py or a silently started process. Install-time code runs before anyone has used the package, but many legitimate packages build native code this way. GuardDog matches patterns, so a hit is a lead, not proof.",
            "O GuardDog, um scanner de código aberto, achou código que executa um programa, baixa e executa um arquivo ou roda na instalação ou na inicialização, como um script de pré ou pós-instalação, um comando do sistema no setup.py ou um processo iniciado em silêncio. Código de instalação roda antes de alguém usar o pacote, mas muitos pacotes legítimos compilam código nativo assim. O GuardDog casa padrões, então um achado é uma pista, não uma prova.",
        ),
        "fix": (
            "Check whether this behaviour is expected for what the package does; if not, replace the package. If the hit is in a test or documentation file it is likely benign.",
            "Confira se esse comportamento é esperado para o que o pacote faz; se não for, troque o pacote. Se o achado está num arquivo de teste ou de documentação, provavelmente é inofensivo.",
        ),
        "prevent": (
            "Turn install scripts off by default where the ecosystem allows it, install in a sandbox with no secrets, and review packages that need them.",
            "Deixe os scripts de instalação desligados por padrão onde o ecossistema permite, instale num sandbox sem segredos e revise os pacotes que precisam deles.",
        ),
    },
    "guarddog_identity": {
        "attack": (
            "GuardDog, an open-source scanner, flagged the package's metadata: a name close to a popular package (typosquatting), a disposable or unclaimed maintainer email domain, or registry data that does not match the package. These are signals about who published it, and they are weaker than a finding in code. GuardDog matches patterns, so a hit is a lead, not proof.",
            "O GuardDog, um scanner de código aberto, apontou os metadados do pacote: um nome parecido com o de um pacote popular (typosquatting), um domínio de e-mail descartável ou sem dono do mantenedor, ou dados do registro que não batem com o pacote. São sinais sobre quem publicou, e são mais fracos que um achado no código. O GuardDog casa padrões, então um achado é uma pista, não uma prova.",
        ),
        "fix": (
            "Check whether this behaviour is expected for what the package does; if not, replace the package. If the hit is in a test or documentation file it is likely benign.",
            "Confira se esse comportamento é esperado para o que o pacote faz; se não for, troque o pacote. Se o achado está num arquivo de teste ou de documentação, provavelmente é inofensivo.",
        ),
        "prevent": (
            "Check the exact package name and publisher before adding a dependency, commit the lockfile and prefer packages with an established maintainer.",
            "Confira o nome exato do pacote e quem o publica antes de adicionar uma dependência, versione o lockfile e prefira pacotes com um mantenedor estabelecido.",
        ),
    },
    "guarddog_supply": {
        "attack": (
            "GuardDog, an open-source scanner, flagged how the package is built or what it depends on, such as a bundled binary (`bundled_binary`) or a dependency fetched from a direct URL, which is not immutable (`direct_url_dependency`). These make it harder to know what you install. GuardDog matches patterns, so a hit is a lead, not proof.",
            "O GuardDog, um scanner de código aberto, apontou como o pacote é montado ou do que depende, como um binário embutido (`bundled_binary`) ou uma dependência baixada de uma URL direta, que não é imutável (`direct_url_dependency`). Isso dificulta saber o que você instala. O GuardDog casa padrões, então um achado é uma pista, não uma prova.",
        ),
        "fix": (
            "Check whether this behaviour is expected for what the package does; if not, replace the package. If the hit is in a test or documentation file it is likely benign.",
            "Confira se esse comportamento é esperado para o que o pacote faz; se não for, troque o pacote. Se o achado está num arquivo de teste ou de documentação, provavelmente é inofensivo.",
        ),
        "prevent": (
            "Prefer packages that publish source and depend on registry versions, verify the checksum of prebuilt files, and review new transitive dependencies.",
            "Prefira pacotes que publicam código-fonte e dependem de versões do registro, confira o checksum de arquivos pré-compilados e revise dependências transitivas novas.",
        ),
    },
    "guarddog_generic": {
        "attack": (
            "GuardDog, an open-source scanner, flagged behaviour that is typical of malicious packages, such as install-time code, obfuscation, data exfiltration or a lookalike name. GuardDog matches patterns, so a hit is a lead, not proof.",
            "O GuardDog, um scanner de código aberto, apontou um comportamento típico de pacotes maliciosos, como código na instalação, ofuscação, envio de dados ou um nome parecido. O GuardDog casa padrões, então um achado é uma pista, não uma prova.",
        ),
        "fix": (
            "Check whether this behaviour is expected for what the package does; if not, replace the package. If the hit is in a test or documentation file it is likely benign.",
            "Confira se esse comportamento é esperado para o que o pacote faz; se não for, troque o pacote. Se o achado está num arquivo de teste ou de documentação, provavelmente é inofensivo.",
        ),
        "prevent": (
            "Review new dependencies and their updates, install without secrets, and commit the lockfile.",
            "Revise dependências novas e suas atualizações, instale sem segredos e versione o lockfile.",
        ),
    },
}

# rule id -> (family, attack extra, fix extra); each extra is (en, pt)
RULES: dict[str, tuple[str, tuple[str, str], tuple[str, str]]] = {
    "assay-bidi-unicode": (
        "unicode",
        (
            "Here the character is a bidirectional control (such as U+202E) in code.",
            "Aqui o caractere é um controle bidirecional (como U+202E) no código.",
        ),
        (
            "Remove it unless right-to-left text truly needs it, and then make sure each one is "
            "closed.",
            "Remova-o, a menos que um texto da direita para a esquerda precise dele, e então "
            "confirme que cada um é fechado.",
        ),
    ),
    "assay-invisible-unicode": (
        "unicode",
        (
            "Here the character is invisible (such as the zero-width space U+200B). It is often "
            "harmless (a stray paste or an emoji sequence), so look at where it sits.",
            "Aqui o caractere é invisível (como o espaço de largura zero U+200B). Muitas vezes é "
            "inofensivo (uma colagem perdida ou uma sequência de emoji), então olhe onde ele está.",
        ),
        (
            "Inside an identifier, a URL or a command it is almost never intended: delete it.",
            "Dentro de um identificador, uma URL ou um comando quase nunca é intencional: apague-o.",
        ),
    ),
    "assay-exfil-discord-webhook": (
        "exfil",
        (
            "A Discord webhook URL accepts a POST from anyone who holds it, so whoever created the "
            "webhook receives what the code sends.",
            "Uma URL de webhook do Discord aceita um POST de quem a tiver, então quem criou o "
            "webhook recebe o que o código envia.",
        ),
        (
            "Search the package for what is sent to the webhook.",
            "Procure no pacote o que é enviado ao webhook.",
        ),
    ),
    "assay-exfil-telegram-bot": (
        "exfil",
        (
            "A Telegram bot API URL carries a bot token, so the code can message a chat that the "
            "attacker controls.",
            "Uma URL da API de bots do Telegram leva um token de bot, então o código pode enviar "
            "mensagens a um chat controlado pelo atacante.",
        ),
        (
            "Treat the token in the URL as burned and look at what is sent.",
            "Trate o token da URL como queimado e veja o que é enviado.",
        ),
    ),
    "assay-exfil-paste-or-capture-host": (
        "exfil",
        (
            "Paste sites and request-capture hosts (such as webhook.site, interact.sh or ngrok "
            "tunnels) receive data from anyone and show it to whoever opened the endpoint. Tests "
            "sometimes use them legitimately, so check the context.",
            "Sites de paste e hosts de captura de requisições (como webhook.site, interact.sh ou "
            "túneis ngrok) recebem dados de qualquer um e os mostram a quem abriu o endpoint. "
            "Testes às vezes os usam de forma legítima, então confira o contexto.",
        ),
        (
            "Check whether the URL is in test code or in code that runs when the package is used.",
            "Veja se a URL está em código de teste ou em código que roda quando o pacote é usado.",
        ),
    ),
    "assay-raw-ip-url": (
        "exfil",
        (
            "A URL with a raw public IP address skips the domain names that registries and "
            "firewalls watch, so an attacker can point the code at a server with no reputation.",
            "Uma URL com um endereço IP público escapa dos nomes de domínio que registros e "
            "firewalls vigiam, então o atacante pode apontar o código para um servidor sem "
            "reputação.",
        ),
        (
            "Find out who owns the address and what the code does with it.",
            "Descubra de quem é o endereço e o que o código faz com ele.",
        ),
    ),
    "assay-encoded-blob-exec": (
        "obfuscation",
        (
            "Here a long base64 or hex string sits next to a decode call and an execute call.",
            "Aqui uma string longa em base64 ou hex fica junto de uma chamada de decodificação e "
            "de uma de execução.",
        ),
        (
            "Decode the blob and read it before deciding.",
            "Decodifique o blob e leia antes de decidir.",
        ),
    ),
    "assay-eval-decoded": (
        "obfuscation",
        (
            "Here eval, exec or Function is applied directly to decoded data, the usual shape of "
            "a packed loader.",
            "Aqui eval, exec ou Function é aplicado direto a dados decodificados, a forma "
            "habitual de um loader empacotado.",
        ),
        (
            "Print what the decoded data would be, without running it.",
            "Mostre qual seria o dado decodificado, sem executá-lo.",
        ),
    ),
    "assay-hex-escape-string": (
        "obfuscation",
        (
            "Here a long string is written as \\x escapes, which hides its text from a reader. "
            "Generated code uses the same form, so it is a lead, not a verdict.",
            "Aqui uma string longa é escrita com escapes \\x, o que esconde o texto de quem lê. "
            "Código gerado usa a mesma forma, então é uma pista, não um veredito.",
        ),
        (
            "Convert the escapes to text and read it.",
            "Converta os escapes em texto e leia.",
        ),
    ),
    "assay-long-line": (
        "obfuscation",
        (
            "Here a single source line has thousands of characters, typical of packed or "
            "minified code. Files named .min.js and similar are left out because it is normal "
            "there.",
            "Aqui uma única linha de código tem milhares de caracteres, típico de código "
            "empacotado ou minificado. Arquivos .min.js e parecidos ficam de fora porque ali isso "
            "é normal.",
        ),
        (
            "Format the file and read what it does.",
            "Formate o arquivo e leia o que ele faz.",
        ),
    ),
    "assay-composer-obfuscated-php": (
        "obfuscation",
        (
            "Here PHP code is obfuscated, for example an eval of decoded text.",
            "Aqui o código PHP está ofuscado, por exemplo um eval de um texto decodificado.",
        ),
        (
            "Print the decoded text instead of passing it to eval, then read it.",
            "Imprima o texto decodificado em vez de passá-lo ao eval e leia-o.",
        ),
    ),
    "assay-executable-binary": (
        "binary",
        (
            "Here a native executable is inside a source package.",
            "Aqui um executável nativo está dentro de um pacote de código-fonte.",
        ),
        (
            "Compare its hash with the project's own release.",
            "Compare o hash dele com o release do próprio projeto.",
        ),
    ),
    "assay-swift-vendored-binary": (
        "binary",
        (
            "Here a prebuilt binary is vendored inside a Swift package.",
            "Aqui um binário pré-compilado está embutido num pacote Swift.",
        ),
        (
            "Check whether the package's repository builds the same binary from source.",
            "Veja se o repositório do pacote compila o mesmo binário a partir do código-fonte.",
        ),
    ),
    "assay-nuget-unexpected-binary": (
        "binary",
        (
            "Here a NuGet package holds a native or executable file in a place NuGet does not "
            "expect, or one that carries another extension. NuGet packages are expected to hold "
            "libraries.",
            "Aqui um pacote NuGet traz um arquivo nativo ou executável num lugar que o NuGet não "
            "espera, ou com outra extensão. Espera-se que pacotes NuGet tragam bibliotecas.",
        ),
        (
            "Open the .nupkg and look at the file's real type.",
            "Abra o .nupkg e veja o tipo real do arquivo.",
        ),
    ),
    "assay-swift-plugin-network-exec": (
        "script",
        (
            "Here a SwiftPM plugin reaches the network and starts a process or a shell.",
            "Aqui um plugin do SwiftPM acessa a rede e inicia um processo ou um shell.",
        ),
        (
            "Disable the plugin or pin a version whose plugin you read.",
            "Desative o plugin ou fixe uma versão cujo plugin você leu.",
        ),
    ),
    "assay-pods-script-download-exec": (
        "script",
        (
            "Here a podspec or Podfile script downloads from the network and executes the result.",
            "Aqui um script de podspec ou Podfile baixa da rede e executa o resultado.",
        ),
        (
            "Read the script phase before running pod install.",
            "Leia a fase de script antes de rodar pod install.",
        ),
    ),
    "assay-nuget-script-download-exec": (
        "script",
        (
            "Here a NuGet install or build script downloads code and executes it.",
            "Aqui um script de instalação ou build do NuGet baixa código e o executa.",
        ),
        (
            "Read the .ps1 or .targets file in the package.",
            "Leia o arquivo .ps1 ou .targets do pacote.",
        ),
    ),
    "assay-nuget-powershell-encoded": (
        "script",
        (
            "Here a NuGet script runs PowerShell with an encoded command, which hides what it "
            "runs.",
            "Aqui um script do NuGet roda o PowerShell com um comando codificado, o que esconde o "
            "que ele executa.",
        ),
        (
            "Decode the command (base64 of UTF-16) and read it.",
            "Decodifique o comando (base64 de UTF-16) e leia.",
        ),
    ),
    "assay-jvm-download-exec": (
        "library_code",
        (
            "Here JVM source reaches the network and starts a process in the same file.",
            "Aqui um código JVM acessa a rede e inicia um processo no mesmo arquivo.",
        ),
        (
            "Read what is downloaded and what is started.",
            "Leia o que é baixado e o que é iniciado.",
        ),
    ),
    "assay-jvm-gradle-script-download-exec": (
        "script",
        (
            "Here a Gradle script uses the network and runs a command; Gradle scripts run on "
            "every build.",
            "Aqui um script Gradle usa a rede e roda um comando; scripts Gradle rodam a cada "
            "build.",
        ),
        (
            "Remove the network and command from the build script or run them from a reviewed "
            "task.",
            "Tire a rede e o comando do script de build ou rode-os numa task revisada.",
        ),
    ),
    "assay-jvm-remote-classloader": (
        "library_code",
        (
            "Here a URLClassLoader sits in a file that reaches the network, so classes can be "
            "loaded from a server after publication.",
            "Aqui um URLClassLoader está num arquivo que acessa a rede, então classes podem ser "
            "carregadas de um servidor depois da publicação.",
        ),
        (
            "Find which URL the loader reads.",
            "Descubra qual URL o loader lê.",
        ),
    ),
    "assay-jvm-define-class-decoded": (
        "library_code",
        (
            "Here base64-decoded bytes and defineClass are in one file, which loads code that "
            "was hidden from a reader.",
            "Aqui bytes decodificados de base64 e defineClass estão no mesmo arquivo, o que "
            "carrega código escondido de quem lê.",
        ),
        (
            "Decode the bytes and inspect the class without loading it.",
            "Decodifique os bytes e inspecione a classe sem carregá-la.",
        ),
    ),
    "assay-composer-script-download-exec": (
        "composer_script",
        (
            "Here a script event of the package downloads code and executes it.",
            "Aqui um evento de script do pacote baixa código e o executa.",
        ),
        (
            "Install with --no-scripts to look at the package without running any script.",
            "Instale com --no-scripts para olhar o pacote sem rodar nenhum script.",
        ),
    ),
    "assay-composer-plugin-download-exec": (
        "composer_plugin",
        (
            "Here the plugin class downloads and executes code.",
            "Aqui a classe do plugin baixa e executa código.",
        ),
        (
            "Keep the plugin out of allow-plugins until you read it.",
            "Mantenha o plugin fora de allow-plugins até lê-lo.",
        ),
    ),
    "assay-pub-build-hook-network-exec": (
        "script",
        (
            "Here a Dart build hook reaches the network and starts a process.",
            "Aqui um build hook do Dart acessa a rede e inicia um processo.",
        ),
        (
            "Read the hook before building.",
            "Leia o hook antes de compilar.",
        ),
    ),
    "assay-pub-process-network-exec": (
        "library_code",
        (
            "Here Dart code starts a shell or a download tool and reaches the network.",
            "Aqui o código Dart inicia um shell ou uma ferramenta de download e acessa a rede.",
        ),
        (
            "Find the command it runs and why.",
            "Descubra o comando que ele roda e por quê.",
        ),
    ),
    "assay-swift-plugin-secret-read": (
        "secret",
        (
            "Here a SwiftPM plugin reads credential or keychain data.",
            "Aqui um plugin do SwiftPM lê credenciais ou dados do chaveiro.",
        ),
        (
            "Disable the plugin and rotate what it could read.",
            "Desative o plugin e rotacione o que ele podia ler.",
        ),
    ),
    "assay-pods-script-secret-read": (
        "secret",
        (
            "Here a podspec or Podfile script reads ~/.ssh, ~/.aws or keychain data.",
            "Aqui um script de podspec ou Podfile lê ~/.ssh, ~/.aws ou o chaveiro.",
        ),
        (
            "Rotate the credentials of every machine that ran pod install with it.",
            "Rotacione as credenciais de toda máquina que rodou pod install com ele.",
        ),
    ),
    "assay-nuget-script-secret-read": (
        "secret",
        (
            "Here a NuGet script reads credentials and has network access.",
            "Aqui um script do NuGet lê credenciais e tem acesso à rede.",
        ),
        (
            "Rotate the credentials of every machine or build that restored the package.",
            "Rotacione as credenciais de toda máquina ou build que restaurou o pacote.",
        ),
    ),
    "assay-composer-script-secret-read": (
        "composer_script",
        (
            "Here a script event of the package reads credentials and has network access.",
            "Aqui um evento de script do pacote lê credenciais e tem acesso à rede.",
        ),
        (
            "Rotate credentials only if a machine or build ran this script, for example from "
            "your own root composer.json.",
            "Rotacione credenciais só se uma máquina ou build executou este script, por exemplo "
            "pelo seu próprio composer.json raiz.",
        ),
    ),
    "assay-composer-plugin-secret-read": (
        "composer_plugin",
        (
            "Here the plugin class reads credentials and has network access.",
            "Aqui a classe do plugin lê credenciais e tem acesso à rede.",
        ),
        (
            "Remove the plugin from allow-plugins and rotate what it could read.",
            "Tire o plugin de allow-plugins e rotacione o que ele podia ler.",
        ),
    ),
    "assay-pub-secret-read-network": (
        "secret",
        (
            "Here Dart code reads credential files from the home directory and uses the network.",
            "Aqui o código Dart lê arquivos de credencial do diretório pessoal e usa a rede.",
        ),
        (
            "Rotate the credentials of the machines that built with it.",
            "Rotacione as credenciais das máquinas que compilaram com ele.",
        ),
    ),
    "assay-swift-unsafe-flags": (
        "hook",
        (
            "Here the package passes unsafeFlags, raw compiler or linker options. SwiftPM cannot "
            "tell whether they are safe, and its documentation says products that use them "
            "cannot be used as dependencies of other packages, so seeing them in a dependency is "
            "unusual.",
            "Aqui o pacote passa unsafeFlags, opções cruas do compilador ou do linker. O SwiftPM "
            "não consegue dizer se elas são seguras, e a documentação dele diz que produtos que "
            "as usam não podem ser dependência de outros pacotes, então vê-las numa dependência "
            "é incomum.",
        ),
        (
            "Read which option it passes, why the package needs it and how the package is "
            "referenced in your Package.swift.",
            "Leia qual opção ele passa, por que o pacote precisa dela e como o pacote é "
            "referenciado no seu Package.swift.",
        ),
    ),
    "unpinned-action": (
        "pin",
        (
            "A tag or branch of an action can be moved or deleted if someone gains access to the "
            "action's repository, so the same workflow line can start running different code "
            "(GitHub's security hardening guide).",
            "Uma tag ou branch de uma action pode ser movida ou apagada se alguém ganhar acesso ao "
            "repositório da action, então a mesma linha do workflow pode passar a rodar outro "
            "código (guia de endurecimento de segurança do GitHub).",
        ),
        (
            "Use the full-length commit SHA of the release you reviewed, keep the version in a "
            "comment, and check that the SHA belongs to the action's repository and not to a "
            "fork.",
            "Use o SHA completo do commit do release que você revisou, deixe a versão num "
            "comentário e confira que o SHA é do repositório da action e não de um fork.",
        ),
    ),
    "unpinned-image": (
        "pin",
        (
            "An image tag such as latest or 3.12 can be re-pointed to another image, so a build "
            "today and one tomorrow may run different contents, including a compromised one.",
            "Uma tag de imagem como latest ou 3.12 pode ser apontada para outra imagem, então um "
            "build de hoje e um de amanhã podem rodar conteúdos diferentes, inclusive um "
            "comprometido.",
        ),
        (
            "Pin the image to its digest (image@sha256:...) after checking that it is the one "
            "you meant. Pinning means you update the digest yourself, so let Dependabot or "
            "Renovate do it.",
            "Fixe a imagem pelo digest (imagem@sha256:...) depois de conferir que é a que você "
            "queria. Fixar significa que você atualiza o digest, então deixe o Dependabot ou o "
            "Renovate fazer isso.",
        ),
    ),
    "malicious-version-exists": (
        "registry",
        (
            "Other versions of this package are in a malicious-package advisory, though the "
            "locked version is not. Attackers who take over an account release several bad "
            "versions in a row, so an automatic update could land on one.",
            "Outras versões deste pacote estão num aviso de pacote malicioso, mas a versão "
            "travada não está. Atacantes que tomam uma conta lançam várias versões ruins "
            "seguidas, então uma atualização automática pode cair numa delas.",
        ),
        (
            "Keep the lockfile exact and do not move to a version the finding lists. Read the "
            "advisory before any update.",
            "Mantenha o lockfile exato e não passe para uma versão que o achado lista. Leia o "
            "aviso antes de qualquer atualização.",
        ),
    ),
    "hash-mismatch": ("hash_mismatch", ("", ""), ("", "")),
    "assay-removed-from-registry": ("removed", ("", ""), ("", "")),
    "dependency-recent-release": ("recent", ("", ""), ("", "")),
    "dependency-deprecated": ("deprecated", ("", ""), ("", "")),
    "dependency-yanked": ("yanked", ("", ""), ("", "")),
    "dependency-stale": ("stale", ("", ""), ("", "")),
}

# keys outside the rule table: a published advisory id (MAL- is a malicious-package record, GHSA-
# and OSV- are vulnerability advisories) and the GuardDog rule categories (`guarddog_slug` in the
# JS model maps a rule name to one of them)
OTHERS: dict[str, tuple[str, tuple[str, str], tuple[str, str]]] = {
    "advisory-mal": ("advisory_mal", ("", ""), ("", "")),
    "advisory-vuln": ("advisory_vuln", ("", ""), ("", "")),
    "guarddog": ("guarddog_generic", ("", ""), ("", "")),
    "guarddog-unicode": ("guarddog_unicode", ("", ""), ("", "")),
    "guarddog-obfuscation": ("guarddog_obfuscation", ("", ""), ("", "")),
    "guarddog-exfil": ("guarddog_exfil", ("", ""), ("", "")),
    "guarddog-exec": ("guarddog_exec", ("", ""), ("", "")),
    "guarddog-identity": ("guarddog_identity", ("", ""), ("", "")),
    "guarddog-supply": ("guarddog_supply", ("", ""), ("", "")),
}

# shown under "how to fix" when a GuardDog hit sits in a test directory of the package
GUARDDOG_TEST_NOTE = (
    "This hit is in a test path of the package, so it is likely benign; Assay already lowers it "
    "to low.",
    "Este achado está num caminho de teste do pacote, então provavelmente é inofensivo; o Assay "
    "já o rebaixa para a severidade baixa.",
)


def sc_slug(rule_id: str) -> str:
    return rule_id.removeprefix("assay-").replace("-", "_")


def _build() -> tuple[dict[str, str], dict[str, str]]:
    en: dict[str, str] = {}
    pt: dict[str, str] = {}
    for rule, (family, attack, fix) in {**RULES, **OTHERS}.items():
        slug = sc_slug(rule)
        fam = FAMILIES[family]
        for section, extra in (("attack", attack), ("fix", fix), ("prevent", None)):
            for i, table in enumerate((en, pt)):
                parts = [fam[section][i]] if extra is None else [fam[section][i], extra[i]]
                table[f"td_sc_{slug}_{section}"] = " ".join(p for p in parts if p)
    en["td_sc_guarddog_test_note"], pt["td_sc_guarddog_test_note"] = GUARDDOG_TEST_NOTE
    return en, pt


SC_EN, SC_PT = _build()
