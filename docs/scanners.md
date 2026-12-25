# Scanners

What a scan runs, the `kind` of its findings and the state they start in.

| Stage | Tool | `kind` | Default state |
| --- | --- | --- | --- |
| static | Trivy (`fs`) | `sca`, `iac` | `confirmed` (known CVE) / `needs_validation` |
| static | Gitleaks (whole git history) | `secret` | `needs_validation` |
| static | TruffleHog (history + provider verification) | `secret` | `confirmed` when the credential is live |
| static | Semgrep (`p/default` + `p/owasp-top-ten`, pinned at install; the Docker image downloads `p/default` when it runs, because the licence of the rules does not allow shipping them) | `sast` | `needs_validation` |
| static | Opengrep (opt-in: `--tools semgrep,opengrep`; the pinned `opengrep-rules` set, not Semgrep's registry) | `sast` | `needs_validation`; a finding equal to Semgrep's is grouped with it |
| static | Checkov (opt-in: `--tools checkov`; offline, on a sanitised copy of the in-scope Terraform, CloudFormation, Kubernetes, Helm, Dockerfile, GitLab CI, CircleCI, Bitbucket, Azure Pipelines and Argo files; about 140 MB) | `iac` | `needs_validation`; severity `medium` unless the check is in a small closed `high` set |
| static | kube-linter (opt-in: `--tools kube-linter`; Kubernetes manifests and Helm charts, one static binary) | `iac` | `needs_validation`, severity from a fixed per-check map |
| static | CodeQL (`security-extended`; only languages it extracts without a build) | `sast` | `needs_validation` |
| static | zizmor (offline audit of `.github/workflows`, `action.yml` and Dependabot files; `skipped` when the target has none) | `iac` | `needs_validation`, severity from zizmor (never `critical`) |
| static | `supply-chain` (built in; reads lockfiles, asks OSV, runs nothing) | `supply-chain` | `confirmed`, `critical` when the exact locked version is a known-malicious release |
| static | `osv` (built in; matches the locked dependencies against OSV by exact version, runs nothing; a second SCA source beside Trivy, folded by advisory aliases) | `sca` | `confirmed`, severity from the OSV record |
| static | `agent-config` (built in; reads the AI-agent files of the repository, runs nothing) | `agent-config` | `needs_validation`, `high` only for a literal credential, hidden Unicode tag text or `curl \| sh` in a hook or MCP command |
| static, opt-in | `controls` (built in; a closed catalogue of application controls read from the files, `passed`, `failed` or `unknown` per control, advisory; ASVS 5.0.0 ids, see [the notice](NOTICE); runs nothing) | `sast` | `needs_validation`, `medium` or `low`, never gates unless you opt in |
| dynamic, with `controls` | controls probes (built in; login rate limit, weak passwords, user enumeration, HSTS, `.git`, logout; bounded requests to the container Assay started, replayed with no model, every request in a ledger) | `dast` | `needs_validation`, `confirmed` only after the replay; advisory unless you gate the control |
| dynamic | Trivy (`image`) on the recipe's images | `image` | `confirmed` |
| dynamic | OWASP ZAP (spider and passive rules through an Automation Framework plan; `--active` adds the active scan) | `dast` | `needs_validation` |
| dynamic | Nuclei | `dast` | `needs_validation` |
| dynamic, opt-in | sqlmap (`--tools sqlmap`; detection only, in a container, on the GET parameters ZAP found) | `dast` | `confirmed` for error-based or UNION injections or two agreeing techniques, else `needs_validation` |
| dynamic, opt-in | params (`--tools params`; hidden GET parameter discovery in a container; detection only, GET only, makes no finding, feeds sqlmap and dalfox) | none | none |
| dynamic, opt-in | dalfox (`--tools dalfox`; reflected and verified XSS on GET query parameters, detection only, in a container) | `dast` | `needs_validation`; `confirmed` only after Assay's own replay sees the payload unencoded in HTML |

`supply-chain` inventories the dependencies of every lockfile it can read (npm, yarn, pnpm, bun,
PyPI, Go, RubyGems, Gradle, Maven, SwiftPM, CocoaPods, pub, Cargo, Composer, NuGet), each with
ecosystem, exact version, lockfile hash, scope (`production` or `development`), `direct` and the
chain that brought it in, and writes the list to `findings.run/supply-chain/inventory.json`. It
then asks [OSV](https://osv.dev) (one `querybatch` request per 1 000 dependencies) whether the exact
version is in a live `MAL-` malicious-package advisory, and also asks the GitHub malware advisories
when `GITHUB_TOKEN` is set. A match is a `confirmed`, `critical` finding that fails the gate. It
also reads the `uses:` of GitHub workflows (OSV ecosystem `GitHub Actions`; `unpinned-action` and `unpinned-image` warnings, `low`). It
also downloads the locked version of each npm, PyPI, Go, RubyGems and crates.io package, checks the
lockfile hash (a mismatch is `confirmed`, `critical`) and reads the code with GuardDog and its own
rules without running it (`needs_validation`, `medium`), caching by version and hash. It
needs network access to `api.osv.dev`; if OSV does not answer, the tool is `failed` (exit `3`). The `osv` tool is online by default and can run offline, but `supply-chain` always needs the network; see [docs/intel.md](intel.md#osv-online-and-offline).

The same stage also applies a **dependency policy** that needs no advisory: for each locked npm,
PyPI, RubyGems and Go version it asks the package's own registry (`registry.npmjs.org`,
`pypi.org`, `rubygems.org`, `proxy.golang.org`; one request per package, cached under
`~/.assay/cache/supply-chain/policy/`) and writes a `low`, `needs_validation` finding, never a
gate failure by default: `dependency-recent-release` (published less than `cooldown_days` ago,
default 7: a malicious release is dangerous before any advisory exists), `dependency-deprecated`
(npm), `dependency-yanked` (PyPI, RubyGems) and `dependency-stale` (npm, RubyGems: no release for
`stale_days`, default 1095, production scope only). It asks about a package only when the lockfile
shows it is public (a private, git or unknown source is counted in the notes, not queried). What it did not check is in the tool's notes, never silent: a registry
that did not answer, Go withdrawn state, PyPI and Go staleness, and every ecosystem with no
verified registry API. The keys are `dependency_policy: {enabled, cooldown_days, stale_days,
max_lookups, total_seconds, private_modules}` in `~/.assay/config.yaml` only; a repository's `assay.yaml` may only raise
`cooldown_days` (up to 90), and every other key is ignored with a warning. `assay dependency-check
<ecosystem> <name> [version]` and the MCP tool `dependency_check` ask the same question before a
dependency is added (see [the reference](reference.md#dependency-policy-and-dependency_check)).

`agent-config` is the supply chain of the AI agents that work in the repository. It reads, and never
runs, fetches or follows: MCP server configs (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`,
`.codex/config.toml`, `.gemini/settings.json`), skills and agent files (`SKILL.md`, `.claude/skills`,
`.claude/agents`, `.claude/commands`, `.claude/rules`, `.cursor/rules/*.mdc`, Copilot instructions,
`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`) and Claude Code settings (`.claude/settings.json` and
`settings.local.json`: permissions, hooks, auto-approval). It reports unpinned MCP launchers
(`npx`, `uvx`, `docker run` with no version or digest), insecure or raw-IP remotes, shell wrappers,
inline credentials (the value is never written), broad filesystem roots, hidden Unicode, prompt-injection
phrases, hidden HTML comments, beacons, broad `allowed-tools` and wildcard permissions. It is on by
default and is `skipped` (`no agent files`) when the tree has none. `assay inventory` lists what the
repository declares and exports a CycloneDX 1.6 BOM. An MCP allowlist kept on your machine
(`~/.assay/config.yaml` `agent_config.mcp_allow`, or `--mcp-allow FILE`; never the repository)
flags every other server. See [docs/reference.md](reference.md#agent-config-findings---tools-agent-config-ad-200).

The static stage **never runs target code**. The dynamic stage runs only when the repository
ships a recipe (`run` in `assay.yaml`) and you pass `--trust-repo-recipe`: `assay` starts the target on a `--internal` Docker network
with no published port and no route to the internet, and aims ZAP and Nuclei only at
`run.base_url`.

**sqlmap (opt-in).** `assay scan --tools sqlmap` (also `tools: [..., sqlmap]` in `assay.yaml`; never
part of the default set or of `tools: all`) runs sqlmap in detection-only mode, with
`--level 2 --risk 1 --threads 1` (level 1 misses the Juice Shop flaw; risk is always 1 unless
`run.sqlmap` says otherwise), against each GET query parameter of the URLs ZAP found, one at a time,
in the target Assay started. It never dumps, reads files or opens a shell: the argv is a closed allowlist
checked before every run. A target it could not test (time cap, 10-target cap, a container error,
output it does not recognise) makes the ledger line `failed: incomplete: ...`, never clean. Install
it with `assay install --tools sqlmap` (1.10.11, hash-checked); see
[docs/getting-started.md](getting-started.md#sqlmap-opt-in-sql-injection-detection).

## Licences of the scanners

CodeQL is free only for open source and research use (private code needs a paid GitHub licence) and is not in
the Docker image; the Semgrep registry rules have their own terms. sqlmap (GPL-2.0) is optional:
Assay runs it only as a separate program in a container and never copies or imports its code. dalfox (MIT) is optional and also runs only as a separate program in a container; SecLists (MIT) supplies the optional parameter-name list of `--tools params`. Check both before running
Assay on private customer code or as a service. The image redistributes TruffleHog (AGPL-3.0) and
Semgrep (LGPL-2.1) unmodified, and installs zizmor (MIT) from PyPI: see [the notice of the image](../docker/assay/NOTICE.md). Opengrep and its rules are not in the image. The optional wordlists of the hunter's
attack box (`assay install --wordlists curated|full`) are downloaded from
[SecLists](https://github.com/danielmiessler/SecLists) (MIT, Daniel Miessler and contributors),
pinned by commit and checksum; nothing of it is in the image.
