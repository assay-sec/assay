# Assay

**One command that runs the security scanners you already know, and one exit code you can trust.**

Assay runs Trivy, Gitleaks, TruffleHog, Semgrep, zizmor, OSV and a supply-chain check on a repository,
merges what they find into one `findings.json`, and says what was **not** checked. When a scanner
crashes or did not run, the result is *incomplete*, never a silent green.

```bash
assay scan ./my-repo
echo $?        # 0 passed · 1 gate failed · 2 usage error · 3 incomplete · 4 Assay itself crashed
```

A real run on OWASP Juice Shop (static scan, end of the output, shortened with `...`):

```text
findings: 1456
  sca     critical 12, high 75, medium 70, low 10
  secret  medium 75, info 1
  sast    high 48, medium 49, low 3
  iac     critical 20, high 50, medium 69, low 54, info 2
  supply-chain medium 672, low 246
fix first (48 upgrades close 163 of 167 advisories):
  tar 6.2.1 -> 8.0.2 (fixes 25, major, via sqlite3)
  undici 5.29.0 -> 6.29.1 (fixes 16, major, via @ai-sdk/openai-compatible)
  sanitize-html 1.4.2 -> 2.18.0 (fixes 11, major)
  ...
tools:
  trivy      sca     ran
  gitleaks   secret  ran (history: shallow clone, 1 commit(s) scanned (use fetch-depth: 0) ...)
  semgrep    sast    ran (... 7 rule timeout(s); skipped files: 47 ...)
  codeql     sast    skipped - disabled
  zap        dast    skipped - static scan only (--static-only)
  ...
exit 1: gate failed: 205 finding(s) at or above high
```

Everything runs on your machine or your CI runner. There is no server, no account and no telemetry. No
source code is uploaded, unless you turn on an [AI feature](docs/ai.md) with a remote model.

Documentation: [English](https://assay-sec.github.io/assay/) ·
[Português (Brasil)](https://assay-sec.github.io/assay/pt-BR/), or the same pages in [docs/](docs/index.md).

## Why not just run Trivy or Semgrep?

You can, and Assay runs those same tools. It adds what is missing between them and a decision:

- **A coverage ledger.** Each scanner ends as `ran`, `skipped` or `failed`, with the reason. A failed one
  makes the exit code `3`, so a broken scanner cannot look like a clean repository.
- **One finding, not five.** The same CVE from Trivy and OSV is one finding with two sources, with an id
  that stays the same across runs.
- **A gate for the pull request only.** `--baseline-ref origin/main` fails for what the change introduces,
  not for the debt that was already there.
- **It does not trust the pull request.** With `--baseline-ref`, a change cannot turn the gate green by
  editing the `assay.yaml` or the ignore files of the repository. (A plain scan does follow your
  `assay.yaml`; `--untrusted-repo-config` turns that off.) A scan starts the repository's code only when you pass `--trust-repo-recipe`.
- **The supply chain, before an advisory exists.** It reads the code of the locked packages, checks
  lockfile hashes, flags releases that are days old, and reads the MCP servers, skills and hooks a
  repository gives to AI agents.
- **AI is optional and never decides.** A model can hunt, explain and write fix guides. The gate, the
  severities and the exit code are plain code.

If one scanner is enough for you, use that scanner: it is simpler.

## Quick start

Python 3.12, [uv](https://docs.astral.sh/uv/) and git, on macOS or Linux. Windows is not tested.

```bash
uv tool install "assay-sec[all]"       # the command is `assay`; [all] adds the dashboard, MCP and AI
assay install                          # pinned scanners, checked by sha256, into ~/.assay/tools/
assay scan /path/to/repo               # results in <repo>/.assay/runs/<UTC timestamp>/
assay web /path/to/repo                # the dashboard
assay report /path/to/repo/.assay/latest/findings.json   # one offline report.html
```

The package on PyPI is [`assay-sec`](https://pypi.org/project/assay-sec/); `assay` there is another project.
From a checkout: `uv sync`, then `uv run assay ...`.

`assay doctor` says what is installed and what is missing. Assay never edits your `.gitignore`:
whether to commit `.assay/` is your choice. More: [getting started](docs/getting-started.md).

## In your pipeline

```yaml
# .github/workflows/assay.yml
on: pull_request
permissions:
  contents: read
jobs:
  assay:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          fetch-depth: 0
          persist-credentials: false
      - uses: assay-sec/assay@<commit-sha> # v0.1.0
```

It reads the code only, and fails only for what the pull request introduces. With the
[`post-comment` step](docs/integrations/github-actions.md#pull-request-feedback-fail-only-for-what-the-pr-introduces-and-comment)
it also writes one comment, updated on every push, that starts with what to fix:

> **Assay: failed ❌ 2 new problems to fix**
>
> | | Problem | Where | How to fix |
> |---|---|---|---|
> | 🟠 high | `Secret: aws-access-token` | `app.py:2` | Revoke it (AWS IAM), then remove it from the code and git history |
> | 🟠 high | `jinja2` `2.10`: 6 known vulnerabilities, 2 blocking | `requirements.txt` | Run `pip install "jinja2>=3.1.6"` |
>
> Fixes 4 · 3 already there, not counted

One line each turns on more:
`dast: "true"` to also start the application and test it, `upload-report: "true"` for the report in the
Artifacts of the run, `upload-sarif: "true"` for the Security tab. See
[GitHub Actions](docs/integrations/github-actions.md#quick-start), and the templates for
[GitLab CI](examples/ci/gitlab-ci.yml), [Bitbucket Pipelines](examples/ci/bitbucket-pipelines.yml) and
[Jenkins](examples/ci/Jenkinsfile).

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | passed: complete scan, gate passed |
| `1` | gate failed: a finding at the `fail_on` threshold or above, or a verified credential. A leaked key with a real provider format is `high` (not an example, a placeholder or one in a test file) |
| `2` | usage or configuration error (no `findings.json` is written) |
| `3` | incomplete: the gate did not fail, but a tool `failed`, no tool ran at all, or a pull request changed files the scan never reads |
| `4` | internal error: Assay itself crashed; please open an issue |

## What it runs

| | Scanners |
| --- | --- |
| By default | Trivy (dependencies, infrastructure as code), Gitleaks and TruffleHog (secrets, git history included), Semgrep (code), zizmor (GitHub Actions), OSV and `supply-chain` (dependencies), `agent-config` (files of AI agents) |
| Only when you name them | CodeQL, Opengrep, Checkov, kube-linter, `controls` (ASVS level 1), `licenses` |
| On the running application | OWASP ZAP, Nuclei, Trivy on the images; sqlmap, `params`, dalfox and `canary` only by name |

The last row needs a `run` recipe and `--trust-repo-recipe`: Assay builds and starts the application on
an isolated Docker network with no route to the internet, and tests only that. Each scanner, its
default state and its licence: [docs/scanners.md](docs/scanners.md).

## More than a scan

| | |
| --- | --- |
| `assay report` | one offline HTML file, or text, JSON, GitLab and Bitbucket formats; `--fixable-only` |
| `assay web` | a local dashboard of the runs |
| `assay fixes`, `assay finding <id>` | the upgrades that fix the most; one finding with its evidence |
| `assay pr-comment` | the comment for a pull request, with `--review-json` for the changed lines |
| `assay suppress` | accept a risk with a reason, an owner and an expiry ([suppressions](docs/suppressions.md)) |
| `assay dependency-check` | is this package malicious, brand new or withdrawn, before you add it |
| `assay sbom`, `assay inventory` | the packages as CycloneDX or SPDX; the AI-agent files as CycloneDX |
| `assay alerts`, `assay intel update` | new advisories against the projects you scanned ([alerts](docs/alerts.md), [intel](docs/intel.md)) |
| `assay mcp` | the scan as tools for a coding agent |
| `assay hunt` | **experimental**: an AI agent attacks the running application in a sandbox; a finding counts only if its proof replays without the model ([AI features](docs/ai.md)) |

Every command: [docs/commands.md](docs/commands.md).

## The dashboard

`assay web` opens a local page with every run: what failed, what to upgrade first, and which tools ran.
These are scans of OWASP Juice Shop.

![The overview of a scan: severities, the upgrades that fix the most, and the coverage of each tool](https://raw.githubusercontent.com/assay-sec/assay/main/docs/images/dashboard.png)

A running scan shows its timeline and the live log of each tool, with secrets masked. The log of an old run
stays readable there and with `assay logs`.

![A running scan: the timeline of the tools and the live log](https://raw.githubusercontent.com/assay-sec/assay/main/docs/images/live-log.png)

## Configuration

At the target root (or `--config`). Unknown keys are refused; a flag wins over the file.

```yaml
fail_on: high              # critical | high | medium | low | info | never
tools: [trivy, gitleaks, trufflehog, semgrep, supply-chain]
paths:                     # scan scope (gitignore-style globs)
  include: [src/]
  exclude: ["**/fixtures/"]
run:                       # optional: a recipe enables the dynamic stage and the hunter
  compose: docker-compose.yml
  base_url: http://web:3000
  ready: {path: /, status: 200, timeout_s: 180}
  # auth: ...              # test accounts for an authenticated target
hunt:                      # optional: the model for --hunt, --triage and --fix-guide
  driver: openai
  model: qwen3-coder:30b
  base_url: http://localhost:11434/v1
  max_minutes: 30
  max_steps: 80
```

Every key: [docs/getting-started.md](docs/getting-started.md#6-assayyaml-and-the-dast-recipe).

## Outputs

- `findings.json`: `schema_version: 1`, published in [`schema/findings.v1.json`](schema/findings.v1.json).
  Within v1 fields are only added.
- SARIF 2.1.0 with `--sarif`, `report.html` with `--html` or `assay report`.
- `findings.run/`: the raw output of each tool, with secrets masked; `assay logs --follow` reads it.

Assay is integrated from outside, through its exit code, these files, an [MCP server](docs/integrations/mcp-clients.md),
a Docker image or the GitHub Action. Guides: [docs/integrations/](docs/integrations/README.md).

## Security model

- The static stage never builds, installs or runs the code it scans.
- Scanners do not get your environment: only `PATH`, `HOME` and a few fixed settings. No token reaches them.
- A secret value is masked before anything is written: files, terminal, SARIF, MCP answers.
- Network use: `api.osv.dev`, GitHub when `GITHUB_TOKEN` is set,
  the registry of each locked package (npm, PyPI, RubyGems, Go proxy) for publish dates and withdrawn state,
  the packages themselves (crates.io too), the scanners' own rule and database downloads, and TruffleHog's check of
  whether a credential is live (`--no-verification` turns it off).

Report a vulnerability: [SECURITY.md](SECURITY.md). The design: [docs/architecture.md](docs/architecture.md).

## Status

Beta, version 0.1.0. What is proven and what is not:

- The static scan, the gate and the report are covered by more than 8,600 tests, on macOS and Linux.
- `assay bench` found every expected item of WebGoat and crAPI, dynamic stage included. The dynamic items
  of RailsGoat are not proven.
- The GitHub Action ran on a real runner, in a private repository. Its `dast` and `new-only` inputs have
  not. The GitLab, Bitbucket and Jenkins templates have not run on a real server.
- `assay hunt` has had only a few runs against real models. It has no measured recall.

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) has the setup, the tests and how to add a scanner. Start with an issue
that says what you ran and what you expected.

## Licence

[Apache-2.0](LICENSE). Created and maintained by [Assay Sec](https://github.com/assay-sec) - by WRF.
[Third-party material](THIRD_PARTY_LICENSES.md) keeps its own licence. The scanners are separate programs with
their own terms: read the notes on [CodeQL, the Semgrep rules and sqlmap (GPL-2.0)](docs/scanners.md#licences-of-the-scanners)
before you use them on commercial code.
