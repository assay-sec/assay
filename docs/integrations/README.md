# Integrations

`assay` integrates from the outside: the CLI and its exit codes, `findings.json`, SARIF, the MCP
server, the Docker image and the GitHub Action. Nothing here imports `assay` as a library, and `assay`
never imports its integrators. Every capability is a command first; the web mode, MCP and the
Action are clients of it.

## Which page

| You want to | Read | Status |
| --- | --- | --- |
| copy a ready pipeline file | [`examples/ci/`](../../examples/ci/): GitHub Actions, GitLab CI, Bitbucket Pipelines, Jenkins | tested with fakes and a local image; not run on real servers yet |
| find the report in the Artifacts, and the findings in the security view of GitHub, GitLab or Bitbucket | [Where the results show](results.md) | platform rules read from their documentation; GitLab and Bitbucket not run on real servers yet |
| put a scan in any pipeline that runs a command (GitLab, CircleCI, Buildkite, a shell script) | [CLI in any pipeline](cli.md) | works; the commands are the ones run in this repository's tests |
| gate a pull request and fill Code Scanning | [GitHub Actions](github-actions.md) | run once on a real GitHub (trial); forks and `upload-sarif` unconfirmed |
| fail a pull request only for what it introduces, and write its comment | [GitHub Actions](github-actions.md#pull-request-feedback-fail-only-for-what-the-pr-introduces-and-comment), [`--baseline` and `pr-comment`](cli.md#other-commands-a-pipeline-may-call) | run once on a real GitHub (trial); forks and `upload-sarif` unconfirmed |
| comment on the lines a pull request introduced (inline comments), configured by a `comment:` block | [GitHub Actions: the `comment:` reference and `post-comment`](github-actions.md#the-comment-config-reference), [`pr-comment` flags](cli.md#assay-pr-comment) | tested against fakes and run once on a real GitHub (trial); forks and `upload-sarif` unconfirmed |
| gate a Jenkins build and show SARIF in Warnings NG | [Jenkins](jenkins.md) | the Jenkinsfile has not run on a real Jenkins yet |
| call `assay` from an agentic coding pipeline or an orchestrator (subprocess, JSON, exit codes) | [Orchestrators](orchestrators.md) | works for the commands that exist today |
| scan on your machine when you push or commit | [Local triggers](triggers.md) | the git hook works; watch, schedule and retention are planned in the same feature |
| let an MCP client drive a scan | [Claude Code](claude-code.md), [any MCP client](mcp-clients.md) | works |
| choose the model that hunts, triages or writes fix guides | [Hunter providers](providers.md) | claude-code, openai-compatible and Ollama proven; codex and cursor experimental |
| read `findings.json`, the finding id, SARIF or the MCP tools | [Reference](reference.md) | the compatibility promise |

The Docker image is `ghcr.io/assay-sec/assay`. You can also build it
(`docker build -f docker/assay/Dockerfile -t assay:local .`) or install from a checkout; all three are
on the [CLI page](cli.md#install).

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | passed: complete scan, gate passed |
| `1` | gate failed: a non-rejected finding at the threshold or above, or a verified credential |
| `2` | usage or configuration error (no `findings.json` is written) |
| `3` | incomplete: the gate did not fail, but a tool `failed`, no tool ran, or a pull request changed files the scan never reads |
| `4` | internal error: Assay itself crashed |

`130` also exists: the run was interrupted (Ctrl-C or SIGINT) in `scan`, `hunt` and `chat`. `1`
wins over `3`: a failed gate is reported even when a tool also failed. `assay doctor` uses `0` and
`1` for its own meaning (every required tool installed or not), `assay install` and `assay report`
use `3` for a partial failure. Each command's own codes are in its `--help`.

## Decision table: what do I run?

| Situation | Command | Costs money | Needs Docker | Needs network |
| --- | --- | --- | --- | --- |
| Pull request gate | `assay scan . --fail-on high --sarif findings.sarif` | no | no (only for the dynamic stage) | yes: OSV, registries, Trivy database, Semgrep rules |
| Secrets only, fast | `assay scan . --tools gitleaks,trufflehog --no-verification` | no | no | no |
| Gate plus reports to archive | `assay scan . --report html,txt,json` | no | no | yes |
| Report with a fix guide per problem | `assay scan . --html --fix-guide` | **yes by default**: it uses the `claude-code` runtime unless you configure another driver | no | the model provider |
| Supply-chain verdicts | `assay scan . --triage` | yes (needs a `hunt` block or `--driver`) | no | the model provider |
| Look for what the tools missed | `assay scan . --hunt --trust-repo-recipe` | yes (needs a `hunt` block and a `run` recipe) | yes | the model provider |
| Check the machine before a job | `assay doctor --json` | no | reports it | no |
| Pull request gate on what it introduces | `assay scan . --baseline BASE_RUN --fail-on high` | no | no (only for the dynamic stage) | yes, as the scan |
| Pull request comment (markdown) | `assay pr-comment RUN --baseline BASE_RUN --out comment.md` | no | no | no |
| Inline comments for a pull request | `assay pr-comment RUN --baseline BASE_RUN --inline --diff pr.diff --review-json review.json` | no | no | no |
| Trend or diff between runs | `assay trends --json`, `assay diff A B --json` | no | no | no |
| Browse results, chat with the hunter | `assay web`, `assay chat` | chat may | no | local only; **not for CI** |
