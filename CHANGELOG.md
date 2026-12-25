# Changelog

## 0.1.0

The first public version.

- `assay scan`: Trivy, Gitleaks, TruffleHog, Semgrep, zizmor, OSV, `supply-chain` and `agent-config` by
  default; CodeQL, Opengrep, Checkov, kube-linter, `controls` and `licenses` by name. One `findings.json`,
  SARIF, a coverage ledger and an exit code.
- Pull requests: `--baseline-ref` gates only what the change introduces; `assay pr-comment` and
  `assay pr-check` write the feedback. A GitHub Action, and templates for GitLab CI, Bitbucket Pipelines and
  Jenkins.
- A leaked key that nobody verified is `high` when its value has the format of a real provider credential (AWS,
  GitHub, Stripe, Slack and others), so the default gate stops it. A documented example, a placeholder and a key
  in a test location (such as `tests/`, `spec/`, `fixtures/`, `test_*`, `*.test.*`) stay `medium`: they are listed and do not
  stop the gate, so a real key in such a file needs `--fail-on medium`.
- The dynamic stage (ZAP, Nuclei, image scan; sqlmap, `params`, dalfox and `canary` by name) on an isolated
  Docker network. It builds and starts the code of the repository, so it needs `--trust-repo-recipe`.
- `assay report`, `assay web`, `assay alerts`, `assay suppress`, `assay sbom`, `assay dependency-check` and
  `assay mcp`. Over MCP, `hunt_start` needs a server started with `assay mcp --trust-repo-recipe`.
- Experimental: `assay hunt`, `assay retest`, `assay chat` and `assay explain-attack`. `assay hunt` runs a queue
  of focused tasks plus one free task; the old single hunt is `--open` or `hunt.mode: open`. `--focus` and
  `--max-tasks` choose the tasks, and the ceilings are shared by them.
