# Assay

**One command that runs the security scanners you already know, and one exit code you can trust.**

Assay runs Trivy, Gitleaks, TruffleHog, Semgrep, zizmor, OSV and a supply-chain check on a repository,
merges what they find into one `findings.json`, and says what was **not** checked. When a scanner
crashes or did not run, the result is *incomplete*, never a silent green.

```bash
uv tool install "assay-sec[all]"    # the command is `assay`; [all] adds the dashboard, MCP and AI
assay install                       # pinned scanners, checked by sha256, into ~/.assay/tools/
assay scan /path/to/repo            # results in <repo>/.assay/runs/<UTC timestamp>/
echo $?                             # 0 passed, 1 gate failed, 2 usage error, 3 incomplete, 4 crash
```

The package on PyPI is [`assay-sec`](https://pypi.org/project/assay-sec/); `assay` there is another project.

It needs Python 3.12, [uv](https://docs.astral.sh/uv/) and git, on macOS or Linux. Windows is not tested.
Everything runs on your machine or your CI runner: there is no server, no account and no telemetry. No
source code is uploaded, unless you turn on an [AI feature](ai.md) with a remote model.

## Where to go

| You want to | Read |
| --- | --- |
| install it and read your first scan | [Getting started](getting-started.md) |
| fail a pull request only for what it introduces | [GitHub Actions](integrations/github-actions.md) |
| use GitLab CI, Bitbucket, Jenkins or another pipeline | [Any pipeline](integrations/cli.md) |
| know what each scanner does, and its licence | [Scanners](scanners.md) |
| accept a risk, or mark a false positive | [Suppressions](suppressions.md) |
| give the scan to a coding agent | [Any MCP client](integrations/mcp-clients.md) |
| find a command or a key | [Commands](commands.md), [Reference](reference.md) |

## The dashboard

`assay web` is a local dashboard: the runs, what to upgrade first, and the live log of a running scan.
[More on the dashboard](getting-started.md#11-the-web-dashboard-assay-web).

![The overview of a scan in the dashboard](images/dashboard.png)

![The live log](images/live-log.png)

## Status

Beta, version 0.1.0. `assay hunt`, where an AI agent attacks the running application in a sandbox, is
**experimental** and has no measured recall. What is proven and what is not is in the
[README](../README.md#status).
