# GitHub Actions

## Quick start

Copy [`examples/ci/github-actions.yml`](../../examples/ci/github-actions.yml) to
`.github/workflows/assay.yml`. On each pull request it:

- reads the code only (vulnerable dependencies, secrets, SAST, infrastructure files, supply chain);
  it never builds or starts your application and needs no Docker socket;
- scans the commit the pull request started from too, and fails only for what the pull request
  introduces, so the first run does not fail for years of old findings;
- writes one comment and keeps it up to date.

| You want | Set |
| --- | --- |
| also start the application and test it (ZAP, Nuclei, image scan) | `dast: "true"` and a [`run` recipe](../getting-started.md#6-assayyaml-and-the-dast-recipe) in `assay.yaml` |
| fail for old findings too | `new-only: "false"` |
| another threshold, or report only | `fail-on: critical`, or `fail-on: never` |
| only some tools | `tools: trivy,gitleaks` |
| comments on the changed lines | `comment-inline: "true"` and `review-file: assay-review.json`, and pass `review-file: ${{ steps.assay.outputs.review }}` to `post-comment` |
| the report to download (HTML, text, JSON) in the Artifacts of the run | `upload-report: "true"` |
| the findings in the Security tab | `upload-sarif: "true"` and the permission `security-events: write`; a private repository also needs GitHub Code Security ([details](results.md#github)) |

`dast: "true"` builds and starts the code of the branch, so it runs only for people who can already
push to the repository: on `push`, `merge_group`, `schedule`, `workflow_dispatch` and `release`, and
on a pull request from a branch of the same repository. A pull request from a fork and any other
event stay static, with a notice in the log. The base commit gets the same tools as the pull request, so
DAST runs twice there.

The action pulls `ghcr.io/assay-sec/assay` at the version of the tag. To run an image you built, see
[Using a locally built image](#using-a-locally-built-image).

## Status

Status: the action and the workflows below were run once on a real GitHub runner (the 2026-11-22
"trial"), in a private repository, on four runs of one throwaway pull request. Most of what this page
says about GitHub's behaviour is confirmed (table below); the rest is still **unconfirmed** and is
listed after it. The `dast` and `new-only` inputs came after the trial.

### Verified on a real runner

| What | Result |
| --- | --- |
| Image build | `docker/assay/Dockerfile` builds inside the job on `ubuntu-latest` |
| Full scan of the Assay repository itself | 5 min 44 s, 434 findings; the gate's exit `1` reached the job |
| Bot login | `github-actions[bot]`: the default `bot-login` of `post-comment` is correct |
| New-only gate | with `baseline`, the job reported `gate failed (new-only vs base): 1 new finding(s) at or above high` instead of failing for the whole repository |
| Comment upsert | the comment is posted with the marker and **updated, not duplicated**, by a second push (same comment id, one inline comment, one review) |
| Inline comment | landed on the right changed line |
| `paths.exclude` in the PR head | an `assay.yaml` on the head excluding the planted file was ignored and reported (`Scope: ignored from the repository's assay.yaml: exclude ...`); the finding still appeared |
| Check run | posted as `neutral` with "Advisory: this check does not block the merge"; 54 annotations (more than the 50 per request, so the appending `PATCH` works) at level `warning` (the advisory default) |
| Permissions | `checks: write` is the one `post-check` needs; the job token showed Checks: write, Contents: read, PullRequests: write |
| Severity | a medium secret (`github-pat`) does not fail `--fail-on high`, by design |
| Every default tool, DAST included (second trial) | with `tools: ""`, `no-verification: "true"` and a `run` recipe in `config`, Trivy (sca, iac, image), Gitleaks, TruffleHog, Semgrep, supply chain, agent config, ZAP (baseline and AJAX spider) and Nuclei all ran inside the job: Assay in its container drives the tool containers through the runner's Docker socket. 17 min in all, 1009 findings, 18 from DAST; disk went from 15 GB to 5.8 GB free. The workflow and the vulnerable app are in [`examples/action-full-trial/`](../../examples/action-full-trial/README.md) |

The trial also found four defects, since fixed: the line number was masked when the
file name contained `secret`, `token` or `password`; the order of the New list; the history-scan
asymmetry between the base clone and the workspace (the recipe now runs
`git fetch "$GITHUB_WORKSPACE" '+refs/remotes/origin/*:refs/remotes/origin/*'` after the base clone,
and `--history-refs all|head` exists); and `review-file` without `diff-file` is now rejected early.

Still **unconfirmed** (not run on GitHub):

- sqlmap on a runner (opt-in; its tree is not in the image);
- a pull request from a fork (token permissions, the `post-comment` fork guard);
- removing `pull-requests: write` (the 403 message);
- `fail-on: never`;
- `upload-sarif: "true"`: Code Scanning on a private repository needs GitHub Advanced Security,
  which was off in the trial;
- whether a `neutral` conclusion on a **required** check lets the merge through;
- the Check run in the `workflow_run` and `pull_request_target` recipes;
- the action with the image pulled from `ghcr.io`.

## Option A: the composite action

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

- `fetch-depth: 0` lets the secret scan read the history.
- `security-events: write` is required by the Code Scanning upload. Code Scanning on a private
  repository needs GitHub Advanced Security; on a public one it is free. Without it, set
  `upload-sarif: "false"` and archive the file instead.
- A pull request from a fork runs with a read-only token, so the Code Scanning upload can fail
  there (unconfirmed: not run on a fork); for forks set `upload-sarif: "false"` and archive the file.

### Inputs

| Input | Default | Effect |
| --- | --- | --- |
| `fail-on` | `high` | gate threshold: `critical`, `high`, `medium`, `low`, `info`, `never` |
| `upload-sarif` | `false` | set `true` to upload the SARIF to Code Scanning (requires `security-events: write`), also when the gate fails |
| `upload-report` | `false` | `true` writes `report.html`, `report.txt` and `report.json` to `assay-report/`, shows the text in the job summary and uploads the three with `findings.json` and `findings.sarif` as an artifact of the run, also when the gate fails. Everyone who can read the repository can download it |
| `report-name` | `assay-report` | name of that artifact; two jobs of one run need two names |
| `dast` | `false` | `true` also starts the application and runs ZAP, Nuclei and the image scan: it mounts the Docker socket and uses the repository's `run` recipe. Ignored, with a notice, for a pull request from a fork and for any event but `push`, `merge_group`, `schedule`, `workflow_dispatch`, `release` and the pull request events of the same repository |
| `new-only` | `true` | on a pull request (or a merge queue), scan the base commit first with `assay scan --baseline-ref` and gate only what the change introduces. Needs `fetch-depth: 0`. No effect on other events or when `baseline` is set |
| `config` | empty | `assay.yaml` path relative to the workspace (empty uses the one at the target root) |
| `tools` | empty | comma-separated tools, for example `trivy,gitleaks` (empty uses the image's default set) |
| `baseline` | empty | `findings.json` of the base run, relative to the workspace: the gate then covers only what the pull request introduces (`assay scan --baseline`). An absolute path or one with `..` fails the step with exit `2` |
| `no-repo-scope` | empty | `true` passes `--no-repo-scope`: ignore the `paths.include`, `paths.exclude` and `paths.skip` of the scanned repository's `assay.yaml`. With `baseline` set, only the entries the base run recorded are kept even when this is empty (see [Threat model](#threat-model)); a value other than `true` or `false` fails the step with exit `2` |
| `untrusted-repo-config` | empty | `true` passes `--untrusted-repo-config`, for a run with no `baseline`: the repository's `paths` narrowing, `tools` and `fail_on` are ignored and Gitleaks, Semgrep, Trivy and TruffleHog start without the repository's config and ignore files where they allow it (see [Threat model](#threat-model)). With `baseline` set that is already the default. Another value than `true`/`false` fails the step with exit `2` |
| `trust-repo-recipe` | empty | `true` passes `--trust-repo-recipe`: use the `run` recipe of the repository's own `assay.yaml` or of a `config:` file inside the workspace. Without it that recipe is not used and the dynamic tools are `skipped: untrusted recipe`. It builds and runs the pull request's code with the Docker socket: see [Threat model](#threat-model). Another value than `true`/`false` fails the step with exit `2` |
| `trust-repo-tool-config` | empty | `true` passes `--trust-repo-tool-config`: with `baseline`, keep honouring the repository's `.gitleaks.toml`, `.trivyignore` and the like. Only the workflow author can set it. Together with `untrusted-repo-config: true` the step fails with exit `2` before the scan |
| `comment-file` | empty | where `assay pr-comment` writes the pull request comment (markdown), relative to the workspace. The action writes it and never posts it |
| `comment-config`, `comment-mode`, `comment-inline`, `comment-max-inline`, `comment-min-severity`, `diff-file`, `review-file` | empty | the comment and inline-comment settings, see [below](#the-actions-comment-inputs-and-outputs) |
| `rdjson-file` | empty | where `assay scan --rdjson` writes the findings as reviewdog's `rdjson`, relative to the workspace (an absolute path or `..` fails with exit `2` before the scan). With `baseline` it holds only the new findings. The action never runs reviewdog, see [reviewdog](#reviewdog-post-the-findings-with-reviewdog) |
| `check-file`, `check-name`, `check-blocking`, `check-min-severity`, `check-max-annotations` | empty | the Check run body, see [Check runs](#check-runs-annotations-on-the-pull-request-post-check) |
| `history-refs` | empty | `all` (same as empty) or `head`: which refs the secret scan reads, see [Same refs in the base and head scans](#same-refs-in-the-base-and-head-scans). On a pull request with `new-only`, empty means `head` and `all` fails with exit `2`. Another value fails the step with exit `2` |
| `no-verification` | empty | `true` passes `--no-verification`: TruffleHog does not contact a provider to verify the credentials it finds. Verification sends a found credential to its provider, so use `true` for untrusted pull requests and for trial runs. Empty or `false` keeps verification on (the default); another value fails the step with exit `2` |
| `trivy-offline` | empty | `true` passes `--trivy-offline`: Trivy asks Maven Central nothing. Use it when a Java project ends incomplete (exit `3`) because Maven Central answered 429; transitive Java dependencies can then be missed. Another value fails the step with exit `2` |
| `docker-socket` | `false` | set `true` to mount `/var/run/docker.sock` into the scanner container (required only for dynamic stages / container builds; leave `false` for static-only runs and untrusted pull requests) |
| `image` | `ghcr.io/assay-sec/assay:0.1.0` | image to run |

### Outputs

| Output | Value |
| --- | --- |
| `findings` | path of `findings.json` in the workspace (empty when the scan wrote none) |
| `sarif` | path of `findings.sarif` in the workspace (empty when the scan wrote none) |
| `report` | the folder `assay-report` in the workspace (empty without `upload-report`) |
| `rdjson` | path of the `rdjson` file in the workspace (empty when none was written) |
| `exit-code` | the scan's exit code: 0 passed, 1 gate failed, 2 usage, 3 incomplete, 4 internal error |
| `comment` | path of the comment file in the workspace (empty when none was written) |
| `review` | path of the inline comments file (`review.json`) in the workspace (empty when none was written) |
| `comment-exit-code` | exit code of `assay pr-comment`, only when it failed |
| `check` | path of the Check run body (`check.json`) in the workspace (empty when none was written) |
| `check-exit-code` | exit code of `assay pr-check`, only when it failed |

The action has no input for the report language, hunting, triage or model settings. For those, use the plain
`run:` workflow.

### How it works

The action is `composite`, not `docker`, so it can mount the runner's Docker socket when `dast` asks
for it. It runs `docker run -v $GITHUB_WORKSPACE:/src <image> scan /src --out /src/findings.json
--sarif /src/findings.sarif --fail-on <fail-on> --static-only` (plus `--baseline-ref` on a pull
request, and `--config` and `--tools` when set; with `dast: "true"` the socket replaces
`--static-only`), records the exit code, uploads the SARIF with
`github/codeql-action/upload-sarif@1bd86f2fdb4b86187fa4059f16f31a3202acc9ea` (v4.39.4, pinned to the commit; category `assay`) in a step that runs
`always()`, and a last step exits with the scan's exit code. A failing gate therefore still fills Code Scanning. The files
are written into the workspace as root.

`upload-report: "true"` archives the reports, `findings.json` and the SARIF. To keep the raw output of
the tools too, archive it in a later step (it runs even when the gate fails):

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

### Which tools run in the Action

`tools:` is a **restriction, not an addition**. An empty `tools:` runs the image's default set
(`ASSAY_DEFAULT_TOOLS` in `docker/assay/Dockerfile`: trivy, gitleaks, trufflehog, semgrep, zap, nuclei,
supply-chain, agent-config, zizmor). A list such as `tools: trivy,gitleaks` runs only those, and every tool you
did not list appears in the coverage as `skipped: disabled`. **An empty `tools:` is the recommended
default.** The image leaves **CodeQL out on purpose**: its bundle is large and its licence is free only
for open source and research, so it never runs unless you name it and provide it.

| Tool | Runs by default in the image | What else it needs | Coverage when it does not run |
| --- | --- | --- | --- |
| Trivy (SCA, IaC) | yes | nothing | `skipped: disabled` when not in `tools` |
| Gitleaks | yes | nothing | `skipped: disabled` when not in `tools` |
| TruffleHog | yes | verification sends a found credential to its provider; set `no-verification: "true"` for untrusted pull requests and trial runs | `skipped: disabled` when not in `tools` |
| Semgrep | yes | nothing | `skipped: disabled` when not in `tools` |
| zizmor (GitHub Actions workflow audit, kind `iac`) | yes | nothing: it runs offline (`--offline`), with no GitHub API call and no token, and only when the repository has `.github/workflows/*.yml`, `action.yml` or a Dependabot file | `skipped: no GitHub Actions workflow, action or Dependabot file in the target`, or `skipped: disabled` when not in `tools` |
| Opengrep (opt-in, kind `sast`) | no | name it in `tools` and use an image or runner where `assay install --tools opengrep` was run; rules licence in [getting started](../getting-started.md) | `skipped: disabled` (the default), or `failed: opengrep is not installed` / `failed: opengrep rules are not installed; run assay install --tools opengrep` |
| Checkov, kube-linter (opt-in, kind `iac`) | no | name them in `tools` and use a runner where `assay install --tools checkov,kube-linter` was run (Checkov is a 140 MB venv, so they are not in the image) | `skipped: disabled` (the default), `skipped: no Kubernetes, Terraform, CloudFormation or pipeline file in the target`, or `failed: checkov is not installed; run assay install --tools checkov` |
| supply-chain, agent-config | yes | nothing | `skipped: disabled` when not in `tools` |
| ZAP, Nuclei, Trivy image scan | no: `dast: "true"` (dynamic stage) | a run recipe (`run:` in `assay.yaml`); with the detailed inputs instead of `dast`, `docker-socket: "true"` and also `trust-repo-recipe: "true"` or a config outside the workspace | `skipped: static scan only (--static-only)`, `skipped: no run recipe`, `skipped: untrusted recipe`, or `skipped: docker socket not mounted` |
| CodeQL | no | name it in `tools` and put the CodeQL bundle on the runner or in a custom image; read the licence note in [getting started](../getting-started.md) first | `skipped: disabled` (the default), or `failed: ...` when named but not installed |

What the coverage says when a tool does not run:

- `skipped: disabled`: not in the `tools` list, disabled by `assay.yaml` or by `--only`. Nothing went
  wrong, the tool was not asked for. The exit code is unaffected.
- `skipped: no run recipe`: ZAP, Nuclei and image scans need a recipe that starts the thing to test.
  Without one they are skipped and the exit code is unaffected.
- `failed: ...`: the tool was tried and could not run (not installed, timed out, error). It makes the
  exit code `3` when the gate did not fail (see [Exit codes](#exit-codes)).

### Using a locally built image

For a change of your own, or a registry the runner can reach, build the image from a checkout of this repository, once, on a runner you control:

```bash
docker build -f docker/assay/Dockerfile -t assay:local .
```

and point the `image` input at the local tag:

```yaml
      - uses: assay-sec/assay@v0.1.0
        with:
          image: assay:local
```

This works on a self-hosted runner that already has `assay:local`. On a hosted runner, `uses:
./path` must live inside the workspace, which the action then scans as `/src`, so the checkout of
Assay itself would be scanned too; use Option B there. The image must be built before the action
step, and this combination (`image: assay:local` with the checkout's own `uses: ./`) is the one the trial ran on `ubuntu-latest`.

## Pull request feedback: fail only for what the PR introduces, and comment

`assay scan --baseline` compares the pull request with a base run: the exit code covers only the
findings the pull request introduces (an id the base did not have, a severity that rose, a secret
that became `confirmed`). `assay pr-comment` writes the comment (gate, new, fixed and unchanged
findings, top risks, coverage gaps) as markdown and, when it is given the pull request diff, the
inline comments for the new findings on changed lines (`review.json`). **Assay never posts
anything and never holds a token.** The separate sub-action `post-comment` posts what the files say,
using only the workflow's own `GITHUB_TOKEN`.

> **Status: run once on a real GitHub, partly confirmed.** The tests use a fake `docker` and a fake
> `gh`; the trial (see [Verified on a real runner](#verified-on-a-real-runner)) confirmed the login
> of the Actions bot, the upsert and an inline comment on a changed line. The token's permissions on
> fork pull requests, rate limits and the failure messages are still from the documentation and
> **unconfirmed**.

### The `comment:` config reference

The comment is presentation only: no value of `comment` changes `findings.json`, the gate or any
exit code. Set the keys with `assay pr-comment` flags, a `comment:` block in a YAML file, or the
action inputs.

| Key | Default | Range | Effect |
| --- | --- | --- | --- |
| `mode` | `always` | `always`, `on-failure`, `never` | `never` writes nothing. `on-failure` with a passed gate writes a 4-line quiet body that only updates an existing comment; a failed or incomplete gate writes the full body |
| `title` | `Assay` | 1 to 60 of `A-Za-z0-9 _.:/()-` | the heading `## <title>: <gate>` |
| `id` | `assay` | `^[a-z0-9][a-z0-9-]{0,31}$` | the marker `<!-- assay-pr-comment:<id> -->` (the default `assay` writes `<!-- assay-pr-comment -->`); give each of two comments on one pull request its own |
| `max_chars` | `60000` | 1000 to 65536 | the cut, dropping whole sections |
| `min_severity` | `info` | `critical` to `info` | the lowest severity in the lists; the counts stay complete |
| `include` | all sections | `new`, `fixed`, `changed`, `top`, `gaps`, `suppressed`, `noise`, `intel` | the sections shown; the marker, gate, reason and counts always appear |
| `only_new` | unset | `true`, `false` | unset keeps Top risks over every live finding; `true` limits Top risks and the noise block to what the pull request introduced (Top risks leaves out what New lists); `false` widens the noise block |
| `collapse_noise` | `true` | boolean | `false` lists likely noise in the normal sections |
| `links` | `true` | boolean | `false` writes intel ids as plain text |
| `inline` | `false` | boolean | inline comments for new findings on changed lines (needs a diff) |
| `max_inline` | `10` | 1 to 25 | the cap of inline comments; the rest is counted in `left_out.over_cap` |
| `inline_min_severity` | `high` | `critical` to `info` | the lowest severity commented inline |
| `inline_scope` | `added` | `added`, `diff` | only lines the pull request added, or added and context lines |
| `group_by_rule` | `true` | boolean | one comment per rule and file, at the lowest line, listing the other places |

An unknown key, a wrong type or a value out of range is exit `2` that names the file and the key.

**Who may set what (the trust rule).** The `assay.yaml` of the scanned repository is the pull
request's head, and its author controls it. So the `comment:` block there can only make the comment
**more verbose**: a lower `min_severity` or `inline_min_severity`, or extra sections in `include`.
Every other key from it (`mode: never`, a higher threshold, `inline: true`, a bigger cap) is ignored
with a warning on stderr, `repository config: comment.<key> ignored: only the user config, a flag or
--comment-config can set it`. A pull request therefore cannot hide what it introduced or flood the
review with comments.

| Source, strongest first | Trusted | Notes |
| --- | --- | --- |
| a flag or action input | yes | a flag pins its key: the repository cannot move it |
| `--comment-config FILE` (`comment-config` input) | yes | only its `comment:` block is read, so a copy of the base branch's `assay.yaml` works |
| `~/.assay/config.yaml` | yes | not present inside the action's container |
| the repository's `assay.yaml` | only to be more verbose | see above |
| the default | | |

`assay config --show` lists every `comment.*` key and where it came from.

**Examples.**

Summary only (the default, nothing to set), but quiet when the gate passes:

```yaml
comment:
  mode: on-failure
```

Inline comments with a cap of 5, only for `critical` and `high`, in a file the workflow takes from
the base branch:

```yaml
comment:
  inline: true
  max_inline: 5
  inline_min_severity: high
  inline_scope: added
```

Config from the **base ref**, so the pull request cannot change **the file** (the workflow below does
this with `git show`, then passes `comment-config: .assay/base-assay.yaml`; see the
[threat model](#threat-model) for what it does not cover):

```bash
git show "$BASE_SHA:assay.yaml" > .assay/base-assay.yaml 2>/dev/null || : > .assay/base-assay.yaml
assay pr-comment .assay/findings.json --comment-config .assay/base-assay.yaml --out comment.md
```

### The action's comment inputs and outputs

| Input | Flag it passes | Effect |
| --- | --- | --- |
| `comment-file` | `--out` | where the markdown is written |
| `comment-config` | `--comment-config` | the trusted config file (never a file the pull request controls) |
| `comment-mode` | `--mode` | `always`, `on-failure` or `never` |
| `comment-inline` | `--inline` / `--no-inline` | `true` or `false` |
| `comment-max-inline` | `--max-inline` | 1 to 25 |
| `comment-min-severity` | `--min-severity` | `critical`, `high`, `medium`, `low` or `info` |
| `diff-file` | `--diff` | the pull request diff, from `git diff` |
| `review-file` | `--review-json` | where the inline comments are written. Needs `diff-file`, except on a pull request with `new-only`: without it the step fails before the scan with `::error::review-file needs diff-file` and exit `2` |

Empty inputs add no flag. A path that is absolute, has `..`, or contains a control character
(a newline included), or a value outside the list, fails the step with exit `2` before the scan runs.
Outputs: `comment` and `review` (paths in the workspace, empty when nothing was written) and
`comment-exit-code` (set only when `assay pr-comment` failed). The action has no token input and
never calls the GitHub API.

### Posting: the `post-comment` sub-action

```yaml
      - uses: assay-sec/assay/post-comment@v0.1.0
        if: always()
        with:
          comment-file: ${{ steps.assay.outputs.comment }}
          review-file: ${{ steps.assay.outputs.review }}
          commit-id: ${{ github.event.pull_request.head.sha }}
```

It needs `permissions: pull-requests: write` and only `gh`, `jq` and the workflow token (`github-token`,
default `${{ github.token }}`, passed to the one posting step through its environment and never
printed). It checks out nothing, runs no Docker image and no code of the pull request, and reads
only the two files it is given (regular files inside the workspace, no symlinks).

| Input | Default | Effect |
| --- | --- | --- |
| `comment-file`, `review-file` | empty | the files to post; relative to the workspace, or absolute inside it (the action's outputs are absolute) |
| `github-token` | `${{ github.token }}` | the only credential |
| `pr-number` | the event's pull request number | must be digits, else nothing is posted |
| `commit-id` | the event's head sha | the commit the inline comments attach to (else `commit_id` of the file) |
| `head-repo` | the event's head repository | fork guard, see below |
| `bot-login` | `github-actions[bot]` | whose comments may be edited (default confirmed on a real runner) |
| `id` | `assay` | the marker id of the failure note |
| `exit-code`, `comment-exit-code` | empty | the action's outputs; an exit `2` with no comment file posts the failure note |

- **Summary**: lists the pull request's issue comments, finds the one whose first line is the marker
  **and** whose author is `bot-login` (default `github-actions[bot]`, confirmed on a real runner: set the input
  if your comments come from another login), and edits it; otherwise creates one. A quiet body
  (`<!-- assay-quiet -->` on line 2) only edits an existing comment.
- **Inline comments**: one `POST` per comment, upserted by the marker `<!-- assay-inline:<id> -->`
  plus the path and line: nothing happens when the same comment is already there, an edited body is
  patched, a comment that moved (or is outdated) is created again. **Stale inline comments are
  never deleted, hidden or answered.** A `422` or `403` on one comment is a warning and does not
  fail the step. Requests are paced (`ASSAY_POST_DELAY`, one second between writes) to stay far from
  GitHub's secondary rate limit.
- **Invalid files**: no marker on the first line, more than 65 536 characters, a control character
  (NUL, ESC, ...) in a body, more than 25 inline comments, a `side` other than `RIGHT`, a `line`
  that is not an integer from 1 to 10 000 000 or a body without its marker is exit `1` with
  `invalid comment file: <reason>` and no API call. This checks the **shape**, not whether the
  content is true: see the [threat model](#threat-model).
- **Missing permission**: a `403` on the summary is exit `1` with `post-comment needs
  pull-requests: write`; so is a run in which every inline write was refused with `403` (a
  read-only token with only `review-file`). Text the API sends back is printed on one line with `::`
  neutralised, so it cannot start a workflow command.
- **Forks**: when `head-repo` (default `github.event.pull_request.head.repo.full_name`) is not this
  repository, or is empty, the API is never called; the step writes a notice and appends the comment
  to the job summary.
- **A pull request that breaks the config**: if the head's `assay.yaml` is invalid YAML, is nested
  so deeply that the parser gives up, or is over 1 MiB, `assay scan` and `assay pr-comment` exit `2`
  (they fail closed, never a traceback) and the job **fails visibly**; the comment step reports
  `assay pr-comment failed with exit 2`. Pass `exit-code` and `comment-exit-code` to the sub-action
  and, with no comment file, it posts or updates a short fixed note, `Assay: could not build the comment`,
  with a link to the run, under the same marker: **it replaces an earlier "passed"
  comment** (a failed comment step with any non-zero code, or a scan exit `2`, posts it). The note
  is built from trusted values only and never reads the head's config, and it does not name a cause:
  the run log does. A diff that is only too big is **not** a failure: see
  [`--diff`](cli.md#inline-comments---diff---base---review-json).
- **A symlinked `assay.yaml`** in the head is followed, like every other read of the repository
  config by `assay scan` and `assay config` (inside the container it can only reach the container's
  files, and only the first line of a YAML error is printed). The `comment:` rule above applies to
  it unchanged.

### A full workflow: summary and inline comments

The [quick start](#quick-start) does this with `new-only`, in fewer lines. Use the workflow below when
you need your own base scan, for example one `findings.json` kept as an artifact and shared by many
pull requests.

The base commit is scanned with `--fail-on never` in a separate real clone (not a `git worktree`,
whose `.git` file points outside the folder mounted into the container, so the history scan would
silently be skipped); it lives in `$RUNNER_TEMP`, outside the scanned workspace. The base run is
copied to `.assay/`, which Assay never scans. The pull request's head commit is checked out, not the
merge commit, so the line numbers of the findings are those of the `commit_id` the comments are
posted on. The diff is the three-dot diff from the base, the one GitHub shows. A base scan that fails
with anything but 0 or 3 stops the job.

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
          # A real clone, not `git worktree add`: a worktree's .git file points to a host path
          # the container cannot see, and the base scan would lose the git history.
          git clone --quiet --no-hardlinks "$GITHUB_WORKSPACE" "$RUNNER_TEMP/base"
          # `git clone` copies only the branches of the workspace, not its remote-tracking refs, and
          # Gitleaks and TruffleHog read every ref. Without this line the head scan sees the history
          # of every remote branch and the base scan only this one, so a secret that lives only in
          # another branch is reported as new in every pull request.
          git -C "$RUNNER_TEMP/base" fetch --quiet "$GITHUB_WORKSPACE" \
            '+refs/remotes/origin/*:refs/remotes/origin/*'
          git -C "$RUNNER_TEMP/base" checkout --quiet "$BASE_SHA"
          code=0
          docker run --rm -v "$RUNNER_TEMP/base:/src" -v /var/run/docker.sock:/var/run/docker.sock \
            "$IMAGE" scan /src --out /src/findings.json --fail-on never || code=$?
          # 3 means a tool of the base scan could not run: the PR scan then counts that tool's
          # findings as new. Any other failure (2: usage) must stop the job, not hide.
          if [ "$code" -ne 0 ] && [ "$code" -ne 3 ]; then
            echo "::error::base scan failed with exit $code"
            exit "$code"
          fi
          mkdir -p .assay/base
          cp "$RUNNER_TEMP/base/findings.json" .assay/base/findings.json
          # The comment config file comes from the base commit. The pull request cannot change that
          # file, but with `on: pull_request` it can change THIS workflow (see the threat model).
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

- **Untrusted text**: the pull request's title, branch name and body are never used in a `run:`
  script above; values reach scripts only through `env:`. Keep it that way in your own workflow.
- **Comment step failures**: the comment step runs even when the gate failed. If `assay pr-comment`
  itself fails (exit 2), the job fails even though the gate passed; that is deliberate, a missing
  comment should not go unnoticed.
- **Stale files**: before the scan the action deletes `findings.json`, `findings.sarif` and the
  comment, review and check files, so a file committed by the pull request is never read as the
  result of a scan that failed. When the scan exit code is `2` (or anything but `0`, `1` and `3`)
  or the comment step failed, `post-comment` ignores both files and posts the fixed note.
- **Which comment is edited**: by the marker on the first line and the author login, never
  `gh pr comment --edit-last`, which edits the last comment of the same user, not necessarily
  Assay's. A second comment per pull request (a monorepo) needs its own `id`.
- **Cost**: two scans per run. Keeping the `findings.json` of the default branch as an artifact and
  passing it as `baseline` avoids the second scan; how you store it is up to the workflow.
- **Incomplete base**: a tool that failed or was skipped on the base counts its findings as new, and
  `assay scan` says so on stderr.
- **Size**: the comment is cut at 60 000 characters by default (`max_chars`, up to GitHub's 65 536)
  by dropping whole sections; the full result stays in `findings.json`. Each inline body is cut at
  1 500 characters. Only `sast`, `iac` and `secret` findings with a line in the target can be
  inline; the rest stay in the summary. A diff over 5 000 files or 20 MB costs only the inline
  comments (the summary says `Inline comments skipped: ...`). Scan the repository root: paths in the
  diff are relative to it.

### Same refs in the base and head scans

Gitleaks and TruffleHog read the history of **every ref** the repository has, not only the
commits behind `HEAD`. With `fetch-depth: 0` the head scan therefore sees every remote branch. A
base scan in a plain `git clone` sees only the branches of the workspace, so a secret that exists
only in another branch's history (an old fixture, a stale branch) would be "new" in every pull
request. The workflow above fetches the remote-tracking refs into the base clone so both scans
read the same refs; keep that `git fetch` line when you adapt it.

If you cannot give both scans the same refs, `history-refs: head` (CLI: `--history-refs head`)
makes the secret tools read only the commits reachable from `HEAD`. It is opt-in because it stops
reading other branches and tags: the ledger records `history: HEAD only` for each tool and the
pull request comment says so, while the default records `history: all refs`. Use it on both the
base and the head scan, never on one of them.

### Pull requests from forks

A fork pull request runs with a read-only token and no secrets, so nothing can be posted: the
sub-action skips posting and writes the comment to the job summary (up to 1 MiB). **For forks the
shipped guidance is the job summary only.** The gate is the check status of the job, not the
comment.

Do not work around this:

- `pull_request_target` that **checks out or runs the fork's code** gives that code a write token
  and your secrets.
- **Not recommended, spoofable: posting a comment file a fork's workflow produced** (the
  `workflow_run` plus artifact pattern). The sub-action only checks the *shape* of the files (the
  marker on line 1, at most 65 536 characters, at most 25 items, `side`, `line`, `path`). Any text
  after the marker passes. A comment file made by the fork's own code can therefore carry the real
  marker and **overwrite the real Assay comment as `github-actions[bot]`** with a forged `Assay:
  passed`, a phishing link or `@` mentions, and put 25 inline comments on any path and line of that
  diff. The validation is not a mitigation. This project ships no such recipe.
- Whatever a fork's workflow produces is untrusted input from the fork, whatever the sub-action checks about its shape.
- If you need a comment on fork pull requests anyway, build it **trusted-side**: a `workflow_run`
  (or `pull_request_target`) workflow that takes the pull request number from the event payload,
  runs Assay itself on the **base-ref** configuration and results, and never reads, downloads or
  executes anything the fork's run produced. This is **not tested here and unconfirmed**.

### Threat model

What a pull request author can and cannot do to the Assay comment, by trigger.

| Trigger | Who controls the workflow file | What the author can do | What protects you |
| --- | --- | --- | --- |
| `on: pull_request`, branch in the same repository | the pull request (it can edit `.github/workflows/`) | change `comment-config:`, drop the comment step, post a different comment as the workflow's own bot, or fail the job | branch protection with required reviews and CODEOWNERS on `.github/`, or a required workflow from a repository the author cannot edit; the check status, not the comment, as the gate |
| `on: pull_request`, from a fork | the fork's pull request, but its token is read-only | nothing is posted (the sub-action skips it); the job summary shows the comment | the read-only token |
| `pull_request_target` taking the config from the base ref and **never checking out fork code** | the base branch | cannot change the workflow or the config; can still add findings by changing code only if you scan it, so scan it in a separate unprivileged job | the workflow lives on the base branch |

- "The pull request cannot change the base config" is true of the **file** `base-assay.yaml` (it is
  read with `git show` from the base commit). With `on: pull_request` it is **not** true of the
  trigger: the workflow file is the pull request's, so its author can edit the `git show` line, the
  `comment-config:` input or the whole job. The trust rule of the `comment:` block (a head
  `assay.yaml` can only make the comment more verbose) protects against a repository config
  **without** a workflow change: a fork, or an author who cannot edit workflows. To protect against
  an author who can, require review for `.github/workflows/` (branch protection, CODEOWNERS or a
  required workflow), or run the posting job from a `pull_request_target` workflow that reads the
  config from the base ref and never checks out the pull request's code.
- A head `assay.yaml` can **hide files** with `paths.exclude`, `paths.skip` or a narrower
  `paths.include`, which would pass the gate with no finding. With `baseline` set, a narrowing entry
  that the **base run** (produced from the base-ref) did not record is ignored, scanned and named on
  stderr, in `findings.json` `scope.repo.ignored` and in the comment's `Scope:` line. Without a
  baseline the file applies, but the files it hid are counted in `scope.repo` and the comment; set
  `no-repo-scope: true` to refuse it, or point `config:` at a base-ref copy of `assay.yaml` (then the
  repository's own file is not read). As with the comment config, an author who can edit the
  workflow can drop these inputs: require review for `.github/workflows/`.
- A head `assay.yaml` can also lower coverage or the gate with the two keys that narrow a result,
  `tools:` (`[semgrep]` disables the other tools) and `fail_on:` (`never` lowers the gate). The other
  keys do not: `hunt` is bound by AD-092, `comment` by the rule above, `memory` and `lang` change
  presentation only. The `run` recipe has its own rule, below. With `baseline` set the head
  `tools` is the base run's list (`run.options.tools` of its `findings.json`) plus the head's
  additions, and the head `fail_on` counts only when it is at least as strict as the base run's
  (`run.fail_on`); otherwise the base's value is used. Each change is a stderr warning, an entry of
  `findings.json` `run.repo_config.ignored` and a `Config:` line of the comment that no comment
  setting removes. Without a baseline the file applies as before, unless
  `untrusted-repo-config: true` ignores both.
- **The `run` recipe is code the pull request controls.** It names a compose file whose `build`
  runs the pull request's Dockerfile, with internet, through the runner's Docker socket, before any
  isolation exists. Assay therefore does not
  use a recipe that comes from the scanned repository: its own `assay.yaml`, or a `config:` file
  inside the workspace. ZAP, Nuclei and sqlmap are `skipped: untrusted recipe`, and that is on
  stderr, in `run.repo_config.ignored` (`key: run`), in the summary and in a `Config:` line of the
  comment. A recipe is trusted when it comes from a `--config` file outside the scanned target.
  `trust-repo-recipe: "true"` lets a workflow author use the repository's recipe anyway; the ledger
  then says `honored: --trust-repo-recipe`. **Set it only in a workflow whose code you trust**:
  it builds and starts the pull request's code with the Docker socket, so it is host-level code
  execution on a self-hosted runner and on any `pull_request_target` or `workflow_run` recipe, and
  never for fork pull requests. The safe way to get DAST on pull requests is a separate job on
  the base branch (a `push` to the default branch or a schedule) that scans with its own recipe,
  while the pull request scan stays static. Whatever the recipe, Assay refuses a compose file that
  names a key outside its allow-list, a `build` context, `dockerfile`, `env_file` or
  `secrets`/`configs` `file` outside the scanned folder, `device_cgroup_rules`, `cgroup_parent`,
  `runtime`, `sysctls`, `gpus` and `host-gateway` addresses (exit `2`).
- A tool that ran in the baseline and did not run now (for example DAST after a pull request
  deletes the recipe) never turns the baseline's findings into "Fixed": they stay open and are
  counted as `N finding(s) of <tool> not re-checked: <tool> did not run in this scan`. A finding
  at or above `fail-on` among them fails the gate (exit `1`), and the comment carries a
  `Not re-checked:` line. See [Findings that were not re-checked](#findings-that-were-not-re-checked)
  to avoid or acknowledge it.
- The repository's own tool configuration and ignore files are read by the tools themselves. With
  `baseline` set, or with `untrusted-repo-config: true`, Assay starts each tool so they cannot
  narrow a result. Gitleaks gets `--config` (default rules, never the repository's
  `.gitleaks.toml`) and `--ignore-gitleaks-allow`. Gitleaks 8.30.1 also reads a `.gitleaksignore`
  at the root of the folder it scans, whatever `--gitleaks-ignore-path` says, so a working-tree
  scan runs through a symlink in the run's random work dir (fingerprints in the repository's file
  name a path its author cannot know) from an empty cwd, and a history scan reads `<repo>/.git`
  (no worktree file there). In a linked worktree, where `.git` is a file, a history scan cannot
  be isolated and `.gitleaksignore` is listed `active`. Semgrep gets `--disable-nosem`, and on
  the Semgrep version pinned in `tools/manifest.json` (1.176.0) also its INTERNAL option
  `--x-ignore-semgrepignore-files`, which ignores every `.semgrepignore`, root and nested. That
  option is "not part of the Semgrep API and may change or disappear without notice"; Assay
  passes it only when `semgrep --version` equals the pin (a `-m real` test fails when the pin
  moves, so the two are re-verified together), and Semgrep prints a harmless warning about it
  on stderr. On any other version it is not passed and every `.semgrepignore` (root and nested,
  at most 20000 directories searched, `semgrepignore_truncated` when cut) is listed `active`.
  Trivy gets `--ignorefile` and `--config` (empty files, so `.trivyignore` and `trivy.yaml` are
  not read); `.trivyignore.yaml` and `trivy-secret.yaml` are never read by this run (listed
  `not_read`, nothing was switched off); TruffleHog reads no config and gets `--no-ignore-tag`.
  Every such file found is listed in `run.repo_config.tool_files` and in a `Config:` line.
  `trust-repo-tool-config: true` keeps the files honoured and says so.
- **What is closed and what remains.** Closed under a baseline: the head `tools` and `fail_on`
  (a head can add only tools of the default set; opt-in ones such as `sqlmap` are ignored and
  listed in `run.repo_config.ignored` and `additions`), `.gitleaks.toml`, `.gitleaksignore`,
  inline `gitleaks:allow`, `nosemgrep`, `trufflehog:ignore`, `.trivyignore`, `trivy.yaml`,
  `zizmor.yml` (four names) and `# zizmor: ignore` comments (`--no-config --no-ignores`), and
  `.semgrepignore` on the pinned Semgrep. Remains: inline `#trivy:ignore:` comments of
  misconfiguration findings (Trivy has no flag; counted in `tool_files.inline` and named in a
  `Config: cannot be ignored` line, the findings they hide are not recovered, so review changes
  to those comments); `.semgrepignore` on a Semgrep that is not the pin; `.gitleaksignore` in a
  linked worktree history scan. A baseline written by an older Assay records no tools or
  `fail_on`: the rule then fails closed (default tools, `high` as the floor) and says so in
  `run.repo_config.baseline_gaps`. CodeQL, the supply-chain and agent-config stages and the
  suppressions file read no repository-owned suppression file (the suppressions live in
  `~/.assay`, AD-108). Assay does not compare file contents with the base ref (the binary has none,
  AD-148): it ignores the head's files instead, so a base-ref copy passed with `config:` still
  replaces the repository's `assay.yaml` entirely.
- Some head files are hidden by Assay's own rules whatever the config says: anything under `.assay/`
  and, by default, `.claude/worktrees/`. They are tracked files of the tree, so the scan counts them
  in `scope.tracked_hidden` and the comment carries a `Scope:` line naming up to 10 of them; the
  default exclusions are unchanged. Scan the worktree copies with `--scan worktrees`.
- The count of files a head `exclude` hid covers the working tree; the Gitleaks and TruffleHog
  history scans receive the same excludes, so history findings can be hidden beyond that count.
- The rule applies to the repository's own `assay.yaml`. A file passed with `config:` is trusted: its
  `paths` is neither filtered by `baseline` nor by `no-repo-scope`.
- The comment is presentation. It never changes `findings.json`, the exit code or the check status,
  and never hides a finding: an `mode: never` in a head config is ignored.
- Assay's own text for the comment (titles, paths, rules) comes from the scanned code, is masked and
  written as one-line code spans without control characters, and the marker only ever appears on
  line 1.
- The Assay binary never talks to GitHub; only the sub-action does, with the workflow token.

### Findings that were not re-checked

With `baseline`, a tool that ran in the base run and did not run in the head run cannot say
whether its base findings are still there, so Assay keeps them open instead of calling them
"Fixed". At or above `fail-on` they fail the gate with exit `1`, and the comment says
`Not re-checked:`. There is no switch that silences it: the base and the head must be comparable.

| Symptom | Cause | What to do |
| --- | --- | --- |
| Exit `1`, `N finding(s) of zap not re-checked: zap did not run in this scan` (or `nuclei`, `sqlmap`) | The base run did DAST with its own recipe; the head run is `skipped: untrusted recipe` because the recipe comes from the pull request and `trust-repo-recipe` is not set | Run base and head the same way: add `--untrusted-repo-config` (or drop the `run` recipe) to the base run so DAST is not in the base, or set `trust-repo-recipe: "true"` on the head only in a workflow you trust (see [Threat model](#threat-model)) |
| Same, and the pull request deletes or renames the app or its compose file | The head has no recipe, `skipped: no run recipe` | If the app is really gone, regenerate the base without that tool (`--tools` without it, or `--untrusted-repo-config`) and re-run; the findings then leave the comparison on both sides. Otherwise restore the recipe |
| Same, and the head job is on a runner with no Docker | The head says `skipped: docker socket not mounted` (or Docker is down) | Same case: give the head runner the socket, or run both scans without DAST |
| DAST findings in every pull request comment, none ever fixed | DAST runs in the base only | Prefer a separate job: scan with DAST in a job on the base branch (a `push` to the default branch or a schedule) with its own recipe, and keep the pull request scan static (base and head both without the recipe) |

Rules of thumb: the tool list and the environment of the base run and the head run must match;
the base run of the workflow above has the Docker socket, so with a `run` recipe in the
repository add `--untrusted-repo-config` to its `assay scan` line when the head will not trust
the recipe. The head run is the one that is checked: the base only needs to be a `findings.json`.

### Check runs: annotations on the pull request (`post-check`)

The scan can also show as a **Check run** of the pull request, with one annotation per new finding
on its file and line. It is a second way to report, next to the comment: the same rule holds, so
**Assay never talks to the GitHub API**. `assay pr-check` writes the body of the check as a JSON
file (`check-file` in the action) and the separate sub-action `post-check` posts it with only the
workflow's own `GITHUB_TOKEN`. Annotations are not limited to the lines of the diff (a finding on a
line the pull request did not touch is still shown, on the file).

**Advisory by default.** The conclusion is `success` only when the gate passed **and** the pull
request did not narrow the scan; a failed or incomplete gate is `neutral`, so the check never blocks
a merge by itself and never changes the severity, the gate or an exit code. To opt in, set
`check-blocking: "true"` on the action **and** `blocking: "true"` on the sub-action: only then a
gate that did not pass is posted as `failure`: a failed gate, an incomplete one (exit `3`), and the
note `Assay: could not build the check` (the scan or the check step failed). Without `blocking` on
the sub-action a `failure` in the file is posted as `neutral`. Annotations of `critical` and `high`
findings are `failure` level only in that opt-in; otherwise `warning` (`medium`) and `notice` (`low`,
`info`); the level never changes the conclusion.

> `neutral` is visibly not green in the Checks tab, but whether GitHub lets a pull request with a
> `neutral` required check merge is **not confirmed** (the trial did not make the check required): the status-check documentation lists
> `neutral` next to `success` and `skipped` as conclusions that do not block. That is why a caller who
> must stop the merge on an incomplete or crashed scan uses `blocking` (`failure`), never the
> default.

**A narrowed scope is never `success`.** The summary always prints the same `Scope:` lines as the
pull request comment (what the repository's own `assay.yaml` hides or ignores, and the tracked files
no configuration can scan); no option removes them, and with any of them the conclusion of a passed
gate is `neutral`, not `success`. With `blocking` it stays `neutral`: the gate itself passed.
Coverage gaps (`failed` or `skipped` tools) are always listed in the summary, and a gap the summary
cannot list is never `success`.

**Nothing is hidden silently.** Every live finding is annotated or counted. The summary of the check
lists the counts of what is not annotated, under these `left_out` keys of `check.json`:

| `left_out` key | Meaning |
| --- | --- |
| `not_new` | already in the baseline run (with `baseline`; without one every live finding is eligible) |
| `suppressed` | suppressed by a suppression |
| `noise` | `likely_noise` without a floor (a finding that must never be noise is always annotated) |
| `below_threshold` | below `check-min-severity` (default `medium`) |
| `no_path` | no file (for example a DAST or image finding): it stays in the summary counts |
| `unsafe_path` | a path a check cannot annotate (absolute, `..`, `.`, a backslash, a control character, over 512 characters) |
| `over_cap` | over `check-max-annotations` (default 200, at most 1 000): the summary says `N more finding(s) are not annotated (over the cap of C)` |

The GitHub API takes at most **50 annotations per request**. `post-check` creates the check with the
first 50 and appends the rest with `PATCH` in pages of 50, in file order (the order is severity,
path, line). A page the API refuses (`422` or `403`) is a `::warning::`, the next pages still go, and
the summary of the check is updated with `N annotation(s) could not be posted`. Every run creates a
**new** check (there is no update of an earlier one, so a re-run never duplicates annotations).

**The pull request does not configure the check.** `assay pr-check` reads no configuration file of
the scanned repository or of your home: the name, the conclusion, the threshold and the cap come
only from the flags the workflow passes, so a hostile `assay.yaml` in a pull request cannot rename
the check, hide a finding or turn the conclusion green. The head commit is taken from the
`commit-id` input, never from the file, and the file is validated before any API call
(`invalid check file: <reason>` is exit `1`). The name of the check comes from the `name` input of
`post-check` (default `Assay`, the same rule as `check-name`: pass the same value to both), never
from the file. Before the scan the action deletes `findings.json`, `findings.sarif` and the comment,
review and check files, so a file a pull request committed there is never read as the result of a
scan that failed; and when the scan exit code is `2` (or anything other than `0`, `1` and `3`), or
the check step failed, `post-check` ignores any file and posts the fixed note.

Inputs of the action: `check-file` (where `check.json` is written, relative to the workspace),
`check-name` (default `Assay`), `check-blocking`, `check-min-severity`, `check-max-annotations`;
outputs `check` and `check-exit-code`. Inputs of `post-check`: `check-file`, `github-token`,
`pr-number`, `commit-id`, `head-repo`, `blocking`, `name`, `exit-code`, `check-exit-code`. Without a
file and with a failed scan (exit `2`, `3` or any other) or a failed `pr-check`, a check titled
`Assay: could not build the check` is posted: `neutral`, or `failure` with `blocking`. On a fork pull request nothing is posted
(`fork pull request: the token is read-only, the check was not posted`) and the summary goes to the
job summary (up to 1 MiB). The sub-action needs `permissions: checks: write`; without it the step
fails with `post-check needs checks: write`.

**The step fails visibly when the check cannot be created.** A bad file, a missing permission or an
API error is exit `1`: a check that silently does not appear is worse than a red step. A write that
fails with a `5xx`, a `429` or a `403` whose message says rate limit is retried twice (after 1 s and
2 s, `ASSAY_POST_DELAY` scales the delay); after that the step fails and a rate limit is reported as
`post-check hit the GitHub API rate limit`, not as a missing permission. A workflow that wants the
check to stay purely advisory in the job too sets `continue-on-error: true` on the `post-check` step.
A runner killed between the creation and the pages leaves a check with its first 50 annotations and
no note; this is accepted. Without `blocking` a failing step still never changes the gate.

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

The trial confirmed this on a real runner: 54 annotations were posted (more than 50 per request, so
the appending `PATCH` works) and the check was `neutral`. The `workflow_run` and
`pull_request_target` recipes were not run.

### reviewdog: post the findings with reviewdog

[reviewdog](https://github.com/reviewdog/reviewdog) is not a scanner: it posts diagnostics on pull
requests (GitHub, GitLab, Bitbucket, Gitea). Assay writes its native input,
`rdjson` ([Reviewdog Diagnostic Format](https://github.com/reviewdog/reviewdog/tree/master/proto/rdf)),
so reviewdog can be used instead of `post-comment` and `post-check`. Assay itself still posts
nothing: it runs `assay scan --rdjson` (or `assay rdjson` on a finished run) and reviewdog does the
posting with its own token.

```yaml
      - id: assay
        uses: assay-sec/assay@v0.1.0
        with:
          baseline: .assay/base/findings.json   # new findings only, as in the comment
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

What the file holds, and what reviewdog does with it:

- One diagnostic per finding that has a file. A finding with no line is a file-level diagnostic;
  reviewdog's default `-filter-mode=added` drops anything on a line the pull request did not
  change. `-filter-mode=file` keeps file-level diagnostics and anything in a changed file, and
  `nofilter` keeps everything, but with `-reporter=github-pr-review` both are only partial: a
  comment outside the pull request's diff cannot be posted inline and reviewdog reports it as a
  check annotation instead (per the filter table in the reviewdog v0.21.3 README). Reporter
  `bitbucket-code-report` works only with `nofilter`.
  Findings with no file (image and DAST findings), suppressed and rejected findings
  are left out and counted by `assay rdjson` (stderr or `--json`). Likely-noise findings are
  written as `INFO` with " (likely noise)" in the message. Severity: critical and high are
  `ERROR`, medium `WARNING`, low and info `INFO`.
- With `baseline` set, the file holds only what the pull request introduces, the same set the gate
  and the comment use, so reviewdog's filter and Assay's baseline do not contradict each other.
  Without a baseline every kept finding is written; reviewdog then filters by the diff alone.
- `-fail-level` is reviewdog's own gate (default `none`). It is separate from Assay's `fail-on`:
  the Action step still exits with the gate's code. Set both only if you want both to fail.
- The command line is `reviewdog -f=rdjson` (or `-f=rdjsonl` for the `--format rdjsonl` output of
  `assay rdjson`), `-reporter` one of `github-pr-review`, `github-pr-check`, `github-check`,
  `github-annotations`, `gitlab-mr-discussion`, `bitbucket-code-report` and others listed in
  reviewdog's README.

**Trust.** The base-config rule of `post-comment` (the comment config must come from the base
branch) does not apply to reviewdog: Assay hands it data from `findings.json` and reviewdog has no
Assay configuration to be tampered with. What the pull request can still change is what Assay
scanned, and the [head-config rules](#threat-model) of the scan apply as before. reviewdog is a
third-party program that runs with your token, so **pin it**: an exact version, a verified
checksum (as above, from the release's `checksums.txt`) and, if you use the `reviewdog/action-setup`
action, a full commit SHA. On a pull request from a fork the token is read-only and reviewdog
cannot post review comments; use `-reporter=github-check` or `local` there, or the
`workflow_run` pattern of [pull requests from forks](#pull-requests-from-forks). Not run against a
real repository yet: the file is validated against the official JSON Schema in the tests; the
reviewdog posting itself is from reviewdog's documentation.

**GitLab.** Use the CLI in a pipeline job (see [CLI in any pipeline](cli.md)):

```bash
assay scan . --baseline base/findings.json --rdjson assay.rdjson --fail-on never
REVIEWDOG_GITLAB_API_TOKEN="$TOKEN" reviewdog -f=rdjson -name=assay \
  -reporter=gitlab-mr-discussion -filter-mode=file < assay.rdjson
```

`CI_API_V4_URL` is read by reviewdog from the GitLab CI environment. Gitea and Bitbucket
(`bitbucket-code-report`) use the same file.

## Option B: plain `run:` steps

This path caches tools, needs no published image and exposes every flag. It is the one to use for
`--html`, `--triage`, `--hunt` and model settings.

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

Notes:

- Clone a pinned tag or commit instead of the default branch for a reproducible job, and pin
  third-party actions by commit SHA (Assay's own supply-chain scan flags tag references).
- `fail-on` is `--fail-on`; map exit `3` to a warning by replacing the last step with a script that
  treats `3` as success.
- On a self-hosted runner that already has Docker, `assay scan` runs the dynamic stage when the
  repository has a `run` recipe; hosted `ubuntu-latest` runners have Docker.
- For `--hunt`, `--triage` or `--fix-guide`, write the global config from repository or organisation
  secrets with flags (`assay config ... --api-key-env NAME --yes`) and expose the secret as that
  environment variable only in that step. Do not do this on `pull_request` runs from forks, whose
  secrets are not available and whose code is untrusted. See
  [CLI: scanning untrusted code](cli.md#scanning-untrusted-code-in-ci-what-a-repository-cannot-decide).

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | passed: complete scan, gate passed |
| `1` | gate failed: a non-rejected finding at the threshold or above, or a verified credential |
| `2` | usage or configuration error (no `findings.json` is written) |
| `3` | incomplete: the gate did not fail, but a tool `failed`, no tool ran, or a pull request changed files the scan never reads |
| `4` | internal error: assay crashed (set `ASSAY_DEBUG=1` for the traceback); the gate result is unknown |

The step fails on any non-zero code, after the SARIF upload.
