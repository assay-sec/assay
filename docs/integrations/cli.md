# Put Assay in any pipeline

Any CI that can run a command or a container can gate on `assay`. The exit code is the contract;
the files are the evidence. This page is enough to get a working pipeline without reading the rest
of the repository.

## Prerequisites

| Needs | For | Without it |
| --- | --- | --- |
| Python 3.12 and [`uv`](https://docs.astral.sh/uv/), or Docker | running `assay` | nothing runs |
| `git` and the full history (`fetch-depth: 0` or `git fetch --unshallow`) | the secret scan reads history | secrets in old commits are not seen |
| Trivy, Gitleaks, TruffleHog, Semgrep, zizmor, GuardDog | the static stage | the tool is `failed` in the ledger and the exit code becomes `3` |
| HTTPS to `api.osv.dev` and the package registries | `supply-chain` | the tool is `failed`, exit `3` |
| nothing (reads files only) | `agent-config` | never `failed` for a missing resource; an unreadable file is a ledger note and a `low` finding |
| a Docker daemon | the dynamic stage (ZAP, Nuclei, Trivy image) and the hunter, only when the repository has a `run` recipe; a scan also needs `--trust-repo-recipe` | `failed: docker daemon not reachable` when a recipe exists, otherwise `skipped: no run recipe` |

The default tool set is Trivy, Gitleaks, TruffleHog, Semgrep, zizmor, ZAP, Nuclei,
`supply-chain`, `osv` and `agent-config`. CodeQL, sqlmap, Opengrep, Checkov and kube-linter are opt-in: they run only when named
(`--tools semgrep,opengrep`; install with `assay install --tools opengrep`, which fetches the pinned
binary and rule set, both hash-verified; without it the tool is `failed`, never silently absent).
CodeQL is not in the Docker image (`assay install --tools codeql` elsewhere).

## Install

Pick one. The shortest is PyPI, with the version pinned: `uv tool install "assay-sec==0.1.0"`, then
`assay install`.

**1. A checkout with `uv`:**

```bash
git clone https://github.com/assay-sec/assay.git "$HOME/assay"
uv sync --project "$HOME/assay"
uv run --project "$HOME/assay" assay install     # Trivy, Gitleaks, TruffleHog, Semgrep, zizmor, GuardDog
uv run --project "$HOME/assay" assay doctor      # exit 0 when every required tool is installed
```

Pin a commit (`git -C "$HOME/assay" checkout <sha>`) so the pipeline does not move under you.

**2. `assay install`** is the second line above. It downloads each tool at the version pinned in
the package, checks its sha256 before unpacking and links it in `~/.assay/tools/bin/`; Assay looks
there first, then on `PATH`. `assay install --tools codeql` adds the CodeQL bundle (free only for
open source and research; see [troubleshooting](#troubleshooting)). `assay install --wordlists curated|full|none`, `--wordlists-dir <path>` and `--wordlists-url <https url>`
choose the wordlists the hunter's attack box mounts read-only at `/usr/share/wordlists` (stored in
`~/.assay/wordlists/`; `curated` is a pinned SecLists subset of about 10 MB, `full` the whole
SecLists, about 2 GB unpacked; `assay config` asks too; `assay doctor` lists what is present). Only
`~/.assay/config.yaml` can set them: a `wordlists` key in a repository's `assay.yaml` is ignored
with a warning. `assay install --images` also
pulls ZAP, Nuclei and curl and builds the attack box (15 GB free needed). Exit `0`, `2` for an
unknown tool, `3` when a download or hash failed (the tool is named, nothing partial stays).

**3. The Docker image.** `ghcr.io/assay-sec/assay:0.1.0`, or build it from a checkout, on the runner or
once into your own registry:

```bash
docker build -f docker/assay/Dockerfile -t assay:local .
docker run --rm assay:local --version
```

The image holds Assay, Trivy, Gitleaks, TruffleHog, Semgrep, zizmor, GuardDog, Nuclei and the Docker CLI at
pinned versions, and no CodeQL. Mount the Docker socket
(`-v /var/run/docker.sock:/var/run/docker.sock`) only if you want the dynamic stage (with `--trust-repo-recipe`); without it ZAP,
Nuclei and Trivy image are `skipped: docker socket not mounted` and the exit code is unaffected.
With the socket, a `run` recipe may not bind host paths (use named volumes).

## Templates

Ready to copy, static by default and gating only what a change introduces:
[GitHub Actions](../../examples/ci/github-actions.yml), [GitLab CI](../../examples/ci/gitlab-ci.yml),
[Bitbucket Pipelines](../../examples/ci/bitbucket-pipelines.yml),
[Jenkins](../../examples/ci/Jenkinsfile). Only the GitHub one has run on a real server.
[Where the results show](results.md) says what each one fills.

## The minimal block

```bash
set +e
uv run --project "$HOME/assay" assay scan . --sarif findings.sarif --fail-on high
code=$?
set -e
exit $code
```

That scans the checkout, writes the results (see [where they go](#where-the-results-go)) and
`findings.sarif`, prints a summary, and exits `0`, `1`, `2` or `3`. With the image:

```bash
docker run --rm -v "$PWD:/src" assay:local \
  scan /src --out /src/findings.json --sarif /src/findings.sarif --fail-on high
```

## The full block

```bash
set +e
uv run --project "$HOME/assay" assay doctor --json > doctor.json   # preflight, exit 1 = a tool is missing
uv run --project "$HOME/assay" assay scan . \
  --out out/findings.json --sarif out/findings.sarif \
  --fail-on high --html --exclude '**/fixtures/**'
code=$?
set -e
# the evidence, even on a failed gate (exit 2 writes no findings.json)
if [ -f out/findings.json ]; then
  uv run --project "$HOME/assay" assay overview out/findings.json --json > out/overview.json
fi
exit $code
```

Archive as build artifacts: `out/findings.json`, `out/findings.run/` (tool logs, the ledger's
evidence), `out/findings.sarif`, and `out/report.html` (`--html` writes `report.html` beside
`findings.json`; `--report html,txt,json` writes the other formats too). `--html` without `--fix-guide` costs nothing and makes no model call.

## Where the results go

Without `--out`, each run gets its own folder inside the target: `<target>/.assay/runs/<UTC
timestamp>/` holds `findings.json` and `findings.run/`, and `<target>/.assay/latest` points at the
newest. For a git URL target the folder is `./.assay/`. `--out` wins and writes where you say
(`findings.run/` goes beside it). A target directory that is not writable is exit `2`; pass `--out`.
Assay never edits `.gitignore`, and the scan always skips `.assay/` itself, so earlier runs are never
rescanned. In CI prefer an explicit `--out`: the artifact path is then yours, not a timestamp.

## What is scanned

By default the whole target, except `.assay/` and every path the repository's own `.gitignore`
files ignore. Git history is still read whole by Gitleaks and TruffleHog.

| Flag | Effect |
| --- | --- |
| `--include GLOB` | scan only matching paths (repeatable; adds to `paths.include` of `assay.yaml`) |
| `--exclude GLOB` | skip matching paths (repeatable; exclude wins over include) |
| `--skip PRESET` | skip a preset: `tests`, `docs`, `vendor`, `generated`, `logs`, `worktrees` (repeatable; overrides the config files) |
| `--scan PRESET` | scan a preset a config file skips (`worktrees` is skipped by default); wins over `--skip` |
| `--include-ignored` | also scan git-ignored paths |
| `--no-repo-scope` | (the target's own file only; a `--config` file is trusted and kept) ignore the target's own `paths.include`, `paths.exclude` and `paths.skip` (recorded in `scope.repo.ignored`); under `--baseline` only entries the base run recorded are kept even without it |
| `--untrusted-repo-config` | CI with no baseline: ignore the target's own `paths` narrowing, `tools` and `fail_on` (`run.repo_config.ignored`), and start Gitleaks, Semgrep, Trivy, TruffleHog and zizmor (`--no-config --no-ignores`: no `zizmor.yml`, no `# zizmor: ignore` comment) without the repository's config and ignore files where they allow it (`.semgrepignore` through Semgrep's internal `--x-ignore-semgrepignore-files`, only on the pinned version); inline `trivy:ignore` (and `.semgrepignore` on another Semgrep) cannot be switched off and are named. Contradicts `--trust-repo-tool-config` (exit 2) |
| `--trust-repo-recipe` | use the `run` recipe of the target's own `assay.yaml` or of a `--config` file inside the target (recorded as `run.repo_config.recipe` with `--baseline` or `--untrusted-repo-config`). Without it that recipe is not used and ZAP, Nuclei and sqlmap are `skipped: untrusted recipe`. It builds and starts the target's code through the Docker daemon: only for code you trust. `--hunt` needs it too (exit 2 without it) |
| `--trust-repo-tool-config` | with `--baseline`, keep honouring the repository's `.gitleaks.toml`, `.trivyignore` and the like (a baseline run ignores them by default) |
| `--only sca,secret,...` | only these kinds |
| `--tools trivy,gitleaks,...` | only these tools; the rest are `skipped: disabled` |
| `--no-history` | secrets in the current files only |
| `--history-refs all\|head` | which refs the secret scan reads: `all` (default, every ref) or `head` (only commits reachable from `HEAD`); the ledger records `history: all refs` or `history: HEAD only` and the PR comment says when it is narrowed. Not with `--no-history` |
| `--no-verification` | TruffleHog contacts no provider |
| `--static-only` | read the code, never start it: ZAP, Nuclei, image scans and the other dynamic tools are `skipped: static scan only (--static-only)` even when `assay.yaml` has a `run` recipe, and no Docker is needed. Contradicts `--active`, `--hunt` and `--trust-repo-recipe` (exit 2) |

The same can live in `assay.yaml` (`paths: {include, exclude, git_ignored, skip, scan}`). An `include` that
matches no file is exit `2`. Details: [getting started](../getting-started.md#5b-choosing-the-folders-the-paths-block).

## Configuration: who wins

```text
flag  >  the repository's assay.yaml  >  ~/.assay/config.yaml  >  default
```

`assay config --show --json [--repo DIR]` prints the merged result and where each field came from
(`flag`, `repo`, `global` or `default`). In CI, write the global file with flags only; it asks no
questions when every answer is given:

```bash
assay config --driver openai --model qwen/qwen3-coder --base-url https://openrouter.ai/api/v1 \
  --api-key-env OPENROUTER_API_KEY --max-usd 2 --max-minutes 20 --max-steps 60 \
  --price-input 0.5 --price-output 1.5 --yes
```

Without a terminal and without all answers it exits `2`. `ASSAY_HOME` moves `~/.assay/`.

### Scanning untrusted code in CI: what a repository cannot decide

A pull request can change `assay.yaml`. So the repository's `assay.yaml` is not trusted with
anything that moves a credential or a bill (AD-092, AD-093):

- `hunt.api_key_env` from the repository file is **ignored with a warning**: a hostile PR cannot name
  `AWS_SECRET_ACCESS_KEY` or your CI token as "the key" and make Assay send it somewhere.
- `hunt.base_url` from the repository must be loopback (`127.0.0.0/8`, `::1`, `localhost`); anything
  else is ignored with a warning, so the PR cannot point your model key at its own server. A loopback
  URL is honoured and sends no key unless the variable came from the global file or a flag.
- The repository cannot select the `codex` or `cursor` drivers.
- `hunt.max_usd`, `max_minutes` and `max_steps` from the repository can only **lower** the global
  values. A flag may raise them: flags are yours, not the repository's.

So set the model, endpoint, key variable name and ceilings in the global file or by flag, in the
pipeline definition (which the PR author cannot change on a protected branch), and let the repository
add only what is safe: `paths`, `fail_on`, `run`. API keys are read from the environment variable
you name and are never written to `assay.yaml`, `findings.json`, SARIF or the run directory.
Never expose model or registry secrets to a job that builds untrusted fork code.

## Supply chain, triage, the report, the hunter

- **Supply chain** (`supply-chain`, on by default): reads lockfiles without running a package
  manager; matches OSV `MAL-` advisories (and GitHub malware advisories when `GITHUB_TOKEN` is set);
  checks each locked package's hash against the registry download; flags unpinned GitHub Actions and
  base images. Findings carry `scope` (`ci`, `build`, ...) and `direct` in `location`. If OSV is
  unreachable the tool is `failed` (exit `3`), never silently "clean".
- **Agent config** (`agent-config`, on by default): reads MCP configs, skills, agent and instruction
  files and Claude Code settings without running anything (no network). Unpinned MCP launchers, inline
  credentials (never written), hidden Unicode, wildcard permissions and hook commands are findings
  (`medium`/`low`; `high` for a literal credential, Unicode tag characters or `curl | sh` in a hook or MCP command). Skipped with `no agent files`.
  `assay inventory [path] [--json] [--format cyclonedx]` prints what the repository declares (exit `0`,
  `2` for a usage error). `--mcp-allow FILE` (outside the target) or `~/.assay/config.yaml`
  `agent_config.mcp_allow` adds `agent-mcp-not-allowed`; `--mcp-allow-enforce` makes it `high`.
- **`--triage`**: after the scan, an LLM gives a verdict (`likely_malicious`, `likely_benign`,
  `inconclusive`) per supply-chain finding. It changes no state, severity or exit code. Needs a
  `hunt` block, or `--driver` and `--model` (and a ceiling).
- **`--html`, `assay report`**: `report.html` is one offline file (no external request). `--lang
  en|pt-BR`. `assay report findings.json [--out FILE]` makes it from an existing run.
- **`--report LIST`, `assay report --format FORMAT`**: the same report as `html`, `txt` or `json`, and
  the files GitLab (`gitlab`) and Bitbucket (`bitbucket`, `bitbucket-annotations`) read. `--out -`
  prints one to stdout. See [Where the results show](results.md#the-files).
- **`--fix-guide`** (with `--html`, or `assay report --fix-guide`): an LLM writes a short fix per
  problem group. **It costs money and sends data off the machine.** With no driver configured it
  defaults to the `claude-code` runtime (`claude` must be on `PATH`, billed to that plan, ceilings
  `max_usd` 2.00, 15 minutes, 20 steps); with none installed it exits `2`. In CI that means: do not
  add it unless the runner is logged in to the runtime you mean, or you configured a driver. It sends,
  per group, the rule, package and versions, the tool's description and, for `sast` and `iac` groups
  only, up to 3 excerpts of 20 lines (masked, and skipped when Gitleaks is not installed); `secret`
  groups never send code. Guides are cached in `~/.assay/cache/fix-guides/`, so a second run is free
  (`--refresh` regenerates). If a ceiling ends it the report is still written and `assay report`
  exits `3`.
- **Hunter** (`scan --hunt`, `assay hunt findings.json`): an LLM agent probes the running target
  inside an attack box that reaches only the target; every proof of concept is replayed **without a
  model**, and a finding lands only if its PoC reproduces. It needs a `run` recipe, Docker and a
  `hunt` block. Reaching a ceiling is not a failure; a provider error or Docker being down makes the
  exit `3` when the gate passes. Drivers: `claude-code`, `openai` (any OpenAI-compatible API,
  including a local Ollama), `anthropic`. `codex` and `cursor` are experimental, serve only
  `--fix-guide`, run only inside the runtime box, and have never been run against a real account.
  Add `--no-memory` in CI so no memory is read or written in `~/.assay/memory/`.
  See [providers](providers.md).

What leaves the machine, per feature:

| Feature | Leaves the machine |
| --- | --- |
| default scan | package names to OSV and registries; Semgrep rule download; Trivy database download; TruffleHog contacts providers only without `--no-verification` |
| `--triage` | finding metadata and package files the model asks to read, to your model provider |
| `--fix-guide` | see above, to your model provider |
| `--hunt` | the brief, the target's responses and the model's commands, to your model provider; the target itself stays on an internal Docker network |

## Gating, failing the build, publishing SARIF

- **Gate**: `--fail-on critical|high|medium|low|info|never` (default `high`, or `fail_on` in
  `assay.yaml`). `1` means a non-rejected finding at or above it, or a verified credential. Tool-signal
  findings from package analysis are `medium` and `needs_validation`, so they do not trip `high`.
- **Fail the build**: propagate the exit code. A pipeline that must not fail on an incomplete scan can
  map `3` to a warning (Jenkins `unstable`); `2` is always a broken setup.
- **Report-only**: `--fail-on never` turns the gate off, verified credentials included, but still
  exits `3` when a tool failed. To ignore even that, handle the code in your script.
- **Only what a pull request introduces**: `--baseline RUN` (a run id, a run folder or a
  `findings.json`) compares the scan with that run and applies the gate only to the findings the scan
  introduces: an `id` the baseline did not have, a severity that rose, a secret that became
  `confirmed`, or a finding of a tool the baseline could not run (it says so on stderr). The same
  `--fail-on` limit, `never` and verified-credential rule apply, exit `3` still means a tool failed,
  and `2` means the baseline is unknown or unreadable (checked before any scan). `findings.json`
  keeps every finding and records `run.baseline` (`id`, `commit`, `introduced`, and `new_ids`, the ids it
  introduced); `exit_code` and `exit_reason` then describe the new-only gate (`gate failed
  (new-only vs <id>): ...`). Works with `--hunt` and `--triage`, and a later `assay hunt
  findings.json` or web triage of that file keeps the new-only gate from `new_ids` (a finding the
  hunt adds counts as introduced; a file without `new_ids`, from an older version, is re-gated on
  every finding).
- **The same, with no base run at hand**: `--baseline-ref REF` (a commit, a branch, or a branch of
  `origin`) finds the commit `HEAD` started from, scans it first in a temporary folder with the same
  options, and uses it as the baseline. Both scans read the secret history of `HEAD` only
  (`--history-refs head`), so a secret of another branch is never blamed on the change. The
  repository's own ignore files (`.gitleaks.toml`, `.trivyignore`) are off on both sides, or on
  with `--trust-repo-tool-config`. A `git-config-exec` finding on `.git/config` is listed and never
  counts as new: it describes the checkout, not the change. A finding that only Semgrep or Opengrep
  report and that the scan of the base missed (a rule can time out on a busy machine) does not count
  as new either, when its file is byte for byte the one of the base commit and no scan
  configuration changed: it stays in the list, its id is in `run.baseline.missed_by_base`, and
  stderr and the pull request comment say how many there are. The base
  starts the application only when the real scan does. `--baseline-out FILE` keeps the base
  `findings.json`, for `assay pr-comment --baseline FILE`. The checkout needs the history of both
  sides; a shallow one is exit `2` and says so.

  | CI | `REF` |
  | --- | --- |
  | GitHub Actions | the action passes it (`new-only`) |
  | GitLab | `${CI_MERGE_REQUEST_TARGET_BRANCH_SHA:-$CI_MERGE_REQUEST_DIFF_BASE_SHA}` |
  | Jenkins multibranch | `origin/$CHANGE_TARGET` |
- **SARIF**: `--sarif FILE` writes SARIF 2.1.0, one result per finding, with `level` and
  `properties.security-severity`. Upload it to GitHub Code Scanning
  ([GitHub Actions](github-actions.md)) or Jenkins Warnings NG ([Jenkins](jenkins.md)); any tool that
  reads SARIF 2.1.0 works.
- **reviewdog**: `--rdjson FILE` writes reviewdog's native `rdjson` (see
  [`assay rdjson`](#assay-rdjson)); with `--baseline` it holds only the findings the run
  introduced, the same set the gate counts.

## Caching and performance

| Cache | Where | Gain |
| --- | --- | --- |
| tools | `~/.assay/tools/` | no download on the next job |
| package analyses (supply chain) | `~/.assay/cache/supply-chain/` | a second run with the same lockfile downloads nothing |
| fix guides | `~/.assay/cache/fix-guides/` | no second model call for the same group |
| Trivy database | Trivy's own cache (Assay sets no cache flag; `~/.cache/trivy` on Linux, the platform cache directory elsewhere) | skips the database download |

`ASSAY_CACHE_DIR` replaces `~/.assay/cache/`; `ASSAY_HOME` replaces `~/.assay/`. Cache those folders
between jobs, keyed on the lockfile hash and the Assay commit. In the Docker image they live under
the container's home (`/root`), which `--rm` discards: mount a volume at `/root/.assay` and
`/root/.cache`.

Expect the static stage to take minutes on a medium repository, the first run longer (downloads).
`--tools` and `--exclude` are the levers. The dynamic stage, `--hunt` and `--triage` dominate the
time and are bounded by `max_minutes`. No timing benchmark is published; measure on your repository
before putting it on every pull request.

## Offline or air-gapped

Run with `--tools gitleaks,trufflehog --no-verification` (history and file secrets, no network), or
pre-seed `~/.assay/tools/`, the Trivy cache and the Semgrep rules on a connected machine. What
degrades without network: `supply-chain` is `failed` (OSV, registries), Trivy needs its database,
Semgrep needs its rules, ZAP and Nuclei need their images and templates, and any model feature needs
its provider (a local Ollama on loopback works). A failed tool is exit `3`, never a silent pass.
A fully air-gapped run has not been tested here.

## Other commands a pipeline may call

All of these are read-only on a finished run (except `explain-attack`, which adds `attack` to its `findings.json`) and have `--json`; see [orchestrators](orchestrators.md)
for their output.

| Command | Use |
| --- | --- |
| `assay overview [RUN] --json` | gate, counts and change against the previous run, coverage, top risks |
| `assay trends --json [--limit N]` | one entry per run (counts, gate) for a dashboard |
| `assay finding ID [--run RUN] --json` | one finding, same-rule findings, history |
| `assay diff BASE CURRENT --json` | findings that entered, left or changed severity |
| `assay pr-comment [RUN] --baseline BASE [--out FILE] [--json] [--diff F \| --base REF --review-json F] [comment flags]` | the pull request comment and its inline comments, see below |
| `assay pr-check [RUN] [--baseline BASE] --out FILE [--blocking] [--name N] [--min-severity S] [--max-annotations N]` | the body of a GitHub Check run with annotations, see below |
| `assay explain-attack RUN [--finding ID] [--kind K] [--max N] --json` | writes a narrated, never-executed attack scenario for `sast` and `iac` findings (`finding.attack`, status `unverified`); needs a `hunt` block, advisory, see [getting-started](../getting-started.md#attack-scenarios-assay-explain-attack) |
| `assay retest FINDING_ID [--run RUN] [--runs N] [--json]` | replay the stored PoC of a finding against the repository as it is now, no model; result `still_reproducible`, `fixed` or `cannot_confirm` in `.assay/retests/`, exit `0` fixed, `1` still reproducible, `2` usage, `3` cannot confirm; never changes `findings.json`; see [reference](../reference.md#assay-retest) |
| `assay notes set ID accepted\|false_positive --text ...`, `assay notes list --json` | record a decision; never changes the gate |
| `assay hook install\|uninstall\|status`, `assay hook run` | scan what a push or commit changed, see [triggers](triggers.md) |
| `assay watch [REPO]` | rescan changed files in the foreground, see [triggers](triggers.md) |
| `assay schedule install\|uninstall\|list\|run` | a user-level launchd or cron entry for a full static scan, dry run unless `--yes`, see [triggers](triggers.md) |
| `assay runs prune` | delete old runs, dry run unless `--yes`, see [triggers](triggers.md) |
| `assay doctor --json`, `assay install` | preflight and tool setup |

### `assay hook`

`assay hook install` writes a git `pre-push` (or `post-commit`) hook that runs a fast static scan of
the changed files and prints what is new against your last full run. It never blocks unless
`triggers.block_on` is set in `~/.assay/config.yaml`, never overwrites a hook that is not Assay's
(`--chain` keeps it), and fails open. Details, exit codes, `--no-verify` and `ASSAY_HOOK=0`:
[triggers](triggers.md). `assay scan` has two hidden flags the hook uses: `--restrict-to GLOB`
(an intersection with `paths.include`, unlike `--include`) and `--trigger KIND` (records
`run.trigger`).

### `assay pr-comment`

```bash
assay pr-comment RUN --baseline BASE --out comment.md        # markdown
assay pr-comment RUN --baseline BASE --json                  # the same content as data
```

`RUN` and `BASE` are a run id, a run folder or a `findings.json` (`RUN` defaults to the latest run
of `--repo`). The markdown starts with `<!-- assay-pr-comment -->` and `## Assay: failed` (or `passed`,
`incomplete`). When the gate failed, a table follows with what made it fail, at most 10 rows: a package is
one row however many advisories it has, and each row says how to fix it. Then one line says what was
fixed, already there (not counted when the scan had a baseline too) and suppressed. The rest is in a closed `All the details` block: the reason,
the severity counts with the change against the base, `New`, `Fixed`, `Severity changed` (`Unchanged` only
as a number), `Top risks` without what `New` has already, `Suggested upgrades` and `Coverage gaps`. A tool that
failed and a notice about the scope stay outside the block, and tools nobody selected are one line.
Without `--baseline` it lists gate, counts, top risks and gaps only. Text from the target is
masked and written as one-line code spans, each cut at 120 characters; lists are capped (15 new,
10 fixed, 10 changed, 5 top, 10 gaps) with `+N more`. `--max-chars` (default 60000, between 1000
and 65536) drops whole sections, `Fixed` first, then `Severity changed`, `Top risks`, `New`, the table last, and
says so on the last line. The command makes no network call, never decides the gate, and gives the
same bytes for the same inputs. Posting is your workflow's job
([GitHub Actions](github-actions.md#pull-request-feedback-fail-only-for-what-the-pr-introduces-and-comment)).

Exit codes: `0` generated (also with `mode: never`, which writes nothing); `2` unknown or unreadable
run or baseline, a value out of range, an unknown key in a config file, `--review-json` without
exactly one of `--diff` and `--base`, a `--diff` file that cannot be read, a malformed diff, a
`--base` git cannot resolve, or a file that cannot be written (no partial file: `--out` and
`--review-json` are written together or not at all). A diff that is only **too big** (see below) is
not an error: the comment is written without inline comments.

#### Flags that configure the comment

Each flag sets one key of the `comment:` block (reference and trust rule:
[GitHub Actions](github-actions.md#the-comment-config-reference)); a flag beats every config file.

| Flag | Key | Meaning |
| --- | --- | --- |
| `--comment-config FILE` | (the whole `comment:` block of FILE) | trusted: only the block is read, so a copy of the base branch's `assay.yaml` works |
| `--mode M` | `mode` | `always`, `on-failure` or `never` |
| `--title T` | `title` | heading text, default `Assay` |
| `--id ID` | `id` | marker id, default `assay` |
| `--min-severity S` | `min_severity` | lowest severity in the lists |
| `--include LIST` | `include` | comma list of sections |
| `--only-new` / `--all` | `only_new` | Top risks over the new findings, or over all |
| `--collapse-noise` / `--no-collapse-noise` | `collapse_noise` | keep likely noise in its block |
| `--links` / `--no-links` | `links` | intel ids as links or plain text |
| `--max-chars N` | `max_chars` | 1000 to 65536 |
| `--inline` / `--no-inline` | `inline` | write inline comments |
| `--max-inline N` | `max_inline` | 1 to 25 |
| `--inline-min-severity S` | `inline_min_severity` | lowest severity commented inline |
| `--inline-scope added\|diff` | `inline_scope` | added lines only, or added and context lines |
| `--group-by-rule` / `--no-group-by-rule` | `group_by_rule` | one comment per rule and file |

#### Inline comments: `--diff`, `--base`, `--review-json`

```bash
git diff --no-color --no-ext-diff --no-textconv --src-prefix=a/ --dst-prefix=b/ -M "$BASE...$HEAD" > pr.diff
assay pr-comment RUN --baseline BASE_RUN --inline --diff pr.diff --review-json review.json \
  --commit-id "$HEAD" --out comment.md
assay pr-comment RUN --baseline BASE_RUN --inline --base origin/main --review-json review.json
```

- `--diff FILE` is the unified diff of the pull request (any `--unified`); `--base REF` runs
  `git diff --no-color --no-ext-diff --no-textconv --src-prefix=a/ --dst-prefix=b/ -M REF...HEAD`
  in `--repo` locally, with `core.fsmonitor=false`, so a user's `diff.*Prefix` settings cannot change
  the paths. The output is streamed and read with a 20 MB cap. Never the GitHub API. Giving both is exit `2`; `--review-json` needs one.
- `--review-json FILE` writes the inline comments for the **new** findings (a baseline is needed: with
  none, nothing is new) that are live, not suppressed, not likely noise, at or above
  `inline_min_severity`, `sast`, `iac` or `secret`, with a path and line of the target, and whose line
  the diff shows (`added` lines only by default). The file is the same bytes for the same inputs.
  With `inline` off it is valid with `comments: []`; with `mode: never` it is not written.
- `--commit-id SHA` records the head commit (40 to 64 lowercase hex), `null` when missing.
- With a diff and `inline` on, the summary gets one line, `Inline: <n> comment(s) on changed lines;
  not inline: ...`, with only the non-zero counts.
- **A diff that cannot place comments never removes the summary.** A diff over 5 000 files or 20 MB (files counted
  on `diff --git` lines and on bare `---`/`+++` pairs) is not read: the summary is
  written with the line `Inline comments skipped: diff too large: ...`, `review.json` has
  `comments: []` and the same note, and the exit code is `0` (a warning goes to stderr). A path in
  the diff that, after git's quoting is decoded (`"b/\303\251.py"` is `é.py`), is absolute, has `..`
  or a control character (a tab, ESC, DEL) skips **that file only**; the summary line then ends with
  `N file(s) of the diff skipped for an unsafe path`. A diff that is not a diff (no file header, a
  hunk cut short), a missing `--diff` file or a bad `--base` is a usage error, exit `2`.
- Paths in the diff are relative to the repository root, so scan the repository root: a scan of a
  sub-folder reports paths relative to that folder and every finding counts as outside the diff.

```json
{
  "v": 1,
  "marker": "<!-- assay-review -->",
  "commit_id": "0123456789abcdef0123456789abcdef01234567",
  "cap": 10,
  "comments": [
    {
      "id": "3f2a9c1d7b5e4a60",
      "path": "src/app.py",
      "line": 12,
      "side": "RIGHT",
      "severity": "high",
      "body": "<!-- assay-inline:3f2a9c1d7b5e4a60 -->\n**high** `SQL built from user input`\nRule: `python.sql.injection`",
      "also": []
    }
  ],
  "left_out": {"over_cap": 0, "outside_diff": 2, "not_new": 5, "noise": 0, "suppressed": 0,
               "below_threshold": 1, "no_line": 1, "history": 0},
  "note": "Inline: 1 comment(s) on changed lines; not inline: 2 outside the diff, ..."
}
```

Fields are only ever added. Post it with the [`post-comment` sub-action](github-actions.md#posting-the-post-comment-sub-action)
or your own script.

`--json` prints (items are `{id, severity, kind, title, where}`; `changed` items add `from` and
`to`; `more` counts what a list cap left out; fields are only ever added):

```json
{
  "run": {"id": "2026-01-02T00-00-00Z", "gate": "failed", "reason": "gate failed (new-only vs base): 1 new finding(s) at or above high", "baseline": {"id": "base", "commit": "abc123"}},
  "counts": {"critical": 0, "high": 2, "medium": 0, "low": 0, "info": 0},
  "delta": {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0},
  "new": [{"id": "...", "severity": "high", "kind": "sast", "title": "...", "where": "a.js:1"}],
  "fixed": [], "changed": [], "unchanged": 1,
  "top": [{"id": "...", "severity": "high", "kind": "sast", "title": "...", "where": "a.js:1", "new": true}],
  "gaps": [{"tool": "semgrep", "status": "failed", "reason": "..."}],
  "more": {}, "compared": true, "truncated": false, "omitted": []
}
```

### `assay pr-check`

```bash
assay pr-check RUN --baseline BASE --out check.json     # the body of a GitHub Check run
assay pr-check RUN --json                               # the same JSON on stdout
```

The body of a Check run for the pull request: a `conclusion`, a markdown summary and one annotation
per live finding with a file (new ones only when `--baseline` is given), as `check.json`. It never
calls the network, reads no configuration of the scanned repository or of your home, and never
decides the gate. Post it with the `post-check` sub-action
([GitHub Actions](github-actions.md#check-runs-annotations-on-the-pull-request-post-check)).

| Flag | Meaning |
| --- | --- |
| `--baseline BASE` | annotate only what the run introduces; the rest is counted in `left_out.not_new` |
| `--out FILE` / `--json` | write the file (atomically) or print it; one of them is required |
| `--blocking` | opt in: any gate that did not pass (failed, incomplete or unknown) is `failure` (default `neutral`) |
| `--name NAME` | the check name, `^[A-Za-z0-9][A-Za-z0-9 _./()-]{0,63}$`, default `Assay` |
| `--min-severity S` | lowest severity annotated, default `medium`; the rest is counted |
| `--max-annotations N` | 1 to 1 000, default 200; the rest is counted in `left_out.over_cap` |
| `--repo DIR` | where `.assay/runs` is read (default: current directory) |

`conclusion` is `success` for gate `passed` (exit 0) when the scan scope was not narrowed, `neutral`
for `failed` and `incomplete` and for a passed gate whose summary carries a `Scope:` notice (the same
lines as `assay pr-comment`, always printed), and `failure` for any gate that did not pass with
`--blocking`. Whether GitHub lets a `neutral` check merge is not confirmed. `run.exit_code` must
be an integer or absent. A line over 10 000 000 is annotated as `(file)` on line 1.
Exit codes: `0` generated, `2` usage (unreadable run or baseline, an invalid flag value, a `run.exit_code` that is
not an integer, an `--out` that cannot be written; no partial file is left).
Every live finding is either an annotation or counted, so `total_annotations` plus the `left_out`
values is the number of live findings. Example:

```json
{
  "v": 1,
  "name": "Assay",
  "status": "completed",
  "conclusion": "neutral",
  "output": {
    "title": "Assay: failed (1 annotation(s))",
    "summary": "## Assay: failed\n\nGate: **failed** - `1 high finding`\n...\n\nAdvisory: this check does not block the merge",
    "annotations": [
      {
        "path": "app.py",
        "start_line": 12,
        "end_line": 12,
        "annotation_level": "warning",
        "title": "high: Hardcoded secret",
        "message": "Hardcoded secret - rule r1 - secret / gitleaks - finding 0123456789abcdef"
      }
    ]
  },
  "total_annotations": 1,
  "left_out": {"not_new": 0, "suppressed": 0, "noise": 0, "below_threshold": 0,
               "no_path": 0, "unsafe_path": 0, "over_cap": 0},
  "cap": 200
}
```

A finding with a path and no line is annotated on line 1 with a title starting `(file)`. The file
has no `head_sha`: the commit is the sub-action's `commit-id` input.

`assay web` and `assay chat` serve a local dashboard and a terminal conversation on `127.0.0.1`.
They are for people on their own machine, not for CI.

### `assay rdjson`

```bash
assay rdjson [RUN] [--baseline RUN | --all] [--repo DIR] [--format rdjson|rdjsonl] (--out FILE | --json)
```

Writes a written run as the Reviewdog Diagnostic Format, for `reviewdog -f=rdjson` (or
`-f=rdjsonl`); see [reviewdog](github-actions.md#reviewdog-post-the-findings-with-reviewdog). It
never calls the network, never posts and never decides the gate.

- One diagnostic per kept finding: `location.path` and `range.start.line` (a finding with no line
  is a file-level diagnostic), `severity` `ERROR` for critical and high, `WARNING` for medium,
  `INFO` for low and info, `code.value` the rule id (the kind when there is none) with `code.url`
  only for a canonical CVE or CWE, `source.name` `assay` (`assay/<tool>` per diagnostic). The
  message is the finding title (already masked in `findings.json`) and `[assay <id>]`; evidence and
  snippets are never copied. Assay records no end line or column, so none is written.
- Left out and counted, never silently: `rejected`, suppressed findings, findings
  with no file (`dast`, `image`) and unsafe paths, and, with a baseline, findings that are not new.
  The counts go to stderr, or to `left_out` with `--json`. A likely-noise finding is written, as
  severity `INFO` with " (likely noise)" in the message.
- New only: `--baseline RUN` computes the introduced set like `pr-check`. Without it, a run that
  recorded `run.baseline` (a `scan --baseline`) keeps its new-only set; `--all` writes every kept
  finding.
- `--format rdjsonl` writes one `Diagnostic` per line (each under 64 KiB).
- `--json` prints `{"v":1,"format","path","diagnostics","left_out":{...}}`.
- Exit codes: `0` written; `2` usage (unreadable run or baseline, bad `--format`, neither `--out`
  nor `--json`, `--all` with `--baseline`, an `--out` that cannot be written).

## `assay hunt` and `assay scan --hunt`

```bash
assay hunt findings.json --out findings.json --sarif findings.sarif --max-usd 2
assay scan . --out findings.json --hunt --trust-repo-recipe --driver claude-code --model sonnet --max-usd 2
```

`assay hunt <findings.json>` reads a finished scan and its run directory, runs the agent, replays
every PoC without a model and rewrites `findings.json` (reproduced candidates become
`needs_validation` findings; the ledger gets a `kind: hunt` entry). Flags: `--out`, `--sarif`,
`--config`, `--fail-on`, `--driver`, `--model`, `--max-usd`, `--max-minutes`, `--max-steps`,
`--no-memory`, `--focus`, `--open`, `--max-tasks`. `assay scan --hunt` accepts the same driver and ceiling flags. A bad `hunt` block
exits `2` before the scan starts. Exit codes are the scan's, computed over every finding.
`assay bench --hunt --config assay.yaml [--runs N] [--yes] [--tasks]` scores a provider on the benchmark apps; `--tasks` runs the task queue instead of the open hunt, and `bench.json` records the mode (`open` or `tasks`) of every hunt.

### Tasks mode (the default) and the open hunt

Since hunt-tasks the default hunt is a queue of focused tasks built by code from the scan (an
endpoint crossed with a vulnerability class, or one scan finding to confirm at runtime), followed by
one free task that keeps the old open mandate. Each task has its own budget slice and its result
lands in `hunt/tasks.json`, `hunt/coverage.json` (`cells`), `assay hunt --json` (`tasks`) and the
report. `--focus FINDING|"METHOD /path"|CLASS` (repeatable) runs only the matching tasks and no free
task; `--max-tasks N` (1 to 40, default 12) or `hunt.max_tasks` caps the queue. Tasks are advisory:
they change no finding, severity, gate verdict or SARIF, and `clean` means "no flaw seen in n
recorded requests", never a proof of absence.

To keep the old single open hunt pass `--open`, or set `hunt.mode: open` in the global
`~/.assay/config.yaml` (default `tasks`; a repository's own `hunt.mode` is ignored with a warning;
an explicit `--focus` still runs tasks). The total ceilings (`--max-usd`, `--max-minutes`,
`--max-steps`) are unchanged: tasks share them. A tasks-mode hunt prints one `note:` line naming
`--open` and `hunt.mode: open`. `assay bench --hunt` runs open unless `--tasks` is given, so benchmark scores stay
comparable (never compare an open score with a tasks score). The open hunt also warms a managed
model server before its clock-bounded loop starts. An external MCP agent keeps the open session; `hunt_start` takes an optional `focus`
that must match exactly one task.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| `failed: docker daemon not reachable` on ZAP, Nuclei or Trivy image | the repository has a `run` recipe and no daemon is reachable; start Docker, mount the socket in the image, or remove the recipe. Exit `3` |
| `skipped: docker socket not mounted` | image run without the socket; informational, exit unaffected |
| a tool `failed`, "not installed" | run `assay doctor`, then `assay install`; or `--tools` without it. Exit `3` |
| `supply-chain` `failed` | no route to `api.osv.dev` or the registries; fix proxy or egress, or drop it with `--tools`. Exit `3` |
| `code analysis partly skipped: guarddog is not installed` | `assay install`; advisories and Assay's own rules still ran |
| CodeQL skipped | it is off in the image and installs only when named: `assay install --tools codeql`. Its licence allows open source and research only; use it on private code only if your licence covers it |
| exit `2`, "not writable" | the target is read-only; pass `--out` |
| exit `2` on `--fix-guide`/`--triage`/`--hunt` | no usable driver or key variable unset; run `assay config --show --json` to see what resolved |
| a `hunt.api_key_env` "ignored" warning | it came from the repository file; set it in `~/.assay/config.yaml` or by flag (see above) |
| files in the workspace owned by root | the image runs as root; `chown` the output or run the image with `--user` |
| `assay doctor` exit `1` | a required tool is missing; its `missing` list names them |

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | passed: complete scan, gate passed |
| `1` | gate failed: a non-rejected finding at the threshold or above, or a verified credential |
| `2` | usage or configuration error (no `findings.json` is written) |
| `3` | incomplete: the gate did not fail, but a tool `failed`, no tool ran, or a pull request changed files the scan never reads |

`130` is an interrupted run.
