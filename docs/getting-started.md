# Getting started

## 1. Prerequisites

| Needs | For | Without it |
| --- | --- | --- |
| Python 3.12 and [`uv`](https://docs.astral.sh/uv/) | installing and running `assay` | — |
| `git` | git URL targets, secret history | local paths only, no history |
| `trivy`, `gitleaks`, `trufflehog`, `semgrep`, `zizmor` | static stage | the tool is `failed` in the ledger and the exit code becomes `3` |
| `codeql` (bundle with queries) | CodeQL SAST | same; or turn it off with `--tools` |
| a running Docker daemon | dynamic stage (ZAP, Nuclei, Trivy image) | `failed: docker daemon not reachable` when a recipe exists |

**The easy way: `assay install`.** It downloads the tools at the versions pinned in the package
(`src/assay/tools/manifest.json`, with the official release URLs and a sha256 per file), checks the
hash before unpacking, and links them in `~/.assay/tools/bin/`. Semgrep and GuardDog go in their
own virtualenvs with `uv pip install --require-hashes` (needs `uv`), built on the Python that
runs Assay (`uv venv --python <that interpreter>`, never a Python downloaded by uv). Adapters look in
`~/.assay/tools/bin/` first, then on `PATH`, and the ledger says which one ran.

```bash
uv run assay install                   # trivy, gitleaks, trufflehog, semgrep, zizmor, guarddog
                                       # and the Semgrep rulesets (pinned in semgrep-rules.lock)
uv run assay install --refresh-rules   # download the Semgrep rulesets again, move the pin (only this flag moves it)
uv run assay install --tools codeql    # CodeQL bundle 2.27.4: free only for open source and research
uv run assay install --tools sqlmap    # sqlmap 1.10.11 (GPL-2.0, optional: only for --tools sqlmap)
uv run assay install --tools dalfox    # dalfox 3.3.0 (MIT, optional: only for --tools dalfox)
uv run assay install --images          # ZAP, Nuclei, curl by digest + the attack box (15 GB free)
uv run assay doctor                    # versions, where each came from, what is missing (--json)
uv run assay install --wordlists curated   # wordlists for the attack box (none, curated, full)
```

The CodeQL bundle for macOS (both Apple silicon and Intel) is the `osx64` one from the official
`github/codeql-action` release (it runs under Rosetta on Apple silicon); its sha256 comes from the
release's checksum file. Archives are capped at 4 GB per file and 8 GB unpacked.

A tool already at the manifest version is not downloaded again (`--force` does). A failed download
or hash deletes what that tool fetched, the others carry on, and the exit code is `3` naming it.
`doctor` exits `0` when every required tool is found and `1` otherwise; CodeQL and Docker are
reported but optional, and a `~/.assay/` that group or others can read is a warning.

**By hand instead.** On macOS: `brew install trivy gitleaks trufflehog semgrep`. CodeQL is a
GitHub bundle (`github/codeql-action` releases, asset `codeql-bundle-<os>.tar.zst`): extract it
and put the `codeql/` directory on `PATH`. License: CodeQL is free only for open source and
research.

`supply-chain` and `osv` need no binary, only HTTPS access to `api.osv.dev` (and `api.github.com` when
`GITHUB_TOKEN` is in the environment). Without network they are `failed` in the ledger.

ZAP, Nuclei and the readiness probe (curl) run as containers pinned by digest; `assay` pulls them
itself (`assay install --images` pulls them ahead of time and builds the attack box). They are not
`--tools` names: `assay install --tools zap` exits 2 and points at `--images`. `assay doctor` lists
them in a "container tools" section (present locally or not, optional, never a failure).

## 2. Install

From PyPI, where the package is `assay-sec` (`assay` there is another project):

```bash
uv tool install "assay-sec[all]"       # [all] adds the dashboard, MCP and the AI features
assay install                          # the tools, pinned and hash-checked (section 1)
```

The commands of this guide start with `uv run`, for a checkout. Installed from PyPI, leave `uv run` out.

```bash
git clone https://github.com/assay-sec/assay && cd assay
uv sync
uv run assay install                   # the tools, pinned and hash-checked (section 1)
uv run assay doctor                    # what is installed and from where
uv run assay --version
```

`assay --version` lists the version of every tool it finds, or `not installed`; the container
tools present locally (zap, nuclei, curl, sqlmap, attack-box) follow as `zap 9624669db72f
(container)`, with the image's version label or the short digest. See `docs/reference.md`.

## 3. First scan

```bash
uv run assay scan /path/to/repo
```

- writes `findings.json` and `findings.run/` to `<target>/.assay/runs/<UTC timestamp>/` (or at
  `--out`, which wins), then points `<target>/.assay/latest` at that run (see
  [Where the results go](#where-the-results-go));
- prints counts per `kind` and severity, one line per tool and the exit reason.

A git URL works too: `assay` clones with full history into a temporary directory outside the
current one, makes it read-only and deletes it at the end:

```bash
uv run assay scan https://github.com/juice-shop/juice-shop.git --ref 266448ab
```

With `GITHUB_TOKEN` in the environment and a GitHub URL, the token goes only to `git clone`.

### Where the results go

Without `--out`, each run gets its own folder inside the target, so a long scan is never lost and
earlier runs stay readable:

```text
<target>/.assay/
  latest -> runs/2026-11-19T10-30-00Z        relative symlink, replaced after each successful run
  runs/2026-11-19T10-30-00Z/findings.json
  runs/2026-11-19T10-30-00Z/findings.run/        tools/, logs/ (the structured log), ...
```

- Two runs in the same second get a suffix (`...Z-1`).
- For a git URL target the folder is `./.assay/` in the current directory (the clone is deleted).
- If the target directory is not writable, `assay` exits `2` and suggests `--out`.
- `assay` never edits the target's `.gitignore`; committing `.assay/` is your choice. The static
  tools skip `.assay/` in the working tree. Gitleaks and TruffleHog in git-history mode read only
  committed history, so if you commit `.assay/`, its (masked) contents are history like any file.
- `assay hunt <target>/.assay/latest/findings.json` hunts on the newest run and rewrites it.
- `--sarif <path>` is unchanged: SARIF goes where you say.

A shallow clone reads only the commits it holds: `actions/checkout` fetches one commit by default, so
the secret tools scan one commit and say `history: shallow clone, 1 commit(s) scanned (use
fetch-depth: 0)`. Set `fetch-depth: 0` on the checkout step to scan the whole history.

## 4. Exit codes

| Code | Meaning |
| --- | --- |
| `0` | complete scan, gate passed |
| `1` | gate failed: a non-rejected finding at `high` or above, or a verified credential |
| `2` | usage or configuration error (no `findings.json` is written) |
| `3` | incomplete scan and the gate did not fail: a tool `failed`, no tool ran at all, or a pull request changed files the scan never reads |
| `4` | internal error: assay crashed (one line on stderr; set `ASSAY_DEBUG=1` for the traceback). Never `1`, which means the gate failed |

Change the threshold with `--fail-on critical|high|medium|low|info|never` or `fail_on` in
`assay.yaml` (the flag wins).

## 5. `assay scan` flags

| Flag | Effect |
| --- | --- |
| `--out <file>` | the `findings.json` file to write; a directory is a usage error, exit `2` (default `<target>/.assay/runs/<timestamp>/findings.json`) |
| `--ref <sha or branch>` | commit to examine (git URL only) |
| `--fail-on <severity>` | gate threshold |
| `--config <assay.yaml>` | configuration outside the target root |
| `--only sca,secret,...` | only these kinds |
| `--tools trivy,gitleaks,...` | only these tools (a restriction, not an addition); the rest are `skipped: disabled`. In the GitHub Action, see [Which tools run](integrations/github-actions.md#which-tools-run-in-the-action) |
| `--include <glob>` | scan only paths matching this gitignore-style glob, relative to the target (repeatable; adds to `paths.include`, see section 5b) |
| `--exclude <glob>` | skip paths matching this glob (repeatable; adds to `paths.exclude`; exclude wins over include) |
| `--include-ignored` | also scan paths the repository's `.gitignore` files ignore (skipped by default) |
| `--untrusted-repo-config` | treat the target's own files as untrusted (CI without `--baseline`): ignore its `paths` narrowing, `tools` and `fail_on`, and run the tools without its config and ignore files where they allow it |
| `--trust-repo-recipe` | use the repository's own `run` recipe (otherwise the dynamic tools are `skipped: untrusted recipe`); it builds and runs the target's code, so only for code you trust |
| `--trust-repo-tool-config` | with `--baseline`, keep honouring the repository's tool config files (ignored by default in a baseline run) |
| `--no-repo-scope` | ignore the `paths.include`, `paths.exclude` and `paths.skip` of the target's own `assay.yaml` (a pull request head can hide files with them) |
| `--jobs N` | how many static tools may run at once, 1 to 64 (default: cores minus one); Semgrep, Opengrep and CodeQL share those cores. `--jobs 1` runs one tool at a time. The findings are the same either way (see [Scan speed](reference.md#scan-speed)) |
| `--trivy-offline` | Trivy runs with `--offline-scan` (no Maven Central lookups; can miss Java transitive findings; off by default) |
| `--incremental` | with `--baseline`: Semgrep and Opengrep read only the files changed since the baseline run (off by default; can miss cross-file findings; see [Incremental scan](reference.md#incremental-scan)) |
| `--no-history` | secrets in the current files only |
| `--no-verification` | TruffleHog contacts no provider |
| `--active` | ZAP also runs the active scan, not only the spider and passive rules |
| `--triage` | after the scan, an LLM reads the findings the rules could not settle (`needs_review`, at most 25; see below and [docs/false-positives.md](false-positives.md); needs the `hunt` block) |
| `--triage-max N` | with `--triage`: the most findings sent to the model (default 25, highest severity first, at most 100) |
| `--html` | after the scan (and hunt, triage), write `report.html` in the run folder; the exit code stays the scan's |
| `--report LIST` | the same for a list of `html`, `txt`, `json`, `gitlab`, `bitbucket`, `bitbucket-annotations`; see [Where the results show](integrations/results.md) |
| `--lang en\|pt-BR` | with `--html`: language of the report (default `en`) |
| `--no-memory` | LLM briefs carry no memories and none are written (section 5a) |
| `--fix-guide` | with `--html`: an LLM writes a short fix guide per problem (uses your Claude Code login by default; see section 10) |

## 5a. The global folder: `~/.assay/`

Assay keeps what is yours, not the repository's, in `~/.assay/` (or `$ASSAY_HOME`). The folder is
created `0700` and put back to `0700` on every run; files written there are `0600`.

```
~/.assay/
  config.yaml               your defaults, used when the repository does not say
  cache/supply-chain/       package analyses (shared by every repository)
  cache/fix-guides/         fix guides (shared where no code was sent to the model)
  memory/<kind>/<id>.json   what Assay learned, one file per item
```

`$ASSAY_CACHE_DIR`, when set, replaces `~/.assay/cache/`.

**`config.yaml`** takes the same keys as a repository's `assay.yaml` except `run` (a recipe
describes one repository, so the global file refuses it with exit `2`): `fail_on`, `tools`, `hunt`,
`lang`, `memory` (`enabled`, `max_chars`) and `paths`. An unknown key is exit `2` naming the file
and the key. Fields merge one by one, and inside `hunt` too:

```
flag  >  the repository's assay.yaml  >  ~/.assay/config.yaml  >  default
```

A repository without an `assay.yaml` uses your global `fail_on`, `tools` and `hunt`. Safety rules
(AD-092): a scanned repository's `assay.yaml` never chooses where a key goes nor which key.
`hunt.api_key_env` and a non-loopback `hunt.base_url` (anything but `127.0.0.0/8`, `::1` or
`localhost`) from the repository file are ignored with a warning naming them; only
`~/.assay/config.yaml` or a flag sets them. A loopback `base_url` from the repository is honoured,
and no key is sent unless the variable came from your global file or a flag. The repository's
`hunt.max_usd`, `max_minutes` and `max_steps` can only lower your global values; a flag may raise
them. Your global `hunt.price` wins over the repository's, because the spending cap is computed with
it. API keys are never stored: `api_key_env` is only the name of an environment
variable.

`assay config --show [--repo DIR] [--json]` prints the merged configuration and, per field, where
it came from (`flag`, `repo`, `global` or `default`). Exit `0`, or `2` for an invalid file.

**`assay config`** (without `--show`) asks, with a default for each question: driver, model,
ceilings (minutes, steps, USD), the price per million tokens when the driver needs it, the *name*
of the key variable, the report language and the tools. It warns when the named variable is not
set in your shell and asks whether to write it anyway; it never asks for the key itself and
refuses anything that looks like one. Keys it does not ask (`paths`, `memory`, `fail_on`) are kept.
Without a terminal it exits `2` unless every answer comes by flag (`--driver`, `--model`,
`--max-usd`, `--price-input`, `--price-output`, `--api-key-env`, ... and `--yes`).

**`assay init [REPO]`** writes the repository's `assay.yaml`. It detects the lockfiles (npm, PyPI,
Go, RubyGems, Maven, SwiftURL, CocoaPods, Pub, crates.io, Packagist, NuGet), the compose files and
the code folders; asks which folders to include and exclude (written to `paths`, proposing the code
folders and keeping the lockfiles); proposes the `run` recipe (service, port, readiness path and
status) and, when you say the target has a login, `run.auth` with the `header` or `log_token`
method (a form login, `method: login`, is written by hand because it holds test credentials). It
shows the file, then, after you confirm, **tests the recipe**: it starts the target on an internal
network and waits for readiness, as the scan does, and writes the file only if that passes.
`--no-test` skips the test. Exit `0`; `2` when `assay.yaml` exists (use `--force`), there is no
terminal and not every answer came by flag (`--yes`, and `--service` or `--no-recipe` when a
compose file is found), or an answer is invalid; `3` when the recipe fails its test (nothing is
written).

**Memory.** Assay keeps small notes so the next run does not start from zero: false positives and
accepted risks you marked, techniques the hunter proved, triage verdicts and preferences you
confirmed. They enter the hunter, `--triage` and `--fix-guide` briefs inside a block labelled as
untrusted data, only when they match the target (rule, package, ecosystem or stack), newest first,
up to `memory.max_chars` (default 4000). The ledger entry notes how many entered.

- What Assay writes by itself holds only structured fields (rule id, CWE, package, ecosystem, a
  stack and a flaw class from fixed lists, a verdict from a fixed set, the finding id). Text
  produced by a model or by the target never becomes a memory.
- Free text comes only from you. It is masked by the Redactor and a Gitleaks pass, cut to 500
  characters, and refused when it copies more than 2 lines of the repository's code (or when
  Gitleaks is not installed, so it cannot be checked).
- A note with a path glob or free text applies only to its source repository unless it is
  `global`; notes scoped by rule, package, ecosystem or stack apply across repositories.
- `--no-memory` (on `scan`, `hunt` and `report`) or `memory.enabled: false` stops runs from reading
  and writing memories.

```
assay memory list [--kind K] [--repo DIR] [--rule R] [--json]
assay memory show ID
assay memory add --kind false_positive|accepted|preference --text "..." [--rule R] [--glob G]
                 [--package P] [--repo DIR] [--global]
assay memory edit ID [--text "..."] [--global|--no-global]
assay memory forget ID
```

Exit `0`, or `2` for an unknown id or an item the rules refuse.

## 5b. Choosing the folders: the `paths` block

By default the static stage reads the whole target except `.assay/` and, in a git repository,
every path the repository's own `.gitignore` files ignore (a `dist/`, a `.claude/worktrees/`
checkout, a local `.env`). The user's global excludes file and `.git/info/exclude` are not read,
so the scope is the same on every machine. The git history that Gitleaks and TruffleHog read is
still scanned whole: a secret committed before its file was ignored is still reported.

```yaml
paths:
  include: [apps/api/**, packages/]   # default: everything
  exclude: ["**/fixtures/**"]         # wins over include
  git_ignored: skip                   # skip (default) | scan
```

- Globs are gitignore-style and relative to the target root: `apps/api/**` and `/build` are
  anchored, `fixtures` matches at any depth, `**` crosses folders, a trailing `/` means a folder.
- `--include` and `--exclude` add to the file. A repository `include` replaces the one from the
  global `~/.assay/config.yaml`; `exclude` is the union of global, repository and flags;
  `git_ignored` follows `--include-ignored` > repository > global > `skip`.
- An invalid glob, or an `include` from the repository file or a flag that matches no file, exits
  `2` naming the glob. An `include` from the global file that matches nothing is a warning in the
  ledger.
- `findings.json` gets a top-level `scope` with `include`, `exclude`, `git_ignored`,
  `ignored_skipped` (how many ignored paths were left out) and `findings_dropped` (per tool: the
  findings a tool reported outside the scope, removed by the normalization), plus `warnings`.
- Each tool gets the scope in its own terms (Trivy `--skip-dirs`/`--skip-files`, Semgrep
  `--include`/`--exclude`, Gitleaks allowlist paths, TruffleHog `--include-paths`/`--exclude-paths`,
  CodeQL index filters, the lockfile search of `supply-chain`); what a tool cannot express (an
  include for Trivy, Gitleaks and CodeQL) is enforced on the findings afterwards.

### Presets: tests, docs, vendor, generated, logs, worktrees

A preset is a named, documented list of globs you switch off the scan with one word. Only
`worktrees` is skipped by default; every other preset is scanned until you choose otherwise, so
nothing is skipped silently (a secret in a test file is a real finding until you say tests are
noise).

Semgrep and Opengrep (semgrep-coverage, AD-279 to AD-281): Assay's own scope is the only thing
that decides which files they read. Only the Assay presets are skipped by default (`worktrees`);
the engines' own built-in default ignore (it drops `tests/`, `vendor/` and more when a repository
has no root `.semgrepignore`) is switched off with the internal `--x-ignore-semgrepignore-files`
on the pinned version, in a normal and in a hardened run alike, and `--max-target-bytes` is raised
from 1,000,000 to 5,000,000. A root `.semgrepignore` of the repository is still honoured in a
normal run (a hardened run ignores it, AD-236). On another version the built-in default is in
effect and the run notes say `built-in ignore: ON`. What the engine still did not analyse is never
silent: `paths.skipped` and `errors` become the coverage notes `skipped files: N (reasons)`,
`skipped sample: ...` (up to 10 paths), `errors: Timeout 3, Syntax error 1` and
`incomplete: N files not fully analysed`, the pull request comment gets a line
`semgrep: N files skipped (reasons)`, and one finding `semgrep-incomplete-analysis`
(`opengrep-incomplete-analysis`) with the counts and the first 5 paths is raised whenever a file
failed to parse, timed out or was over the cap (low; medium when more than 20 percent of the files read were not analysed; it
names the first such file, and the comment also lists `errors:`, `incomplete:`, a loud `built-in ignore: ON` line and `your .semgrepignore is in effect`).

| Preset | Globs |
| --- | --- |
| `tests` | `tests/`, `test/`, `__tests__/`, `spec/`, `*_test.*`, `*.spec.*`, `test_*.py`, `fixtures/`, `testdata/`, `e2e/` |
| `docs` | `docs/`, `*.md` |
| `vendor` | `vendor/`, `third_party/`, `node_modules/`, `bower_components/` |
| `generated` | `dist/`, `build/`, `*.min.js`, `*.bundle.js`, `coverage/` |
| `logs` | `log/`, `logs/`, `*.log` |
| `worktrees` | `.claude/worktrees/` (on by default: git worktrees of coding agents, the same code again) |

```yaml
paths:
  skip: [tests, docs]     # presets to leave out
  scan: [worktrees]       # presets to scan again (wins over skip in the same layer)
  exclude: ["extra/dir/**"]   # any other path: the existing exclude list
```

- Both keys work in a repository's `assay.yaml` and in `~/.assay/config.yaml` (your default).
  Per preset the order is: `--scan` > `--skip` > repository file > global file > default; inside
  one file `scan` wins over `skip`. `--skip tests` and `--scan tests` are repeatable flags.
- An explicit `paths.include` (or `--include`) that names a preset's folder (`tests/**`,
  `.claude/worktrees/**`) brings it back. A preset made of file patterns (`*.log`) is switched off
  with `scan`, not with `include`.
- `assay init` asks "Scan test folders?" and which other presets to skip and writes `paths.skip`
  to `assay.yaml`; `assay config` asks the same for `~/.assay/config.yaml` (`--skip-presets
  tests,docs` or `none` answers it). `assay config --show` lists `paths.skip` and `paths.scan`.
- The scan summary and the ledger always say what was skipped: `scope.skipped` holds, per preset,
  its globs and the number of files it kept out; the summary prints `skipped by preset: ...`.
- Presets skip a path in every tool (Gitleaks, TruffleHog, Semgrep, Trivy, CodeQL, the supply-chain
  lockfile search, hook and watch scans), also in the git history of Gitleaks and TruffleHog, like
  any `exclude` (a worktree copy is not in the history, so the default changes nothing there).
- Trust: a repository's `assay.yaml` can already narrow the scope (`include`, `exclude`); a
  `skip` there is the same power and is announced in the summary ("from the repository's
  assay.yaml"). Scanning a repository you do not trust? Pass `--scan tests --scan docs ...` or
  `--scan` for what you need: flags beat the repository file. `--include-ignored` does not bring
  `worktrees` back; `--scan worktrees` does.
- A narrowing from the repository file is never silent: `findings.json` `scope.repo` holds the
  entries (`narrowing`), how many files in the working tree they kept out (`files_hidden`, with up to 10 in
  `hidden_sample`; the Gitleaks and TruffleHog history scans get the excludes too, which the
  count does not cover) and the entries that were ignored (`ignored`), the summary says so, and the pull
  request comment carries a `Scope:` line.
- Tracked files the scan can never read, those under `.assay/` and those of a preset on by default
  (`.claude/worktrees/`), are counted and named in `findings.json` `scope.tracked_hidden`, in the
  summary and in a `Scope:` line of the pull request comment (the default exclusions stay). With
  `--baseline` or `--baseline-ref`, a change that adds or edits one of them makes the scan incomplete
  (exit `3`, coverage line `scan-scope`): a secret there would pass unseen. Take the file out of the
  change, or scan the worktrees with `paths: {scan: [worktrees]}`.
- With `--baseline` (a pull request run) the head file may only keep a narrowing the **base run**
  already recorded in its `scope`: an `exclude` glob, a `skip` preset or an `include` list the base
  did not have is ignored, scanned and warned about (the base branch must carry it first), because
  a pull request author writes that file. A baseline without a `scope` keeps none. Widening
  (`paths.scan`, `git_ignored: scan`), flags and the global config are untouched. Without
  `--baseline` your own `assay.yaml` applies as before; `--no-repo-scope` ignores it entirely.
- Under `--baseline` the head's `tools` and `fail_on` are clamped the same way: `tools` is the base
  run's list plus additions and `fail_on` counts only when at least as strict as the base run's
  (`run.repo_config.ignored`, a stderr warning and a `Config:` line of the comment). The
  repository's `.gitleaks.toml`, `.gitleaksignore`, `.trivyignore`, `trivy.yaml` and inline
  `gitleaks:allow`, `nosemgrep` and `trufflehog:ignore` marks are switched off with the tools' own
  flags and arguments (`run.repo_config.tool_files`; `.semgrepignore` through Semgrep's internal
  `--x-ignore-semgrepignore-files` on the pinned version only; zizmor gets `--no-config
  --no-ignores`, so no `zizmor.yml` and no `# zizmor: ignore` comment hides a finding); inline `trivy:ignore` cannot be
  and is named, as is `.semgrepignore` on another Semgrep version. A head `tools` list may add only
  default tools; opt-in ones are ignored and recorded. Without `--baseline` a local scan of your own repository keeps honouring all of it;
  `--untrusted-repo-config` is the switch for CI without a baseline, `--trust-repo-tool-config` the
  operator's way back.

## 6. `assay.yaml` and the DAST recipe

At the target root (or via `--config`):

```yaml
fail_on: high
tools: [trivy, gitleaks, trufflehog, semgrep, zap, nuclei, supply-chain]
run:
  compose: docker-compose.yml      # relative to this assay.yaml
  base_url: http://web:3000        # the host must be a compose service
  ready:
    path: /
    status: 200
    timeout_s: 180
```

The recipe builds and starts the repository's code, so a scan uses it only when you say so
(`assay hunt` and `assay retest` start the target by definition and do not ask):

```bash
assay scan . --trust-repo-recipe        # your own code, or code you trust
```

Without the flag the static tools run, and ZAP, Nuclei and Trivy image are `skipped: untrusted recipe`
with a warning; the exit code is unaffected. A recipe in a `--config` file outside the repository is
yours and needs no flag. With the flag, `assay`:

1. refuses the recipe (exit `2`, before any container) if a service asks for `privileged`,
   `network_mode/pid/ipc/userns_mode: host`, mounts the Docker socket or a host path outside the target;
2. pulls the target's images, ZAP, Nuclei and the Nuclei templates. An `image:` that already exists
   in the local Docker daemon (for example `myapp:local`) is used as it is, with no pull, and
   Trivy reads it from the daemon; the ledger notes `using local image <name>`. Pin recipe images
   by version or digest: a stale local `latest` is used as it is, not refreshed;
3. creates a `docker network create --internal` network for this run only;
4. starts the rewritten compose: every service only on that network, `ports` removed;
5. waits for `base_url + ready.path` to answer `ready.status`;
6. runs Trivy on the images, ZAP (through an Automation Framework plan Assay generates) and Nuclei
   against `base_url`, logged in when `run.auth` is set (section 6.1);
7. removes containers, network and volumes — also when something fails. The images it builds and the
   volumes it creates always carry names of the run: an `image:` beside `build:` and a volume `name:`
   in the recipe are replaced, so a scan never touches an image or a volume you already have.

Secrets the target prints are masked: before the run directory is finalized, `assay` masks
credential-looking URL query parameters (`token`, `access_token`, `api_key`, `apikey`, `key`,
`secret`, `password`, `auth`) in the target logs and `dast/urls.txt`, then runs Gitleaks over the
run directory and masks every secret it reports, in the run directory and in `findings.json`.
Without Gitleaks the scan still runs and the dynamic entries of the ledger say
`secret masking limited: gitleaks not installed`.

### 6.1 Logging in: `run.auth`

For a target that answers 401 until you present a credential. Three methods: `log_token` (the
token is in the target's log), `login` (a login request with a test account) and `header` (a ready
header from an environment variable). The keys `logged_out`, `exclude` and `visit` work with all
three.

`visit` is a list of paths (`visit: [/rest/user/whoami, /rest/basket/1]`) that ZAP requests once,
as `user`, before the spiders. Use it for a single-page app that keeps its token in browser
storage: its JavaScript calls the logged-in API only after a browser login, so neither spider ever
finds those endpoints (OWASP Juice Shop is the example: without `visit`, no `/rest/basket/...`
request is made). Each visited path must answer `200`; ZAP warns in `tools/zap.log` otherwise,
which also tells you the session did not work. The URLs land in `dast/urls.txt`.

```yaml
run:
  compose: docker-compose.yml
  base_url: http://web:3000
  auth:
    method: log_token
    service: web                      # a compose service
    token_regex: "token=([A-Za-z0-9_-]+)"   # group 1 is the token
    send: "Authorization: Bearer {token}"   # the default
    logged_out: "status:401"          # default; or "regex:<pattern>" on the body
    exclude: ["/admin/.*"]            # path regexes ZAP skips; logout paths always are
```

After `run.ready` passes, `assay` reads the `service` log (waiting up to `ready.timeout_s`) and
takes group 1 of the first matching line as the token. It checks the session with one request to
`base_url` from inside the network; a response matching `logged_out` is `session rejected`. ZAP
sends the `send` header on every request and Nuclei gets it with `-H`. If the login fails, `zap`
and `nuclei` are `failed: login failed: <reason>` (the static tools are kept, exit `3` when the
gate passes). The ledger says `auth: log_token, identities: user`. The token is masked everywhere
`assay` writes; the generated ZAP plan is kept outside the run directory and deleted once copied.

#### `method: login`

```yaml
run:
  auth:
    method: login
    url: /rest/user/login             # a path under base_url
    format: json                      # or form
    fields: {username: email, password: password}   # the request's field names
    token_from: json:authentication.token   # or cookie:<name>, header:<name>
    send: "Authorization: Bearer {token}"   # default; with a cookie token the default is a cookie
    users:
      user:  {username: jim@example.test,   password: ncc-1701}
      admin: {username: admin@example.test, password: admin123}   # optional
      other: {username: ana@example.test,   password: ana-pass-1}  # optional: a second account
```

For each identity, `assay` sends `POST base_url + url` from inside the network, with the fields as
JSON or as a form. The body goes into the curl container as a file (`--data @file`), never into a
host command line. A reply outside 2xx/3xx, or without `token_from`, is
`login failed: <identity>: status <code>` or `login failed: <identity>: missing <token_from>`;
each session is then checked like the `log_token` one. ZAP and Nuclei run as `user`; with `admin`
declared both sessions are obtained and the ledger says `identities: user, admin` (the `admin`
session is for the hunter). ZAP logs in by itself through the Automation Framework context
(`authentication`, `verification`, `sessionManagement`, `users`), and logs in again when a response
matches `logged_out`. Test-account passwords are written in `assay.yaml` on purpose: the target is a
throwaway container. They are masked everywhere `assay` writes, so a password shorter than 8
characters (which cannot be masked) is refused. Paths matching `logout|signout|sign_out|log_out`
and every `exclude` regex are never visited. `--active` runs the active scan logged in.

#### `method: header`

```yaml
run:
  auth:
    method: header
    users:
      user:  {header_env: TARGET_USER_HEADER}    # the variable holds 'Authorization: Bearer ...'
      admin: {header_env: TARGET_ADMIN_HEADER}   # optional
```

The whole header line is read only from the named environment variable, never from `assay.yaml`.
`users.other` (a second account of the same privilege as `user`, never `admin`) turns on the BOLA
probe of the controls stage; it needs a different username (or variable) than `user` and is not
allowed with `log_token`. See "Access probes" in `docs/reference.md`.

A variable that is unset, empty or not a `Name: value` line exits `2` before any container starts,
naming the variable. ZAP and Nuclei send the `user` header.

#### The AJAX spider

Every ZAP plan, logged in or not, runs the AJAX spider (headless Firefox, in the pinned ZAP image)
after the classic spider, so single-page apps are walked. It is limited to 5 minutes inside the
plan's `maxDuration`; the ledger notes `zap: ajax spider` and the URLs it finds are in
`dast/urls.txt`.

#### When the session expires or a logout is hit

- Logout paths (`logout|signout|sign_out|log_out`) and every `exclude` regex are excluded for ZAP
  only. Nuclei has no option to exclude a path of a single URL target (`-eh` excludes hosts,
  `-cos` only the fuzzer), so a Nuclei template that requests a logout path can end its own
  session.
- Logging in again during the scan exists only for `method: login`, and only inside ZAP (it
  re-authenticates when a response matches `logged_out`). Sessions of `log_token` and `header`
  are fixed: they are sent as they were at the start and are not refreshed, so a token that
  expires mid-scan makes the rest of the run logged out. The hunter logs in again only on
  `target_restart` (any method).

Without `run`, ZAP, Nuclei and Trivy image are `skipped: no run recipe` and the exit code is
unaffected.

### params and dalfox (opt-in hidden-parameter discovery and XSS check)

`assay scan --tools zap,params,sqlmap,dalfox` (or the same names in `tools:` of `assay.yaml`; never part of
the default set or of `tools: all`) needs a `run` recipe and ZAP, because the paths come from the URLs ZAP
found. Install dalfox with `assay install --tools dalfox` (3.3.0, sha256-checked; `assay doctor` lists it as
optional). `params` sends batched GET requests carrying candidate parameter names, from a container on the
internal network, and keeps the names the application accepts (the name's marker comes back in the body, or
the response differs from a stable baseline). The names come from SecLists `burp-parameter-names.txt` when
`assay install --wordlists curated` was run, else from a built-in list of at most 150 names (the ledger says
which). It makes no finding: the list is `params/discovered.json` and the coverage line
`params: N names accepted on M of P paths; R requests; X paths, Y names and Z unresolved batches not tested`.
sqlmap and dalfox test the discovered parameters after the ZAP-found ones, under one cap per tool.

dalfox checks reflected and verified XSS on GET query parameters, detection only, one parameter at a time. A
point is `needs_validation` until Assay's own replay confirms it (see `docs/reference.md`). Caps live in the
scanned repository's config only:

```yaml
run:
  params:   # every key optional
    max_paths: 20
    max_names: 1000
    batch_size: 40
    max_requests: 1500
    total_seconds: 300
  dalfox:
    max_targets: 10
    target_seconds: 120
    total_seconds: 900
```

A cap that is reached, a timeout, an unreadable output or a failed container gives `failed: incomplete:` with
the names of what was not tested (exit 3, findings kept), never `ran`. The notes say that request bodies, DOM,
stored and blind XSS are not tested.

### sqlmap (opt-in SQL injection detection)

`assay scan --tools sqlmap` (or `tools: [zap, sqlmap]` in `assay.yaml`) adds sqlmap to the dynamic
stage. It is never in the default set and `tools: all` does not include it. Install it first with
`assay install --tools sqlmap` (version 1.10.11, `--require-hashes`; `assay doctor` lists it as
optional, and a sqlmap that only the `PATH` has is not used). It needs a `run` recipe and ZAP,
because its targets are only the URLs with a query string that ZAP's spider found.

What it does: for each target (one per path and parameter, each tested alone with its own `-p`, at
most 10) it starts a container on the run's internal network, with no capabilities, a read-only
root file system, one CPU and 1 GB, from the same pinned Python image as the attack box. The
installed sqlmap is copied into a short-lived volume that the container mounts read-only (its only
writable place is a small tmpfs at `/tmp`), and it runs with a fixed argv: `--batch --level 2
--risk 1 --threads 1 --flush-session --ignore-redirects --time-sec 5 --timeout 10 --retries 1`.
Detection only: no `--dump`, `--os-shell`, `--file-read`, `--tamper` or any other flag, and no
option accepts a URL. The sqlmap session lives in the container and is destroyed with it; the
container, the loader and the volume are removed after each target. With `run.auth` the session
header goes in a request file copied into the volume, never in argv (an `https` base URL adds
`--force-ssl`, because a request file loses the scheme). A parameter is tested alone so that sqlmap's
"stop at the first injectable parameter" can never leave another one untested; a parameter whose
name is not a plain name (for example it starts with `-`) is skipped and named in the ledger notes.

```yaml
run:
  compose: docker-compose.yml
  base_url: http://web:3000
  sqlmap:                  # every key optional; this is the only place to make it stronger
    level: 2               # 1-5 (default 2). Level 1 misses Juice Shop's search flaw; 2 finds it
    risk: 1                # 1-3 (default 1, and risk 1 is always the default). Higher risk sends
                           # heavier and OR payloads that can change data; use it only on purpose
    max_targets: 10        # 1-50
    target_seconds: 300    # 30-1800 per target
    total_seconds: 1800    # 60-7200 for all targets
```

Results. Each injection is a `dast` finding, CWE-89, `high`, rule `sqlmap-sqli`: evidence is the
parameter, technique, DBMS and payload; the PoC is the exact sqlmap command in
`findings.run/dast/sqlmap/poc-<id>.sh` (run it only in the attack box). It is `confirmed` when
sqlmap found an error-based or UNION injection, or two techniques agree; a boolean-based or a
time-based injection alone is `needs_validation` (a slow or loaded target can fake a delay). The same flaw that ZAP or Nuclei reported at the same method, path and
parameter is one finding with two `sources`.

The ledger line `sqlmap dast` is `ran` only when every target was tested. It tests GET query
parameters only (request bodies are not tested; the note says so). A timeout, a target cut by the
10-target cap or the total time, a container error or output the parser does not recognise (a
different sqlmap version, a connection error) is `failed: incomplete: tested 3 of 5 targets;
timed out: /a (x); skipped by the cap of 10 targets: ...` with the findings of the tested
targets kept, and the exit code is `3` (or `1` if the gate fails). A run that lost connections,
was throttled (HTTP 401, 403, 407, 429, 5xx but 500) or met a WAF and then said "not injectable"
is `incomplete` too, never clean; an injection found in such a run stays reported and a note names
the connection problems. A plain HTTP 500 is not a problem: it is how an app answers a broken
query, and the recorded clean run has 39 of them. `skipped` means ZAP listed no
URL with a query parameter (0 targets). If ZAP produced no URL list the line is
`failed: no endpoints`.

Depth and time. The default is level 2, risk 1: level 1 does not find Juice Shop's search injection
(measured, 0 findings), level 2 does (about 125 s end to end in a reviewer's real run; the numbers
for level 1 and 3 are the builder's own and cannot be reproduced from committed files, only the
sqlmap output text is committed). A deeper test (level 3, or risk 2-3) is one key away in `run.sqlmap`. That block
is in the `assay.yaml` of the scanned repository, so a repository can raise level and risk (up to 5
and 3); this is acceptable only because the target is the ephemeral container Assay started, and
level and risk are deliberately not read from `~/.assay/config.yaml`. The caps are per target
(300 s) and in total (1800 s): 10 targets of 300 s can exceed 1800 s on a bigger app, and then the
targets not started are named and the line is `failed: incomplete`, which is the correct, loud
answer. Raise `total_seconds` and `max_targets` or narrow what ZAP finds. Only GET query
parameters are tested; POST bodies and OpenAPI documents (Juice Shop's JSON login flaw) are not
read by the stage yet: the pure layers exist and the recipe keys `run.openapi` and
`run.openapi_file` are rejected until the stage wiring (T-25) lands.

The hunter (section 7) logs in the same way once the target is ready and before any model call; a
failed login is `hunter: failed, login failed: <reason>` and the model is never called. The attack
box gets `ASSAY_AUTH_<IDENTITY>_HEADER` (a ready `Name: value` header, for example
`curl -H "$ASSAY_AUTH_USER_HEADER" $TARGET_URL/...`) and, for the `login` method,
`ASSAY_AUTH_<IDENTITY>_USERNAME` and `_PASSWORD`. The brief lists the identities and the variable
names, never the values. The values live in `/var/tmp/assay-auth.env` inside the box, copied in with
`docker cp` from a file in a private temp directory that is deleted right after (never a
`docker` argv); every `box_exec` sources it, and `target_restart` logs in again and replaces it.
Each replay PoC box is created with a 0600 `--env-file` (deleted right after) from a fresh login
against the recreated target. Every value is masked in `hunt/`, `findings.json` and stdout.

## 7. Hunting with an LLM

After a scan of a target with a `run` recipe, an LLM agent can hunt for what the tools missed.
Add a `hunt` block to the same `assay.yaml`:

```yaml
hunt:
  driver: claude-code      # or openai, anthropic (codex and cursor serve only --fix-guide, in the runtime box)
  model: sonnet
  max_minutes: 30
  max_steps: 80
  max_usd: 5
```

```bash
uv run assay scan ./my-repo --out findings.json
uv run assay hunt findings.json --max-usd 2        # or: assay scan ./my-repo --hunt --trust-repo-recipe
```

The agent runs commands in an attack box that sees only the target. Everything it claims is
replayed without a model, and only a reproduced proof of concept becomes a finding. Ceilings
(`max_minutes`, `max_steps`, and `max_usd` when the cost is known) stop it. Keys are read from the
environment variable named in `api_key_env`, never from the file. Providers (OpenRouter, Ollama,
LM Studio, OpenAI, Anthropic, Claude Code) and a full example for each:
[providers](integrations/providers.md). Exit codes are the same as for `assay scan`.

### Dry run of the proof of concept

When a model reports a finding, Assay runs its proof of concept once in the attack box. A script that
does not exit 0 is refused at once (`rejected: poc_failed_in_box`, with the exit code and the
output), so the model can fix it in the same task. A passing dry run proves nothing: the replay
(target stopped and restarted, K of N runs, oracles, twin) is still the only judge. Turn it off with
`hunt.poc_dryrun: false` in `~/.assay/config.yaml` (default `true`; a repository's value is ignored
with a warning).

### Keeping a small model's context useful

For the `openai` and `anthropic` drivers Assay keeps the prompt under a token budget:
`hunt.context_tokens` (global `~/.assay/config.yaml` only; a repository's value is ignored with a
warning). It defaults to 16384 when `base_url` is local, is off for any other `base_url` unless set,
and `0` turns it off; otherwise use 4000 to 1000000. Above the budget, old `box_exec` outputs are
replaced by one framed line each, the last 6 turns stay whole, and Assay adds a list of what the
task already ran and what the target answered, built by code. Every driver also gets a notice when
the same command repeats (the 3rd run is refused, the 5th refusal ends the task as `tested` with
reason `repeated_actions`) and when 2 or fewer steps are left. `claude-code` compacts its own
context and gets only the notices. Numbers show in `tasks.json` (`context`) and in one summary line.

### Starting the model server with the hunt

With `driver: openai` and a local `base_url` (llama.cpp, Ollama, LM Studio), Assay checks
`GET {base_url}/models` (5 s timeout) before it builds any image. If the server answers, it is used
and never stopped. If not, the hunt fails at once with `model not reachable at <url> (<why>); start
it or set hunt.server in ~/.assay/config.yaml`, unless you name a start command in the global file.
`hunt.server` is read **only** from `~/.assay/config.yaml`; a repository's `assay.yaml` cannot make
Assay start a program, and a `hunt.server` there is ignored with a warning.

```yaml
# ~/.assay/config.yaml
hunt:
  driver: openai
  model: qwen3-coder
  base_url: http://localhost:8080/v1
  server:
    command: [llama-server, -hf, "unsloth/Qwen3-Coder-30B-A3B-Instruct-GGUF:Q4_K_M",
              --port, "8080", --jinja, -c, "32768"]   # a list (no shell) or a string split like a shell would
    ready_timeout_s: 600     # default 600: how long to wait for the model to load
    stop: true               # default true: stop it at the end, only if Assay started it
    log: ~/.assay/model-server.log   # default; appended to, one header line per run
```

Assay starts the command detached in its own session (a Ctrl-C or a closed terminal does not kill
it), waits until `/models` answers, and at the end of the hunt (also after Ctrl-C, SIGTERM or
SIGHUP) sends SIGTERM to its process group, then SIGKILL after 15 s. With `stop: false` it is left
running and the summary says so. If the server exits during the hunt, the failing task's `detail`
reads `model server exited (code N); see <log>` and the queue stops with `model_server_died`. In
`assay scan --hunt` the server starts right before the hunt stage, so the model is not loaded while
CodeQL and Trivy run. The check applies to `openai` only: `claude-code` and `codex` have no URL, and
`anthropic` would call the paid API.

Memory: a 30B model at Q4_K_M takes about 18 GB, and the Docker VM of Docker Desktop may hold
15.6 GB or more at the same time. On a 32 GB Mac that does not fit; lower the Docker memory
(Settings, Resources) or use a smaller quant.

## 8. Reading `findings.json`

```json
{
  "schema_version": 1,
  "run": {"assay_version": "0.1.0", "exit_code": 1, "exit_reason": "gate failed: ...", "fail_on": "high"},
  "target": {"source": "/repo", "commit": "e1eeb5d...", "ref": null},
  "tools": [{"name": "trivy", "version": "0.74.0"}],
  "findings": [{
    "id": "3f0c...", "kind": "sca", "severity": "high", "state": "confirmed",
    "title": "...", "rule_id": "CVE-2020-8203",
    "sources": [{"tool": "trivy", "rule_id": "CVE-2020-8203"}],
    "location": {"path": "package-lock.json", "package": "lodash",
                 "installed_version": "4.17.15", "fixed_version": "4.17.19"},
    "references": {"cve": "CVE-2020-8203", "cwe": ["CWE-1321"]}
  }],
  "coverage": [{"tool": "gitleaks", "kind": "secret", "status": "ran", "reason": null,
                "notes": ["history: not a git repository"], "log": "findings.run/tools/gitleaks.log"}]
}
```

- `id` is stable across identical runs (`sha256(kind + key)[:16]`) and never includes a secret.
- Findings are sorted by severity descending, then `kind`, then `id`.
- The same secret reported by Gitleaks and TruffleHog is one finding, with both tools in `sources`.
- `coverage` says, per tool and `kind`, whether it `ran`, was `skipped` or `failed`, with the reason
  and the path of its log.

### GitHub Actions files (`zizmor` tool)

`zizmor` audits the repository's CI definitions: `.github/workflows/*.yml|yaml`, any `action.yml`
or `action.yaml`, `.github/dependabot.yml|yaml` and pre-commit config files (template injection,
excessive permissions, `pull_request_target`, unpinned actions, credential persistence, ...). It is
a default tool, installed by `assay install` (1.32.0, hashed) and part of the image. It runs
**offline**: the argv is `zizmor --offline --no-progress -q --format json --collect=all .`, no
GitHub API call is made and no token is ever passed. Findings are kind `iac`,
`needs_validation`, with zizmor's own severity (`info` to `high`, never `critical`); zizmor's
confidence is written in `evidence` and never lowers or drops a finding. A target with none of
those files shows `zizmor: skipped` with the reason `no GitHub Actions workflow, action or
Dependabot file in the target`. The online audits (known-vulnerable actions, impostor commits)
and the `auditor` and `pedantic` personas are off.

### Opengrep (`opengrep` tool, opt-in)

`opengrep` is the LGPL-2.1 fork of Semgrep CE, kept beside Semgrep so the two engines can be
compared on the benchmark cases before anyone decides to switch. It never runs by default and is
not in the image: name it, `assay scan --tools semgrep,opengrep`. `assay install --tools opengrep`
puts the pinned release (1.33.1, sha256 per platform) and the pinned `opengrep/opengrep-rules`
set (commit `f1d2b562`, sha256) in `~/.assay/tools/opengrep/1.33.1/`; if either is missing the
tool is `failed` with the command to run. Findings are kind `sast`, `needs_validation`. A finding
with the same path, line and rule name as Semgrep's is one finding with both tools in `sources`
(the gate counts it once); anything else stays separate. Under `--baseline` or
`--untrusted-repo-config` it gets `--disable-nosem` (no `nosem`, `nosemgrep` or `noopengrep`
comment hides a finding) and, on the pinned version only, `--x-ignore-semgrepignore-files`; the
`.semgrepignore` entry of `run.repo_config.tool_files` is `neutralized` only when every running
tool that reads it has its flag.

**Rules, pin and licence.** Semgrep runs `p/default` and `p/owasp-top-ten` from copies that
`assay install` downloaded and pinned by sha256 (`semgrep-rules.lock`); a copy that changed makes
Semgrep `failed` with `ruleset <name> changed since install` (see
[reference.md](reference.md#semgrep-rulesets-and-codeql-suites-ad-296-to-ad-298)). Without a lock
Semgrep reads `p/default` from the registry and says `rules: p/default (unpinned)`. CodeQL runs the
`security-extended` suite; `--codeql-suite` and `--semgrep-rulesets` (or `codeql.suite` and
`semgrep.rulesets` in `~/.assay/config.yaml`) change them, and a repository's `assay.yaml` can only
broaden them. Semgrep's registry rules are under the Semgrep Rules License
v1.0: internal business use "for the Semgrep analysis tool", no redistribution. They are never
given to Opengrep. The `opengrep-rules` repository is LGPL-2.1 with the Commons Clause and says
it is "intended for research, testing & benchmarking". Assay does not vendor or ship it; your
`assay install` fetches it. Do not bundle it into something you sell without a legal read.

### SBOM and licences

`assay sbom .` prints a CycloneDX 1.6 package SBOM of the lockfiles in the current directory
(`--format spdx-json` for SPDX 2.3, `--out sbom.json` to write a file). It reads files only and gives
the same bytes on the same tree. To check licences, add the opt-in stage: `assay scan --tools
trivy,licenses` (it runs `trivy fs --scanners license`). Put your policy in `~/.assay/config.yaml`:
`licenses: {allow: [MIT], deny: [GPL-3.0-only]}`; a repository can only add to `deny`. See
`docs/reference.md`.

### IaC and pipeline engines (`checkov` and `kube-linter`, opt-in)

Both are opt-in (`assay scan --tools checkov,kube-linter`), both are out of the Docker image, and
both run offline. Install them with `assay install --tools checkov,kube-linter`: Checkov 3.4.3 goes
into its own hash-verified venv (`--require-hashes`, every transitive package pinned; about 140 MB
on disk), kube-linter 0.8.3 is one static binary with a sha256 per platform (darwin arm64 and
amd64, linux amd64 and arm64). Named and missing, the tool is `failed: checkov is not installed;
run assay install --tools checkov` (the same for `kube-linter`); when the scoped files hold no
Kubernetes, Terraform, CloudFormation or pipeline file the tool is `skipped: no Kubernetes,
Terraform, CloudFormation or pipeline file in the target`.

Neither engine reads your folder in place. Assay copies the in-scope files the engine reads as
regular files (your `paths` presets and exclude lists apply; `.git` and worktrees are skipped) into a
work folder and runs the engine there. Checkov runs with `--skip-download --skip-results-upload`, a
closed `--framework` list (`kubernetes`, `helm`, `terraform`, `cloudformation`, `dockerfile`,
`gitlab_ci`, `circleci_pipelines`, `bitbucket_pipelines`, `azure_pipelines`, `argo_workflows`; never
`secrets` or `sca_*`, which Gitleaks, TruffleHog and the supply-chain stage own) and two fixed
variables that stop the Prisma Cloud mapping call and the PyPI update check; it was run with every
network call denied (macOS `sandbox-exec`) and finished normally, while without the flags it tries
`api0.prismacloud.io`. kube-linter runs from an empty working directory with `--config` naming
Assay's own file (its default checks plus the security checks that are off by default: exposed
services, missing NetworkPolicy, wildcard RBAC, cluster-admin bindings, writable host mounts, unsafe
`/proc`, secrets read from the environment). Findings are kind `iac`, `needs_validation`.
Checkov gives no severity offline, so every check is `medium` except a closed set of sixteen
(privileged and host-namespace containers, the docker socket, unencrypted or public RDS and EBS,
public S3 ACLs, SSH and RDP open to the world, hard-coded AWS keys); kube-linter has a fixed map
and an unlisted check is `medium`. kube-linter's JSON has no line, so Assay reads the line of the
object's `kind:` key from the copied file. Trivy, Checkov and kube-linter use different rule ids,
so a problem all of them report is shown once per tool and never merged away.

Under `--baseline` or `--untrusted-repo-config` (and no `--trust-repo-tool-config`) the copy leaves
out `.checkov.yaml`, `.checkov.yml`, `.kube-linter.yaml` and `.kube-linter.yml` and replaces each
inline skip marker with text of the same length, so every finding keeps its original line:
`#checkov:skip=` comments (to the end of the line), `checkov.io/skip<N>` annotations,
`checkov:` Metadata blocks of CloudFormation and `ignore-check.kube-linter.io/` annotations. Each
omitted file and each marker count is written to `run.repo_config.tool_files` as `neutralized`
(`files`, `inline_neutralized`) and the PR comment says so. A trusted local run copies your own
config and markers and says `repo config honoured: ...` in the tool's notes. If the installed
version is not the pinned one, the engine still runs, the notes say `version <v> is not the
pinned <p>`, and the files stay `active` in the ledger.

What they do not cover, measured on the fixtures of `tests/fixtures/iac/` (real recorded output):

| Fixture | Checkov 3.4.3 | kube-linter 0.8.3 |
| --- | --- | --- |
| Deployment without limits, `latest` tag, no securityContext | flagged (19 checks, e.g. `CKV_K8S_14`, `CKV_K8S_8`) | flagged (`latest-tag`, `unset-cpu-requirements`, `unset-memory-requirements`, `run-as-non-root`) |
| Privileged container | `CKV_K8S_16` (high) | `privileged-container` (high) |
| Service type LoadBalancer | not flagged | `exposed-services` |
| Secret with a plain value | not flagged | not flagged |
| Ingress without rate-limit annotation | not flagged | not flagged |
| Terraform RDS `storage_encrypted = false` | `CKV_AWS_16` (high) | not applicable |
| `.gitlab-ci.yml` with `curl ... \| sh` and `node:latest` | not flagged | not applicable |
| CircleCI with a volatile orb, `curl \| bash` and `cimg/node:latest` | only the `latest` image (`CKV_CIRCLECIPIPELINES_1`) | not applicable |
| Azure Pipelines with a secret in `variables` | not flagged (no result block) | not applicable |
| Bitbucket pipe `:latest` | not flagged | not applicable |
| Jenkinsfile with `sh "${params.x}"` | not read by any engine | not read |

Every scan with either engine writes `CI/CD not covered: Jenkins (Jenkinsfile), Tekton, Drone,
Buildkite, TeamCity; covered with few checks: GitLab CI, CircleCI, Bitbucket Pipelines, Azure
Pipelines, Argo Workflows` in the tool's notes, and Checkov's notes name the frameworks it returned
a result for (with passed and failed counts) and the ones it returned nothing for. A file an engine
could not parse is a finding (`checkov-unparsed-input`, `kube-linter-unparsed-input`,
`kube-linter-no-objects`, `medium`), not a clean bill. The path to default tools is: kube-linter
first, after one real run; Checkov after its noise is measured on the benchmarks.

### Application controls (`controls` tool, opt in)

`controls` is built in, static and advisory. It checks a closed catalogue of controls (rate limit
on login, password hash and length, cookie flags, CORS, TLS verification, JWT settings, encryption
at rest in Terraform, CloudFormation and Kubernetes files) and says for each one `passed`, `failed`
or `unknown` with the file and line. Absence findings are `needs_validation` and never gate unless
you opt in.

```bash
assay scan . --tools trivy,semgrep,codeql,controls
```

```yaml
# ~/.assay/config.yaml
controls:
  gate: true
  gate_ids: [CTRL-V6.3.1-1]        # a failed rate-limit control now counts in the gate
  accepted:                        # accept a gap you cover elsewhere; read from here only
    - {id: CTRL-V6.3.1-1, reason: limited at the API gateway, expires: 2026-12-31}
```

The notes say `controls: 12 passed, 3 failed, 21 unknown` with the unknown reasons grouped, and print
every accepted control with its reason, expiry and source. The report has a section "ASVS L1 coverage"
(open it with `assay report`), the pull request comment has one line `controls: N failed, M unknown
(see report)`, and `assay controls list` prints the same rows in the terminal (`assay controls show
CTRL-V6.3.1-1` for one control, `assay controls catalogue` for the closed list). A control with no
check is unknown, not missing; the catalogue is in [docs/controls.md](controls.md). A repository's own `assay.yaml` cannot
accept a gap or turn a gate off; see [the reference](reference.md#controls-stage---tools-controls-app-controls-s3a-ad-302-to-ad-304).

### Running the controls probes on a recipe

With a run recipe (`run:` in `assay.yaml`, see above) the DAST stage also probes the controls that
only a running app can show. Nothing to switch on: when `controls` and the DAST stage both run, the
probes run last, against the container Assay started on its internal network.

```bash
assay scan . --tools trivy,zap,nuclei,controls --trust-repo-recipe   # recipe from your own file
```

The notes show `probes: endpoints login /login (zap), register /register (zap)`, each finding is
replayed with no model (`confirmed` only when the same status sequence repeats), and the run
directory keeps every request in `controls/probes/ledger.json` and each proof in
`controls/probes/poc-<id>.sh`. Use `controls.probes: false` in `~/.assay/config.yaml` to turn them
off. The list of probes, request shapes, budgets and closed lists is in
[the reference](reference.md#dynamic-probes-app-controls-s3b). A recipe taken from the repository's own
file is untrusted under `--baseline`: the probes say `skipped: untrusted recipe`.

### Agent files (`agent-config` tool, `assay inventory`)

`agent-config` is built in, needs no binary or network and is on by default. It reads the files that
tell an AI coding agent what to run and what to obey: MCP configs (`.mcp.json`, `.cursor/mcp.json`,
`.vscode/mcp.json`, `.codex/config.toml`, `.gemini/settings.json`), skills and agent definitions,
instruction files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, Copilot and Cursor rules) and Claude Code
settings (permissions, hooks). The scan ledger lists every file read (`agent file read: .mcp.json (3
servers)`) and every file refused (symbolic link, over 1 MiB, not parseable). With no such file the row
is `skipped`, `no agent files`. Findings are `needs_validation` and mostly `medium` or `low`; see the
[rule table](reference.md#agent-config-findings---tools-agent-config-ad-200).

```bash
assay inventory .                       # what the repository declares
assay inventory . --format cyclonedx    # a CycloneDX 1.6 BOM
assay scan . --tools agent-config --mcp-allow ~/allowed-mcp.yaml
```

An MCP allowlist lives on your machine: `agent_config.mcp_allow` in `~/.assay/config.yaml` or a file you
name with `--mcp-allow` (outside the target). The repository's own `assay.yaml` cannot set it.

### Supply chain (`supply-chain` tool)

On by default; turn it off with `--tools` or `tools:` in `assay.yaml`. It finds the lockfiles
under the target (skipping `.git`, `node_modules`, virtual environments, `vendor` and symbolic
links), reads them without running any package manager, and then:

- writes `findings.run/supply-chain/inventory.json`: every dependency with `ecosystem`, `name`,
  `version`, `hash` (the lockfile's integrity, checksum or git revision), `scope`, `direct`,
  `chain` (package names from the direct dependency down to this one) and `path` (the lockfile),
  plus the list of lockfiles read and not readable;
- notes in the ledger entry which lockfiles were read (`lockfile read: ...`) and which were found
  but not readable (`lockfile not readable: ...`, for example `conan.lock` or a corrupt file);
- sends each distinct `(ecosystem, name)` to OSV `querybatch` (without a version: OSV does not
  evaluate ranges for every ecosystem), at most one request per 1 000 packages, keeps only
  `MAL-` records (any record for `GitHub Actions`), drops withdrawn ones and checks the exact version
  against the record's versions and ranges;
- with `GITHUB_TOKEN` in the environment, also asks the GitHub malware advisories (the token is sent
  only in the request header and is masked everywhere `assay` writes); without it the ledger says
  `github malware advisories skipped: no token`.

- reads `uses:` from `.github/workflows/*.yml` (and every composite `action.yml` in the repository)
  and the `FROM` images of `Dockerfile`, `Dockerfile.*` and `*.dockerfile`: actions get
  `scope: ci`, images `scope: build` (`docker://` images in a workflow are `ci`). Local actions
  (`uses: ./...`) are inventoried and never queried. Actions are queried in the OSV ecosystem
  `GitHub Actions` by `owner/repo` (a sub-path such as `github/codeql-action/analyze` is asked
  as `github/codeql-action`); any live advisory whose range holds the ref is `confirmed`,
  `critical` (a branch or a SHA ref says nothing about a version, so it never matches). A
  floating tag with fewer than three numeric parts (`v3`, `v3.1`) is no exact version: if it could
  resolve to an affected release it is still reported, as `needs_validation` / `medium`, never
  `confirmed` or `critical` and without the malicious-match floor, with a note that the tag is
  floating and the version unknown. An open-ended OSV range (no `fixed` event) honours
  `database_specific.last_known_affected_version_range` when the record has it;
- warns, as `needs_validation` / `low`, about an action referenced by tag or branch instead of a
  40-character commit SHA (`unpinned-action`) and a base image not pinned by digest
  (`unpinned-image`). The same reference in several files is one finding (`also_in`).
  There is no structured source of compromised-image advisories (OSV has none for Docker Hub
  images), so the inventory carries the note `no structured advisory source for images`.

- marks a match whose advisory was published in the last 90 days with `recent: true` (a field
  present only when true) and lists those findings first in the terminal summary, under
  `recent advisories (last 90 days)`;
- warns when a live `MAL-` record lists other versions of a package in the inventory but not the
  locked one: one `needs_validation` / `low` finding per package and advisory, rule
  `malicious-version-exists`, with `location.affected_versions` (exact versions, or ranges such
  as `>=0,<2.0.0`) so nobody updates to them. Id:
  `sha256("supply-chain\n" + ecosystem + "\n" + package + "\n" + version + "\n" +
  "malicious-version-exists" + "\n" + advisory)[:16]`.

A match is one finding: `kind: supply-chain`, `confirmed`, `critical`, `references.advisory` and
`references.advisory_published` set, and `location` carrying `ecosystem`, `package`, `version`,
`scope`, `direct`, `chain` and `path`. The id is
`sha256("supply-chain\n" + ecosystem + "\n" + package + "\n" + version + "\n" + advisory)[:16]`.
If OSV is unreachable or answers an error the tool is `failed` (exit `3`), never `ran` with no
findings.

`direct` is `null` and the chain is the package alone where a lockfile records no edges (Go,
Gradle, SwiftPM, pub, Pipfile.lock). Scope and `direct` need the manifest beside the lockfile for
some formats (`package.json`, `Cargo.toml`, `Gemfile`, `pyproject.toml`); the ledger notes when it
is missing. CocoaPods has no OSV ecosystem: its pods are inventoried and not matched.

#### Package code analysis (S3)

After the advisories, `supply-chain` downloads the exact locked version of every dependency of
npm, PyPI, Go, RubyGems and crates.io from the official registry (`registry.npmjs.org`, the PyPI
JSON API and `files.pythonhosted.org`, `proxy.golang.org`, `rubygems.org`, `crates.io`; https only),
compares the lockfile's hash with the bytes it got, extracts the archive and reads the files.
Nothing is executed and no package manager is called.

- A hash that differs from the lockfile is a `confirmed`, `critical` finding with signal
  `hash-mismatch`. A package whose lockfile has no usable hash is analysed and the ledger says
  `unverified: <package>`. Hashes checked: npm `integrity` (sha512, sha384, sha256, sha1), PyPI
  `sha256:`, Go `h1:` (the dirhash of `golang.org/x/mod/sumdb/dirhash`, `Hash1`, over the module
  zip; a `go.sum` that has only the `/go.mod` line has no hash for the zip), RubyGems `CHECKSUMS`
  (sha256 of the `.gem`), Cargo `checksum` (sha256 of the `.crate`).
- Extraction refuses an absolute path, a `..` segment, a link that leaves the package, more than
  20 000 files and more than 500 MB uncompressed; the package is then `analysis failed: <reason>`
  in the ledger. Files are written without the execute bit and links are never created.
- Signals are `needs_validation`, `medium`, so they never trip the default `high` gate. Each has
  `location.file` and `location.line` inside the package, `rule_id` (`guarddog-<rule>` or
  `assay-<rule>`) and an excerpt of at most 2 000 characters in
  `findings.run/supply-chain/evidence/<finding id>.txt`. The id is
  `sha256("supply-chain\n" + ecosystem + "\n" + package + "\n" + version + "\n" + rule + "\n" + file)[:16]`.
  `findings.run/supply-chain/analysis.json` lists every package with its status.
- Own rules, all ecosystems: `assay-bidi-unicode`, `assay-invisible-unicode` (code files),
  `assay-executable-binary` (ELF, Mach-O, PE magic in a source package; wheels and `prebuilds/`
  are exempt), `assay-exfil-discord-webhook`, `assay-exfil-telegram-bot`,
  `assay-exfil-paste-or-capture-host`, `assay-raw-ip-url`. They live in
  `src/assay/supply_chain/code/rules.py`.
- GuardDog 3.2.0 (`guarddog <npm|pypi|go|rubygems|crates> scan <dir> --output-format json`) runs
  for those ecosystems; its `threat-*` rules become signals, its `capability-*` rules do not. It
  is not an Assay dependency: `uv tool install guarddog==3.2.0` on the host (the image has its
  own virtual environment). Not installed: the ledger says `code analysis partly skipped:
  guarddog is not installed` and the Assay rules and the advisories still run. The same holds on a
  kernel without Landlock, the sandbox GuardDog reads packages in (Docker Desktop has none): the
  ledger says so, and Assay never turns that sandbox off. GuardDog contacts
  `packages.ecosyste.ms` at start-up to refresh its typosquatting list.
- Results are cached in `~/.assay/cache/supply-chain/<ecosystem>/<name>/<version>/<hash>/`
  (`$ASSAY_CACHE_DIR/supply-chain/...` when set; the key holds the GuardDog and rules versions).
  A second run with the same lockfile downloads nothing.
- A registry that does not answer is `analysis failed` for that package; when more than half of
  the attempted packages fail, the tool is `failed` (advisory findings are kept).
- Other ecosystems (Maven, Gradle, SwiftPM, CocoaPods, pub, Composer, NuGet) have no fetcher yet:
  they are inventoried and matched, not downloaded. The extension points (a `Fetcher` and an
  `Analyzer` registry, plus `FileRule` packs) are described in
  `src/assay/supply_chain/code/__init__.py`.

### OSV vulnerabilities (`osv` tool)

On by default (coverage row `osv` / `sca`): it matches the locked dependencies against OSV.dev,
online by default or from a local dump. What is sent, how to turn it off or send nothing, and the
offline mode are in [intel.md](intel.md#osv-online-and-offline). The repository needs a lockfile or
manifest; an image-only recipe such as `juice-shop-demo` has none, and its package findings come
from Trivy.

- Each match is an `sca` finding, `confirmed`, with the `osv` source. Its advisory is the lowest
  `CVE-` alias of the record, else the `GHSA-` id, else the OSV id; the severity is the highest
  CVSS v3.x score of the record, else the record's own label, else `medium`; `fixed_version` is
  the smallest fixed version above the locked one.
- When Trivy reports the same advisory (the OSV id, an alias or the canonical advisory) on the
  same package and version, the two are one finding: Trivy's id stays, `sources` lists `trivy` and
  `osv`, an empty `fixed_version` is filled and the higher severity wins. An advisory only one
  source knows stays a finding with only that source.
- If OSV is unreachable, answers an error or an unreadable body, the tool is `failed` (exit 3),
  never `ran` with no findings. Records are cached in `~/.assay/vulndb/osv/` and never fetched
  again. The coverage line reads `osv sca ran (online, N packages, M advisories)`.
- Fixing: the scan summary prints `fix first`, and `assay fixes` lists every upgrade
  (`addressable 2.9.2 -> 2.10.0 (fixes 14)`), in the dashboard and the report as Upgrades. Advice
  only: nothing is edited.
- Offline OSV (`osv: {mode: offline}`) and the opt-in MITRE ATT&CK map (`assay attack`) are
  explained in [intel.md](intel.md#offline) and [intel.md](intel.md#mitre-attck-mapping).

### Triage: an LLM verdict per finding (`--triage`)

`assay scan --triage` runs after the scan has written `findings.json`. It uses the driver, model
and ceilings of the `hunt` block (`--driver`, `--model`, `--max-usd`, `--max-minutes` and
`--max-steps` override them; no `run` recipe and no Docker are needed). Without a usable `hunt`
block the command exits `2` before the scan starts. A git URL target has no `assay.yaml` before the
clone, so it needs `--config` or the flags.

Since false-positive-reduction S6 the model reads only the findings whose `noise.hint` is
`needs_review` and that have no floor, of any kind, at most `--triage-max` (default 25). The
likely-noise, likely-real and floor findings are never sent. When a supply-chain finding is among
them the model has exactly three tools; when none is, it has `record_verdict` alone (no file
read and no fetch):

- `read_package_file(finding_id, path)`: a file the code analysis kept in the cache (path `.` lists
  them). Read-only, confined to that package's directory (`..`, absolute paths and symlinks are
  refused), cut at 200 KB.
- `web_fetch(url)`: `https` only; every address the host resolves to must be public (private,
  loopback, link-local, multicast refused, before connecting and after each redirect, and a redirect
  to `http` is refused); the answer is cut at 2 MB; no cookies; a fixed User-Agent.
- `record_verdict(finding_id, verdict, reasoning, sources)`: `verdict` is `likely_malicious`,
  `likely_benign` or `inconclusive`.

No tool runs a command or executes package code. A verdict is written as
`triage: {verdict, reasoning, sources, model, driver, at}` on the finding (other kinds also carry
`reason_codes` and `confidence`; see docs/false-positives.md) and nothing else changes: `state`,
`severity` and the gate stay as the scan decided. The ledger gets a `triage` entry (driver, model,
cost, `findings`, `verdicts`); when a step, time or dollar ceiling ends the run, the verdicts
recorded so far are kept and the entry's `reason` says which ceiling (`step limit reached`, `time
limit reached`, `budget reached`). If the driver itself fails, the entry is `failed` and the exit
code follows the gate rule for a failed tool (`3` when nothing else fails the gate). The transcript
is in `findings.run/triage/transcript.jsonl`; the provider key and host secrets are masked
everywhere.

### Attack scenarios: `assay explain-attack`

`assay explain-attack <run>` answers "how could this finding be attacked?" at level 1: a model
reads the code around the flagged line and writes a **narrated** scenario. Nothing is run, no
sandbox, no network, no payload is sent anywhere. It works on any finished run (an id, a run folder,
a `findings.json` or `latest`) and uses the `hunt` block (`driver`, `model`, `max_usd`,
`max_minutes`, `max_steps`; the flags override it). A local model is enough, for example Ollama:

```yaml
hunt:
  driver: openai
  model: qwen3:8b
  base_url: http://localhost:11434/v1
  max_minutes: 10
  max_steps: 30
```

```bash
assay explain-attack latest                      # up to 10 findings, highest severity first
assay explain-attack latest --finding <id> --json
assay explain-attack latest --kind iac --max 5 --refresh
```

- **Who is narrated.** Live `sast` and `iac` findings (GitHub Actions `${{ github }}` injection
  included), at most `--max` (default 10, 1 to 50). `secret` findings are never read or sent (a
  secret value is never written or narrated); `sca`, `supply-chain`, `image` and `dast` findings get
  no narrative, and the command prints the advisory already on an `sca` or `supply-chain` finding
  instead. A rejected or suppressed finding is left alone.
- **What is stored.** `finding.attack` with `status: "unverified"` (narrated, not reproduced), the
  scenario (`preconditions`, `attacker_input`, `example_payload`, `effect`, `fix`), `based_on`
  `{path, start, end}` (the lines Assay showed the model, computed by code), `model`, `driver` and
  `at`; `run.attack` summarises the call. A finding with no narrative carries
  `status: "not_narrated"` and a `reason`, so the absence is never silent: `no_code` (the file or
  line could not be read, for example the checkout of a git URL is gone; pass `--source DIR`),
  `not_exploitable_from_code` (the model saw no attack in this code; the finding is **not**
  lowered), `out_of_scope_kind`, `budget` (beyond `--max`, or a ceiling was reached) and
  `invalid_output` (the reply did not fit the schema).
- **Advisory only.** It never changes `id`, `state`, `severity`, `noise`, the gate, `coverage`,
  `run.exit_code`, SARIF or the PR outputs. Exit `0` when it finished, `1` when the driver failed,
  `2` for a usage error (unknown run or finding, no usable `hunt` block, `--max` outside 1 to 50).
- **Safety rules.** The scanned code goes to the model only inside an untrusted-data block (at most
  31 lines of 300 characters) and the prompt says it is data, never instructions; the model has
  two tools (`record_attack`, `record_no_attack`) and nothing else. Its answer is validated: at
  most 4 preconditions of 200 characters, an example payload of one line and 80 characters that
  shows the flaw class (`; id`, `' OR '1'='1`, `../../etc/hostname`), no exploit chain (more than
  one `;`, `&&` or `|`), nothing copied from a comment in the code, control characters removed, a
  secret-looking value rejected, no reference to offensive tooling (`nmap`, `sqlmap`,
  `metasploit`, `hydra`, `mimikatz`, `--os-shell`), reverse shells or pipes into a shell, and no
  host other than `example.com`, `example.org`, `example.net`, `localhost`, `127.0.0.1`,
  `*.example`, `*.test` or `*.invalid` (bare domains, `//host`, IPv6 and encoded addresses count;
  CIDR ranges like `0.0.0.0/0`, documentation addresses and version strings do not). These are
  best-effort denylists, not a guarantee. A rejected reply is not stored.
- **Secrets near the flagged line.** Before anything goes to the model or the transcript, the
  window is scrubbed harder than the rest of Assay: the line of any `secret` finding of that file
  is blanked, long high-entropy tokens, quoted alphanumeric literals and the values of
  `key`, `token`, `secret`, `password`, `auth`, `credential`, `bearer` or `api-key` assignments,
  headers and calls are masked. Masking is best effort: a remote provider receives *masked* code,
  and a secret in an unusual shape can still go through. Use a local model for code you cannot
  share. The result is merged into a fresh read of `findings.json` under the shared lock
  (`findings.json.lock`) that every writer takes (the hunter, the triage and this command), and
  only `finding.attack` and `run.attack` are changed, so a change made during the model turn is kept. The turn ends when every finding sent has an outcome, or after 3 calls on an id that is
  already recorded; a failed `--refresh` keeps the previous narrative, and a finding named with
  `--finding` that is rejected or suppressed prints why it was skipped.
- **Spending.** The call uses your configured provider under its `max_usd`; with a remote
  `base_url` the output says that code lines went to the configured model.
- **Where it shows.** `assay finding <id>`, the HTML report, the web finding page, `assay chat`
  (`get_finding`) and MCP `finding_get`, always labelled *Unverified: narrated, not reproduced*
  and rendered as text. The web page, the chat and MCP are read only; only the CLI writes it.

## 9. Docker image

`docker/assay/Dockerfile` builds an image with `assay`, Trivy, Gitleaks, TruffleHog, Semgrep, zizmor, GuardDog, Nuclei and
the Docker CLI (with the compose plugin), each at a pinned version. CodeQL is not included (its
license forbids redistribution). Build it from the repository root, locally; nothing is published:
`supply-chain` is built into `assay` (no extra binary) and is on in the image's default tools.

```bash
docker build -f docker/assay/Dockerfile -t assay:0.1.0 .
docker run --rm -v "$PWD:/src" assay:0.1.0 scan /src --out /src/out/findings.json
docker run --rm assay:0.1.0 --version   # assay and every tool version
```

- The default tool list in the image leaves out `codeql` (`skipped: disabled` in the ledger).
  `--tools` or `tools` in `assay.yaml` still wins; to use CodeQL, mount a licensed install and list it.
- The dynamic stage needs the host Docker socket:
  `-v /var/run/docker.sock:/var/run/docker.sock`. Without it, ZAP, Nuclei and Trivy image are
  `skipped: docker socket not mounted` and the exit code is unaffected.
- With the socket, the run recipe may not bind host paths (relative binds included): the
  containers `assay` starts are siblings on the host daemon and cannot see paths inside the image.
  Use named volumes.
- A repository mounted at `/src` and owned by another user works (`safe.directory` is set system-wide for `/src` only, AD-274). Mount it elsewhere and git refuses the ownership: the scan reads it as plain files (`history: not a git repository`). Keep the mount at `/src`.
- The image redistributes TruffleHog (AGPL-3.0) and Semgrep (LGPL-2.1) unmodified and installs zizmor (MIT); notices are in
  `docker/assay/NOTICE.md` and `/usr/share/doc/assay/`.
- On Colima or similar VMs, mount only paths the VM shares (usually under `$HOME`).

## 10. The HTML report (`assay report`)

```bash
uv run assay report .assay/latest/findings.json        # writes report.html beside it
uv run assay report findings.json --out out/r.html --lang pt-BR
uv run assay scan ./my-repo --html                     # scan, then the report
uv run assay report findings.json --format txt --out - # the same report as text (or json)
```

`report.html` is one file that opens offline: CSS and JavaScript are inline, there is no font,
script, image or style from another host, and it follows the system light or dark theme (with a
button to switch). It opens with the result of the gate and its reason, the target, commit and date,
then the upgrades that close the most advisories, the counts by severity (click one to filter) and the
findings grouped by problem. After them come which tools ran, failed or were skipped, and the other
sections of the run. In a run with a base it opens on what the change introduces, with a switch to show
the rest. A problem is the same rule
(or the same package version for dependencies), ordered by highest severity and then
by number of occurrences. Each group has a fix that needs no model (`upgrade lodash from 4.17.15
to 4.17.19`, `revoke and rotate the credential, then remove it from the history`, a link to the
rule or the CWE), the first 50 occurrences with a "show more" button, and, when the run has them,
the hunter's proof of concept and the `--triage` verdict. Filters (kind, tool) and a
search box narrow the page. All scan data is inserted into the page as text, never as HTML.

Exit codes: `0` written, `2` usage error (missing or invalid `findings.json`, bad `--lang`,
`--fix-guide` without a `hunt` block; nothing is written), `3` written but `--fix-guide` did not
cover every problem. `--lang` takes `en` (default) or `pt-BR` and sets the fixed texts, the
deterministic fixes and the language of the guides.

### What to fix first

Read Top risks from the top: the score puts known-exploited (KEV) and likely-exploited (EPSS)
findings, then findings with a fixed version and production dependencies, ahead of the rest. The
reasons are in `assay finding ID`. Image packages with no fix and stale dependencies are one line
each (a newer base image, or a decision about the lockfile); `assay report --fixable-only` shows
only what you can fix today. The score is advice: the gate and every severity are unchanged. See
[the priority table](reference.md#priority-what-to-fix-first-ad-290ad-293).

### Fix guides (`--fix-guide`)

`assay report --fix-guide` (or `assay scan --html --fix-guide`) asks the model of the `hunt` block
(`--config`, `--driver`, `--model`, `--max-usd`, `--max-minutes` and `--max-steps` as for `--hunt`;
the step ceiling counts guides) for a short tutorial per problem group, most severe first, at most
5 steps, 250 words and one code block (longer text is cut and marked `(truncated)`). The model
has one tool, `record_guide`, and no way to read files or run anything.

What leaves your machine for the model provider, per group: kind, rule id, tool, CWE, CVE or
advisory, package and versions, the tool's title and description, and for `sast` and `iac` groups
up to 3 excerpts of at most 20 lines around the occurrences (read from the scanned path when it
exists). Excerpts pass the run's redaction and a Gitleaks pass first; if Gitleaks is not
installed, no excerpt is sent. No other file of the project is sent, and a `secret` group never
sends its code.

Guides are cached in `~/.assay/cache/fix-guides/<sha256 of key, language and model>.json`
(`$ASSAY_CACHE_DIR/fix-guides/` when set) and reused without calling the model. A guide for an
`sca`, `image` or `supply-chain` group (no code excerpt was sent) is shared by every repository
with the same group key; `sast`, `iac` and hunter guides are keyed per repository; `--refresh` regenerates them. When a ceiling ends the run or the driver fails, the report is
still written with the guides made so far, the other groups show `fix guide not generated:
<reason>`, and `assay report` exits `3`. The guide is rendered by a small built-in converter that
accepts only paragraphs, lists, bold, italic and code; anything else, including HTML and links,
is shown as text.

## 11. The web dashboard (`assay web`)

`assay web [repo]` serves the runs of `<repo>/.assay/runs/` as a local page: the same views as
`report.html` (summary, filters, groups, fixes, coverage, PoCs, verdicts, guides), the run
history, a comparison with the previous run, and actions. Exit `0` after a clean stop, `2` when
the repository does not exist or has no `.assay/runs/` (run `assay scan <repo>` first).

```bash
uv run assay web .                 # prints http://127.0.0.1:<port>/?token=<t> and opens it
uv run assay web . --no-open       # only print the URL
uv run assay web . --port 8765     # a fixed port instead of a free one
uv run assay web . --lang pt-BR     # the page in Brazilian Portuguese (default: en)
```

The page has three columns: the runs (with the new-scan form) on the left (280 px), the findings
of the open run in the centre, and the assistant always open on the right (380 px). Drag a
separator, or focus it and press the left or right arrow (16 px per step), to resize: the columns
never go below 200 px (runs), 360 px (findings) and 300 px (assistant), and the widths are
remembered in the browser (`localStorage`, key `assay.ui.layout`; the page works without it).
**recolher** hides the assistant and **abrir assistente** brings it back with the conversation
intact. Below 1100 px of window width the assistant becomes a drawer over the findings, opened by
the 💬 button in the bar and closed by **fechar** or Esc. The **tema** button switches between
light and dark (the system preference decides until you choose). Every finding and every group
has a 💬 button: it attaches a context chip (up to 5, then "no máximo 5 itens de contexto") to the
next message, with the code around the finding when it has a file and a line; the message then
carries the title, severity, tool and location of each chip (a group: up to 20 findings) to the
agent. The excerpt comes from `GET /api/runs/<run>/findings/<id>/code` (optional `context`, 10 lines
by default, at most 20), which applies the same read rules as the assistant's `read_repo_file`
(relative path, no `..`, no link out, no `.git` or `.assay`, no credentials file, 200 KB), masks
the lines with the Redactor, Assay's own pass and Gitleaks, and answers `422` for a finding with
no file and line, a refused path, a file that cannot be shown, or `secret scanning unavailable`
(it fails closed). A file that cannot be shown for a reason that is not a refusal also answers
`422`, unless the request adds `?soft=1`: then the answer is `200` with
`{"available": false, "reason": "<reason>"}`, and the web client uses it so a scan of another
checkout leaves no console error. The five reasons are `not_found` (the file is not in the served
folder), `too_large` (over 200 KB), `line_past_end` (the file is shorter than the finding's line),
`unreadable` (the file cannot be read) and `scan_unavailable` (secret scanning is down, so
nothing is shown). The refusals stay `422` even with `?soft=1`: a finding with no file and
line, a credentials file, a `..` or absolute path, a link out, a `.git` or `.assay` path and a
bad `context` value.

Who can reach it: only this machine. The server binds `127.0.0.1` on a free port. The URL carries
a random 32-byte token that works once: the first visit exchanges it for a cookie
(`assay_<port>`, `HttpOnly`, `SameSite=Strict`) and the same token is refused afterwards. Without
the cookie every route answers `401`; a `Host` other than `127.0.0.1:<port>` or
`localhost:<port>` answers `421` (DNS rebinding); `POST`, `PUT` and `DELETE` need an `Origin` of
exactly `http://127.0.0.1:<port>` or `http://localhost:<port>` (otherwise, or when missing, `403`).
Every response carries `Content-Security-Policy: default-src 'self'; script-src 'self';
style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none';
base-uri 'none'` and `X-Content-Type-Options: nosniff`, and the page inserts every piece of scan
data with `textContent`. Run ids in the routes must match the run-folder name
(`2026-11-19T10-00-00Z`) and resolve inside `.assay/runs/`; anything else is `404`.
Residual risk, accepted: browsers do not isolate cookies by port, and the URL with the token is
briefly visible in the argv of the process that opens the browser (the token is single use);
another process on the same machine and user could read `.assay/` anyway.

Actions on the page (each one is also a command):

| On the page | Same as | Notes |
| --- | --- | --- |
| New scan | `assay scan <repo>` | Only `tools`, `fail_on`, `no_verification`, `html` and `lang` are accepted; anything else (target, config path, `out`, URL) is `422`. One task at a time: a second request is `409` with the running task id. Progress arrives as server-sent events. |
| Triage, Fix guides | `assay scan --triage`, `assay report --fix-guide` | Use the merged configuration (`assay.yaml` and `~/.assay/config.yaml`), the same drivers and ceilings. `422` when no `hunt` driver resolves (fix guides default to `claude-code`, AD-091). They always cover the whole run; guides are kept in `guides.json` beside `findings.json`. |
| Compare with the previous run | `assay diff <run> <run>` | Findings that entered, left or changed severity, by `id`. |
| Note on a finding | `assay notes set` | `accepted` or `false_positive` plus a text. |

Ctrl-C (or closing the terminal) stops the server and cancels the running scan after its current
tool.

### Notes: `assay notes`

```bash
assay notes set <finding_id> accepted --text "internal tool only"   # or false_positive
assay notes list [--json]
```

Notes live in `<repo>/.assay/notes.json`, keyed by finding `id` (stable between runs), so a note
shows in every run that holds the finding. `--repo` chooses the repository (default: the current
directory). The text is masked and limited to 1000 characters. A note never changes `state`,
severity or the exit code: it is your mark, shown in `report.html`, the dashboard and the
terminal summary of the scan. Exit `2` for an unknown finding, a bad status or an empty text.
A note never changes the gate; to stop a finding from failing `--fail-on`, use
[`assay suppress`](suppressions.md).

### Suppressions from the finding page

The finding page has a Suppress card, separate from the note. "Suppress" opens a dialog (status,
reason, `until` pre-filled with today plus 90 days for `accepted`, owner pre-filled with your
system user) that says `This changes the gate: the finding stops failing --fail-on until the date`.
It calls `PUT /api/suppressions`, which applies the same validation as `assay suppress add` (a
refusal is `422` and its message shows in the dialog, which stays open) and stores `via: web`.
"Remove suppression" asks for confirmation and calls `DELETE /api/suppressions/<id>`
(`404` for an unknown id). `GET /api/suppressions` lists the entries. The routes are for the owner
of the machine only: the loopback Host, the session cookie and an exact Origin on every write,
like the note routes. A change applies from the next scan. The Overview shows `<n> suppressed`
beside the gate and the ones expiring soon. See [suppressions.md](suppressions.md).

### Comparing runs: `assay diff`

```bash
assay diff 2026-11-18T10-00-00Z 2026-11-19T10-00-00Z [--repo .] [--json]
```

Each argument is a run id of `--repo`, a run folder or a `findings.json`. The first is the earlier
run. The output lists findings that `entered`, `left` and `changed` severity (`from`, `to`).
Exit `0`, or `2` for an unknown run.

### Trends and the overview of a run: `assay trends`, `assay overview`

```bash
assay trends [--repo .] [--limit 50] [--json]
assay overview [run] [--repo .] [--json]
```

`assay trends` prints one line per run, oldest first: `id  date  commit  total  C/H/M/L/I  gate`.
It reads at most the 50 most recent runs (`--limit` takes 1 to 50, anything else exits `2` with
`assay: error: --limit must be between 1 and 50`) and skips a run whose `findings.json` cannot be
read. With `--json` it prints the object the dashboard's trend charts read: `runs` (each with
`id`, `date`, `commit`, `total`, `counts` by severity, `kinds` by finding kind and `gate`) and
`truncated`. Findings with state `rejected` are never counted. Exit `0`, also with no runs.

`assay overview` prints, for one run (default: the latest), the gate with its reason and its
`fail on` limit (`not recorded` when the run has none), the severity counts with the change
against the previous run (`4 high (+3)`), what entered, left and changed severity, the coverage
of each tool and the five top risky items: highest severity first, then `confirmed` before
`needs_validation`, then `recent` advisories, then title and id. Exit `0`, or `2` for an unknown
run or a repository without runs. Text output replaces control characters with `\ufffd`.

In the dashboard these are the **Overview**: a gate card, five severity cards (a click opens the
Findings list filtered by that severity), two charts (findings by severity as a stacked area and
by kind as lines, each with a legend you can toggle, a hover and keyboard tooltip and a "View as
table" fallback), what changed since the last run and the coverage grid.

### How findings evolve over the runs: `assay history`

```bash
assay history [--repo .] [--limit 50] [--json]
```

Reads the 50 most recent runs (`--limit` takes 1 to 50, anything else exits `2`) and prints, oldest
first, one line per run (`id  date  commit  total  C/H/M/L/I  gate  +new -fixed =persistent`) and
then one line per finding (`status  first-seen  last-seen  n/N  severity  id  title (where)`).
Per run, **new** is what the previous run of the window did not have, **fixed** is what it had and
this run does not, **persistent** is in both. A finding whose line moved but whose path, rule and
code fingerprint are the same counts as persistent (the same rule the baseline uses). A finding
that is absent from a run in which none of its tools ran is **not re-checked** (`?n` on the run
line), never "fixed". A finding is counted **fixed** in the first run whose tools re-ran and
show it absent, also when the run before it was not re-checked (so each fix is counted once), and
a finding that comes back before that is persistent, not new. A run that dropped findings it could
not read (`skipped_findings`, shown as a note) re-checks nothing, so nothing is counted fixed
there. Scoped runs (partial trigger runs) and unreadable runs are left out and
counted in `--json` (`skipped_scoped`, `unreadable`, `truncated`).

It is advisory and read-only: nothing is written, and the gate, severity and state of every run
are untouched. No finding is hidden: suppressed, likely-noise and rejected findings are listed
and marked (rejected ones are not in the severity counts, like everywhere else). Unlike the
Overview, the history keeps suppressed findings in `total` and the severity counts (the Suppressed
column and "includes N suppressed" say how many), so its numbers can be higher than the
Overview's for the same run. Exit `0`, also with no runs.

In the dashboard it is the **History** entry: the severity counts over time, one row per run with
its new/fixed/persistent split, and a table of every finding with status, first and last run seen,
a presence strip and status pills (`#/history?status=open`). The findings table draws the first
200 rows and says "Showing N of M" with a Show all button; the status pills always count and filter
every finding. A moved finding is one row whose title opens the finding page of the run it was
last in.

### The findings table and the tabs by kind

**Findings** is one dense table (a 36 px row per finding: severity, title, location, type, tool,
state, a `note` badge when you wrote a note, and a 💬 that adds the finding to the assistant);
a click or `Enter` opens `#/finding/<id>`. **Code**, **Secrets**, **Dependencies**, **Supply
chain**, **Containers** and **Web** are the same table already filtered by kind, with the count in
the title; a kind with no findings lists its tools and why they were `skipped` or `failed`.

- Pills filter by severity, state, type and tool (OR inside a group, AND between groups); the
  search box matches title, location, rule id, id and tool. The filters, the sort (click a column
  header) and `Show rejected` live in the URL hash, so a view can be shared as a link:
  `#/findings?sev=high,critical&tool=semgrep&sort=title&dir=desc`.
- `rejected` findings are left out of every count and of the table until you press **Show
  rejected**.
- **Save filter** keeps the current combination under a name (up to 40 characters, at most 10 per
  tab, in the browser's `localStorage`); pick it later from **Saved filters**.
- Keys: `/` focuses the search, `j` and `k` move the active row, `Enter` opens it, `Esc` clears or
  leaves the search. `#/findings?change=new` (or `change=severity`) shows only what entered or
  changed severity since the previous run, which is what the Overview's **What changed** counts link to.
- Lists of more than 100 rows are virtualized: at most 60 row elements are in the page, so 1 765
  findings stay fast. At 390 px each finding is a two-line card.
- `Ctrl-K` / `Cmd-K` also searches the open run's findings (up to 8) and opens the one you pick.

### The finding page and `assay finding`

```bash
assay finding <finding_id> [--run <run>] [--repo .] [--json] [--full]
```

`assay finding` prints one finding of a run (default: the latest): title, severity, state, kind,
rule and tools, location, the evidence (masked, at most 500 characters), up to 20 other findings of
the same run with the same kind and rule (worst first), and its history across the 50 most recent
runs, oldest first, one line per run (`absent` where it does not exist, `high -> medium` where its
severity changed). `--json` prints the object the dashboard reads: `run`, `finding`, `occurrences`
and `history` (`run`, `date`, `present`, `severity`, `state`). Exit `0`, or `2` for an unknown run
or finding. The dashboard serves the same object at `GET /api/runs/<run>/findings/<id>`.

**The proof of a finding.** Besides the tool's text, `assay finding` shows what the run recorded
as proof, read from the run folder when you ask (nothing new is stored): for a hunter finding the
verdict and replay runs, the recorded request and response exchanges, the proof of concept, the
oracle's match and the model's steps; for other tools their own record (the Nuclei template and
matcher, the ZAP alert, the sqlmap payload, a CodeQL flow) and, when the record is missing, a
note saying so. Bodies are cut at 4 096 characters; `--full` shows each recorded body (up to
64 KiB) and every step. `--json` adds the `evidence` object, which the dashboard reads from
`GET /api/runs/<run>/findings/<id>/evidence` and MCP `finding_get` returns. Everything is masked
and display only. The finding page shows it as a Proof card (exchanges, proof of concept,
timeline), apart from "How it was found", the model's own account, and `report.html` carries a
collapsed Evidence block per occurrence.

In the dashboard a click, `Enter`, the palette or an Overview item opens `#/finding/<id>`:

- the title with badges (severity, state, type, tool, rule), the description and facts (for
  supply-chain: package, version, scope and chain), the evidence, and the code around the finding
  (10 lines each side, the finding's line highlighted; a finding with no file and line says so);
- the fix: the deterministic one, the fix guide when it is cached, or **Generate fix guide**, which
  starts the same task as `assay report --fix-guide` for the run and shows its progress in the block;
- references (CVE, CWE, advisory) as text, never as links;
- **Notes**: choose `accepted` or `false_positive`, write the text and **Save** (the same
  `PUT /api/notes/<id>` as `assay notes set`). A note never changes state, severity or the gate;
- the other findings of the run with the same rule, and the history as a timeline. **Open** on a
  history row shows the finding in that run;
- the assistant opens on this finding: its chip is attached without sending anything, and **Ask
  about this finding** focuses the message field. Leaving the page removes the chip unless you
  added it yourself with the 💬 button or already sent it.

**Back to findings** (also `Esc` or `Backspace` outside a field) returns to the list with its
filters and scroll position. Code, evidence, fix blocks and a history of more than 10 rows scroll
inside their card and can be reached with `Tab`. An id that is not in the run shows **Finding not
found in this run**, with the runs where it does exist and **Open latest run**.

## 12. The chat assistant (`assay chat` and the dashboard chat)

The chat is a conversation about one run. **It works without configuring anything** when Claude
Code is installed and logged in: with no `hunt` block in the repository or in
`~/.assay/config.yaml`, the chat uses the `claude-code` driver with ceilings for the whole
conversation (all turns added): 15 minutes, 20 steps and `$2.00` (AD-094, the same default as
`--fix-guide`). The header of the assistant shows the live cost and the ceilings (`$0.42 of $2.00`,
`7 of 20 steps`, `3 of 15 min`, or `cost: unknown` when the driver reports no cost). The page is in
English by default and in Brazilian Portuguese with `assay web --lang pt-BR`. Without
`claude` on `PATH` and without a `hunt` block the page answers `422` ("install Claude Code and log
in, or add a hunt block", with the path of `~/.assay/config.yaml`) and `assay chat` exits `2`.

With a `hunt` block the chat uses its driver (`claude-code`, `openai` or `anthropic`) and its
ceilings as before. `codex` and `cursor` cannot serve it, because their built-in tools cannot be
switched off (AD-091). A scanned repository's `assay.yaml` can only lower the ceilings
(`max_usd`, `max_minutes`, `max_steps`); it never chooses `codex`, `cursor`, a key or a URL
(AD-092, AD-093): such a `driver` is ignored with a warning and the default applies.

```bash
uv run assay chat 2026-11-19T10-00-00Z [--repo .]   # a run id, a run folder or a findings.json
```

In the dashboard the assistant is the right-hand column: **new conversation** starts one, and the list
above the messages reopens an earlier conversation of the run (title = the first message, cut at
60 characters and masked, plus date and cost; the history, the pending buttons and the cost are
rebuilt). The agent's text streams in as it is written (`text_delta` events, replaced by the final
`text` of the turn) and is shown as Markdown by `markdown.js`: headings `#` to `###`, lists, fenced
code blocks, inline code, bold, italic and paragraphs. The renderer builds every node with
`createElement` and `textContent`; a link `[name](url)` is shown as the text `name (url)` (never an
element), HTML and images stay text, malformed or huge Markdown falls back to plain text and a code
block above 2 000 lines is cut with "(cut)". Tool calls, command output and the cost stream
live too (server-sent events).

Streaming and secrets: a delta is masked over the whole text of the turn so far, and the end of
the text that could still become a registered value (or a word the pattern pass would mask) is
held back until more text arrives or the turn ends, so a secret split across two deltas is never
shown. `text_delta` is only sent, never written to `.assay/chats/<id>.jsonl`. Drivers that send
no partial text (`openai`, `anthropic`, or the CLI without the flag) produce one `text` per turn.
The chat starts `claude` with `--include-partial-messages`; `hunt` and `--triage` do not.

What the agent can do (and nothing else):

| Tool | What it does |
| --- | --- |
| `list_findings(query)`, `get_finding(id)` | Read the run's findings. |
| `read_run_file(path)` | Read a file of that run's folder (tool logs, hunt files). Never outside the folder. |
| `read_repo_file(path, lines)` | Read a file of the scanned repository. Refused: absolute paths, `..`, symlinks that leave the repository, any `.git` or `.assay` segment in any letter case (also after resolving links), files above 200 KB. |
| `open_test_session()` | Only asks for a live test session (see below). |
| `remember_preference(text)` | Only proposes a preference for the global memory. |
| `suggest_action(kind, finding_id, label, status)` | Only records a button for you to click (see below). |
| `propose_patch(finding_id, path, unified_diff)` | Only shows a diff for you to copy; Assay never applies it. |

The output of `read_repo_file` and `read_run_file` goes through a Gitleaks pass and the Redactor
before it can reach the model provider. What goes to your provider is the run summary, your
messages and what the agent reads. No tool runs a command on your machine.

**Conversations** are written masked to `<repo>/.assay/chats/<id>.jsonl`. **Ceilings** are the
`hunt` block's `max_usd`, `max_minutes` and `max_steps`, counted from the start of the conversation
(time counts while the agent works). When one is reached, or the driver fails, the chat shows the
reason and accepts a new message only after you confirm **Continue with a new ceiling** (in the
terminal: answer `y`). A second message while a reply is running is `409`.

**The test session.** When you ask for a live test, the agent calls `open_test_session`. Nothing
starts: the page shows the request with the ceilings and **Confirm** and **Deny** buttons (the
terminal asks `Open the test session? [y/N]`). Only after you confirm do the recipe's target and the
attack box come up on an internal Docker network, as in `assay hunt` (including `run.auth`), and
the agent gets `box_exec`, `report_finding` and `target_restart`. Denying tells the agent "denied
by the user". Without a `run` recipe the agent is told why and nothing starts. Each command and its
output (cut as in `box_exec`) appears live. One session at a time for the whole server: a second
request is refused to the agent with the id of the conversation that holds it. The session closes
when you press **Close the test session** (or type `/close` in the terminal), after 10 minutes with
no activity, when a ceiling is reached, or when you leave. Closing replays every reported PoC
without any model (the hunter's rules), merges the reproduced ones into that run's `findings.json`
(`hunt/` files are written in the run folder) and shows what was reproduced and what was
discarded. Ctrl-C on `assay web` removes the session's containers, network and volumes at once,
without a replay.

**Suggested actions.** `suggest_action(kind, finding_id, label, status="")` offers a button under the
reply. `kind` is one of `test_finding` (asks for a test session, still confirmed separately),
`fix_guide` (the fix tutorial of the run, as `--fix-guide`), `mark_note` (a note on the finding,
`status` `accepted` or `false_positive` required) or `rescan` (a scan with the default options).
`finding_id` must be in the run; `label` is one line of at most 80 characters; at most 5 buttons
wait at once (a sixth is an error to the agent). **Nothing runs until you click.** The card shows a
fixed badge for the kind (`test`, `guide`, `note: accepted`, `note: false positive`, `new scan`),
the finding's title taken from the run and only then the agent's label, so a misleading label
cannot hide what the button does. **dismiss** disables a button; a new message of yours, or
opening another run, expires the pending ones. Each `action_suggested`, `action_run`,
`action_dismissed` and `action_expired` is written to the conversation log. The click is
`POST /api/chats/<id>/actions/<n>/run` (`202` with `{kind, finding_id, state, task_id?}`, `404`
unknown conversation or action, `409` already used, dismissed or expired, a task running or a
session in use, `422` the finding left the run or `fix_guide` has no driver) and
`.../actions/<n>/dismiss`; `POST .../actions/expire` expires the pending ones (the page calls it
when you open another run). A `mark_note` click writes `.assay/notes.json` with the text
"suggested by the assistant: <label>" and changes nothing else.

**Code and patches.** The 💬 of a finding shows the code around it (10 lines either side, with line
numbers and the finding's line marked; `GET /api/runs/<run>/findings/<id>/code`, same read rules
and masking as `read_repo_file`, `422` for a credentials file or a finding without file and line).
`propose_patch(finding_id, path, unified_diff)` shows a fix as a diff: one file that exists and
passes the read rules (relative, no `..`, no `.git` or `.assay`, no credentials file), `---`/`+++`
headers that name it (`a/` and `b/` prefixes allowed), a unified diff with at least one hunk, at
most 20 KB and 400 lines, at most 5 per conversation; it is masked before it is shown or stored.
The page draws it as text with one class per line (`add`, `del`, `hunk`, `hdr`, `ctx`; the `+` and
`-` stay in the text, so it is not only colour) and a **copy** button (`copied`, or the diff is
selected with "copy with Ctrl-C" when the browser refuses). **Assay never applies a patch**: there
is no route, tool or function for it, and the scanned repository's files never change because of
the chat.

**Preferences.** `remember_preference` proposes a sentence; the page shows **Save** and
**Discard** (the terminal asks `[y/N]`). Only a confirmed one is written, as a `preference`
memory (`assay memory list`), after the usual text checks.

**In the terminal.** The suggested actions are numbered choices, printed as they arrive:
`[1] Testar esta injeção (test_finding 0000000000000001) - <the finding's title>`. `/do 1` runs it
through the same function as the page's button (`Chat.run_action`; a `test_finding` still asks
`Open the test session? [y/N]` and nothing starts without `y`; `fix_guide` and `rescan` run to the
end in the terminal and report the outcome), `/skip 1` dismisses it, and a new message expires the
pending ones. A proposed patch is printed with its path and the diff as it is (the `+` and `-` in
the margin); there is no command that applies it. Every text line `assay chat` prints (answers,
labels, diffs, command output, prompts) has control characters, except newline and tab, and the C1
range replaced by U+FFFD, so an escape sequence in a diff prints as `\ufffd[2J` and cannot drive
your terminal.

**`assay chat <run> --json`** prints one JSON object per event on stdout, nothing else:
`{"seq": 1, "event": "text", "data": {...}}` (the same names and data as the page's server-sent
events: `opened`, `user`, `text_delta`, `text`, `tool_call`, `action_suggested`, `action_run`,
`patch_proposed`, `session_request`, `cost`, `status`, `error`, ...). It reads commands, one JSON
object per line, on stdin:

```json
{"type": "message", "text": "explain this", "context": [{"kind": "finding", "id": "<id>"}]}
{"type": "action", "n": 1, "do": "run"}
{"type": "session", "do": "confirm"}
{"type": "preference", "n": 1, "do": "deny"}
{"type": "continue"}
{"type": "quit"}
```

`"action"` takes `run` or `dismiss`; `"session"` takes `confirm`, `deny` or `close`; `"preference"`
takes `confirm` or `deny`; `"continue"` confirms a new ceiling after a stop. A line that is not
JSON, or has an unknown `type`, or fails (an unknown action number, a reply in flight) becomes an
`error` event and reading goes on. The end of the input ends the chat with exit `0` once the reply
in flight is done. A `test_finding` action in this mode emits `session_request` and starts nothing
until `{"type": "session", "do": "confirm"}`.

| Exit code of `assay chat` | Meaning |
| --- | --- |
| `0` | The conversation ended (`/quit`, end of input). |
| `2` | Unknown run, or the merged configuration has no usable `hunt` driver. |
| `130` | Ctrl-C (an open session is torn down without a replay). |

The chat routes (all need the cookie, and `POST`/`PUT`/`DELETE` need the exact `Origin`):
`POST /api/chats {run}` (`201`, `422`), `GET /api/runs/<run>/chats` (each conversation has `title`, `started`, `cost_usd`), `GET /api/chats/<id>` (with `title` and `usage`: cost, steps and minutes against the ceilings),
`GET /api/chats/<id>/events` (SSE), `POST /api/chats/<id>/messages` (`text` and optional `context`; `202`, `409`, `422`),
`POST /api/chats/<id>/continue`, `POST /api/chats/<id>/session/confirm|deny` (`202`, `409`),
`DELETE /api/chats/<id>/session`, `POST /api/chats/<id>/preferences/<n>/confirm|deny`.

## 13. The run logs (`assay logs`)

Every run writes a structured, masked log while it works, in `findings.run/logs/` of the run
folder. The raw `tools/<tool>.log` and `.out` files stay as they were; the log adds a line-by-line
view that can be read during the run and filtered afterwards.

### The files

- One file per source, `findings.run/logs/<source>.jsonl`: UTF-8, one JSON record per line, always
  appended, flushed per line. The sources are a closed list of 14: `scan`, `trivy`, `trivy-image`,
  `gitleaks`, `trufflehog`, `semgrep`, `codeql`, `supply-chain`, `agent-config`, `docker`, `zap`, `nuclei`,
  `triage`, `fix-guide`, `hunter`. A source has a file only when it produced a line or an event.
- A record:

  ```json
  {"ts": "2026-11-20T14:03:22.123Z", "seq": 17, "source": "semgrep", "stream": "stdout",
   "level": "info", "line": "..."}
  ```

  `stream` is `stdout`, `stderr` or `event`; `level` is `debug`, `info`, `warn` or `error`;
  `seq` grows by one per source from 1. Only `event` records may carry `event` (`start`, `end`,
  `fail`, `skip`) and `rc`; only the `hunter` carries `kind` (`box_cmd`, `box_out`, `tool_call`,
  `candidate`, `replay`, `driver`, `note`). The state of a source is its last `event`: `end` with
  `rc` 0 is `done` (Gitleaks and ZAP also count `rc` 2), `fail` or another `rc` is `failed`,
  `skip` is `skipped`, a lone `start` in a running run is `running`.
- Limits: a line is cut at 8 192 characters (` ... [+<n> chars]`); a file at 52 428 800 bytes
  ends with one `log truncated at 50 MB` record and nothing after it. ANSI sequences and control
  characters (except tab) are removed on write.
- `logs/live.json`, rewritten atomically every 2 s while a process writes:

  ```json
  {"v": 1, "pid": 4242, "host": "my-laptop", "kind": "scan",
   "started": "2026-11-20T14:03:20.001Z", "updated": "2026-11-20T14:03:22.123Z",
   "state": "running"}
  ```

  `kind` is `scan`, `hunt`, `triage` or `fix-guide`; `state` is `running`, `done` or `failed`. A
  run is in progress when `state` is `running` and `updated` is at most 10 s old. A `running`
  marker older than that whose `pid` does not exist on the same host reads as `interrupted`.
- Masking: every line goes through the run's redactor and Assay's own `mask_secrets` before it is
  written (a private key block over several lines becomes `[REDACTED]` line by line). The stdout
  of TruffleHog and Gitleaks, which prints the secret values, is never written: the log keeps their
  stderr and one `stdout withheld: <n> lines (see tools/<tool>.out)` event. At the end of the run
  the files are masked again with every value the run learned, also in a scan with static tools
  only; without Gitleaks the ledger says `secret masking limited: gitleaks not installed`. A secret
  nothing knows about that appears on stderr stays in the file until that pass, inside the target's
  `.assay/`.
- If `logs/` cannot be written, the run goes on with the same exit code, prints one warning and the
  ledger carries `live logs unavailable: <reason>`.

### Reading them

```bash
assay logs [<run>] [--repo .] [--source semgrep --source gitleaks] [--stream stderr]
           [--level warn] [--since 10m] [--json] [--list] [--follow]
```

`<run>` is a run id of `--repo`, a run folder or a `findings.json`; without it, the newest run that
has logs. The default output interleaves every source by `ts`, one line each:
`HH:MM:SS.mmm <source> [stderr|WARN|ERROR] <line>` (no mark for plain stdout). Control characters
are replaced by U+FFFD and `mask_secrets` runs again on the way out.

| Flag | Meaning |
| --- | --- |
| `--source <name>` | Only this source (repeatable); a name outside the 14 is an error that lists them. |
| `--stream <s>` | `stdout`, `stderr` or `event`. |
| `--level <l>` | From this level up: `debug`, `info`, `warn`, `error`. |
| `--since <t>` | `10m`, `90s`, `2h` before now, or an ISO timestamp (no zone means UTC). |
| `--json` | One record per line on stdout, in the shape above, and nothing else. |
| `--follow` | Print what exists, then every new line until the run ends (see below). |
| `--list` | One line per source with its state, line count and bytes; with `--json`, `{run, live, sources: [{source, status, lines, bytes, started, ended, rc, truncated}]}`. |

Exit `0`, or `2` for an unknown run, a run that has no `logs/` (`run <id> has no logs (it ran
before live logs existed)`) or a bad filter.

### Following a run: `assay logs --follow`

`--follow` prints what the logs hold and keeps printing new lines (complete lines only) until the
run ends. It works on a run started by another terminal, by the dashboard or by `assay hunt`.

| Exit | Meaning |
| --- | --- |
| `0` | The run ended `done` (also for a run that had already finished: it prints everything and exits). |
| `1` | The run ended `failed` or `interrupted`, `logs/live.json` is gone, or a source file was deleted or recreated (the reason goes to stderr). |
| `2` | Usage: an unknown run, a run without logs, a bad filter, or no run to follow. |
| `130` | Ctrl-C. |

Without `<run>`, `--follow` waits up to 30 s for a run in progress (the newest heartbeat) and exits
`2` with `no run in progress` if none appears. `--follow --json` prints one record per line and
nothing else, so a script can pipe it.

### In the dashboard: the Logs and Live tabs

- **Logs** (`#/logs?run=<id>&source=semgrep&q=timeout&stream=stderr&level=warn`): the sources of a
  run on the left (state, lines, bytes, duration), the viewer on the right. The viewer loads a
  source in pages of 1 000 lines, keeps at most 200 rows in the page whatever the size (100 000
  lines scroll smoothly), searches without regard to case with the hits marked, filters by
  stream and by level (a floor), wraps lines, jumps to the next error, copies the filtered lines
  (up to 5 000) and downloads the masked file as it is on disk. Lines are plain text: no
  markup, no ANSI.
- **Live** (`#/live`): opens the run in progress with the newest heartbeat, also one started by
  `assay scan` in another terminal. A pulsing dot and the number `1` sit next to "Live" in the
  navigation while a run is in progress (polled every 3 s, not while the browser tab is hidden).
  The tab shows each source with a live state and elapsed time, a timeline with one bar per
  source (click a bar to filter by it), the interleaved stream with "follow" and "pause", and,
  for a run with the hunter, a Hunter lane: the commands run in the box with their outputs, the
  model's tool calls, the candidates and the replays that settle them, and the engine's progress
  (steps and minutes against the ceilings). A dropped connection reopens in 1 s, 2 s, 4 s (at most
  10 s) from the byte offset of each source, so no line repeats or goes missing. The
  confirmed test session of the chat writes `live.json` with `kind: hunt` while it is open, so it
  shows here too.

The tabs read through these routes, all read-only and behind the same session cookie, `Host` and
`Origin` rules as the rest of the dashboard:

| Route | Returns |
| --- | --- |
| `GET /api/runs/<run>/logs` | `{run, live, sources: [{source, status, lines, bytes, started, ended, rc, truncated}]}` |
| `GET /api/runs/<run>/logs/<source>` | A page: `from` (byte, a line start), `limit` (1 to 5000, default 1000) or `tail` (last N lines); `{source, from, next, size, eof, lines}`; `422` for a bad range |
| `GET /api/runs/<run>/logs/<source>/download` | The masked `.jsonl` as an attachment |
| `GET /api/runs/<run>/logs/stream?source=all&from=<source>:<offset>,...` | Server-sent events: `lines {source, from, next, lines}` (at most 200 lines or 64 KB), `status`, `live`, `reset {source}` (the cursor is past the end of a recreated file), `end {state}`; `422` for a bad `from` or source, `429` past 8 open streams |
| `GET /api/live` | `{run, state, kind, started, updated}` of the run in progress, or `null` |
