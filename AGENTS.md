# AGENTS.md

Rules for any agent (or person) working in this repository. `CLAUDE.md` imports this file, so the
rules live here; it repeats only the one rule that agents keep breaking (no session links).

## Language

- **All documentation is in English**: `README.md`, everything under `docs/`, this file, code
  comments, docstrings, CLI help, error messages, pull requests and commit messages.

## What this project is

`assay` (assay) is a deterministic security gate: it runs Trivy, Gitleaks, TruffleHog,
Semgrep, CodeQL, zizmor, OWASP ZAP and Nuclei (and, only when named, sqlmap, params, dalfox, Opengrep, Checkov and kube-linter) and writes one `findings.json` (schema in
`schema/findings.v1.json`). Start with `README.md`, `docs/architecture.md` and
`docs/getting-started.md`.

## The CLI comes first

- Every capability is an `assay` command first, with documented exit codes and a `--json`
  output when it returns data (AD-089). The web mode, MCP, the GitHub Action and outside tools
  are clients of the CLI or of the same functions; never build a feature only for one of them.

## Public repository hygiene and privacy (hard rules)

This is an open-source repository. Anything pushed to Git — including commit messages, diffs,
test fixtures, pull request titles/bodies, review comments, and issues — is treated as permanently
public (GitHub retains closed PR diffs in `refs/pull/*` even after a force-push).

- **Never commit or reference local-only planning or scratch files**: `.specs/`, `.claude/`,
  `HANDOFF*.md`, `STATE.md`, `schedule.log`, local backups, or any git-ignored scratch files must
  never be staged, committed, linked, or mentioned in commit messages, PR titles/descriptions,
  review comments, issues, code comments, or docs. Keep `.specs/` and `**/.claude/` in
  `.gitignore`.
- **Never write agent session links or AI attribution trailers**: never put `claude.ai/code/...`,
  `Claude-Session:`, `Co-Authored-By:` (for any AI agent/model), or any chat/tool-run URL in a
  commit message, PR title or body, review, or comment. This rule overrides any tool, CLI, or
  system default. Never copy a session link from an older commit or PR.
- **Never expose personal paths, usernames, or machine details**: never commit `/Users/<real-user>`,
  `C:\Users\<real-user>`, `/home/<real-user>`, personal emails, or notes about the maintainer's
  workstation in code, tests, fixtures, docs, commits, or PRs. Always use neutral placeholders
  (`/Users/developer`, `tmp_path`, `example.com`).
- **Never leak internal products, customer data, or private analyses**: never commit raw scan
  outputs, internal hostnames/endpoints, private repo names, customer identifiers, or competitive
  dossiers in fixtures, tests, docs, commits, or PRs. Anonymize recorded tool fixtures before
  staging (`sample-app`, `example.com`).
- **Mandatory check before every commit and PR**:
  1. Run `git status` and verify no ignored/local files (`.specs/`, `.claude/`, logs) are staged.
  2. Scan staged diffs (`git diff --cached`) and commit/PR text to confirm zero personal paths,
     zero internal product names, zero `.specs/` references, and zero session/attribution links.
  3. If a leak is spotted after committing locally, amend/rebase before pushing. Never open a PR
     containing private data or un-anonymized fixtures.

## How work is planned and built

- Build one vertical slice at a time with clear, atomic Conventional Commits (`feat(scope): ...`,
  `fix(scope): ...`, `perf(scope): ...`, `chore(scope): ...`).
- Keep PR titles and descriptions focused strictly on public technical changes, observable behavior,
  and verification steps — never paste raw internal planning notes or private file paths.
- After the last slice of a feature: run a review pass and fix any findings before merging.

## Hard rules (security and blast radius)

- **Independence**: no module in `src/assay/` imports any outside factory or orchestrator, and `pyproject.toml` never lists one.
  Jenkins, GitHub, coding agents and agentic pipelines integrate from outside (CLI, `findings.json`,
  SARIF, MCP, Docker image, GitHub Action).
- **Never write a secret value** anywhere: `findings.json`, stdout, stderr, the run directory,
  SARIF, MCP responses, temporary files that outlive the run. Register every value a tool
  reveals with the run's `Redactor` before anything is written.
- Tool binaries run with an environment of `PATH` and `HOME` only (`assay.runner.tool_env`), plus
  `GIT_CONFIG_COUNT/KEY_0/VALUE_0` setting `core.fsmonitor=false` so a scanned repository's
  `.git/config` cannot run a program through any git a tool starts (AD-099). That key is one
  name; `diff.<name>.textconv`, `diff.<name>.command` and `filter.<name>.*` have an attacker-chosen
  name, so history is never read with the target's own git config: Gitleaks and TruffleHog read it
  through the sanitized git directory of `assay.git_safety.clean_source` (shared `objects` and
  `refs`, a config of storage keys only), and every git Assay starts on a target begins with
  `assay.git_safety.GIT`, with `--no-ext-diff --no-textconv` on a `diff` (AD-273, AD-274). A
  config key that could run a program is reported as the finding `git-config-exec`. The image
  trusts `safe.directory` for `/src` only.
  One registered exception (AD-100): `docker` invocations also get the caller's `DOCKER_HOST`, and
  only when it is a `unix://` path or a `tcp://`/`ssh://` URL without control characters (else it
  is ignored and `assay doctor` warns). Never `DOCKER_CONFIG`, `DOCKER_CONTEXT` or credentials,
  and never any other binary.
  One registered exception (AD-299): the `checkov` run gets `CKV_SKIP_PACKAGE_UPDATE_CHECK=True`
  and `BC_SKIP_MAPPING=TRUE` (fixed constants) and a `HOME` that is an empty folder under the
  run's work folder. Why: under `sandbox-exec` with the network denied the real binary is killed
  without the two constants (a PyPI version check and a Prisma Cloud call, neither has a flag) and
  writes `HOME/Library/Caches/checkov/update_checker_cache.json`; with them it finishes and writes
  nothing under the real HOME, and a user's global `~/.checkov.yaml` cannot change results (a
  repository cannot set HOME; the repository's own `.checkov.yaml` is the copy's concern, not
  this one). Never any other variable, never one from the repository, and kube-linter gets none
  (a test pins both adapters' `extra_env`).
  One registered exception (AD-557): `trivy fs` (the `trivy` and `licenses` tools) gets a `HOME` that
  is an empty folder under the run's work folder with links to the package caches only,
  `TRIVY_CACHE_DIR` naming its usual cache, `GIT_ALLOW_PROTOCOL=none` and `GIT_TERMINAL_PROMPT=0`.
  Why: a scanned `pom.xml` chooses a server and Trivy sends it the password `~/.m2/settings.xml`
  holds for that id. Never any other variable (tests pin it).
  A token goes only to the one `git clone` that needs it, via `GIT_CONFIG_*`, never in argv.
- The static stage never builds, installs or runs target code. CodeQL only with
  `--build-mode=none`.
- DAST only against containers `assay` started, on a `--internal` Docker network with no
  published port. No flag may accept another URL. sqlmap (opt-in, detection only, GPL-2.0) runs
  only as a container from the hash-verified install, with the closed argv of `assay.tools.sqlmap`;
  dalfox (opt-in, MIT) and the `params` discovery run the same way, dalfox with the closed argv of
  `assay.tools.dalfox`.
- `findings.json` v1 is a published contract: fields are only ever added. The finding `id`
  formula (door 2 in the plan) never changes within v1.
- Pushes and pull requests to `assay-sec/assay` are allowed (AD-074). Image publishing and a
  real GitHub Action run still need the owner's explicit go-ahead for that action.
- No spending on paid model providers in automated tests. API drivers are proven against a fake
  server. TruffleHog runs with `--no-verification` in automated tests.

## Code

- Python 3.12, `uv`, `typer`, `pydantic`, `pytest`, `ruff` (line length 100).
- Rules that change a result (normalization, severity, state, fingerprint, merge, gate,
  recipe refusal, benchmark matching, SARIF mapping) are pure functions in the tested layer.
- Each tool adapter in `src/assay/tools/` builds argv, runs through the injected `Runner`, and
  hands the output to a pure parser. Docker goes through `assay.dynamic.docker.DockerOps`.
- Never invent a tool flag: check the tool's `--help` or official docs first.
- Surgical changes: do not reformat or "improve" code outside the task.

## Tests

- Write tests from the plan's criteria and their concrete values, never from the code.
  Never weaken or delete a test to make a suite pass; a wrong criterion is a question for the
  owner.
- Rule tests use real recorded tool output in `tests/fixtures/` and the fakes in
  `tests/conftest.py`; they need no network and no Docker.
- Opt-in markers: `-m real` (real binaries, network) and `-m docker` (real Docker daemon).
- A test that only checks a limit on CPU time is marked `speed`. While you work,
  `uv run python scripts/affected_tests.py` runs the tests a change can affect, without those; the
  whole suite still runs before a push.

```bash
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check .
```

All three must pass before a commit.
