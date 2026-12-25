# Architecture

`assay` is a deterministic pipeline: same input, same tool versions, same `findings.json`. Rules
that change a result are pure functions; everything that touches the world (binaries, git,
Docker) goes through a `Runner` or through `DockerOps`, which tests replace.

## The path

```mermaid
flowchart TD
    A["1. CLI assay scan"] --> B["2. Checkout: local path or read-only clone"]
    B --> R{"run recipe?"}
    R -- "invalid" --> X["exit 2, nothing written"]
    B --> P["2b. Scope: paths.include/exclude + what .gitignore ignores"]
    P --> C["3. Static: Trivy, Gitleaks, TruffleHog, Semgrep, CodeQL, zizmor"]
    R -- yes --> D["4. Dynamic: --internal network, target, Trivy image, ZAP, Nuclei"]
    R -- no --> S["dynamic skipped: no run recipe"]
    C --> N["5. Normalization + merge by id + redaction"]
    D --> N
    S --> L
    N --> L["6. Coverage ledger"]
    L --> G["7. Gate"]
    G --> O["8. Atomic findings.json + run directory + summary + exit code"]
```

| Step | Module | Does |
| --- | --- | --- |
| 1 | `assay/cli.py` | parses flags; a usage error is one stderr line and exit `2`; SIGTERM is an interruption with no file |
| 1 | `assay/config.py` | `assay.yaml` (pydantic, unknown keys refused) and `ScanOptions`; a flag wins over the file |
| 2 | `assay/checkout.py` | local path as is; git URL: full `git clone` into `assay-checkout-*` outside the cwd, checkout of `--ref`, `chmod a-w`, removal in `finally` |
| 2-3 | `assay/scope.py` | the scan scope: `paths` layers merged, the paths the repository's own `.gitignore` files ignore, and one pure rule (`Scope.in_scope`) every adapter translates for its tool |
| 3 | `assay/tools/agent_config.py`, `assay/agent_config/` | the static `agent-config` stage: `discover` (verified paths, links refused), `readers` (bounded JSON, TOML and frontmatter), pure rules in `mcp`, `text`, `hooks`, `claude_settings`, `policy` (the operator's MCP allowlist); `analyze` is shared with `assay inventory` (`inventory` renders text and CycloneDX 1.6); reads files only |
| 3 | `assay/tools/controls.py`, `assay/controls/` | the opt-in static `controls` stage (app-controls S3a): `catalogue` (closed data, ids `CTRL-<ASVS id>-<n>`), `detect` (pure framework detection), `checks_ratelimit`, `checks_password`, `checks_transport`, `checks_iac` (pure checks over a bounded `Repo` view), `verdict` (pure: combines a check, the CodeQL and Semgrep findings of the run and the accept list into `passed`, `failed` or `unknown`), `trust` (head-config-trust for `controls.*`); `stage` is the only module that reads files (bounded, links refused); runs after CodeQL and Semgrep; writes the additive `controls` block; reads files only |
| 3 | `assay/tools/*.py` | one adapter per tool: builds argv, runs it, and a pure parser turns the output into `Finding`s |
| 4 | `assay/dynamic/recipe.py` | loads the compose file, refuses an unsafe recipe, checks that `base_url` names a service, rewrites the compose file isolated |
| 4 | `assay/dynamic/sqlmap_stage.py` | opt-in (`--tools sqlmap`): after ZAP, one container per target from the URLs ZAP exported, on the same internal network; applies the caps and writes the ledger (`ran`, or `failed: incomplete: ...`) |
| 4 | `assay/tools/sqlmap.py` | pure: the closed argv and `check_argv`, `select_targets`, `parse_output` (unknown format is a `ValueError`), findings and the PoC; `merge.link_sqli` joins a ZAP or Nuclei CWE-89 finding at the same place |
| 4 | `assay/controls/probes/`, `assay/dynamic/probes_stage.py` | app-controls S3b: after ZAP, Nuclei and sqlmap, closed probes (login rate limit, weak passwords, user enumeration, HSTS, `.git`, logout) run in a throwaway container on the same internal network through a stdlib probe program (`agent`); pure `discover`, `judge` and `merge` decide; findings are replayed by `assay.hunt.replay` with no model; every request is in the ledger `controls/probes/ledger.json`; `controls.probes: false` turns them off, an untrusted recipe skips them; access-probes adds the second-account BOLA, JWT tamper and CORS probes (`access`, `accesslib`, `controls.access`) |
| 4 | `assay/dynamic/stage.py` | pull → internal network → up → readiness → Trivy image → login (`run.auth`, `dynamic/login.py`) → ZAP (plan from `dynamic/zapplan.py`), Nuclei → logs → down |
| 5 | `assay/scope.py` (`filter_findings`) | a finding whose file is out of scope is dropped even if the tool reported it; counted per tool in the ledger `scope` |
| 5 | `assay/merge.py`, `assay/severity.py`, `assay/model.py` | normalized severity, stable id, duplicates merged |
| 5 | `assay/redact.py` | every secret value found is registered and masked in everything written |
| 6–7 | `assay/scan.py`, `assay/gate.py` | ledger per (tool, `kind`) and the exit-code decision |
| 8 | `assay/output.py` | validates against `schema/findings.v1.json`, writes via a temporary file + `os.replace`, builds the run directory |

## One-way doors

Decisions that are hard to reverse. The main ones:

- **One writer path for `findings.json`** (AD-210): a command that changes an existing file (the
  hunter, the triage, `explain-attack`) goes through `assay.findings_io.locked_update`: an exclusive
  `flock` on `findings.json.lock` (0600, 10 s wait), a re-read of the current file, a change limited
  to the keys that writer owns, schema validation, then a temporary file, fsync and rename that
  keeps the file mode. The scan creates the file with `findings_io.write_document`. A suppression,
  state change or another writer's result made during a long model turn is never reverted. Where
  `flock` is not supported (some NFS mounts) the writer stops with a clear error.
- **`findings.json` contract** (`schema_version: 1`): within v1 fields are only added.
- **Finding identity**: `id = sha256(kind + "\n" + key)[:16]`. Keys: sca
  `lockfile, package, advisory`; image `image, package, advisory`; secret `path, line, commit|HEAD`;
  sast/iac `path, rule_id, line`; dast `method, URL path, parameter, rule_id`. Never the secret.
- **Dynamic network**: one `--internal` network per run; the recipe's `ports` are ignored.
- **Run directory**: `<output without .json>.run/` with `tools/<tool>.out|.log`,
  `target/<service>.log` and `dast/urls.txt`. `findings.run/logs/<source>.jsonl` and `findings.run/logs/live.json` hold the
  structured log (`assay.runlog`): one masked JSON record per line, written while the run works,
  kept across the final swap of the directory (`output.write_run_dir`) and masked once more at
  the end (`rundir_mask.mask_run_dir`). Read with `assay logs` and, in the dashboard, by the Logs and
  Live tabs (`assay.web.routes_logs`: pages by byte offset, a multiplexed SSE stream resumed by
  offsets, `/api/live`).
- **Independence**: no module imports any outside factory or orchestrator; integrations come from outside, through the published ports.

## The global folder and the memory

`assay.home` owns `~/.assay/` (or `$ASSAY_HOME`): `0700` on every run, files `0600`.
`assay.globalconfig` reads `~/.assay/config.yaml` and holds the pure merge `flag > repo > global >
default` (`effective_config`, `merge_hunt`); the limits (AD-092) are that a repository's
`hunt.api_key_env` and non-loopback `hunt.base_url` are dropped (only global or flags set them) and
its `max_usd`, `max_minutes`, `max_steps` can only lower the global ones. Caches live in
`~/.assay/cache/` (AD-090; `$ASSAY_CACHE_DIR` wins). `assay.memory.rules` is the pure core of the
learning memory (structured fields only, text rules, scope matching, the untrusted-data block);
`assay.memory.service` connects it to a run (brief, hunter, triage) and `assay.cli_memory` is the
`assay memory` command. `assay.alerts` keeps the registry of scanned projects in
`~/.assay/projects/` (AD-261): `snapshot` is the pure builder, `registry` the only module that
reads or writes it, `capture` ties it to a scan; see [alerts.md](alerts.md).

`assay.installer` reads `src/assay/tools/manifest.json` (versions, release URLs, sha256, hashed
requirements for Semgrep, GuardDog, zizmor and Checkov; Opengrep and kube-linter are raw binaries, Opengrep with a pinned rule set) and installs into `~/.assay/tools/`; the download, the hash
check and the safe tar extraction are separate functions, and the network and processes are
injected. `assay.tools.locate` resolves a tool to `~/.assay/tools/bin/` first, then `PATH`
(`run_binary` uses it; the scan ledger notes which). `assay.doctor` builds the report behind
`assay doctor`. `assay.wizard` (`assay config`) and `assay.init_wizard` (`assay init`) are the
setup wizards: detection and file content are pure, the recipe test reuses `TargetStack`.

## Security rules of `assay` itself

- Tool binaries run with an environment of `PATH` and `HOME` only: no token from the shell reaches a scanner.
  The one exception is `DOCKER_HOST`, passed to `docker` only when it is a valid `unix://`, `tcp://` or `ssh://` value (AD-100).
- A scanned repository's own git config never runs a program (AD-273, AD-274). History is read
  only through a sanitized git directory built by `assay.git_safety`: its `.git` links the target's
  `objects` and `refs`, copies `HEAD`, `packed-refs` and `shallow`, and has a config of its own with
  the storage keys only, so `diff.<name>.textconv`, `diff.<name>.command`, `filter.<name>.*` and
  every other key are never read by the git that Gitleaks and TruffleHog start (a key with an
  attacker-chosen name cannot be overridden by `GIT_CONFIG_*`). The keys that could run a program
  (a closed list) are reported as the finding `git-config-exec` (kind `iac`), one per config file,
  high when a key has no ordinary use in a checkout (`diff.*.textconv`, `diff.*.command`,
  `diff.external`, `core.sshCommand`, `core.fsmonitor` set, `filter.<name>.*` except `lfs` running
  git-lfs, `include.path` outside the repository, `protocol.ext.allow`, `uploadpack.packObjectsHook`,
  `gpg.program`, a `!` alias, a URL-scoped `credential.<url>.helper`) and medium for ordinary tooling
  (`core.hooksPath`, `core.pager`, `core.editor`, `credential.helper`, `filter.lfs.*` running git-lfs,
  merge and tool commands), so an LFS or husky checkout does not fail `--fail-on high`. Key names
  are printed without a credential in a subsection (`<redacted-subsection>`). A linked worktree's
  detached HEAD is carried as a ref file (`refs/assay-worktrees/<name>`), data only. A target with
  a `.git` that git refuses (dubious ownership) fails the history tools with the cause and the fix
  (mount at `/src` or add `safe.directory`), and a Gitleaks run that scans 0 commits of a
  repository that has history fails instead of reporting a clean result. Every git
  Assay starts itself uses `assay.git_safety.GIT` (`core.fsmonitor=false`) and, for `diff`,
  `--no-ext-diff --no-textconv`. The image trusts `safe.directory` for `/src` only.
- The GitHub token goes only to `git clone`, through `GIT_CONFIG_*` variables (never in argv).
- Semgrep reads rule files that `assay install` pinned in `semgrep-rules.lock` and verifies their
  sha256 before every run (`assay.rules`); CodeQL runs the `security-extended` suite of each
  language pack. A repository's `assay.yaml` can only broaden both (AD-296 to AD-298).
- The static stage does not compile, install dependencies or run target scripts; CodeQL runs
  only with `--build-mode=none`, and only for languages whose extractor declares that mode.
- Clone error messages carry no user, password or token.
- A secret value is read from the tool's report, registered with the `Redactor` and dropped;
  the temporary report is deleted and the work directory removed at the end.
- DAST only against containers `assay` itself started; no flag accepts another URL.
- The run recipe's compose file is checked by an **allow-list** (`recipe.validate_compose`): a
  service key or top-level key that is not named is refused, and every path-bearing value
  (`build` context and `dockerfile`, `env_file`, `secrets` and `configs` `file`) must resolve inside
  the scanned folder with symlinks followed and no variable interpolation. `build.additional_contexts`,
  `ssh`, `secrets`, `network`, `device_cgroup_rules`, `cgroup_parent`, `runtime`, `sysctls`, `gpus`
  and `host-gateway` addresses are refused (AD-269).
- **Recipe trust** (AD-270, AD-560): in every `assay scan`, a recipe from the scanned repository (its
  own `assay.yaml`, or a `--config` file inside the target) is that repository's code and is not used;
  the dynamic tools are `skipped: untrusted recipe` and `run.repo_config.ignored` says so. `--config`
  outside the target is trusted; `--trust-repo-recipe` is the operator's explicit choice, recorded in
  a pull-request scan. `scan --hunt` needs the same flag; `assay hunt`, `retest` and the chat's live
  session are explicit requests to start the target.
- **Not re-checked** (AD-271): a tool that `ran` in the baseline and is not `ran` now leaves the
  baseline's findings of that tool open (never Fixed); one at or above `fail_on` fails the gate
  (exit 1) with `N finding(s) of <tool> not re-checked: <tool> did not run in this scan`, the mirror
  of the safe-failure rule for a baseline that could not run. The recipe's `auth.exclude` patterns
  and sqlmap caps are written to the coverage notes (AD-272).

## What Semgrep and Opengrep skip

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

## Hidden parameters and the dalfox check (`--tools params,dalfox`)

Both run only in containers on the run's `--internal` network (the host has no route there). `assay.params`
is stdlib only: the same file holds the rules (candidate names, batches, baseline jitter, marker reflection,
bisection, the replay verdict) and the program a throwaway container runs. `assay.dynamic.params_stage` and
`assay.dynamic.dalfox_stage` apply the caps and the ledger; `assay.dynamic.volume_run` is the read-only
volume mechanism of sqlmap (AD-195). dalfox's closed argv is checked by `assay.tools.dalfox.check_argv`; its
output is parsed by a pure function, and `assay.merge.link_xss` groups its finding with a ZAP CWE-79 alert.

## Finding states

```mermaid
stateDiagram-v2
    [*] --> confirmed : verified credential (TruffleHog) / version with a known CVE (Trivy)
    [*] --> needs_validation : SAST, IaC, DAST, unverified secret
    needs_validation --> rejected : only a verifier, in a future feature
    needs_validation --> confirmed : only a verifier, in a future feature
```

## The evidence block (`finding.grounding`)

Every finding written by `assay scan` or `assay hunt` carries `grounding`, an evidence block that
code computes (`assay.grounding`), never a model. It says how the location was found, whether a
PoC replayed, which tools report the finding, which lexical hints sit near the line, and what is
still unknown. It is **advisory, never a verdict**: `state`, `severity`, the gate, the exit
codes, SARIF and `assay pr-comment` do not read it (a test greps their source), and an older run
has no block and every reader shows `not computed` instead of recomputing it.

Closed vocabularies (every string in the block is one of these, an integer, a boolean or a tool
name; no text of the target):

- `location.resolution`: `tool`, `exact`, `approximate`, `reported`, `none`
- `advisory.status`: `supported`, `partial`, `insufficient` (never `confirmed`; that word is
  reserved to a tool or a verifier)
- `advisory.confidence`: `high`, `medium`, `low`
- hint labels (`sast` and `iac` only): entry_point `http_route`, `cli_arg`, `env_read`; source
  `request_param`, `file_read`, `user_input`; sink `sql_exec`, `shell_exec`, `file_write`,
  `deserialize`, `template_render`, `outbound_request`, `dynamic_eval`; mitigation
  `parameterized_query`, `escape_call`, `path_normalize`, `allowlist_check`
- gap codes: `no_poc_replay`, `single_tool`, `location_unchecked`, `location_approximate`,
  `no_source`, `no_signal_table`, `no_entry_point_hint`, `no_sink_hint`,
  `mitigation_hint_present`, `snippet_ambiguous`, `snippet_unmatched`, `no_snippet`,
  `source_missing`, `snippet_partial`

Where it is shown: `assay insight` finding detail (text: `evidence: <status>/<confidence>
(advisory)` and `gaps:`; `--json`: the whole block) and overview, the HTML report (`Evidence
(advisory)`, in English and pt-BR), the web finding page (a chip with the confidence and the gaps)
and the chat tools. The chat, the fix guides and the hunter repeat `GROUNDING_RULES`
(`assay.grounding.prompt`): the block is authoritative, a path or line is cited only if it is in
the block, the finding or a tool result, gaps are named as not established, and text of the
repository, the logs and the target is untrusted data. The hunter is also told to quote the
vulnerable lines exactly in `snippet` of `report_finding`, so Assay can find the real line; only
the hunt session's own endpoint takes `snippet` (the external MCP server and the chat tools
neither take nor advertise it). Hints are lexical and the repository controls them: a string or
a trailing comment can add or hide a label, so a hint is a pointer for a reader, never a proof;
a line over 4000 characters carries none. A stored block is read back through a closed
vocabulary: a value outside it prints as `evidence: not computed`.

`finding.snippet_fp` (`sf1:` + 16 hex, `sast` and `iac` only, never for a secret, a credential
CWE, a rule id or title that names a credential, a credential file such as `.env` or `*.pem`, or
a window that assigns to a credential-looking name) is a second key for the baseline and for suppressions; it never changes the finding `id`.

Local only: the block is computed on the machine that ran the scan and nothing in it sends or
publishes anything. Clean room: the idea comes from a written description of a third-party
project; its code, catalogs and prompt text were not read, run or copied, and the signal table
and the rules text are Assay's own.

## Tests

- **Rules** (`uv run pytest`): no network or Docker, real recorded output in `tests/fixtures/`
  and a `FakeRunner`/`FakeDocker` standing in for the binaries.
- **Real** (`-m real`): Trivy, Gitleaks, TruffleHog, Semgrep, CodeQL and a real Juice Shop clone.
- **Docker** (`-m docker`): the internal network has no route to the internet, and nothing is left after a scan.

## The hunter (session, attack box, drivers, replayed PoC, ceilings)

`assay hunt <findings.json>` reads a finished scan and its run directory, opens a session and lets an
agent run commands where only the target is reachable:

```mermaid
flowchart LR
    H["assay hunt"] --> S["session: --internal network"]
    S --> T["target (run recipe)"]
    S --> B["attack box: no caps, /repo and /run read-only"]
    H --> E["loopback MCP endpoint 127.0.0.1 + bearer token"]
    C["claude -p, built-in tools off"] -->|"box_exec, report_finding, target_restart"| E
    E --> B
    B --> T
```

- The model gets three tools and nothing else; none takes an address. `assay hunt` reads the CLI's
  `init` message and refuses the driver (exit `2`) if it lists any other tool.
- sqlmap in the scan (opt-in, AD-188) is detection only: `check_argv` accepts a closed list of 15
  flags as whole tokens (so `--dump-a` is refused too) and a URL under `run.base_url`; the
  container has no capabilities, a read-only root, one CPU, runs as `nobody` and is removed (with
  its volume) after each target; the host runs
  only `docker`. A PATH sqlmap is never used, only the hash-verified install.
- The box (`docker/attack-box/Dockerfile`) has curl, python3, jq, sqlmap, ffuf, nuclei and
  semgrep, no capabilities, CPU, memory and process limits, and no route out. Every binary,
  pip package and nuclei template set in it is fixed by a hash or commit written in our source;
  its recipe digest is a label, and `assay install --images` or a hunt start rebuilds an image
  whose label is older (`assay doctor` shows `stale`; a failed rebuild keeps the old image and
  writes a ledger warning). The brief lists the tools from `/opt/assay/box-tools.json`. Wordlists are not in
  the image: when `~/.assay/wordlists/` (or the directory in `~/.assay/config.yaml`) exists, it is
  mounted read-only at `/usr/share/wordlists` (AD-097); a scanned repository cannot choose it.
- `hunt/commands.log` and `hunt/transcript.jsonl` in the run directory are masked; the hunter
  entry in the coverage ledger (`kind: hunt`) records driver, model, cost and counts.
- `report_finding` validates the candidate (`assay.hunt.candidate`): title, schema kind and severity,
  CWE, a code location or a method, URL (inside `run.base_url`) and parameter, a description and a
  PoC of at most 20 000 characters; otherwise `rejected: <field>`; at most 20 candidates.
- After the agent stops, every candidate is replayed without any model (`assay.hunt.replay`): the PoC
  `sh` script runs in a fresh attack box with `TARGET_URL`, first with the target stopped (it must
  fail), then against a recreated target (it must exit 0), 120 s each. Reproduced candidates become
  `needs_validation` findings with `sources: [{tool: hunter}]` and `poc: {path, replayed: true}`,
  or join the existing finding with the same id. The rest are counted as `discarded`; their PoC
  and replay log stay in `hunt/pocs/` and `hunt/replays/`.
- Ceilings (`assay.hunt.caps`, independent of the driver): `max_usd`, `max_minutes`, `max_steps`. A
  step never starts at or above the cap; a reached ceiling still replays the accepted candidates
  and records `reason: budget reached | time limit reached | step limit reached`.
- Drivers (`hunt.driver`): `claude-code` goes through the loopback endpoint above; `openai` and
  `anthropic` are one agent loop (`assay.hunt.agent`) on the official SDKs that takes the tool
  definitions from the same endpoint module; `codex` is refused because it cannot be limited to the
  three tools. Providers and settings: [integrations/providers.md](integrations/providers.md).
- Entry points: `assay hunt`, `assay scan --hunt` (the scan writes `findings.json`, then the hunt runs
  on it; for a git URL the hunt re-clones the analyzed commit), `assay bench --hunt`, and the hunt
  tools of `assay mcp` for an agent you run yourself (`ledger: driver external`).

## Web mode (`assay web`, `assay chat`)

`assay web <repo>` serves a local dashboard; `assay chat <run>` is the same chat in the terminal
(AD-089: the CLI and the page are clients of the same functions).

The page is three columns (runs, findings, assistant; static files only, widths set through the
CSSOM so the CSP stays `style-src 'self'`). The chat needs no `hunt` block: without one it runs
`claude-code` with per-conversation ceilings (AD-094). Streaming text goes through
`assay.chat.stream.DeltaMasker`, which masks over the accumulated turn and holds back a possible
secret prefix; `text_delta` events are sent but never stored. Context chips (`assay.chat.context`)
and the code excerpt (`assay.chat.code`, `GET /api/runs/<run>/findings/<id>/code`) reuse the
confined, masked reads of `assay.chat.files`.
Suggested actions and patches (`assay.chat.actions`) are records the agent proposes: `suggest_action`
(`test_finding`, `fix_guide`, `mark_note`, `rescan`; at most 5 pending) becomes a button that runs
only through `Chat.run_action` on a click (the page's route and `/do n` of `assay chat` call the same
function; `test_finding` still waits for the session confirmation), and `propose_patch` shows a masked
one-file diff to copy. Nothing in the code applies a patch. Dashboard texts come from
`assay.web.i18n` (English, pt-BR with `assay web --lang`) through `GET /api/ui`.

```
browser --- 127.0.0.1 only, one-time token -> cookie, Host/Origin checks, CSP --- assay.web.app
   |                                                      |
   |  runs, diff, notes (assay.runs, assay.notes)         +-- routes_actions: scan, triage, fix guide (one task at a time)
   |  SSE of a task or of a conversation                  +-- routes_chat: thin routes over assay.chat.engine
   v
assay.chat.engine.ChatHub  (conversations of one repository, one test session)
   |-- Chat: one reply per user message = one hunt driver run (assay.hunt drivers, ceilings)
   |         over the chat tools (assay.chat.tools); events -> SSE and .assay/chats/<id>.jsonl (masked)
   |-- assay.chat.files: confined reads (relative, no .., no symlink out, no .git/.assay, 200 KB)
   |-- assay.chat.sessions.SessionManager: request -> user confirms -> HuntSession (the hunter's
   |         target + attack box on an internal network) -> box tools -> close: replay_all + write_result
   `-- ctx.shutdown_hooks: Ctrl-C stops replies and tears the session down
```

Decisions that bind it:

- **The agent only asks.** `open_test_session` and `remember_preference` register a request; the
  session and the memory exist only after the user confirms on the page or at the terminal prompt.
- **The tools are fixed per reply.** A reply gets the read tools; once a session is open the next
  reply gets the read tools plus `box_exec`, `report_finding` and `target_restart`. Conversation
  history travels in the brief (the drivers are single-shot), so any driver works.
- **Ceilings are the conversation's**, not a reply's: steps, budget and active time count from the
  start or the last confirmed continue; a reached ceiling blocks the chat and closes the session.
- **Reads are masked before they leave:** every read output passes a Gitleaks pass over a temporary
  copy and the Redactor; the conversation file is swept again after each reply.
- **One session at a time** per server; it lives in memory, so a server restart ends it.
- The chat engine and the session manager import nothing from `assay.web`; the page is a client.
