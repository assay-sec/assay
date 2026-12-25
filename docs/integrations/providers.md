# Hunter providers

`assay hunt` (and `assay scan --hunt`) lets an LLM agent look for what the scan missed, inside an attack
box that can reach only the target. You choose which model does the work with the `hunt` block of
`assay.yaml`. Five drivers exist. For the hunt, each driver that can serve it gives the model the
same three tools (`box_exec`, `report_finding`, `target_restart`) and nothing else; `codex` and
`cursor` cannot be limited to those tools and are refused for the hunt, the triage and the planned
chat. They serve only the text task `--fix-guide`, inside the runtime box (see below).

| Driver | Talks to | Cost known from | Status |
| --- | --- | --- | --- |
| `openai` | any OpenAI-compatible chat API: OpenRouter, Ollama, LM Studio, vLLM, LiteLLM, OpenAI | the provider (OpenRouter reports it) or `price` | works; proven against a fake server and a real local model (Ollama, below) |
| `anthropic` | the Anthropic Messages API | `price` | works; proven against a fake server only |
| `claude-code` | the `claude` CLI, headless | the CLI (`total_cost_usd`) | works; run for real once, on an nginx target |
| `codex` (experimental) | the `codex` CLI, in the runtime box | none | `--fix-guide` only; refused for the hunt (exit `2`) |
| `cursor` (experimental) | `cursor-agent`, in the runtime box | none | `--fix-guide` only; refused for the hunt (exit `2`) |

A hunt also needs a `run` recipe (the compose file that starts the target), exactly as the DAST
stage does. See [getting started](../getting-started.md#6-assayyaml-and-the-dast-recipe).

### A target that needs a login

When the recipe has `run.auth` ([getting started, 6.1](../getting-started.md#61-logging-in-runauth)),
`assay hunt` and the MCP `hunt_start` check it exactly as `assay scan` does (a `header` variable
that is unset or not a `Name: value` line exits `2`, naming it, before any container). Once the
target is ready, and before any model call, they log in for every declared identity (`user`, and
`admin` when declared); a failed login is `hunter: failed, login failed: <reason>` and the model is
never called. The attack box gets `ASSAY_AUTH_<IDENTITY>_HEADER` (a ready `Name: value` header) and,
only for `method: login`, `ASSAY_AUTH_<IDENTITY>_USERNAME` and `_PASSWORD`. The brief lists the
identities and the variable names, never the values, and the `hunter` ledger entry carries the note
`auth: <method>, identities: user[, admin]`. `target_restart` logs in again. Every value is masked
in `hunt/`, `findings.json` and stdout.

## The `hunt` block

```yaml
hunt:
  driver: openai            # openai | anthropic | claude-code | codex | cursor
  model: qwen3-coder:30b    # the provider's model name
  max_minutes: 30           # wall-clock ceiling
  max_steps: 80             # ceiling on model steps (tool calls the agent makes)
  max_usd: 5                # spend ceiling
  base_url: http://localhost:11434/v1   # openai, anthropic only
  api_key_env: OPENROUTER_API_KEY       # openai, anthropic only
  price:                    # openai, anthropic; claude-code (estimate only); US$ per million tokens
    input_per_mtok: 0.5
    output_per_mtok: 1.5
```

Unknown keys are refused. Every key can be overridden for one run by a flag of the same name
(`--driver`, `--model`, `--max-usd`, `--max-minutes`, `--max-steps`); a flag wins over the file.
`base_url`, `api_key_env` and `price` have no flag.

| Key | `openai` | `anthropic` | `claude-code` | `codex`, `cursor` |
| --- | --- | --- | --- | --- |
| `driver` | required | required | required | required |
| `model` | required | required | required | required |
| `max_minutes` | required | required | required | required |
| `max_steps` | required | required | required | required |
| `max_usd` | when cost is known or the endpoint is remote (below) | required | required | refused (cost is not reported) |
| `base_url` | optional; default `https://api.openai.com/v1` | optional; default `https://api.anthropic.com` | not allowed | not allowed |
| `api_key_env` | optional (local servers need no key) | optional; default `ANTHROPIC_API_KEY` | not allowed | optional (a login file is used when there is none) |
| `price` | see below | required | optional (only for the progress estimate) | not allowed |

A missing or wrong key is a usage error: exit `2`, one line naming what is wrong, before any
container starts or any model is called.

### The three ceilings

- `max_minutes` and `max_steps` always apply, for every driver.
- `max_usd` applies whenever the cost is known. A step never starts once the spent amount reaches
  the cap. When the cost is not known there is no dollar stop, only time and steps.
- Where the cost comes from: `claude-code` reports it itself and is also started with
  `--max-budget-usd`; the `openai` driver uses the cost the provider reports (OpenRouter returns it
  per call) and otherwise tokens times `price`; the `anthropic` driver uses tokens times `price`.
- Progress lines: `claude-code` only reports its real cost in its last event, so until then the
  `progress:` lines say `cost unknown`. When `price` is set, they show `cost ~$0.12 est.`, tokens
  seen so far (fresh and cache-written input, and output; cache reads are not counted, so it is a
  rough figure) times `price`. The cap, the final line and the ledger always use the real cost.
- `price` is `input_per_mtok` and `output_per_mtok`, US$ per million tokens. It is required for
  `anthropic` and for `openai` against a non-local `base_url` whenever `max_usd` applies, so a paid
  endpoint cannot run with an unmeasurable spend. A local model (`localhost`, `127.0.0.1`,
  `host.docker.internal`, `*.local`) needs no `price`; leave `max_usd` out and only time and steps
  limit it. `max_usd` is required for `openai` when a `price` is set or the `base_url` is remote.
- A hunt that stops at a ceiling is not a failure: the ledger entry says `budget reached`,
  `time limit reached` or `step limit reached`, and the candidates already accepted are still
  replayed.

### Keys

A key is read only from the environment variable named in `api_key_env`. It is never written to
`assay.yaml`, `findings.json`, the run directory, SARIF or the terminal. Set `api_key_env` and a
non-loopback `base_url` in `~/.assay/config.yaml` (`assay config`) or by flag: a scanned
repository's own `assay.yaml` cannot choose them (AD-092) and they are ignored with a warning, so a
pull request cannot send your key to a server of its choosing. The `openai` driver never
reads `OPENAI_API_KEY` on its own: name the variable you mean. If the named variable is unset or
empty, `assay` exits `2` before doing anything.

## `openai`: any OpenAI-compatible API

One driver covers every server that speaks `/v1/chat/completions` with tool calls. The model must
support tool calls; otherwise the hunt ends with `failed: model does not support tool calls`.

| Server | `base_url` | Key |
| --- | --- | --- |
| Ollama | `http://localhost:11434/v1` | none |
| LM Studio | `http://localhost:1234/v1` | none |
| vLLM | `http://localhost:8000/v1` | none, unless started with `--api-key` |
| LiteLLM proxy | `http://localhost:4000` | the proxy key, if set |
| OpenRouter | `https://openrouter.ai/api/v1` | `OPENROUTER_API_KEY` |
| OpenAI | omit (default `https://api.openai.com/v1`) | `OPENAI_API_KEY`, named explicitly |

Local (Ollama), no cost, only time and steps limit it:

```yaml
run:
  compose: docker-compose.yml
  base_url: http://web:3000
  ready: {path: /, status: 200, timeout_s: 180}
hunt:
  driver: openai
  model: qwen3-coder:30b
  base_url: http://localhost:11434/v1
  max_minutes: 30
  max_steps: 80
```

Local with a price, to cap the notional spend (LM Studio):

```yaml
hunt:
  driver: openai
  model: qwen3-coder-30b
  base_url: http://localhost:1234/v1
  max_minutes: 30
  max_steps: 80
  max_usd: 2
  price: {input_per_mtok: 0.2, output_per_mtok: 0.6}
```

OpenRouter (the provider reports the cost of every call):

```yaml
run:
  compose: docker-compose.yml
  base_url: http://web:3000
  ready: {path: /, status: 200, timeout_s: 180}
hunt:
  driver: openai
  model: anthropic/claude-sonnet-4.5
  base_url: https://openrouter.ai/api/v1
  api_key_env: OPENROUTER_API_KEY
  max_minutes: 30
  max_steps: 80
  max_usd: 5
  price: {input_per_mtok: 3, output_per_mtok: 15}
```

OpenAI:

```yaml
hunt:
  driver: openai
  model: gpt-4.1
  api_key_env: OPENAI_API_KEY
  max_minutes: 30
  max_steps: 80
  max_usd: 5
  price: {input_per_mtok: 2, output_per_mtok: 8}
```

vLLM and LiteLLM follow the same shape: set `base_url` to the server, `api_key_env` if it asks for
a key, and a `price` only if you want a dollar cap. Prices above are examples, not quotes: use your
provider's current rates.

## `anthropic`: the Messages API

```yaml
run:
  compose: docker-compose.yml
  base_url: http://web:3000
  ready: {path: /, status: 200, timeout_s: 180}
hunt:
  driver: anthropic
  model: claude-sonnet-4-5
  max_minutes: 30
  max_steps: 80
  max_usd: 5
  price: {input_per_mtok: 3, output_per_mtok: 15}
  # api_key_env: ANTHROPIC_API_KEY   # the default; name another variable to change it
```

`max_usd` and `price` are both required. `base_url` defaults to `https://api.anthropic.com`; set it
to reach a gateway.

## `claude-code`: the Claude Code CLI, headless

```yaml
run:
  compose: docker-compose.yml
  base_url: http://web:3000
  ready: {path: /, status: 200, timeout_s: 180}
hunt:
  driver: claude-code
  model: sonnet
  max_minutes: 30
  max_steps: 80
  max_usd: 5
```

`assay` starts `claude -p` with its built-in tools turned off (`--tools ""`), no settings sources, no
slash commands, no session persistence and `--max-budget-usd` set from `max_usd`. The CLI reaches
the hunt through a loopback MCP endpoint on `127.0.0.1` behind a random bearer token that exists
only for this hunt. `assay` reads the CLI's `init` message and refuses the driver (exit `2`) if it
lists any tool other than the three `assay` tools. The CLI sees only `PATH`, `HOME`, `USER`, `LOGNAME`;
no key is needed because it uses your own Claude Code login, and `api_key_env`, `base_url` and
`price` are refused. The `claude` executable must be on `PATH`. Which plan or key it bills is the
CLI's own configuration, outside `assay`.

## Which driver serves which task

| Task | `claude-code` | `codex` | `cursor` | `openai` | `anthropic` |
| --- | --- | --- | --- | --- | --- |
| `hunt` | yes | no | no | yes | yes |
| `triage` | yes | no | no | yes | yes |
| `fix-guide` | yes | yes | yes | yes | yes |
| `chat` | yes | no | no | yes | yes |

The `hunt` block is shared by the hunt, `--triage` and `--fix-guide`. A driver that does not serve
the task exits `2` before any container starts or any model is called.

## The default for `--fix-guide`

With no `hunt.driver` in a flag, the repository file or `~/.assay/config.yaml`, `--fix-guide` uses
`claude-code` when `claude` is on `PATH`: model `sonnet` (a Claude Code alias), `max_minutes: 15`,
`max_steps: 20`, `max_usd: 2.00`. Assay prints how many groups it will ask for and that the spend
is billed to your Claude Code plan, and prints `ledger: driver: claude-code (default)`. Any of
`hunt.model`, `max_usd`, `max_minutes` or `max_steps` set without a driver overrides only that
default. Without `claude` on `PATH` it exits `2` and lists `claude-code`, `codex`, `cursor`,
`openai` (Ollama included) and `anthropic`. The hunt and the triage have no default driver.

## `codex` and `cursor`: text tasks in the runtime box

Codex CLI 0.163 and Cursor Agent have no way to remove their built-in tools (shell, file reads,
`apply_patch`, web search), so Assay never lets them run on your machine: a prompt-injected brief
could make them read `~/.ssh/config`. For `--fix-guide`, which gives the model no tools of
Assay's, they run inside the **runtime box**.

**Experimental.** Both drivers print a one-line notice on stderr and stay experimental until a real,
owner-approved run proves them: the tests use a fake runtime inside the real box, never Codex or
Cursor with a model. A scanned repository's `assay.yaml` cannot select `driver: codex` or
`driver: cursor` (they copy your login or key into a box): such a value is ignored with a warning,
and only `~/.assay/config.yaml` or `--driver` selects them (AD-093, like AD-092).

The box is a disposable container of the local image `assay-runtime-box:0.2.0`. Build it once
(about 1.2 GB; the base image is pinned by digest, Codex CLI 0.163.0 is installed with `npm ci`
from the committed `docker/runtime-box/package.json` and `package-lock.json`, which carry integrity
hashes, and the Cursor agent 2026.07.09-a3815c0 comes from its versioned download URL, checked by
sha256). The ledger records the image ID (`ledger: runtime-box image: sha256:...`) because the tag
alone is not content-bound:

```bash
docker build -f docker/runtime-box/Dockerfile -t assay-runtime-box:0.2.0 docker/runtime-box
```

For every batch of problem groups Assay creates the box with `--memory`, `--pids-limit`,
`--cap-drop ALL`, `--security-opt no-new-privileges`, a read-only root and no bind mount, and
no HOME or file of yours. It copies in, with `docker cp`, the runtime's login and the masked brief,
runs the runtime, copies the answer out and removes the box and its volumes, also on error or
timeout. Every string value of the login file is registered with the redactor before any output is
read. The runtime runs as:

```text
codex exec --dangerously-bypass-approvals-and-sandbox --skip-git-repo-check --ephemeral \
  --ignore-rules --ignore-user-config -C /work --output-schema /io/schema.json -o /io/out.json
cursor-agent -p --mode ask --output-format json --sandbox disabled --trust --workspace /work
```

**The box is the sandbox.** Codex's own `--sandbox read-only` cannot start in the box (bubblewrap
needs namespaces, which the dropped capabilities forbid), so inside the box Codex runs with the
flag its help documents for "environments that are externally sandboxed". That flag is built in
one place, only for the box path, and never for a host run. Cursor keeps `--mode ask` and gets
`--sandbox disabled` for the same reason (its choice is not verified without a real run). What
contains the runtime is: no bind mount, no host file, dropped capabilities, resource limits, and
the egress allow-list below.

**Egress allow-list (fail closed).** Each run creates a private `--internal` Docker network and an
Assay-owned CONNECT proxy container (`src/assay/hunt/egress_proxy.py`, Python standard library, in
the same box image). The box joins only that network and gets `HTTPS_PROXY`, `HTTP_PROXY` and
`NO_PROXY`; the proxy sits on that network and on the default bridge and allows `CONNECT` on port
443 only to the runtime's hosts, exact match, and answers `403` to everything else, logging the
host only (never a path or body) to the ledger as `egress denied: <host>`.

| Runtime | Allowed hosts |
| --- | --- |
| `codex` | `api.openai.com`, `chatgpt.com`, `auth.openai.com` |
| `cursor` | `api2.cursor.sh`, `api3.cursor.sh`, `cursor.com` |

The Codex hosts come from the strings of the 0.163.0 binary, the Cursor hosts from the 2026.07.09
bundle; if a runtime needs another host the run fails visibly and the ledger names it. A runtime
that ignores the proxy variables simply has no route out, so nothing leaks silently. The proxy,
the network and the volumes are removed with the box; every object carries the labels
`assay.runtime-box=1` and `assay.created=<epoch>`, and each run first removes labelled leftovers
(containers with their volumes, networks) and `assay-rtbox-stage-*` directories in `$TMPDIR` older
than `max_minutes + 5` minutes, so a killed run does not leave your login behind for long.

**Residual risk.** The provider itself is an allowed host: anything the runtime sends there
(including provider-side web search, which `-c web_search="disabled"` only turns off for the
model's own tool; the key is the `web_search` setting of the Codex config,
https://developers.openai.com/codex/config-reference) is outside Assay's control, and a prompt
injection that makes the runtime read its own login file could still send it to that provider.
Prefer a short-lived `hunt.api_key_env` key over a copied login. The Cursor brief is one argument
inside the box, so a batch whose brief is over 100 KB is split.

The login is `$CODEX_HOME/auth.json` (default `~/.codex/auth.json`) for Codex and Cursor's own
`auth.json` (`$CURSOR_CONFIG_DIR`, `~/.cursor`, `$XDG_CONFIG_HOME/cursor` or `~/.config/cursor`)
for Cursor. On macOS, Cursor and Codex may keep the login in the Keychain, which cannot be copied;
then set `hunt.api_key_env` to a variable holding an API key (it reaches only the box, as a file).
The answer must be `{"guides": [{"group_id": "...", "guide": "..."}]}`; an item over 5 steps or
with a code block over 20 lines is dropped with its reason, and an answer that is not that JSON is
retried once per batch.

**Cost.** Neither runtime reports a cost, so `max_usd` exits `2`. `max_minutes` and `max_steps`
(one step per batch attempt) are required; Assay says before the first call that the cost is billed
to the runtime's plan and unknown, and prints `ledger: cost: unknown (billed to the codex plan)`.

## Local models (llama.cpp or Ollama)

With llama.cpp, Assay can start `llama-server` itself and stop it after the hunt: put its command in
`hunt.server` of `~/.assay/config.yaml` (a repository cannot set it). See
[getting started](../getting-started.md). The rest of this section was measured with Ollama.

Ollama is `driver: openai` with a local `base_url` (for example `http://localhost:11434/v1`).

Tested on 2026-11-19 with Ollama 0.40.16 (`brew install ollama`, `brew services start ollama`) and
`qwen3:8b` (image id `500a1f067a9f`, 5.2 GB on disk, 8.2B parameters, Q4_K_M, 40960-token context;
`ollama show qwen3:8b` lists `tools` among its capabilities). It ran 100% on the Apple GPU
(7.7 GB resident). No cost, no key, nothing leaves the machine.

```yaml
hunt:
  driver: openai
  model: qwen3:8b
  base_url: http://127.0.0.1:11434/v1
  max_minutes: 10
  max_steps: 30
```

What was run, with the same agent loop as every other `openai` endpoint and no code change:

| Feature | Command | Result |
| --- | --- | --- |
| Fix guides | `assay report findings.json --fix-guide` (5 problems: sca, image, iac, dast, supply-chain) | exit `0`, 5 generated in 4 min 2 s (about 50 s per guide), each with 5 numbered steps and a code block; a second run found all 5 in the cache (2 s, 0 model calls) |
| Triage | `assay scan <project> --tools supply-chain --triage` (a workflow using `tj-actions/changed-files@v45`) | 2 findings, 2 verdicts recorded in 1 min 54 s |
| Hunt | `assay hunt findings.json` against the Juice Shop recipe of `benchmark/juice-shop/` | the session ran for real (attack box, tool calls, replay step) and stopped at `time limit reached` after 612 s and 6 commands, 0 candidates; no container, network or volume was left behind |
| Real test | `ASSAY_LOCAL_BASE_URL=http://127.0.0.1:11434/v1 uv run pytest -m real tests/test_real_local_llm.py` | passes in about 97 s; skipped when no server answers (the default address is a `llama-server` on port 8080) |

Known limits:

- It is slow. An 8B model with thinking on takes tens of seconds per call, so a hunt gets very few
  steps inside `max_minutes: 10`: expect to raise `max_minutes` (30 or more) for a useful hunt, and
  expect no findings from a model this size. Treat the hunt result as a proof that the plumbing
  works, not as a measure of hunting quality.
- Guide and verdict quality is uneven. In the run above one guide invented a directive
  (`no-fallback` for a CSP finding) and one guide for a "raw IP URL" signal talked about upgrading
  an unrelated package; a triage verdict cited a source URL the model did not get from Assay. Guides
  and verdicts from a small local model are drafts: read them before acting.
- The triage stage fails and drops its findings when a package was removed from the registry (for
  example `os-ulid-void` 3.0.2, taken down from npm: the tarball answers HTTP 404). That is the
  supply-chain code analysis, not the model.
- The model served tool calls in the standard `tool_calls` field every time; no workaround for tool
  calls written as text was needed or added.

Minimum model: one that lists `tools` in `ollama show <model>` and has at least 8B parameters
(`qwen3:8b` is the smallest tested and is enough for fix guides and triage). For hunting, use a
larger model (30B class, for example `qwen3-coder:30b`) or a hosted one; below 8B, or without the
`tools` capability, expect `failed: model does not support tool calls` or empty runs.

## Triage uses the same drivers

`assay scan --triage` (supply-chain findings, see [getting started](../getting-started.md#triage-an-llm-verdict-per-finding---triage))
runs the driver of the same `hunt` block with the same ceilings and cost rules, but gives the model
a different set of three tools: `read_package_file`, `web_fetch` and `record_verdict`. For
`claude-code` they are served through the same loopback MCP endpoint and the init check refuses
any other tool (including the hunt tools); for `openai` and `anthropic` the shared agent loop sends
only those three definitions and answers any other call with an error. `codex` and `cursor` are refused for the triage.
Triage needs no `run` recipe. Like the hunt, the API drivers are proven against a fake server only.

## Running it

```bash
export OPENROUTER_API_KEY=...        # only the variable named in api_key_env
assay scan ./my-repo --out findings.json
assay hunt findings.json --max-usd 2    # reads hunt: from assay.yaml; flags win
```

See [the CLI page](cli.md#assay-hunt-and-assay-scan---hunt) for flags and exit codes. To score a provider on the benchmark
apps, `assay bench --hunt --config assay.yaml` reads the same `hunt` block.
