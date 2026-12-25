# The optional AI features

None of them runs unless you ask for it, and none of them decides the gate.

## The hunter

`assay hunt` (or `assay scan --hunt`) lets an LLM agent look for what the scan missed. The agent
works inside an **attack box** (curl, python3, jq, sqlmap, ffuf, nuclei, semgrep; no capabilities,
no route out) on the same `--internal` network as the target, so it can reach only the target. The
model gets three tools (`box_exec`, `report_finding`, `target_restart`) and no others. Every
candidate carries a proof of concept that Assay **replays without any LLM**, against the target
stopped and then recreated; only a reproduced candidate becomes a finding. Time, step and dollar
ceilings stop it.

```bash
assay scan ./my-repo --out findings.json     # a run recipe in assay.yaml is required
assay hunt findings.json --max-usd 2         # hunt on a finished scan (this starts the application)
assay scan ./my-repo --hunt --trust-repo-recipe   # scan and hunt in one command
```

`assay hunt` and `assay retest` always build and start the application through the `run` recipe of the
repository: that is what they are for, so they ask for no flag. Use them only on code you trust. A
`scan`, and `hunt_start` over MCP, need `--trust-repo-recipe`.

## Where LLMs are used (and where they are not)

**The gate is always deterministic.** The scanners, normalization, merging, severity, finding
state and the exit code are plain code with no model in the loop. An LLM never changes a finding's
`state`, its `severity` or the exit code by itself. With no `hunt` block in `assay.yaml` and none
of the flags below, no model is ever contacted.

| Role | Command | What the model does | What it can change |
| --- | --- | --- | --- |
| Hunter | `assay hunt`, `assay scan --hunt` | An agent in an isolated attack box tries to exploit the running target and reports candidates with a proof of concept. | Adds a finding only if its PoC **replays without any LLM** against the target restarted clean (`needs_validation`, `sources: [{tool: hunter}]`). Unreproduced candidates are discarded. |
| Judge (triage) | `assay scan --triage` | After the scan, reads each `supply-chain` finding (package files kept by the code analysis, public https pages) and records a verdict: `likely_malicious`, `likely_benign` or `inconclusive`, with reasoning and sources. | Only annotates the finding (`triage`). Never `state`, `severity` or the gate. |
| Fix guide | `assay report --fix-guide`, `assay scan --html --fix-guide` | Writes a short fix tutorial per problem group in `report.html` (at most 5 steps, 250 words, one code block). | Only the text of the report. Guides are cached in `~/.assay/cache/fix-guides/`. |
| Learning memory | automatic, `assay memory` to review | Hunter, triage and fix-guide briefs carry the stored notes that match the target, inside a block labelled as untrusted data (`--no-memory` turns it off). | Nothing about findings. What Assay writes by itself holds structured fields only; free text comes only from you. See [getting-started](getting-started.md#5a-the-global-folder-assay). |
| Chat assistant | `assay chat <run>`, the page of `assay web` | Talks about one run: lists and reads findings, run logs and the code (read-only, secrets masked). Only when you confirm, it opens an isolated test session like the hunter's. | Nothing by itself: a test session and a remembered preference exist only after you confirm; a PoC enters the run only if it replays without any LLM. See [getting-started](getting-started.md#12-the-chat-assistant-assay-chat-and-the-dashboard-chat). |

**What leaves your machine** (only when you turn a role on, and only to the provider you chose):

- Hunter: the scan brief (counts, a list of findings, what the scan could not see) and the output
  of every command the agent runs in the attack box, including target responses. Secrets known to
  Assay are masked before anything is stored.
- Judge: the supply-chain finding data, the package files the model chooses to read from the
  analysis cache, and what it fetches over https.
- Chat: the run summary, your messages, and what the agent reads with its tools (findings, run
  logs, files of the repository, capped at 200 KB per file, each passed through Gitleaks and the
  Redactor first), plus command output while a test session is open.
- Fix guide, per problem group: kind, rule, tool, CWE, CVE or advisory, package and versions, the
  tool's title and description, and for `sast` and `iac` groups up to 3 masked excerpts of at most
  20 lines. A `secret` group never sends code; no excerpt is sent if Gitleaks is not installed.

**What a hostile target can try.** The code, a package or a page the model reads can carry
instructions for it. Assay limits what those instructions reach, and these limits remain:

- Judge: the model may fetch public https pages, so a hostile package can make it send what it sees
  (the finding data and your matching memory notes) inside an address. Use `--no-memory` when your notes
  are private.
- `codex` and `cursor`: your login file is copied into the box where the model has a shell, and that box can
  reach the provider. Use a key with a small limit (`hunt.api_key_env`) instead of your own login.
- Memory: notes belong to a project by its git origin and first commit. A folder you received with its own
  `.git` can claim to be another project; use `--no-memory` on it.

**Which model:** with no `hunt` block anywhere, `--fix-guide` uses your Claude Code login
(`driver: claude-code`, model `sonnet`, 15 minutes, 20 steps, `max_usd: 2.00`) when `claude` is on
`PATH`; otherwise it exits `2` and lists the options. To choose another driver, set the `hunt`
block of `assay.yaml` or `~/.assay/config.yaml`, or pass `--driver`, `--model`, `--max-usd`,
`--max-minutes` and `--max-steps`. Assay ships no provider and no key.

| Driver | Talks to | Notes |
| --- | --- | --- |
| `claude-code` | the `claude` CLI, headless, with its built-in tools off | Default for `--fix-guide`. Uses your own Claude Code login and plan; cost is reported. |
| `codex` | the `codex` CLI, inside the runtime box | **Experimental.** Text-only tasks (`--fix-guide`). Cost is not reported: `max_usd` is refused. |
| `cursor` | `cursor-agent`, inside the runtime box | **Experimental.** Text-only tasks (`--fix-guide`). Cost is not reported: `max_usd` is refused. |
| `openai` | any OpenAI-compatible API: Ollama, LM Studio, vLLM, LiteLLM, OpenRouter, OpenAI | Ollama is `driver: openai` with a local `base_url`; nothing leaves your machine. |
| `anthropic` | the Anthropic Messages API | Needs `max_usd` and `price`. |

Which driver may serve which task:

| Task | `claude-code` | `codex` | `cursor` | `openai` | `anthropic` |
| --- | --- | --- | --- | --- | --- |
| `hunt` | yes | no | no | yes | yes |
| `triage` | yes | no | no | yes | yes |
| `fix-guide` | yes | yes | yes | yes | yes |
| `chat` | yes | no | no | yes | yes |

`codex` and `cursor` keep built-in shell and file tools that cannot be removed, so they only
serve tasks that give the model no Assay tools, and only inside the **runtime box**: a disposable
Docker container (`assay-runtime-box`, built once with
`docker build -f docker/runtime-box/Dockerfile -t assay-runtime-box:0.2.0 docker/runtime-box`) with
no bind mount and none of your files, on a private `--internal` network whose only way out is an
egress proxy that allows the runtime's own API hosts and nothing else. Their login
(`~/.codex/auth.json`, or Cursor's `auth.json`) is copied into the box for the run, or you set
`hunt.api_key_env`. Because that login goes into a box, a scanned repository's `assay.yaml` cannot
select `codex` or `cursor`: only `~/.assay/config.yaml` or `--driver` can. `hunt`, `triage` and the
chat keep to drivers whose tools Assay controls; the others exit `2` before any call.
`codex` and `cursor` are experimental until a real, owner-approved run proves them.

**Spend caps:** `max_minutes` and `max_steps` always apply; `max_usd` applies whenever the cost
is known and stops a step from starting once reached. `anthropic` requires `price` and `max_usd`,
and `openai` against a non-local `base_url` requires `max_usd` and `price`, so a paid endpoint
cannot run with an unmeasurable spend. Reaching a cap is not a failure: what was gathered so far
is kept. Keys come only from the environment variable named in `api_key_env`, never from a file.
Details and a complete example per driver: [docs/integrations/providers.md](integrations/providers.md).

**Tests never call a paid provider.** The API drivers are proven against a fake server; a real run
is something you start on purpose.
