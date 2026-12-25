# Agentic pipelines and orchestrators

For a program that decides what to do next: an agentic coding pipeline, a build orchestrator, a
workflow engine. It calls `assay` as a subprocess, reads files and JSON, and branches on the exit
code. Nothing needs the repository's source or a library import, and `assay` never imports its
callers. If your client speaks MCP and wants tool calls instead, see [the MCP alternative](#mcp-instead-of-a-subprocess).

## The protocol in five steps

1. **Preflight**: `assay doctor --json`. Exit `0` and `"ready": true` mean every required tool is
   installed; exit `1` lists them in `missing`. Fix with `assay install`.
2. **Scan**: `assay scan <target> --out <dir>/findings.json --sarif <dir>/findings.sarif --fail-on <level>`.
   Always pass `--out`: the artifact path is then yours. Stdout is a human summary, not JSON; do not
   parse it.
3. **Branch on the exit code** (below).
4. **Read** `<dir>/findings.json` (when it exists) and, for questions about a run, the `--json`
   commands.
5. **Act**: open a fix task per finding `id`, mark a decision with `assay notes set`, or compare with
   the previous run with `assay diff`.

```python
import json, subprocess


def scan(target, out_dir, fail_on="high", env=None):
    r = subprocess.run(
        [
            "assay",
            "scan",
            target,
            "--out",
            f"{out_dir}/findings.json",
            "--sarif",
            f"{out_dir}/findings.sarif",
            "--fail-on",
            fail_on,
        ],
        capture_output=True,
        text=True,
        env=env,
    )
    doc = None
    if r.returncode in (0, 1, 3):  # 2 writes no findings.json
        doc = json.load(open(f"{out_dir}/findings.json"))
    return r.returncode, doc, r.stderr
```

## Exit-code protocol

| Code | Meaning | What the orchestrator does |
| --- | --- | --- |
| `0` | passed: complete scan, gate passed | continue |
| `1` | gate failed: a non-rejected finding at the threshold or above, or a verified credential | read `findings.json`, hand findings to a fixer, block the merge |
| `2` | usage or configuration error (no `findings.json` is written) | a bug in the call, not in the code: read stderr, do not retry blindly |
| `3` | incomplete: the gate did not fail, but a tool `failed`, no tool ran, or a pull request changed files the scan never reads | the result is partial: read `coverage` to see which tool failed, retry after fixing the environment, never treat it as a pass |
| `130` | interrupted | the run was cancelled; no verdict |

`1` wins over `3` (a failing gate is reported even if a tool also failed; `findings.json` carries
`run.exit_reason`). `--fail-on never` turns the gate off but a failed tool is still `3`. The same
codes apply to `scan --hunt`, `--triage` and `assay hunt`, computed over every finding, the hunter's
included.

## `findings.json` v1

The published contract; schema in [`schema/findings.v1.json`](../../schema/findings.v1.json), fields
in the [reference](reference.md). Within `schema_version: 1` fields are only added, so ignore keys you
do not know. What an orchestrator uses most:

| Field | Use |
| --- | --- |
| `run.exit_code`, `run.exit_reason`, `run.fail_on` | the verdict and why, without re-deriving it |
| `findings[].id` | stable 16-hex id across runs; the key for tickets, notes, diffs |
| `findings[].kind` | `sca`, `secret`, `sast`, `iac`, `image`, `dast`, `supply-chain` |
| `findings[].severity`, `.state` | `state` is `confirmed`, `needs_validation` or `rejected`; skip `rejected` |
| `findings[].location` | `path` and `line` for code kinds; `package`, `installed_version`, `fixed_version` for dependencies; `ecosystem`, `scope`, `direct`, `chain` for supply chain |
| `findings[].poc`, `.triage`, `.recent` | a hunter's replayable proof, a triage verdict, an advisory from the last 90 days |
| `coverage[]` | per tool and kind: `ran`, `skipped` or `failed`, with `reason` and a `log` path; the hunter, triage and fix-guide add entries with `driver`, `model` and `cost_usd` |
| `scope` | what was included and excluded and how many git-ignored paths were skipped |

A hunter finding only lands in `findings.json` if its proof of concept replayed without a model,
so a `poc` is evidence you can re-run, not a model's claim. A secret's value is never written
anywhere; `evidence` is at most 500 characters.

## `--json` commands

Read-only on a finished run. `--repo DIR` names the scanned repository (default: the current
directory); a run is an id like `2026-11-19T10-00-00Z`, a run folder or a `findings.json` path
(default: the latest). Exit `0`, or `2` for an unknown run or finding.

| Command | JSON |
| --- | --- |
| `assay overview [RUN] --json` | `{run, counts, previous, delta, coverage, changes, top}`: the gate (`run.gate`, `run.reason`), severity counts, change against the previous run, coverage, five top risky items |
| `assay trends [--limit N] --json` | `{runs: [{id, date, commit, total, counts, kinds, gate}], truncated}`, oldest first, at most 50 runs; rejected findings not counted |
| `assay finding ID [--run RUN] --json` | `{run, finding, occurrences, history}` |
| `assay diff BASE CURRENT --json` | `{base, current, entered, left, changed}` by finding id |
| `assay notes list --json` | the notes in `<repo>/.assay/notes.json` |
| `assay doctor --json` | `{ready, missing, tools, runtimes, docker, home, warnings}` |
| `assay config --show --json [--repo DIR]` | each merged field with its `value` and `origin` (`flag`, `repo`, `global`, `default`) |

`assay notes set ID accepted|false_positive --text "..."` records a decision keyed by finding id; it
never changes `state`, severity or the exit code.

## Streaming progress

`assay scan` prints one line per tool as it finishes. There is **no machine-readable progress stream
for a scan in this version**: `assay logs --json` and live logs are planned and do not exist yet, so
do not script against them. Today you can:

- run the scan as a subprocess and treat the exit as the only completion signal, with a timeout of
  your own (a hunter is bounded by `max_minutes`);
- use MCP: `scan_start` returns a `run_id` and `scan_status` reports `running`, `done` or `failed`
  with `tools_done`;
- read `findings.run/` (tool logs) after the run.

`assay chat RUN --json` emits one JSON object per event (`{seq, event, data}`) and reads commands as
JSON lines on stdin, but it is an interactive conversation about a finished run, not a scan progress
feed.

## MCP instead of a subprocess

`assay mcp` serves eleven tools over stdio: `scan_start`, `scan_status`, `findings_list`, `finding_get`,
`coverage_get`, `dependency_check` (ask before adding a package; `unknown` means a lookup failed, never
that the package is fine), and for a hunt your own agent drives `hunt_start`, `box_exec`, `report_finding`,
`target_restart`, `hunt_finish`. One scan runs at a time per server (`busy` otherwise). Register it
as `assay mcp` in any client ([any MCP client](mcp-clients.md), [Claude Code](claude-code.md)). The
tool inputs and error codes are in the [reference](reference.md#mcp-tools). Prefer the subprocess when
you only need a gate; prefer MCP when the client already speaks it and wants paged findings.

## Passing model credentials safely

Assay needs a key only for the hunter, `--triage` and `--fix-guide`.

- Give the model settings by **environment variable name**, never by value:
  `assay config --driver openai --model M --base-url URL --api-key-env MY_KEY_VAR ... --yes` writes
  the *name* to `~/.assay/config.yaml`. The value stays in the subprocess environment you pass:
  `subprocess.run(..., env={**os.environ, "MY_KEY_VAR": secret})`.
- Put driver, endpoint and key-variable name in the global config or flags, **not** in the scanned
  repository's `assay.yaml`: the repository cannot choose `hunt.api_key_env`, cannot point
  `hunt.base_url` at a non-loopback host, cannot select `codex` or `cursor`, and can only lower
  `max_usd`, `max_minutes` and `max_steps` (AD-092, AD-093). If your agents scan code they did not
  write, that is the protection against a prompt-injected or malicious `assay.yaml`.
- Set ceilings you accept (`--max-usd`, `--max-minutes`, `--max-steps`); flags may raise what a
  repository lowered.
- `ASSAY_HOME` gives a job its own `~/.assay/` (config, cache, memory); add `--no-memory` for a
  deterministic job.
- Tool binaries run with `PATH` and `HOME` only; the key is never written to `findings.json`, SARIF,
  the run directory or stdout.
- `--fix-guide` defaults to the `claude-code` runtime and is billed to that plan: pass a driver
  explicitly in an automated pipeline, or do not pass the flag.

See [providers](providers.md) for each driver and what leaves the machine.

## Local-only commands

`assay web` and `assay chat` serve a dashboard and a terminal conversation on `127.0.0.1` for a
person. An orchestrator should not start them.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | passed: complete scan, gate passed |
| `1` | gate failed: a non-rejected finding at the threshold or above, or a verified credential |
| `2` | usage or configuration error (no `findings.json` is written) |
| `3` | incomplete: the gate did not fail, but a tool `failed`, no tool ran, or a pull request changed files the scan never reads |
