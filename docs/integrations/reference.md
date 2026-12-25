# Reference

The contract an integrator can rely on. The machine-readable schema is
[`schema/findings.v1.json`](../../schema/findings.v1.json).

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | passed: complete scan, gate passed |
| `1` | gate failed: a non-rejected finding at the threshold or above, or a verified credential |
| `2` | usage or configuration error (no `findings.json` is written) |
| `3` | incomplete: the gate did not fail, but a tool `failed`, no tool ran, or a pull request changed files the scan never reads |

## `findings.json`

Top-level keys: `schema_version` (always `1`), `run`, `target`, `tools`, `findings`, `coverage`;
optional `scope` (`include`, `exclude`, `git_ignored`, `ignored_skipped`, `findings_dropped`, `warnings`).

| Key | Fields |
| --- | --- |
| `run` | `assay_version`, `started_at`, `finished_at`, `exit_code` (0, 1 or 3), `exit_reason`; optional `fail_on`, `options` |
| `target` | `source`, `commit` (or null); optional `ref` |
| `tools` | list of `{name, version}` (version null when not installed) |
| `findings` | list of findings, sorted by severity descending, then `kind`, then `id` |
| `coverage` | list of `{tool, kind, status, reason}`; optional `notes`, `log` |

A finding has `id`, `kind`, `severity`, `state`, `title`, `rule_id`, `sources` (list of
`{tool, rule_id}`, at least one), `location` (object; keys depend on `kind`: `path`, `line`,
`commit`, `package`, `installed_version`, `fixed_version`, `url`, `image`), `references`
(`{cve, cwe}`, plus `advisory` for supply-chain findings) and optionally `evidence` (at most 500
characters, never a secret value), `recent` (advisory published in the last 90 days), `triage` (an
LLM verdict from `--triage`) and `poc` (a hunter finding's replayed proof).

| Field | Values |
| --- | --- |
| `kind` | `sca`, `secret`, `sast`, `iac`, `image`, `dast`, `supply-chain` (coverage entries may also be `hunt`) |
| `severity` | `critical`, `high`, `medium`, `low`, `info` |
| `state` | `confirmed`, `needs_validation`, `rejected` |
| coverage `status` | `ran`, `skipped`, `failed` (`reason` is required for the last two) |

### Finding id

`id = sha256(kind + "\n" + key)[:16]` (hex), where the key parts are joined by `\n`:

| kind | key parts |
| --- | --- |
| `sca` | lockfile, package, advisory |
| `image` | image, package, advisory |
| `secret` | path, line, commit or `HEAD` |
| `sast`, `iac` | path, rule_id, line |
| `dast` | method, URL path, parameter, rule_id |
| `supply-chain` | see [getting started](../getting-started.md#supply-chain-supply-chain-tool) |

The key never contains a secret value. The formula never changes within `schema_version: 1`.

## SARIF mapping

SARIF 2.1.0 with one `run` (`tool.driver.name: assay`) and one `result` per finding, so
a secret seen by two tools stays one result.

| SARIF | From |
| --- | --- |
| `ruleId` | `rule_id` (the `kind` when null) |
| `partialFingerprints["assay/v1"]` | `id` |
| `level` | `error` for critical and high, `warning` for medium, `note` for low and info |
| `properties.security-severity` | 9.5, 8.0, 5.0, 2.0, 0.0 for critical, high, medium, low, info |
| `properties.state`, `.kind`, `.severity`, `.sources` | the finding's fields |
| `locations` | `physicalLocation` with `path` and `startLine`; for `dast` and `image` findings a `logicalLocations` entry with the URL or image |
| run `properties` | `coverage`, `tools`, `exit_code` |

## MCP tools

`assay mcp` serves eleven tools over stdio: six for the scan (five for a run, plus `dependency_check`) and five for a hunt session.

| Tool | Input | Output |
| --- | --- | --- |
| `scan_start` | `target` (path or git URL), `ref?`, `options?` (`fail_on`, `config` (a file inside the target), `only`, `tools`, `no_history`, `history_refs` (`all` default or `head`), `no_verification`, `active`) | `{run_id, findings_path}`; the run is always kept in `<target>/.assay/runs/<UTC timestamp>/` like the CLI default (`./.assay/` for a git URL); `out` and `sarif` are not options of the server. A local `target` must be inside an allowed root (see [Allowed roots](mcp-clients.md#allowed-roots)) |
| `scan_status` | `run_id` | `{run_id, status: running or done or failed, tools_done}`; when finished also `exit_code`, `findings_path`; `error` on failure |
| `findings_list` | `run_id`, `kind?`, `min_severity?`, `state?`, `cursor?` | `{findings, total, next_cursor}`, 50 per page |
| `finding_get` | `run_id`, `id` | one finding |
| `coverage_get` | `run_id` | `{coverage}` |
| `dependency_check` | `ecosystem` (an OSV name: `npm`, `PyPI`, `Go`, `RubyGems`...), `name`, `version?` | the dependency-policy answer ([reference](../reference.md#dependency-policy-and-dependency_check)); with `registry.status` (`not_found` is a possible typo or invented name) and `checks`; errors `invalid_ecosystem`, `invalid_name`, `invalid_version`, `invalid_config` |

Hunt tools: an agent you run (Claude Code, another factory) hunts with its own model inside a
session `assay` opens and owns. The target runs clean and the attack box sits on the same internal
network; nothing else is reachable. One hunt session per server.

| Tool | Input | Output |
| --- | --- | --- |
| `hunt_start` | (only with `assay mcp --trust-repo-recipe`) `findings_path` (a finished scan with a `run` recipe in its `assay.yaml`; no `hunt` block needed) | `{session_id, brief}` |
| `box_exec` | `session_id`, `command`, `timeout_s?` (default 120, max 600) | `{stdout, stderr, exit_code}`, each stream cut at 20000 characters |
| `report_finding` | `session_id`, `title`, `kind`, `severity`, `cwe`, `location`, `description`, `poc` | `{accepted: id}` or `{rejected: reason}` |
| `target_restart` | `session_id` | `{status: ready or not_ready}` |
| `hunt_finish` | `session_id` | `{reproduced, discarded, findings_path, exit_code, exit_reason}` |

`hunt_finish` replays every PoC without any model (target stopped, then recreated), merges what
reproduced into `findings.json`, removes the containers, network and volumes, and gives the exit
code `assay hunt` would. The ledger entry reads `driver: external`, `model: null`, `cost_usd: null`.
A session idle for 10 minutes, or past `hunt.max_minutes` when `assay.yaml` sets it, ends as if
`hunt_finish` had been called, with `reason: idle timeout` or `time limit reached`; the result is
in `findings.json`. If `assay mcp` exits with a session open, everything is removed first.

Errors are tool errors `<code>: <message>`:

| Code | Cause |
| --- | --- |
| `invalid` | bad input, same text as the CLI's usage error |
| `busy` | another scan is running on this server |
| `unknown_run` | no such `run_id` |
| `running` | the run has not finished |
| `no_findings` | the run wrote no `findings.json` |
| `unknown_finding` | no finding with that `id` in the run |
| `busy` | (also) `hunt_start` while a hunt session is open; the message names its `session_id` |
| `unknown_session` | the `session_id` is unknown or the session already ended |
| `failed` | `hunt_start` could not open the session (reason in the message; recorded in the ledger) |

## Compatibility promise

Within `schema_version: 1`, fields are only added, never removed or renamed, and the finding `id`
formula does not change. Readers must ignore fields they do not know. A breaking change would be
`schema_version: 2` with a new schema file.
