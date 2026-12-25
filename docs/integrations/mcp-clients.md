# Any MCP client

Any MCP client that can launch a stdio server can use `assay`: a coding agent, an agentic coding pipeline or an orchestrator.

```json
{
  "mcpServers": {
    "assay": {
      "command": "assay",
      "args": ["mcp"]
    }
  }
}
```

With a locally built Docker image (no local install):

```json
{
  "mcpServers": {
    "assay": {
      "command": "docker",
      "args": ["run", "-i", "--rm",
               "-v", "/path/to/target:/src",
               "-v", "/var/run/docker.sock:/var/run/docker.sock",
               "assay:local", "mcp"]
    }
  }
}
```

## Allowed roots

A tool call comes from a model, so the server reads only inside its roots: the working directory it
started in, plus every path of the environment variable `ASSAY_MCP_ROOTS` (separated like `PATH`,
`:` on Linux and macOS). Paths are resolved, symbolic links included, before the check.

- `scan_start`: a local `target` (a path or a `file://` URL) outside the roots is an `invalid` error
  that names the rule. `options.config` must resolve inside the target. `out` and `sarif` are not
  options: the server writes the run to `<target>/.assay/runs/<UTC timestamp>/`.
- `hunt_start`: `findings_path` must be a `findings.json` in a run directory
  (`.assay/runs/<id>/`) inside a root, and a local `target.source` in that file must be inside a
  root too.

In the Docker example below the working directory is the mounted target, so nothing else is
needed; to scan more than one folder, mount them and pass `-e ASSAY_MCP_ROOTS=/src:/other`.

## Protocol

1. `scan_start(target, ref?, options?)` returns `{run_id, findings_path}` at once; the scan runs in
   the background. One scan at a time per server (`busy` otherwise).
2. Poll `scan_status(run_id)` until `status` is `done` or `failed`; `exit_code` is then the CLI code.
3. Read `findings_list`, `finding_get` and `coverage_get`. Before the run finishes they answer
   `running`.

Errors come back as tool errors of the form `<code>: <message>` with codes `invalid`, `busy`,
`unknown_run`, `running`, `no_findings`, `unknown_finding`, and for hunts `unknown_session` and `failed`. Full inputs and outputs are in the
[reference](reference.md#mcp-tools).

## Hunting with your own agent

The same server lets your agent hunt in a session `assay` controls (it needs a `run` recipe in the
target's `assay.yaml`; no `hunt` block, no provider and no key).

A hunt builds and starts the code of the repository, and the caller of a tool is a model. So the
hunt tools refuse until you start the server with `assay mcp --trust-repo-recipe`; use it only for
code you trust.

1. `hunt_start(findings_path)` returns `{session_id, brief}`. The brief summarizes the scan and
   what it could not see.
2. Call `box_exec(session_id, command, timeout_s?)` to run commands in an attack box that reaches
   only the target (`$TARGET_URL`), `report_finding(session_id, ...)` with a `sh` proof of concept
   for each flaw, and `target_restart(session_id)` to reset the target.
3. `hunt_finish(session_id)` replays each PoC without a model, merges the reproduced ones into
   `findings.json` and returns `{reproduced, discarded, findings_path, exit_code}`. Only a
   reproduced PoC becomes a finding.

One hunt session at a time (`busy` carries the open `session_id`). After 10 idle minutes, or past
`hunt.max_minutes`, the session ends by itself as if you had called `hunt_finish`; a later call
answers `unknown_session`. Closing the client or stopping `assay mcp` removes the containers,
network and volumes. Hunting needs a Docker daemon the server can reach.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | passed: complete scan, gate passed |
| `1` | gate failed: a non-rejected finding at the threshold or above, or a verified credential |
| `2` | usage or configuration error (no `findings.json` is written) |
| `3` | incomplete: the gate did not fail, but a tool `failed`, no tool ran, or a pull request changed files the scan never reads |
| `4` | internal error: assay crashed (set `ASSAY_DEBUG=1` for the traceback); the gate result is unknown |
