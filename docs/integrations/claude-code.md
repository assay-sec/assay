# Claude Code

Register `assay mcp` as a stdio MCP server; Claude Code then starts scans and reads findings as
tools (`scan_start`, `scan_status`, `findings_list`, `finding_get`, `coverage_get`).

```bash
# from a checkout of this repository
claude mcp add assay -- uv run --project /path/to/assay assay mcp

# or with a locally built Docker image (the target is mounted at /src)
claude mcp add assay -- docker run -i --rm \
  -v "$PWD:/src" -v /var/run/docker.sock:/var/run/docker.sock \
  assay:local mcp
```

Syntax: `claude mcp add [options] <name> <commandOrUrl> [args...]`; everything after `--` is the
server command. Scope: `-s local` (default), `-s project` (shared `.mcp.json`) or `-s user`.
Check with `claude mcp list`.

Then ask: "Run assay on this repository and summarize the high findings." Claude calls
`scan_start`, polls `scan_status` until `done`, then `findings_list` with `min_severity: high`.
Tool inputs and outputs are in the [reference](reference.md#mcp-tools). With the Docker variant
the paths Claude passes are paths inside the container (`/src`).

## The agent files in your repository

The `agent-config` stage reads what Claude Code and other agents load from a repository: `.mcp.json`,
`.claude/settings.json` and `settings.local.json` (permissions, hooks, `enableAllProjectMcpServers`),
`.claude/skills`, `.claude/agents`, `.claude/commands`, `CLAUDE.md` and `AGENTS.md`. It never runs them.
`assay inventory` lists them (an AI-BOM, `--format cyclonedx` for CycloneDX 1.6). Findings are advisory
(`medium` and `low`) except a literal credential, hidden Unicode tag text or `curl | sh` in a hook or MCP command (`high`). The
MCP tools `findings_list` and `finding_get` return `kind: agent-config` findings like any other.

## Exit codes

`scan_status` returns the CLI's code as `exit_code` once the run is `done` or `failed`.

| Code | Meaning |
| --- | --- |
| `0` | passed: complete scan, gate passed |
| `1` | gate failed: a non-rejected finding at the threshold or above, or a verified credential |
| `2` | usage or configuration error (no `findings.json` is written) |
| `3` | incomplete: the gate did not fail, but a tool `failed`, no tool ran, or a pull request changed files the scan never reads |
