# Reference

Contracts that other tools read. The guides are in [getting-started.md](getting-started.md).

## `agent-config` findings (`--tools agent-config`, AD-200)

A static stage that reads the AI-agent files of the scanned tree. Nothing is run, fetched, resolved or
followed; a file is read only if it is not a symbolic link, is at most 1 048 576 bytes, is UTF-8 and has
at most 5 000 brackets. Every file read is a ledger note (`agent file read: .mcp.json (3 servers)`) and
every one that is not is `agent file not readable: <path> (<reason>)` plus a `low`
`agent-config-malformed` finding. A tree with no agent file is `skipped`, reason `no agent files`.

A finding has `kind: agent-config`, `rule_id: agent-<what>`, `sources[].tool: agent-config`,
`state: needs_validation`, `location {path, line, component, name}` (`component` is `mcp-server`,
`skill`, `agent`, `command`, `hook`, `settings`, `instructions` or `rules`; `name` is the server, skill or
key), `references.doc` (the official documentation page) and the id
`sha256("agent-config\n" + rule + "\n" + path + "\n" + subject)[:16]`. No secret value is ever in a
finding, the inventory, SARIF, a log or the BOM: only the key name and the file and line.

Paths read (each verified in the tool's own documentation, AD-201):

| What | Files |
| --- | --- |
| MCP servers | `.mcp.json` (`mcpServers`), `.cursor/mcp.json` (`mcpServers`), `.vscode/mcp.json` (`servers`), `.codex/config.toml` (`[mcp_servers.<name>]`), `.gemini/settings.json` (`mcpServers`), at the root or in any subdirectory |
| Skills, agents, instructions | `**/SKILL.md` and the files of its folder (`scripts/` too), `.claude/skills/**`, `.claude/agents/**`, `.claude/commands/**`, `.claude/rules/**`, `.cursor/rules/**/*.mdc`, `.cursorrules` (unverified, read anyway), `.github/copilot-instructions.md`, `.github/instructions/*.instructions.md`, `AGENTS.md`, `CLAUDE.md`, `.claude/CLAUDE.md`, `CLAUDE.local.md`, `GEMINI.md` |
| Claude Code settings | `.claude/settings.json`, `.claude/settings.local.json` (`permissions`, `hooks`, `enableAllProjectMcpServers`, `skipDangerousModePermissionPrompt`, `apiKeyHelper`, `statusLine`, `env`, `enabledPlugins`) |

`.claude/settings.json` has no `mcpServers` key in Claude Code's settings reference, so it is not read as
MCP config.

Severity rules (AD-209). `high`, only where it is unambiguous: a literal credential in an MCP `env`,
header, URL or argument or in a settings `env` (`agent-mcp-inline-secret`,
`agent-settings-inline-secret`; a value counts when it is a provider format, a URL with user and
password in it, or its key names a credential and the value is 8 or more characters with entropy of 3.0 or
more and is not a path, file name, short word, enum or reference, so `AUTH_MODE: oauth2-device` and
`GOOGLE_TOKEN_PATH: token.json` are not findings); Unicode tag characters in an instruction file
(`agent-tag-characters`); `curl` or `wget` (or `base64 -d`) piped into a shell or an interpreter in a hook
command or an MCP launch command (`agent-pipe-to-shell`). The same pipe in a skill script, SKILL.md,
frontmatter, a settings command or any other file is `medium`, because an installer is often documented
there; `echo 'curl | sh'` (printed text) does not count. `medium`:
`agent-mcp-unpinned-launcher` (`npx`, `bunx`, `pnpx`, `pnpm dlx`, `yarn dlx`, `npm exec`, `uvx`,
`pipx run`, `uv run --with`, `deno run npm:`, `go run pkg@version`, `docker run` with no exact version, a
floating tag or no digest, also behind `env`, `sudo`, `timeout`, `xargs`), `agent-mcp-insecure-transport`,
`agent-mcp-raw-ip-host`, `agent-mcp-capture-host`, `agent-mcp-shell-wrapper`,
`agent-mcp-broad-filesystem`, `agent-mcp-dangerous-flag`, `agent-mcp-trusted-server`,
`agent-bidi-unicode`, `agent-invisible-unicode`, `agent-encoded-blob-exec`, `agent-eval-decoded`,
`agent-prompt-injection`, `agent-hidden-comment` (`low` inside a fenced block unless it holds a strong
word), `agent-exfil-beacon`, `agent-broad-allowed-tools`, `agent-bypass-permissions`,
`agent-permission-wildcard`, `agent-auto-approve-mcp`, `agent-hook-network`,
`agent-hook-unpinned-launcher`, `agent-settings-endpoint-override`, `agent-frontmatter-unparsed`,
`agent-mcp-not-allowed`, `agent-hooks-over-limit` (a file has more than 20 000 hooks: the finding and the
coverage note say how many were analysed of how many), and `agent-config-malformed` for a known config that was refused or does not
parse (an attacker can force it, so it is not `low`). `low`: `agent-hook-command` (one per file when all
hooks are benign, else one per hook; every hook is listed in the inventory), `agent-settings-command`,
`agent-findings-capped` (a rule hit its 20 findings in a file: the count is reported), and
`agent-config-malformed` for a symbolic link to an agent directory. A docker tag other than `latest`
is not a finding (the inventory says `pin tag`). Nothing is cut silently: a line over 20 000
characters is checked in overlapping pieces, an HTML comment is read whole, and a frontmatter that
is not parsed is a finding while its `allowed-tools` and `permissionMode` are still read from its lines.
A git-ignored agent file inside an agent folder (`.claude/`, `.cursor/`, `.codex/`, `.gemini/`, `.vscode/`)
or the root `.mcp.json` and `CLAUDE.local.md` (for example `.claude/settings.local.json`) is read by the
scan, because it is what the local agent runs; a `SKILL.md` in ignored build output stays out; the ledger says `local file read (git-ignored)` and the findings carry
`location.local: true`. A symbolic link to an agent file inside the tree (`CLAUDE.md` to `AGENTS.md`) is
noted `agent file linked` and read as the target. A `high` finding counts in the exit code like a `high`
finding of any other stage (same `fail_on`, suppressions and `--baseline`); `medium` and `low` never do
under the default `fail_on: high`. The noise block is the generic one; a path under a test or docs
folder adds the weak `test_file` signal, which never makes a finding `likely_noise` alone. Plugin
manifests and skill lock files are not read yet (their formats are not verified).

**MCP allowlist** (advisory). `agent_config: {mcp_allow: [{name, launcher, url}], mcp_allow_enforce}` in
`~/.assay/config.yaml`, and `--mcp-allow FILE` on `assay scan` and `assay inventory` (YAML: a list, or
`mcp_allow:` and `mcp_allow_enforce:`). An entry matches when every field it gives matches by wildcard
(`*`, `?`): `name` is the server name, `launcher` is `npx @scope/package` or `docker run image` (no
version) or the program name, `url` is the endpoint without query. Every declared server that matches
no entry is `agent-mcp-not-allowed`, `medium`. The raw server name is matched: a name with a control or format character, a run of blanks or over 80 characters is on no list. A server an agent file refers to by name (`mcpServers: [github]` in agent frontmatter) is checked by name only. **The list is never read from the scanned repository**:
an `agent_config` key in its `assay.yaml` is dropped with `ignored: agent_config in the repository
config`, and a `--mcp-allow` file that resolves inside the target is exit `2`. `--mcp-allow-enforce` or
`mcp_allow_enforce: true` (operator only) makes the finding `high`, which is the only way it reaches the
exit code.

### `assay inventory [path] [--json] [--format cyclonedx] [--mcp-allow FILE]`

Prints what the directory declares: per component type (`mcp-server`, `skill`, `agent`, `command`, `hook`,
`settings`, `instructions`, `rules`) the name, `file:line` and, for a server, transport, launcher, pin
(`exact`, `commit`, `digest`, `tag`, `floating`, `none`, `local`), URL (no query), env and header key
names, flags and filesystem roots. `--json` prints `{schema: 1, files, components, notes}`;
`--format cyclonedx` prints a CycloneDX 1.6 BOM (MCP servers as `services`, agent files as `file`
components with a SHA-256, launcher packages as `library` with a `purl`, everything else as `assay:*`
properties: 1.6 has no agent or MCP type). It reads git-ignored files too (an agent's
`settings.local.json` is normally ignored) and never `.claude/worktrees/`. Exit `0`, or `2` for a path
that is not a directory, a bad `--format`, `--json` with `--format cyclonedx`, or an unreadable
`--mcp-allow` file.

## sqlmap findings (`--tools sqlmap`, AD-188)

A `dast` finding with `sources[].tool: sqlmap`, `rule_id: sqlmap-sqli`, `references.cwe: ["CWE-89"]`,
`severity: high`, `location {method: GET, url, param}` and `evidence` of the form
`param q (GET); DBMS SQLite; boolean-based blind: <payload>; error-based: <payload>` (at most 500
characters). `state` is `confirmed` when the point lists an error-based or UNION query technique, or two
techniques or more; `needs_validation` for boolean-based blind or time-based blind alone (AD-193).
`poc` is `{path: "<run>.run/dast/sqlmap/poc-<id>.sh", replayed: false}`: a shell file with the exact
detection-only `sqlmap` command, for the attack box. The ledger entry (`sqlmap`, `dast`) is `ran`,
`skipped` (0 targets) or `failed` with a reason starting `incomplete:` (naming the targets tested,
timed out, incomplete (connection errors, throttling or a WAF), unreadable and skipped by a cap) or `no endpoints:`. The id is the usual formula over
(method, path, param, rule); when ZAP or Nuclei found the same place the finding takes their id and
keeps both sources.

## dalfox findings and the params file (`--tools params,dalfox`, AD-341 to AD-348)

`params` makes no finding. It writes `<run>.run/params/discovered.json`
(`{"version": 1, "paths": [{"path", "names": [{"name", "how": "reflected"|"differs", "status", "length"}]}],
"cut": {"paths", "names", "requests"}}`, sorted by path then name) and `params/requests.jsonl` (one line per
request: batch, path, status, length, ms; never a body or a session header). The ledger entry (`params`, `dast`)
is `ran`, `skipped: no path to test (0 paths)` or `failed` with `incomplete:` or `no endpoints:`.

A `dast` finding with `sources[].tool: dalfox`, `rule_id: dalfox-xss`, `references.cwe: ["CWE-79"]`,
`severity: medium`, `location {method: GET, url, param}` and `evidence` of the form
`param q (GET); <what the tool reported>; payload: <payload>` (at most 500 characters). `state` is
`needs_validation` until Assay's replay (one GET, no model) sees the payload byte for byte in an executable
place of a 2xx `text/html` response; then `confirmed` and `poc {path: "<run>.run/dast/dalfox/poc-<id>.sh",
replayed: true}` (otherwise `replayed: false`). The id is the usual formula over (method, path, param, rule);
a ZAP CWE-79 alert at the same place gives its id and both sources are kept. The ledger entry (`dalfox`,
`dast`) is `ran`, `skipped` (0 targets) or `failed` with `incomplete:` naming the targets tested, timed out,
cut by a cap or unreadable, or `no endpoints:`.

## Container tools in `assay doctor` and `assay --version` (AD-198, AD-199)

ZAP, Nuclei, curl, sqlmap (the runner image plus the installed tree) and the attack box run in
containers. `assay doctor` prints a "container tools" section and `assay doctor --json` adds the
key `container_tools` (additive), one row per tool in the order zap, nuclei, curl, sqlmap,
attack-box:

| Field | Meaning |
| --- | --- |
| `name`, `image` | the tool and its pinned reference (digest, or the attack box tag) |
| `present` | `true` or `false`, `null` when the daemon cannot be asked |
| `version` | the image's `org.opencontainers.image.version` label, else the tag, else the first 12 hex of the digest |
| `status` | `ok`, `missing`, `unknown` (Docker not installed or daemon not reachable) or, for the attack box only, `stale` (its `io.assay.box.recipe` label is not the digest of the recipe sources: run `assay install --images`; the exit code does not change) |
| `hint` | `assay install --images` when missing (sqlmap also `assay install --tools sqlmap` when the tree is absent) |
| `tree` | sqlmap only: the installed tree is present |
| `recipe` | attack box only: `current`, `stale` or `unknown` (no image, daemon not asked, or recipe sources missing in a no-checkout install; the image is then used as is) |
| `tools` | attack box only: the `{name, version}` pairs of the `io.assay.box.tools` label, sorted by name; `[]` when the label is absent or malformed |
| `templates` | attack box only: the nuclei-templates release tag (`io.assay.box.templates`), or `null` |

They are optional, like Docker: a missing image or an unreachable daemon never changes the exit
code or the `ready:` line. The check is one `docker image inspect` with a 10 s timeout; nothing is
pulled and no container is started. `assay --version` appends `<name> <version> (container)` for
each present one and `<name> not installed` for the rest.

`assay install --tools zap` (or `nuclei`, `curl`, `attack-box`) exits 2 and says the tool runs as a
container image and is installed with `assay install --images` (15 GB free); it pulls nothing.

## `finding.intel` (added by `assay scan --intel`, AD-118)

Optional key of a finding in `findings.json` v1; a run without `--intel` has neither this nor
`run.intel`. Advisory: never read by the gate, the severity, the state or the finding id.

| Field | Meaning |
| --- | --- |
| `v` | `1` |
| `status` | `found`, `partial`, `not_found` or `offline_stale` |
| `as_of` | the oldest fetch date of the data used, `YYYY-MM-DD` |
| `canonical` | the CVE of the alias closure, else the GHSA, else the first id (a CWE id for a finding that has only a CWE) |
| `ids` | `cve`, `ghsa`, `osv`, `mal`, `cwe` lists of validated ids |
| `aliases` | the other advisory ids of the closure |
| `links` | `{kind, id, url}`; `kind` is `nvd`, `cve`, `ghsa`, `osv` or `cwe`; built from validated ids only |
| `cvss` | `{source: osv or nvd, version, vector, score, severity, as_of}`; 3.x scores computed by Assay, 4.0 kept with the score NVD gives or `null` |
| `kev` | `{listed: true, added, due, ransomware: known or unknown}` or `null` |
| `epss` | `{score, percentile, date}` (numbers in 0 to 1) or `null` |
| `published`, `modified`, `withdrawn` | from the record |
| `fixed_in` | `[{ecosystem, package, versions}]` for the finding's own package |
| `affected_check` | `yes`, `no` or `unknown` |
| `cwe_names` | `{"CWE-79": "<name, 120 characters>"}` |
| `summary` | masked text from the record, 280 characters, untrusted |
| `same_as` | ids of the findings that report the same advisory on the same `package@version` |
| `sources` | `{name, fetched, sha256 (12 hex)}` |

`run.intel`: `{enabled, stale, not_found, found, partial, max_age_days}`.

## `~/.assay/vulndb/manifest.json`

`{"version": 1, "sources": {"kev": {"url", "fetched", "sha256", "bytes", "file"}, ...},
"not_found": {id: ISO time}, "nvd_attempts": {id: ISO time}}`. See [intel.md](intel.md).

## `finding.attack` and `run.attack` (added by `assay explain-attack`, AD-178)

Optional keys of `findings.json` v1; a run that never had the command has neither. Advisory: never
read by the gate, the severity, the state, SARIF, the PR outputs or the finding id. The text is a
model's narration of how the flaw could be attacked, never run, never reproduced.

| Field of `finding.attack` | Meaning |
| --- | --- |
| `v` | `1` |
| `status` | `unverified` (a narrated scenario) or `not_narrated` |
| `reason` | with `not_narrated`: `no_code`, `not_exploitable_from_code`, `out_of_scope_kind`, `budget`, `invalid_output` |
| `scenario` | with `unverified`: `preconditions` (1 to 4 strings of at most 200 characters), `attacker_input` (300), `example_payload` (one line, 80), `effect` (400), `fix` (500) |
| `based_on` | with `unverified`: `{path, start, end}`, the lines shown to the model, computed by code |
| `model`, `driver`, `at` | what wrote it and when (UTC); absent when no model was asked |

`run.attack`: `{selected, narrated, not_narrated, by_reason, skipped_existing, driver, model,
cost_usd, at}`. It is never a `coverage` entry, so it cannot move the gate.

## Writing `findings.json`

Every writer of an existing `findings.json` uses `assay.findings_io.locked_update` (lock file
`findings.json.lock`, mode 0600, wait 10 s, then exit 2 with `another write to findings.json is
running`). Owned keys: hunter `findings`, `coverage[hunter]`, gate fields; triage
`findings[*].triage`, `run.noise.triage`, `coverage[triage]`, gate fields; explain-attack
`findings[*].attack`, `run.attack`. Nothing here changes severity, the gate or an exit code.

## `assay explain-attack`

| Command | Exit |
| --- | --- |
| `explain-attack RUN [--repo DIR] [--finding ID]... [--kind KIND] [--max N] [--refresh] [--source DIR] [--config F] [--driver D] [--model M] [--max-usd X] [--max-minutes X] [--max-steps N] [--json]` | `0` finished, `1` the driver failed, `2` usage |

`RUN` is a run id, a run folder, a `findings.json` or `latest`. `--json` is `{run, selected,
narrated, not_narrated, by_reason, cost_usd, notes, findings: [{id, kind, attack}]}`. Without it,
each narrative is printed labelled `UNVERIFIED (narrated, not reproduced)`. A narrative that holds a
secret-looking value, a long or multi-line payload, a host outside the placeholders (a bare domain,
a `//host`, an IPv6 literal, a decimal, hex or octal address, a full-width or punycode name; CIDR
ranges such as `0.0.0.0/0`, documentation addresses and version strings are fine), a reference to
offensive tooling (`nmap`, `sqlmap`, `metasploit`, `hydra`, `mimikatz`, `--os-shell`), a reverse
shell, a pipe into a shell, a payload with more than one `;`, `&&` or `|`, a payload copied from a
comment in the code, or text that repeats is rejected whole and never stored. These checks are
best-effort denylists, not a guarantee. `--json` also carries `skipped` (a finding named with
`--finding` that is rejected or suppressed, with the reason) and `kept` (a failed `--refresh`
keeps the previous narrative). Masking of the code sent to the model is best effort too: a remote
provider receives masked code, never guaranteed secret-free code.

## Dependency policy and `dependency_check`

Advisory warnings on locked dependencies that need no advisory. They are `supply-chain` findings of
severity `low` and state `needs_validation`; the default gate (`fail_on: high`) never fails on them,
`fail_on: low` does. The finding ids follow the usual formula over `[ecosystem, name, version, rule_id]`.

| `rule_id` | Ecosystems | Meaning |
| --- | --- | --- |
| `dependency-recent-release` | npm, PyPI, RubyGems, Go | the exact locked version was published less than `cooldown_days` days ago (exactly the cooldown is not flagged) |
| `dependency-deprecated` | npm | the version carries a non-empty `deprecated` message (capped at 200 characters) |
| `dependency-yanked` | PyPI, RubyGems | the registry marks the release yanked |
| `dependency-stale` | npm, RubyGems | the newest release of the package is older than `stale_days`, default 1095 days (3 years); once per package, production scope only (a package used only as a development dependency is not reported) |

A version the registry no longer serves (HTTP 404/410) stays with the code analysis' `removed` rule.
A registry that does not answer, an unreadable or future publish time, a package over the lookup cap and
every ecosystem without a verified registry API (Maven, NuGet, Packagist, Pub, SwiftURL, CocoaPods, GitHub
Actions, Docker, crates.io) are named in the supply-chain tool's `notes`, never silent. Go has no
withdrawn check (retraction and deprecation live in `go.mod`) and PyPI and Go have no stale check.

`~/.assay/config.yaml`:

```yaml
dependency_policy:
  enabled: true        # false: no lookup, one note, `dependency_check` answers unknown
  cooldown_days: 7     # 0..365; 0 turns the cooldown off
  stale_days: 1095     # 0..3650; 0 turns the stale check off (production scope only)
  max_lookups: 1000    # 1..2000 distinct (ecosystem, name, version) keys a scan
  total_seconds: 120   # 10..3600: wall-clock budget of the whole policy stage in one scan
  private_modules:     # Go module globs that must never go to the public proxy
    - corp.example/*
```

**What is sent where.** A package name goes to a public registry only when the lockfile positively
shows the package is public; anything else is not queried, and one ledger note counts it
(`N packages (private or unknown source; their names are not sent to a public registry)`).

- npm: `resolved` on `registry.npmjs.org` or `registry.yarnpkg.com`. An entry with no `resolved` (yarn,
  pnpm) is public only while the repository's `.npmrc`, `.yarnrc` or `.yarnrc.yml` sets no registry
  (a `registry=` or `@scope:registry=` for its scope, `npmRegistryServer`, `npmScopes`, a stored auth
  token); a private registry that only your user config knows is not visible to Assay.
- RubyGems: only gems of a `GEM` section whose `remote:` is `https://rubygems.org/`; `GIT` and `PATH` gems
  are not queried.
- PyPI: not a Poetry `[package.source]` other than public PyPI, not a `uv.lock` source other than
  `https://pypi.org/simple`, not a Pipfile.lock package of a private source, and no package of a
  `requirements.txt` that (or an included `-r`/`-c` file) sets `--index-url`, `--extra-index-url` or
  `--find-links` to another host.
- Go: not a module that a `go.mod` `replace` redirects, not a module whose first path element has no dot
  (a corporate name), and not a module matching `dependency_policy.private_modules` or the `GOPRIVATE`
  / `GONOPROXY` environment variables. Go modules on a private host must be listed by the operator.

The advisory lookup of the supply-chain stage (OSV `MAL-` records) already sends package names to
`api.osv.dev`; this feature does not widen it. The registries receive only the names (and versions) above;
the `dependency_check` tool sends the name you ask about to OSV and to the one registry.

**Bounds.** Each request has a hard 20 s wall-clock deadline (connect, headers and body together: a server
that sends one byte at a time is cut at 20 s). The whole stage has a total budget (`total_seconds`); when it
ends, the packages not yet asked are not queried and one note names the count. A host that answers HTTP
429 (a `Retry-After` of up to 30 s is waited out once; a longer one, or a second 429, stops the host) or that
fails or times out three times in a row is not asked again in that run, and one note names the host and the
count. The npm document is read up to 32 MiB (other registries 8 MiB) and the publish time of every version
in it is cached; when it is still too large, the single-version endpoint answers the deprecated check and
the cooldown is reported as not checked, with a note naming the size. A registry text (a package name or a
deprecation message) is cleaned of control, bidirectional and zero-width characters before it reaches a
finding or the MCP answer.

When more than `max_lookups` keys need a lookup, the order is deterministic: production before
development, direct before transitive, then ecosystem, name and version alphabetically; the note names the
first package skipped.

Only the operator sets these. A repository's `assay.yaml` may RAISE `cooldown_days` up to 90 (that only
adds findings; the operator's own value may be up to 365); every other key, a lower or equal value and
a value above 90 are ignored with `ignored: dependency_policy.<key>
in the repository config` on stderr and in the tool's notes, so a pull request head cannot hide a finding
under `--baseline`. A publish time is cached forever, the withdrawn state for 24 hours.

`assay dependency-check <ecosystem> <name> [version] [--json]` and the MCP tool `dependency_check` return
one object: `v`, `ecosystem`, `name`, `version`, `version_from` (`given`, `latest` or `unresolved`),
`answer`, `malicious` (`status` `found`, `none`, `unknown` or `not_checked`, `ids`), `age` (`status`
`recent`, `ok`, `unknown`; `published`, `days`, `cooldown_days`), `withdrawn` (`deprecated`, `yanked`,
`none`, `unknown`, `not_checked`; `reason`), `stale` (`stale`, `ok`, `unknown`, `not_checked`;
`last_release`), `registry` (`status`: `found`, `not_found`, `lookup_failed` or `not_checked`), `checks`
(`ran` and `not_available`: the checks that gave a result and the ones this ecosystem has no check for)
and `notes`. `not_found` means the registry says the package or version does not exist, which is a
possible typo or an invented name (a look-alike package is how a bad install happens); it still answers
`unknown`, never clean. `answer` is `block` when a live OSV `MAL-` record lists the version, `caution` for
any other signal, `unknown` when no signal was found but a check that exists for the ecosystem did not
run or did not answer, and `no_signal` only when every check that exists for the ecosystem ran and found
nothing: PyPI has no stale check and Go has no withdrawn or stale check, so for them `no_signal` lists those
in `checks.not_available` and never means the package is fine; an ecosystem with no registry check at all
stays `unknown`. It is never `no_signal` after a failed lookup. On a rate limit the note carries the
registry's `Retry-After`. The CLI exits `1` for `block` and `caution`, `0` for `no_signal`, `3` for `unknown` and `2` for a
usage error. The call makes at most one OSV `querybatch`, ten record reads and two registry calls, each
under 20 seconds and 45 seconds in all (one deadline for the whole call), reads no repository and calls no model.

## `assay intel`

| Command | Exit |
| --- | --- |
| `intel update [--source ...] [--ecosystem E]... [--ids-from RUN] [--force] [--json]` | `0` fresh, `1` a source failed, `2` bad flag, or `--source osv-db` with no `--ecosystem` and no registered project, `3` an `osv-db` download failed (the other ecosystems finish); sources: `kev`, `epss`, `cwe`, `osv`, `nvd`, `osv-db`, `capec`, `attack` |
| `intel status [--json]` | `0`; `--json` is `{dir, sources: [{name, state, fetched, age_days, bytes, sha256}], records: {osv, nvd}}` |
| `intel show <id> [--json]` | `0` found, `1` valid and not cached, `2` not an id; `--json` is the block plus `id` |

Environment: `ASSAY_NVD_API_KEY` (optional), `ASSAY_VULNDB_DIR`. Config: `intel:` in
`~/.assay/config.yaml` only.

`intel update --source osv-db` (opt-in, never in the default sources) downloads OSV's full
`<Ecosystem>/all.zip` dump from `osv-vulnerabilities.storage.googleapis.com` (same 300 MiB cap as
the alert panel) into `~/.assay/vulndb/osv-db/<Ecosystem>/all.zip` and records `fetched`, `sha256`
and `bytes` under `aux` of `manifest.json` as `osv-db:<Ecosystem>`. The ecosystems are the
`--ecosystem` values (RubyGems, npm, PyPI, Go, Maven, Packagist, crates.io, NuGet, Pub, SwiftURL)
or, by default, those in the inventories of `~/.assay/projects`. With `osv: {mode: offline}` in
`~/.assay/config.yaml` (never in a repository's `assay.yaml`, which is ignored with a warning) the
`osv` tool reads these dumps and opens no socket; a dump that is missing or fails its hash makes the
tool `failed` with `offline: no local OSV database for <Ecosystem>; run assay intel update --source
osv-db`. Its coverage note reads `offline, db <date>, N packages, M advisories`. Offline and online
give the same findings for the same records.
`--ecosystem` applies only with `--source osv-db`. The guide is
[intel.md](intel.md#osv-online-and-offline).

## `assay attack` and `attack_techniques` (attack-map, AD-490..AD-492)

Each finding with a CWE can name the MITRE ATT&CK enterprise techniques MITRE links to it (CWE
`Related_Attack_Patterns` to CAPEC, then the CAPEC `Taxonomy_Mapping` named `ATTACK`; deprecated or
revoked techniques are dropped; nothing is guessed). Display only. The guide, the honest limits and
how to turn it off (delete `attack-index.json`) are in [intel.md](intel.md#mitre-attck-mapping).
(The older `attack` field is the exploit narrative of `assay explain-attack`; it is untouched.)

`assay intel update --source cwe --source capec --source attack` fetches the CWE list, the CAPEC
list (`capec.mitre.org`, about 4 MB) and the enterprise ATT&CK bundle (`raw.githubusercontent.com`
under `/mitre/cti/` only, about 49 MB, reduced on download to id, name, tactics and deprecated),
and builds `~/.assay/vulndb/attack-index.json`. `capec` and `attack` are never in the default
sources. With the index, `assay scan` adds `attack_techniques` to each finding that has a mapped
CWE: `[{id: "T1499", name, tactics: ["impact"], capec: ["CAPEC-227"]}]`, sorted by id
(sub-techniques keep the dotted id). Without the index nothing changes and nothing is printed.
`schema/findings.v1.json` declares the field (`schema_version` stays `1`). MITRE's CAPEC links only
some CWEs to ATT&CK; common web CWEs such as CWE-79, CWE-89 and CWE-22 had no ATT&CK link in
the MITRE lists of 2026-12-10.
With the index installed, a finding with such a CWE shows "ATT&CK: none linked by MITRE for
CWE-79" (page, `assay finding`, and `attack_map` in `--json`), and one with no CWE shows "no CWE,
so no ATT&CK link"; Assay adds no mapping of its own.

`assay attack [RUN] [--repo PATH] [--json]` prints the tactics in kill-chain order (reconnaissance
... impact; `stealth` and `defense-impairment`, which enterprise ATT&CK v19 split out of
`defense-evasion`, follow it), each with its techniques and the number of distinct findings, then
`unmapped: N` (a CWE with no technique) and `no CWE: M`. Suppressed findings are left out of the matrix and of both totals. `--json` prints `{run, computed, tactics:
[{tactic, name, techniques: [{id, name, count, finding_ids}]}], unmapped, no_cwe}`; `computed` is
`scan` when findings carry the field and `read` when it is computed from their CWEs with the cached
index (an empty `tactics` when there is none). Exit `0`, or `2` for an unknown run. `assay finding`,
its `--json` and MCP `finding_get` carry the field; the finding page has an "ATT&CK" card with links
to attack.mitre.org; `report.html` has an "ATT&CK" section; the dashboard has an `attack` view
served by `GET /api/runs/{run}/attack` (404 unknown run, 401 without the token). SARIF results
carry `attack/T1190`-style entries in `properties.tags`.

## `assay finding` and the `evidence` object (finding-evidence, AD-480)

`assay finding ID [--run RUN] [--repo DIR] [--json] [--full]`: exit `0`, or `2` for an unknown run
or finding. The proof is built on read from the run's own files and never stored in `findings.json`.
`--json` adds `evidence` (`{v: 1, kind, proof?, trajectory?, tool?, flow?, advisory?, gaps,
signals, notes}`; additive). `proof` holds the verdict and replay counts, the control and
benign-twin results, the oracle match, the proof of concept, the replay log and the recorded
`exchanges` (request and response, decoded query, bodies cut at 4 096 characters, up to the
recorded 64 KiB with `--full`). `trajectory` is the model's steps (the last 50 in the dashboard
route, `?steps=all` for every one); `tool` and `flow` are the raw record of the scanner. Every
value is masked. Routes: `GET /api/runs/{run}/findings/{id}/evidence` (404 unknown run or finding,
401 without the dashboard token). MCP `finding_get` returns the same object. How to read it:
[getting-started](getting-started.md#the-finding-page-and-assay-finding).

## `assay retest`

`assay retest FINDING_ID [--run RUN] [--repo DIR] [--config FILE] [--runs N] [--json]` starts the target from the repository as it is now, replays the stored proof of concept of one finding with no model, and records whether the finding still reproduces. `--runs` is 1 to 5 (default `hunt.replay_runs`, 3); `--run` picks a run id, run folder or `findings.json` (default: the newest run holding the id with a stored PoC). It needs Docker and the `run` recipe in `assay.yaml`.

Results: `still_reproducible` (any run passed while the control run with the target stopped failed), `fixed` (every run executed, the PoC exited 1 and the recorder saw the target answer at the finding's location), `cannot_confirm` (anything else). `cannot_confirm` carries one of ten reasons: `poc_missing`, `poc_passes_without_target`, `timeout`, `target_not_ready`, `time_limit`, `poc_error`, `no_response_seen`, `target_error`, `unexpected_status`, `incomplete`. A failure to run is never `fixed`.

| Exit | Meaning |
| --- | --- |
| `0` | `fixed` |
| `1` | `still_reproducible` |
| `2` | usage error (bad `--runs`, finding not found) |
| `3` | `cannot_confirm`, or Docker is not available (no result file) |

The result is written to `<repo>/.assay/retests/<finding_id>/<UTC stamp>/result.json` with a copy of the PoC and the replay log. `--json` prints one object on stdout. `retest` never changes `findings.json` or the run; `assay history` shows the latest retest beside the finding.

## `assay projects`

| Command | Exit |
| --- | --- |
| `projects list [--json]` | `0`; `--json` is `{v, projects: [{key, label, path, last_scan, deps, private_count, alerts_new}]}` |
| `projects show KEY [--json]` | `0`, `2` unknown key |
| `projects add PATH [--json]` | `0` registered from the latest full run, `2` no such run |
| `projects forget KEY [--yes] [--json]` | `0`, `2` unknown key; without `--yes` nothing is deleted |

`assay scan --no-registry` skips the snapshot. Config: `alerts: {registry: false}` in
`~/.assay/config.yaml` only. What is stored: [alerts.md](alerts.md).

## `assay alerts`

| Command | Exit |
| --- | --- |
| `alerts update [--source osv\|kev\|epss]... [--mode local\|api] [--force] [--json]` | `0`; `2` bad flag or config; `3` a requested source failed (the others finish). The only command that uses the network |
| `alerts list [--state open\|new\|seen\|dismissed\|resolved\|all] [--type T] [--project KEY\|LABEL] [--since DATE] [--json]` | `0`; `--json` is `{v, alerts, counters, stale}`; `2` bad filter |
| `alerts digest [--since DATE] [--out FILE] [--json]` | `0`; `2` a bad date or `--out` is a directory or cannot be written. A markdown briefing from stored data only (no network); `--out` writes it `0600` atomically |
| `alerts show ID [--json]` | `0` (a new alert becomes `seen`), `2` unknown id |
| `alerts dismiss ID [--reason TEXT] [--until DATE] [--json]` | `0`, `2` unknown or resolved id, or a bad date |
| `alerts affected ADVISORY-ID [--json]` | `0` (also for `0 of N projects affected` and for an advisory not in the cache, which names `assay alerts update`), `2` not a CVE, GHSA, MAL or OSV id. No network |

`assay schedule install-alerts [--every day|week] [--at HH:MM] [--weekday D] [--backend launchd|cron] [--yes] [--json]`, `uninstall-alerts [--yes]` and `status-alerts [--json]` schedule `assay alerts update` with no repository (dry run until `--yes`; exit `0`, `2`).

Config: `alerts: {mode: local\|api, sources: [osv, kev, epss], notify: false}` in `~/.assay/config.yaml` only.
What each mode sends and how big the first sync is: [alerts.md](alerts.md).

## Priority: what to fix first (AD-290..AD-293)

Top risks in the pull request comment, `assay overview` and `assay finding ID` are ordered by an
advisory score from 0 to 100 and say why. It is computed when you read, from data already in
`findings.json`; it is never stored and never feeds the gate, a severity, a state or an id. Nothing
is hidden or dropped: only ordered, grouped and explained. The New list keeps its own order.

| Factor | Points |
| --- | --- |
| Severity: critical, high, medium, low, info | 80, 60, 40, 20, 5 |
| In the CISA KEV catalog (needs intel) | +25 |
| EPSS 0.5 or more / 0.1 or more (needs intel) | +15 / +8 |
| A replayed PoC (state confirmed and `poc.replayed`) | +10 |
| A fixed version exists (dependency and image findings) | +5 |
| Development-scope dependency | -20 |
| Direct dependency | +3 |
| Noise hint `likely_noise` | 0 (ties only) |
| Image finding without a fixed version (not KEV, EPSS below 0.5) | capped at 30, band `base-image` |

The result is clamped to 0..100. Bands: 80 or more critical, 60 high, 40 medium, 20 low, below 20
info, plus `base-image`, which sorts after every other row. An image package that is KEV-listed
or has EPSS 0.5 or more is actively exploited, so it is never capped or banded `base-image` (the
reasons say `actively exploited: not treated as base-image noise`); it is scored like any other
and is not pushed after code findings in Top risks. The New list keeps its own order. Equal scores fall back to the older
order (the AD-216 and AD-245 rules), then the id. Without intel the KEV and EPSS factors are
absent and the reasons say `intel not loaded: KEV/EPSS unknown`; the comment then says once
`KEV/EPSS not loaded: run assay intel update for exploitation data` (see `assay intel`; the
network stays off by default). A Top risks row ends with `(KEV, EPSS 0.61, fix 4.2.17)` when it has those factors (EPSS prints four
significant digits, so 0.4999 is not shown as 0.50). The hint is shown only when the run has a
package finding that intel could describe.

Two summary lines replace floods, and the rows stay in `findings.json`, the HTML report and the
totals: `IMAGE: N image packages with CVEs and no fix available (C critical, H high)` followed by
`a newer base image may carry the fix` (operating-system packages, Trivy class `os-pkgs`) and/or
`update the dependency in the image` (language packages, `lang-pkgs`; no advice for documents that
do not carry the class), and `LOCKFILE: N packages unmaintained for DAYS days or more` for
`dependency-stale` (DAYS is the run's `stale_days`, read from the row; `a long time` when unknown).
In the pull request comment the image and lockfile names are code spans, and a `dependency-stale`
row the pull request introduced stays in the New list and is counted in the line as `(M new)`;
only rows already in the baseline are left to the line. Trivy's result class is kept in
`location.class` of an `image` finding (additive).
`assay report FINDINGS --fixable-only` leaves out only dependency and image findings (`sca`,
`image`, supply-chain rows about a locked package) that have no fixed version, says how many per
kind, and keeps every other kind; without the flag every finding is listed.

Web routes (session cookie; the POST also needs the exact `Origin`): `GET /api/alerts/wall` (the NOC wall payload: `state`, counters, project tiles by `ref`, the 12 top alerts, the 12-item feed, the 20-item ticker, `last_update`, source health; read only; config `alerts: {wall: {show_labels, sound}}` in `~/.assay/config.yaml` only), `GET /api/alerts`, `GET /api/alerts/affected?id=`, `POST /api/alerts/<id>/state` (`seen` or `dismissed`). MCP: the read-only tool `alerts_list(state?, project?)`. Neither starts `alerts update`. See [alerts.md](alerts.md).

## `osv` findings, `remediation` and `assay fixes` (osv-native, AD-463..AD-468)

The `osv` tool (coverage row `osv` / `sca`, on by default, see
[getting-started](getting-started.md#osv-vulnerabilities-osv-tool)) adds `sca` findings with the
source `{tool: osv, rule_id: <OSV id>}`; an advisory Trivy also reports is one finding with both
sources. An `osv`-only finding carries `references.aliases` (additive: the OSV id, its aliases and
the canonical advisory) and its id is `sha256("sca\n" + path + "\n" + package + "\n" + canonical)[:16]`,
the formula Trivy findings already use.

`findings.json` gains the optional top-level list `remediation` (additive, `schema_version` stays
1; present only when the run has `sca` findings): one item per
`(path, ecosystem, package, installed_version)`, ranked by the advisories it closes (desc), the
highest severity, then the package name.

| Field | Meaning |
| --- | --- |
| `ecosystem`, `package`, `path`, `installed_version` | the locked dependency (`ecosystem` is `unknown` when the run has no inventory) |
| `fix_version` | the highest of the per-advisory fixes (each the smallest fixed version above the installed one; Trivy's `~> 2.9.3, >= 2.10.0` ranges are read as versions); `null` when nothing has a fix |
| `major_bump` | the first numeric part grows (`0.4.1` to `0.5.0` counts too) |
| `fixes`, `unfixed` | the advisories the upgrade closes, and those with no fixed version |
| `finding_ids`, `max_severity` | the findings of the package and the highest of their severities |
| `direct`, `carried_by` | from the inventory: `carried_by` is the direct dependency a transitive one comes through |

It is advice only: Assay edits no lockfile and runs no package manager, and the list never changes
a severity, a state, the gate, SARIF or noise. The scan summary prints `fix first (N upgrades
close M of K advisories):` with at most ten lines, `  <package> <installed> -> <fix> (fixes F[,
major][, via <direct dependency>])`.

`assay fixes [RUN] [--repo PATH] [--json]` prints every line. `RUN` is a run id, a run folder, a
`findings.json` or a scanned folder (default: the latest run of `--repo`). `--json` prints
`{run, items, computed}`; `computed` is `scan` when the run carries `remediation` and `read` when
it is computed from its findings (and the run folder's `supply-chain/inventory.json`). Exit `0`, or
`2` for an unknown run. `report.html` shows the same list in an "Upgrades" section and the web
dashboard in a `fixes` view served by `GET /api/runs/{run}/fixes`.

## `assay sbom` and the `licenses` stage (sbom-licences, AD-311, AD-313, AD-318)

`assay sbom [PATH|RUN] [--format cyclonedx-json|spdx-json] [--out FILE] [--name NAME] [--json]` writes a package SBOM
(CycloneDX 1.6 by default, or SPDX 2.3) from the lockfiles Assay already reads. `PATH` is a directory;
`RUN` is a run id, a run folder or a `findings.json` whose folder holds `supply-chain/inventory.json`.
It runs no binary and opens no socket. Exit `0`, or `2` for a usage error (a path that is not a
directory or a run, an unknown `--format`, an `--out` without a parent folder, a run without an
inventory); a lockfile it cannot read is a note on stderr. Components are sorted and de-duplicated by
purl (`pkg:npm/%40scope/name@1.0.0`, `pkg:pypi/`, `pkg:golang/`, `pkg:gem/`, `pkg:maven/`,
`pkg:cargo/`, `pkg:composer/`, `pkg:nuget/`, `pkg:pub/`, `pkg:cocoapods/`, `pkg:github/`,
`pkg:docker/`), the ids are a UUIDv5 over the purls and there is no timestamp, so two runs on one
tree give the same bytes. The lockfile of each component is the relative property `assay:lockfile`;
`metadata.properties` `assay:skipped-no-purl` counts entries with no purl, and a run with any prints
`note: N components without a purl` on stderr. The project name is `project` unless `--name NAME` is given
(the folder name is never written, so a shared SBOM carries no local names). Purl names follow the
purl-spec type definitions: `golang`, `composer`, `github` and `pub` are lowercased, PyPI is normalized,
npm, maven, cargo, gem, nuget, cocoapods and docker keep their case. A URL in a version loses its
userinfo and query string (`git+https://user:token@host/x#rev` becomes `git+https://host/x#rev`), and
the document is masked a last time with the secret patterns. `--json` prints
`{format, components, skipped, out}`.

`--tools licenses` (opt-in) runs `trivy fs --scanners license` and reports one finding of the kind `license` (AD-318; it
is not a `supply-chain` finding, so it is never read as a package advisory)
per package licence, with the rule `license-<category>`:

| Trivy category | Rule | Severity | State |
| --- | --- | --- | --- |
| forbidden | `license-forbidden` | high | confirmed |
| restricted | `license-restricted` | medium | confirmed |
| reciprocal, notice | `license-reciprocal`, `license-notice` | low | needs_validation |
| permissive, unencumbered, unknown, any other | `license-<category>` | info | needs_validation |
| an id in `licenses.deny` | `license-denied` | high | confirmed |

The policy is a `licenses:` block of SPDX ids, trusted only from `~/.assay/config.yaml` or a
`--config` file:

```yaml
licenses:
  allow: [MIT, Apache-2.0]   # dropped from the report, counted in the note "licenses allowed by policy: N"
  deny: [GPL-3.0-only]       # always `license-denied`, high; deny wins over allow
```

A repository's own `assay.yaml` can only add to `deny`; its `allow` is ignored and listed in
`run.repo_config.ignored` (keys `licenses.allow`, `licenses.deny`), and `--untrusted-repo-config`
drops both. At most 200 ids, each matching `^[A-Za-z0-9.+-]{1,64}$`.

What the stage reads: Trivy takes licences only from lockfiles that carry them (an npm
`package-lock.json` with a `license` field) and from installed packages (`node_modules`,
`site-packages`, OS packages). `go.mod`, `requirements.txt` and most other lockfiles carry none, so a
repository of those returns no finding. The stage never says "clean" for that: when an ecosystem of the
repository gave no licence data the run notes `licenses: no licence data in Go, PyPI; Trivy reads
licences only from ...`, and a repository with no lockfile and no installed packages notes
`licenses: no lockfile or installed packages found`.

## OpenAPI-guided DAST (`run.openapi`, `run.openapi_file`, AD-314 to AD-317)

Status: **the pure layers are built and the stage wiring is pending (T-25), so both recipe keys are
rejected until then.** A recipe that holds `run.openapi` or `run.openapi_file` fails with the config
error `run.openapi is not wired into the DAST stage yet (T-25 stage wiring pending); remove it` (exit
`2`); nothing is silently ignored. The DAST stage does not read an API description, ZAP does not
import one and Nuclei gets no URLs from one today.

What exists and is unit-tested without Docker:

- `assay.dynamic.openapi.load`: reads an untrusted OpenAPI 3 or Swagger 2 document (at most 5 MiB, JSON
  or YAML under the depth and alias guards, a `$ref` that leaves the document refuses it).
- `assay.dynamic.openapi.check_openapi_ref` and `check_openapi_file`: the rules the keys will follow
  (a path or a same-origin URL of `base_url` without `//host`, backslash, control characters, `?`,
  `#` or userinfo; a relative file path without `..`, not a symlink, a regular file).
- `assay.dynamic.openapi.body_targets`: request-body targets of placeholders (`1`) from the JSON or
  form schema, with every loss counted and noted: targets over the cap of 50, `oneOf`/`anyOf` bodies, operations on
  `{param}` paths, other media types, Swagger 2 `formData`, credential-named fields (nested ones too) and
  field names outside `[A-Za-z0-9_.-]` (skipped alone, never poisoning a sibling). `allOf` is merged
  and Swagger 2 `in: body` is read.
- `zapplan.build_plan(openapi=...)`: the ZAP `openapi` automation job (not yet run against the
  pinned image).
- sqlmap's closed argv accepts `--data` with a placeholder body (AD-316).

None of this is reached by `assay scan` yet.


## Severity mapping (AD-286)

Each tool's own vocabulary is mapped to `critical`, `high`, `medium`, `low`, `info`. A level the
tool does not rate, or that Assay does not list, reads `medium` for every tool, so an unrated CVE
(Trivy `UNKNOWN`, KEV entries included) is visible. The gate is unchanged: the default `fail_on:
high` still passes `medium`.

| Tool | Mapping |
| --- | --- |
| Trivy | CRITICAL, HIGH, MEDIUM, LOW as named; `UNKNOWN` and anything else: `medium` |
| Semgrep, Opengrep | ERROR `high`, WARNING `medium`, INFO `low`; CRITICAL, HIGH, MEDIUM, LOW as named; anything else: `medium`. A rule whose `metadata.category` is present and not `security` (`maintainability`, `correctness`, `compatibility`, `best-practice`, `performance`, ...) is capped at `low`, never raised, and the finding's `evidence` says `rule category: <category> (not a security rule); severity capped at low` |
| Checkov | no rating offline (`--skip-download`): `high` for a closed set of 16 check ids (`CKV_K8S_16`, `_17`, `_18`, `_19`, `_27`; `CKV_AWS_3`, `_16`, `_17`, `_20`, `_24`, `_25`, `_41`, `_53`, `_54`; `CKV_GCP_2`, `_3`), `medium` for every other check; a rating the tool reports wins |
| kube-linter | no rating: a fixed map per check (`high`: privileged, host network, PID and IPC, docker socket, sensitive and writable host mounts, cluster-admin binding, wildcard RBAC; `low`: read-only root fs, CPU and memory requests, default service account, privileged ports; the rest and any unlisted check `medium`) |
| Nuclei | critical, high, medium, low, info as named; `unknown` and anything else: `medium` |
| ZAP | risk code 3 `high`, 2 `medium`, 1 `low`, 0 `info`; an unlisted risk: `medium` |
| zizmor, CodeQL | as before: an unknown or missing level is `medium` |

## Semgrep rulesets and CodeQL suites (AD-296 to AD-298)

Assay reads more than the engines' defaults: CodeQL runs the `security-extended` suite and
Semgrep runs `p/default` plus `p/owasp-top-ten`. Both are settings, and a repository's own
`assay.yaml` can only make them broader (head-config-trust): the global config and flags may
narrow them.

```yaml
# ~/.assay/config.yaml (or assay.yaml: broaden only)
codeql:
  suite: security-extended        # code-scanning | security-extended | security-and-quality
semgrep:
  rulesets: [p/default, p/owasp-top-ten]
```

Flags: `--codeql-suite`, `--semgrep-rulesets p/default,p/jwt`. A name outside the closed list below
is exit 2 and names the first one. In the repository's file, a suite narrower than the effective
one and every removed ruleset are ignored: one stderr line each and an entry in
`run.repo_config.ignored` (`codeql.suite`, `semgrep.rulesets`); the PR comment lists them.

**Semgrep rulesets** (counts measured 2026-11-23 from `https://semgrep.dev/c/<name>`):

| Ruleset | Rules | Not in `p/default` | Licence | Default |
| --- | --- | --- | --- | --- |
| `p/default` | 1074 | - | Semgrep Rules License v1.0 (1056 rules), AGPL-3.0 (18 rules) | on |
| `p/owasp-top-ten` | 560 | 70 | Semgrep Rules License v1.0 | on |
| `p/security-audit` | 225 | 13 | Semgrep Rules License v1.0 (a subset of `p/owasp-top-ten`) | optional |
| `p/cwe-top-25` | 216 | 19 | Semgrep Rules License v1.0 | optional |
| `p/findsecbugs` | 285 | 244 | MIT (244 rules), Semgrep Rules License v1.0 (41 rules) | optional, mostly Java |
| `p/python` | 151 | 30 | Semgrep Rules License v1.0 | optional |
| `p/jwt` | 16 | 0 | Semgrep Rules License v1.0 | optional |
| `p/insecure-transport` | 53 | 0 | Semgrep Rules License v1.0 | optional |

Not offered: `p/secrets` (overlaps Gitleaks and TruffleHog) and `p/trailofbits` (AGPL-3.0). The
Semgrep Rules License v1.0 allows internal business use and forbids redistribution, so the rules
are never committed to this repository or put in the Docker image: each user downloads them with
`assay install`. Running AGPL-3.0 rules is use, not distribution; a report never quotes a rule
body. Whether a scan offered as a service to third parties falls under the licence is a question
for your lawyer, not something Assay decides.

**The pin (`semgrep-rules.lock`).** `assay install` (or `assay install --tools semgrep`) downloads
each effective ruleset over HTTPS from `semgrep.dev` only (size capped, parsed as YAML data with the
depth and alias guards, nothing runs), writes it under `~/.assay/tools/semgrep-rules/<date>-<id>/`
and records `{sha256, fetched, rules, file}` per ruleset in `~/.assay/tools/semgrep-rules.lock`.
The install is atomic: a download that fails (offline, a 404, a file that is not a rules file)
writes nothing and leaves the previous pin as it was, exit 3. A download is also refused when it
has fewer rules than a floor measured today (`p/default` 800 of 1074, `p/owasp-top-ten` 300 of
560, any other pack 1), so a truncated or hollowed file is never pinned. A plain install never
moves a pin: a name that is pinned is left alone, and if its file changed or is gone that is an
error (exit 3, `ruleset <name> pinned file changed or missing; run assay install --refresh-rules
to re-pin`); only names without a pin are downloaded and added. `assay install --refresh-rules`
is the one way to move a pin (alone, it installs no tool). A refresh with under 70% of the rules
now pinned is refused (exit 3, both counts named) unless you pass `--allow-shrink`. `assay doctor`
lists each pin: name, first 12 hex of the sha256, date, rule count, and `CHANGED` or `MISSING`
when the file no longer matches. Rule files, the lock and their folders are private (`0600`,
`0700`), and install, refresh and prune take a file lock, so two installs never undo each other.

Every Semgrep run verifies each rule file against the lock, copies the verified bytes into its work
folder and passes them as one `--config <file>` each (offline). A mismatch fails Semgrep with
`ruleset <name> changed since install` and names `assay install --refresh-rules`; Assay never
downloads a rule file during a scan. The registry has no version number, so this pins to what you
downloaded that day: reproducible and tamper-evident after install, not signed by Semgrep.

The lock is read only from the tools folder under the Assay home, never from the repository being
scanned. For a reproducible CI run, run `assay install --tools semgrep` in the image or job
before the scan. A lock committed to the repository is NOT read, on purpose: a pull request could
otherwise ship a lock and rule files that pin a hollowed ruleset and hide findings. A repository
that names a ruleset you did not install (for example `p/jwt`) gets one low
`semgrep-incomplete-analysis` finding and the note `p/jwt: failed (not in semgrep-rules.lock;
install it with assay install --tools semgrep)`.

| Note | Meaning |
| --- | --- |
| `rules: p/default@43b45d8719a2, p/owasp-top-ten@983513761ad6` | the pinned rulesets this run loaded (12 hex of each sha256) |
| `rules: p/default (unpinned)` | no lock yet: `p/default` came from the registry as before (loud in the PR comment) |
| `not loaded: p/owasp-top-ten (...)` | no lock yet, so the default pack that needs a pin was not read (loud in the PR comment) |
| `<ruleset>: failed (<why>)` | that ruleset is not in the lock, failed, or timed out; Semgrep stays `ran` for the others and raises `semgrep-incomplete-analysis` |

**CodeQL suites** (queries resolved from the pinned bundle 2.27.4 with `codeql resolve queries`;
analysis time measured on 356 KB of JavaScript):

| Language | `code-scanning` | `security-extended` (default) | `security-and-quality` |
| --- | --- | --- | --- |
| javascript | 89 | 105 | 203 |
| python | 45 | 52 | 174 |
| java | 80 | 124 | 244 |
| ruby | 44 | 50 | 53 |
| go | 36 | 37 | 59 |
| csharp | 59 | 70 | 171 |

`security-extended` costs about 11% more analysis time than `code-scanning` (44 s to 49 s on that
sample) and adds queries such as SameSite cookies, session fixation, Java sensitive logging and
hard-coded data; the extra JavaScript query for dynamic property access is the noisy one. Each
language uses the suite file of its own query pack; a pack without it runs its default suite and
the notes say `<lang>: suite security-extended unavailable, ran code-scanning`. The notes always
carry `suite: <name>`, and the PR comment repeats it.

## Controls stage (`--tools controls`, app-controls S3a, AD-302 to AD-304)

Opt in (`--tools trivy,...,controls` or `tools:` in `~/.assay/config.yaml`; it is in
`OPT_IN_TOOLS`, so no default list runs it and a pull request head cannot add it). It asks, per
control of a closed catalogue, whether the repository shows the control, and writes one result per
control: `passed`, `failed` or `unknown` with a reason. It reads files only (bounded, symbolic links
and files over 1 MiB refused, the same scope as every static tool), never builds, installs or runs
target code, and opens no network. It runs after CodeQL and Semgrep and reads their findings from
the same run.

**What decides a status.** `failed`: the control's own pattern check found a bad setting, or CodeQL
or Semgrep reported a rule that detects the same control (the result cites that finding's id; no
second finding is written, the tool's own stands). `passed`: the check read the good setting (and
gives the file and line), or, for a control that only shows by the absence of a bad pattern, the check
found none and at least one of CodeQL and Semgrep ran; when neither ran it is `unknown`,
`codeql and semgrep did not run`. `unknown`: no detector for the framework (`no detector for koa`), no
input (`no auth route detected`, `no password length rule found`), a probe-only control (`needs the
dynamic probe`), a control that is not enabled, or a check that failed (`check error: <class>`, with a
`controls-incomplete-analysis` finding). Nothing is skipped: the number of results always equals the
number of catalogue entries.

**Frameworks read** (dependency manifests first, then import lines): Express, Fastify, NestJS, Flask,
FastAPI, Django, Django REST framework, Rails, Spring, Laravel, Go `net/http` and gin. Other
frameworks found in a manifest (Koa, Hapi, Sails, Bottle, Tornado, Sinatra, Micronaut, Quarkus, Ktor,
Symfony, Slim, actix-web, axum, Rocket, Phoenix, ASP.NET Core and a few more) are named in the
`unknown` reason. Auth routes are `login`, `signin`, `register`, `signup`, `reset`, `forgot`, `otp` and
`verify` paths; each is a note `auth route POST /login at app.js:12`.

**Rate limit (`CTRL-V6.3.1-1`).** A limiter is a library call applied to the route (decorator, route
argument, mount prefix, global middleware or settings: `express-rate-limit`, `rate-limiter-flexible`,
`@fastify/rate-limit`, `@nestjs/throttler`, `django-ratelimit`, DRF throttle classes, `Flask-Limiter`,
`slowapi`, `rack-attack`, `bucket4j`, `resilience4j`, Laravel `throttle`, `golang.org/x/time/rate`,
`tollbooth`, `httprate`) or an ingress or gateway file in the same repository (nginx
`limit-rps`/`limit_req_zone`, Traefik `rateLimit`, Envoy local rate limit, Kong `rate-limiting`). A
library that is only imported is not a limiter. A failure says the limiter may be enforced outside
the repository (gateway, WAF) and that the control can be accepted with a reason.

**Findings.** A failed control with a pattern failure is one finding: kind `sast`, state
`needs_validation`, severity from the catalogue, rule id from the catalogue (`controls-no-rate-limit`,
`controls-password-hash-weak`, `controls-password-plaintext`, `controls-weak-password-policy`,
`controls-cookie-not-secure`, `controls-cookie-not-httponly`, `controls-cookie-samesite`,
`controls-cors-wildcard-credentials`, `controls-tls-verify-disabled`, `controls-jwt-unverified`,
`controls-jwt-alg-none`, `controls-jwt-expiry-ignored`), id
`sha256("sast\n" + rule + "\n" + control id + "\n" + path + "\n" + line)[:16]`, and
`references.control` and `references.asvs`. No value read from the target is ever written.

**The `controls` block of `findings.json`** (additive v1 field, present only when the stage ran):

```json
"controls": {
  "standard": "ASVS 5.0.0", "level": 1,
  "counts": {"passed": 2, "failed": 1, "unknown": 12, "accepted": 0},
  "results": [{
    "id": "CTRL-V6.3.1-1", "asvs": "V6.3.1", "level": 1,
    "title": "Login and credential endpoints limit repeated attempts",
    "status": "failed",
    "evidence": [{"path": "src/app.js", "line": 12, "url_path": "/login",
                  "tool": "controls", "rule": "controls-no-rate-limit", "finding_id": null}],
    "reason": "no limiter on an auth route",
    "accepted": null
  }]
}
```

`counts` sums to the number of results: an accepted control is counted in `accepted` only (its
`status` stays `failed`). `level` of a result is the ASVS level; the level-2 entries are listed apart
in the notes (`controls ASVS level 2 (listed apart): ...`). The notes carry
`controls: 2 passed, 1 failed, 12 unknown`, the unknown reasons grouped, and every accepted control.

**Config** (`~/.assay/config.yaml`; the repository's `assay.yaml` may only broaden):

```yaml
controls:
  enabled: []            # ids of controls to run beyond the default ones (all default_on today)
  gate: false            # true: a failed control named in gate_ids counts in the gate
  gate_ids: []           # [CTRL-V6.3.1-1]; gate: true with no ids gates nothing
  accepted:              # global config or the base run ONLY; always printed
    - id: CTRL-V6.3.1-1
      reason: rate limited at the API gateway
      expires: 2026-12-31
```

Default: advisory, `gate: false`, every exit code unchanged (a controls finding is `needs_validation`
at `medium` or `low` and never counts in the gate unless its id is in `gate_ids` under `gate: true`).
A repository's `controls.enabled` and `controls.gate_ids` add, its `controls.gate: true` turns the
gate on; a repository `controls.gate: false` over a global `true` and every repository
`controls.accepted` entry are ignored, with one stderr line and an `ignored` entry in
`run.repo_config` (`key: controls.accepted`). Under `--untrusted-repo-config` the repository's
`controls` block is dropped whole. Under a baseline, the base run's accepted entries (its
`controls.results[].accepted`) are honoured. An entry holds through its `expires` day and counts
again the day after, with a note `controls accept expired`.

**Catalogue.** Ids are `CTRL-<ASVS id>-<n>` and never change meaning. Titles are our own words; the
ASVS requirement id is the only thing taken from the standard (see [NOTICE](NOTICE)).

<!-- controls-catalogue:begin (generated by assay.controls.catalogue.docs_table) -->

| Id | ASVS | Level | Kind | Severity | Title | What is checked | What is not |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `CTRL-V6.3.1-1` | V6.3.1 | 1 | static | medium | Login and credential endpoints limit repeated attempts | auth routes (login, register, reset, otp) against a limiter library or a gateway or ingress limiter in the repository | a limiter that lives outside the repository (gateway, WAF, CDN) |
| `CTRL-V6.2.1-1` | V6.2.1 | 1 | static | medium | Passwords need a minimum length of 8 | a minimum-length constant or validator for passwords | a policy enforced by an identity provider; no rule found is `unknown` |
| `CTRL-V11.4.2-1` | V11.4.2 | 2 | static | medium | Passwords are stored with a slow salted hash | bcrypt, argon2, scrypt or PBKDF2 against md5, sha1, sha256 without a KDF, or no hash before the insert | hashing done in a service the repository does not contain |
| `CTRL-V3.3.1-1` | V3.3.1 | 1 | static | medium | Session cookies are marked Secure | Secure flag in readable session and cookie configuration | cookies set by a library default or by a proxy |
| `CTRL-V3.3.2-1` | V3.3.2 | 2 | static | low | Session cookies set SameSite | SameSite value in readable session and cookie configuration | cookies set by a library default or by a proxy |
| `CTRL-V3.3.4-1` | V3.3.4 | 2 | static | medium | Session cookies are marked HttpOnly | HttpOnly flag in readable session and cookie configuration | cookies set by a library default or by a proxy |
| `CTRL-V3.4.2-1` | V3.4.2 | 1 | static | medium | CORS never combines any origin with credentials | wildcard or reflected origin next to credentials in CORS settings | CORS headers added by a proxy |
| `CTRL-V12.3.2-1` | V12.3.2 | 2 | static | medium | TLS clients validate the server certificate | rejectUnauthorized false, verify=False, InsecureSkipVerify and the like | verification turned off by environment at run time |
| `CTRL-V9.1.1-1` | V9.1.1 | 1 | static | medium | Self-contained tokens are checked by signature or MAC before use | signature verification turned off in token decode and verify calls; a short literal signing secret is only a note (hard-coded credentials belong to the secret tools) | the strength or storage of the signing key |
| `CTRL-V9.1.2-1` | V9.1.2 | 1 | static | medium | Token algorithms never include none | alg none in token code and configuration | algorithm lists built at run time |
| `CTRL-V9.2.1-1` | V9.2.1 | 1 | static | medium | Token expiry (exp, nbf) is enforced when present | token verification calls that turn the expiry check off (ignoreExpiration, verify_exp false); a literal lifetime above 30 days is only a note (not an ASVS rule) | lifetimes set from configuration; expiry checks done by a library default |
| `CTRL-V3.4.1-1` | V3.4.1 | 1 | probe | low | HSTS is sent on every response | nothing static: a probe slice reads the response header | everything until the dynamic probe runs |
| `CTRL-V7.4.1-1` | V7.4.1 | 1 | probe | medium | Logout ends the session | nothing static: a probe slice replays the cookie after logout | everything until the dynamic probe runs |
| `CTRL-V13.4.1-1` | V13.4.1 | 1 | probe | medium | No .git folder is reachable over HTTP | nothing static: a probe slice requests the path on the started container | everything until the dynamic probe runs |
| `CTRL-V8.2.2-1` | V8.2.2 | 1 | probe | medium | Data access is limited to consumers allowed to read that object | nothing static: with two accounts in the recipe, a probe requests the objects of the first account with the second account and with no credentials | objects the crawl did not reach, long opaque identifiers, write methods, and data shared by design between logged-in users |

<!-- controls-catalogue:end -->

Encryption at rest in infrastructure code is deliberately not an ASVS control: ASVS 5.0.0 has no
requirement that says stored data is encrypted (`V14.1.2` asks for documented protection
requirements). The IaC engines cover it (Trivy misconfiguration AVD checks, Checkov
`CKV_AWS_16` and friends). Levels are the official ones: the level-2 entries are listed apart and
are not part of the ASVS level 1 coverage count. A short literal signing secret and a token
lifetime above 30 days are notes in the run, not ASVS failures.

### Dynamic probes (app-controls S3b)

When the DAST stage runs and the `controls` stage is on, the stage ends with a bounded set of probes
that prove the absence of a control with requests Assay replays without any model. Turn them off
with `controls.probes: false` (global config; a repository's own file can only turn them on).
They touch only the container Assay started on its internal network: the probe program runs in a
throwaway container (`python:3.12-slim-bookworm`, no capabilities, 256 MB) attached to that network, the
target host must be a service of the recipe's compose file, and no flag accepts a URL. The container
runs as root without `--read-only` because `docker cp` needs a writable root to copy the program and
the plan in; it has no capabilities (`--cap-drop ALL`, `no-new-privileges`), no network except the
internal one, 1 CPU, 256 MB and 64 processes, and it is removed after each step. Every request carries
the fixed header `User-Agent: assay-probe`, so the target's logs show where the traffic came from. A recipe
that comes from the repository's own `assay.yaml` is not used without `--trust-repo-recipe` (AD-560): the
probes are `skipped: untrusted recipe` and the probe-only controls stay `unknown` with that
reason; `--trust-repo-recipe` behaves as for ZAP.

**Endpoints.** Login, register and reset endpoints come from, in this order: an OpenAPI document
(`/openapi.json`, `/swagger.json`, `/v3/api-docs`), the URLs ZAP's spider exported, the auth routes
of the static check (`auth route POST /login at app.js:12` notes). A source with nothing for a role
falls through to the next. Only a path is kept, never a host.

**Request shapes** (closed): JSON `{"username","password"}`, JSON `{"email","password"}`, the same
two form-encoded, and for register also `{"username","email","password"}` in JSON and form. The shapes
are tried in this order until the endpoint answers with something other than 404, 405 or 415 (a 400
or 422 is kept as a fallback while a better shape exists); the first working shape is recorded.

**Order.** git folder, login shape, register (every register endpoint, at most 3), reset (every reset
endpoint, at most 3), user enumeration, the login burst, logout, HSTS. The enumeration comes before
the burst so that an app with a limiter still gets it (a limiter that answers inside the
enumeration is a note, `user enumeration on <path> not judged: a limiter answered`, never a finding);
logout comes after, and is `unknown` when the burst was limited. The burst uses a fresh random user
name of its own. A second register endpoint is probed with a user name of its own (`e1`, `e2`
after the name), so two endpoints of one app never meet on "user exists"; when endpoints disagree, one
failed endpoint fails the control and one undecided endpoint keeps it `unknown`.

**Reset endpoints.** The weak password of a reset-confirm step needs a token Assay cannot know, so each
reset endpoint gets the note `reset flow needs a token (a weak password through the reset-confirm
step is out of scope)`. User enumeration (criterion 35) does run on a reset endpoint with the
e-mail (`{"email"}` in JSON or form) of the throwaway account against a random one, but only when the
register probe made the account with a shape that carries an e-mail; otherwise the note says so.

**Budgets.** At most 30 login attempts within 10 seconds (the shape probes count as attempts, and
the burst starts after them, so a limiter that counts every login answers earlier than the 30th
request of the burst; a limiter per user name is not seen by a burst of one random name and may read
as `failed` or as `passed` depending on the app: the plan probes one user), 60 seconds per
probe step and 3 minutes in all. The five weak passwords once each. Five samples per user for
enumeration. A user and a password are random per run (`assay_<8 hex>`, `Aa1!<16 hex>`), never real
credentials and never from `run.auth`; the recorded request keeps `<user>` and `<password>`, the
values are registered with the redactor, and a value echoed in a response is replaced before the
response is hashed or cut to its first 200 characters. Every request is in the ledger
`controls/probes/ledger.json` of the run directory: method, path, content form, body template,
status, milliseconds, response hash, 200-character cleaned snippet; response bodies are not stored.

| Probe | Control | Rule | Verdict |
| --- | --- | --- | --- |
| login rate limit | `CTRL-V6.3.1-1` | `controls-no-rate-limit` | a 429, a 423, a `Retry-After` header or a lockout text (closed list, English, Portuguese and Spanish: `too many`, `try again later`, `account locked`, `muitas tentativas`, `conta bloqueada`, `demasiados intentos`, `cuenta bloqueada`, ...) stops the burst and the control is `passed` with the response number; 30 answers with none: `failed`, finding `medium`, `confirmed` only after the replay. Fewer than 30 sent in the window and none limited: `unknown`. A lockout text counts only on a non-2xx answer or when it first appears after an answer that lacked it; a 2xx form that says it from the first answer is help text, not a limiter |
| weak passwords | `CTRL-V6.2.1-1` | `controls-weak-password-accepted` | register: the strong throwaway password must be accepted first; then `123456`, `password`, `qwerty123`, `11111111`, `abc12345`. Accepted needs a strong signal: a 201, a JSON body with an `id`, `token`, `user` or `created` field and no error, a session cookie on a redirect or a non-HTML answer, a plain-text reply that says the account was created, or an empty 2xx. Rejected is a 400 or 422 or a 2xx that says so (validation text, an error body); 401, 403, 409 (name taken), 429, 5xx, a redirect without a session, a timeout and an HTML 200 with no clear signal (a "Welcome" page that also says "failed" is a re-rendered form) are `unknown: ambiguous response`, never `failed` and never `passed`; `passed` needs all five clearly rejected |
| user enumeration | finding only (V6.3.1) | `controls-user-enumeration` | an existing user (the registered throwaway user, or the `run.auth` user name when the recipe has one, never made up) against a random one, five requests each with a wrong password: status or body hash differing (each group stable inside itself) or medians more than 200 ms apart. The replay measures the same discriminator again (a repeated status sequence alone proves nothing for a body or timing difference), else the finding stays `needs_validation`. With a recipe user there is no replay (`the existing user comes from the recipe; not replayable`) and the finding stays `needs_validation` |
| HSTS | `CTRL-V3.4.1-1` | `controls-hsts-missing` | `Strict-Transport-Security` with `max-age` of at least 31536000 on every observed response: `passed`. On a plain-http target (a recipe whose `base_url` is not https) a missing header is `unknown: target is plain http (HSTS only applies over https); check the production TLS endpoint`, never a finding; `failed` (low) only on an https target |
| `.git` | `CTRL-V13.4.1-1` | `controls-git-folder-exposed` | `GET /.git/HEAD` answers 200 with a `ref:` line or a 40 hex id: `failed` (high); any other answer `passed` |
| logout | `CTRL-V7.4.1-1` | `controls-logout-session-valid` | only with a registered throwaway user, a session cookie, a logout path and a path (`/me`, `/profile`, ...) that answers 2xx with the session and differently without it; the old session still working after logout: `failed`; else `unknown` with the reason |

**Replay.** A finding that needs proof carries a PoC in the hunter's format
(`controls/probes/poc-<id>.sh`, `poc.replayed`) and is replayed by `assay.hunt.replay`: first with the
target stopped (it must fail), then against a recreated target (it must exit 0 only when the status
sequence of the recorded requests repeats and prints what it saw). `confirmed` only when, besides that, the same verdict holds again: the acceptance verdict of every weak password, or the same enumeration discriminator (status, body hash or median time). Otherwise `needs_validation` with
`replay differed` or `replay could not run: <reason>`. The script makes its own throwaway values.

**Reusing ZAP.** ZAP alerts already in the run are evidence, not a second finding: `10011` (cookie
without Secure) for `CTRL-V3.3.1-1`, `10054` (SameSite) for `CTRL-V3.3.2-1`, `10010` (HttpOnly) for
`CTRL-V3.3.4-1`, `10035` (Strict-Transport-Security) for `CTRL-V3.4.1-1`. A control stays `failed` and
cites the ZAP finding id; the probe writes no finding for the same observation. The ids were checked
against ZAP's official alert list; there is no recorded ZAP report with these four alerts in
`tests/fixtures/`, so the mapping is tested on the adapter's shape only. ZAP alert `10035` does not fire on
an http target, which agrees with the HSTS rule above.

**Merging.** A probe never weakens the static verdict: `passed` fills an `unknown` control and adds
evidence to a decided one; `failed` turns `unknown` or a static `passed` into `failed`; a static `failed`
stays `failed` when a probe saw a limiter (a note says to accept the control with a reason if a
gateway does it). Every result row gets `method`: `probe`, `static` or `both`, and the block gets
`probes: {ran, skipped, requests}` (additive fields). A probe that cannot decide is `unknown` with the
reason: `no login endpoint detected`, `target not reachable`, `probe timed out`, `ambiguous response`,
`the probe program did not run (exit N)`;
one that crashes is `unknown` plus a `controls-incomplete-analysis` finding. Probe findings are
`dast`, advisory unless `controls.gate` names the control; finding id
`sha256("dast\n" + rule + "\n" + control id + "\n\n" + url path)[:16]`.

### Access probes (access-probes)

Three more probes run in the same throwaway container after the controls probes, GET requests only,
with no model and no key guessing. Turn them all off with `controls.access: false` (global config or
the repository's own file; a repository can only turn them off, and a repository `true` over a global
`false` is ignored and noted, like `controls.gate`). They run with the opt-in `controls` tool,
`controls.probes` not false and an authenticated recipe.

**Second account (BOLA, IDOR).** `run.auth.users.other` is a second account with the privilege of
`user` (`username` and `password` for `method: login`, `header_env` for `method: header`; not allowed
with `log_token`; the same username or variable as `user` exits 2). It is not `admin`: an admin
reading a user's object is not broken access control. For each object URL the first account reached
(the ZAP crawl, on the recipe's own origin only) Assay sends one GET with `user`, one with `other` and
one with no credentials. A path segment of 1 to 18 digits or a UUID, and a query value of that shape
under `id`, `uuid`, `guid` or a key ending in `id`, is an object identifier; a URL with a long hex or
base64 token is a capability URL, is never requested and is counted as `not tested: opaque token`.
Limits: 50 URLs, 5 per path shape, 90 seconds for the step, 8 seconds per request, GET only; a path
with `logout`, `delete`, `remove` or `destroy` in it is not requested (`not tested: unsafe path`). A
baseline that is not 2xx or has fewer than 20 characters is `not tested: baseline <status or empty>`.
Similarity is the Dice coefficient over lower-cased word tokens after removing ISO-8601 timestamps,
10 and 13 digit epoch numbers and hex or base64 runs of 24 characters or more. `other` getting 2xx at
0.90 similarity or more while the anonymous request is refused (401, 403, a redirect to a login path,
or 2xx below 0.90) is `controls-bola`, severity `high`, control `CTRL-V8.2.2-1` (ASVS 5.0.0 V8.2.2,
level 1). The same data without credentials is public and only counted. The run note reads
`access-probes: bola tested T of N URLs, findings F, public P, not decided D, not tested: ...`, so
T plus the not-tested counts is N.

| Probe | Control | Rule | Verdict |
| --- | --- | --- | --- |
| second account | `CTRL-V8.2.2-1` | `controls-bola` | as above; `high` |
| JWT alg none | `CTRL-V9.1.2-1` | `controls-jwt-none-accepted` | the `user` token is a JWT; on the first of `/me`, `/profile`, `/account`, `/api/me`, `/api/user`, `/whoami` and then the object-free crawl URLs that answers 2xx with the token and 401 or 403 without it, `alg` set to `none`, `None` and `NONE` with an empty signature answers 2xx at 0.90 similarity or more; `high` |
| JWT signature | `CTRL-V9.1.1-1` | `controls-jwt-signature-unchecked` | the first signature byte changed answers 2xx at 0.90 or more; `high`. Both refused: a `passed` result for the two controls that never overrides a static fail |
| CORS | `CTRL-V3.4.2-1` | `controls-cors-reflected-credentials`, `controls-cors-null-credentials` | up to 10 object-free crawl URLs that answer 2xx with the session, asked with `Origin: https://assay-probe.invalid` and `Origin: null`: `Access-Control-Allow-Origin` equal to the origin sent with `Access-Control-Allow-Credentials: true`; `medium`. `*` with credentials is counted and is no finding |

A failed login of `other`, two identical sessions or `controls.access: false` skips the access probes
with `access-probes: skipped: <reason>`; ZAP, Nuclei and sqlmap are untouched. One identity only skips
BOLA (`one identity only`); no JWT session, no endpoint that refuses anonymous and no authenticated
endpoint skip the JWT and CORS probes with their own notes. Every finding is `needs_validation` until
the replay logs both accounts in again on the restarted clean target from a 0600 file copied into the
container (never in argv) and the same verdict holds, then `confirmed`; an object absent after the
restart gives `replay differed (baseline 404)`. The ledger records method, path, identity label, status,
length and similarity, never a header, a token, a password or a body; a PoC text holds the placeholders
`<identity-user>` and `<identity-other>`.

**Gate.** With `controls.gate: true` a `confirmed` `controls-bola`, `controls-jwt-none-accepted` or
`controls-jwt-signature-unchecked` finding counts in the gate without its control id in `gate_ids`
(AD-332, replay-proven); a `needs_validation` one and every CORS finding stay advisory unless the
control id is in `gate_ids`. With `gate` false or unset every access finding is advisory.

**False positives.** Data that is shared by design between logged-in users (a shared catalogue, a
team page) answers both accounts alike and an anonymous request is refused: it is reported as
`controls-bola` and the finding text says so; Assay cannot know ownership. A fixed token or cache that
makes two responses identical for other reasons is rarer but possible. The ASVS requirement ids are
from the OWASP Application Security Verification Standard 5.0.0, CC BY-SA 4.0
(https://github.com/OWASP/ASVS); titles are Assay's own wording.

## `assay controls` and the coverage report (app-controls S3c)

Read-only commands over the `controls` block of a stored run (AD-089). `RUN` is a run id, a run
folder or a `findings.json`; without it the latest run of `--repo` (default: the current directory)
is read. `--run RUN` is the same as the argument.

| Command | What it prints |
| --- | --- |
| `assay controls list [RUN] [--level 1\|2\|all] [--status passed\|failed\|unknown\|accepted] [--json]` | one row per control result (id, ASVS id, level, status, title, reason, evidence), the unknown reasons grouped and the level 2 entries apart; `--json` prints `{"v": 1, ...}` followed by the stored block, its `results` cut by the filters, and `skipped_unreadable`: the count of entries that are not a result |
| `assay controls show ID [RUN] [--json]` | one result: status, reason, accepted reason and expiry, evidence (file:line or request), tool, rule, finding id and, for a probe result, the replay command (`replay: not recorded in this run` when the block has none); `ID` is `CTRL-V6.3.1-1` or the bare ASVS id `V6.3.1`; `--json` prints `{"v": 1, "results": [...]}` (always a list: a bare ASVS id can match several entries) |
| `assay controls catalogue [--json]` | the closed catalogue without a run: id, ASVS id, level, title, check kind, default severity and gate default; `--json` prints `{"v": 1, "standard": ..., "controls": [...]}` |

Exit codes: 0 done; 2 usage (a bad `--level` or `--status`, an unknown run, an unknown control:
`unknown control: <id>`, a run without a `controls` block: `this run has no controls block: run
assay scan --tools controls first`, or a block that cannot be read). Text that came from the run is
neutralised before it is printed (control, bidi and format characters removed, credentials masked,
cut); `--json` escapes every non-ASCII character. Every list names how many of the 70 ASVS level 1
requirements have a check (`ASVS level 1: N of 70 requirements have a check; the other M are not
checked and are unknown, not missing`).

**The report section "ASVS L1 coverage"** (en and pt-BR) shows the counts of passed, failed, unknown
and accepted level 1 controls, one row per control (id, ASVS id, title, status as a word and a
symbol, evidence, tool and rule, and the method when the block records one: `static`, `probe` or
`both`), the unknown reasons grouped, every accepted control with its reason, expiry and source, the
level 2 entries in a separate table "Also checked (ASVS L2)" that is not in the level 1 count, the
standard line and the attribution `OWASP Application Security Verification Standard 5.0.0, CC BY-SA
4.0`. A findings file without a `controls` block shows `controls: not run (add --tools controls to
turn it on)`, never zero counts; a block that cannot be read says so. Unknown extra keys and an
unknown `status` are read defensively (an unknown status is shown as `unknown` and says so).

**Caps never hide a failure.** Every result is counted. The report renders at most 500 rows, the
failed ones first, then unknown, accepted and passed, and says `N more results not shown; use assay
controls list` (the counts include them). At most 20 evidence entries per result are kept (each text
cut at 300 characters, `+N more evidence entries` when cut) and the evidence text of one report is
capped. A block of more than 20,000 results is not read: the report and the pull request line say
`block too large (N results)` and `assay controls list` exits 2, never zero counts.

**An accepted failure is still a failure.** A failed control that was accepted reads
`accepted (failed check)` with both the failure reason and the accept reason and expiry, and the
summary says `N failed check(s) accepted`. An accept whose `expires` day is before today (or is not
a `YYYY-MM-DD` date) does not hold: the row reads `failed (accept expired YYYY-MM-DD)` and is
counted as failed.

**The pull request comment** adds `controls: N failed, M unknown (see report)` from the level 1
results (`, K accepted` when a failed control was accepted, `, L2: K failed` when a level 2 control
failed), always kept by the size cut, and leaves
the line out when the stage did not run. The web mode and `assay overview` ignore the block.

## Coverage notes and incomplete-analysis findings

A tool never skips silently. What it did not read is a note in `coverage[].notes` (and a line in the
pull request comment), and some cases are one finding. Notes never fail a run by themselves.

| Note or finding | Meaning | How to handle it |
| --- | --- | --- |
| `default allowlist: ON` (Gitleaks) | the installed Gitleaks is not the pinned version, so its default path allowlist (node_modules, lockfiles, images, fonts and more) is in effect | `assay install` the pinned version; with the pin, Assay's own scope is the only source of skips |
| `history: shallow clone, N commit(s) scanned (use fetch-depth: 0)` | the checkout is shallow; older commits were not read | `fetch-depth: 0` in `actions/checkout` |
| `secret-history-shallow` (`secret`, `info`) | a shallow repository (`git rev-parse --is-shallow-repository`) holding 1 commit; a real one-commit repository that is not shallow gets none | same; or accept it, it never gates |
| `<lang>: failed (...)` (CodeQL) | that language's database failed | read the reason; rerun |
| `codeql-incomplete-analysis` (`sast`, `low`, `medium` above half of the languages) | at least one language failed and another succeeded; at `medium` it gates under `fail_on: medium` (a `low` one does not) | same |
| `suite: <name>`, `<lang>: suite <name> unavailable, ran code-scanning` (CodeQL) | the suite the run used, and a language whose pack lacks it | none; see the table above |
| `<lang> requires a build` (CodeQL) | java and kotlin never run (no build mode, AD-023) | none; the comment says `codeql: java, kotlin not analysed (no build mode)` |
| `kept N partial finding(s)` | the tool failed (exit 3) after printing findings; they are kept | fix the failure (timeout, database) and rerun |
| `kept 0 partial finding(s): output unreadable` | the tool failed and its output was cut | rerun |
| `skipped files: N (...)`, `errors: ...`, `incomplete: N files not fully analysed` | Semgrep and Opengrep files not analysed | see `docs/false-positives.md` |
| `semgrep-incomplete-analysis`, `opengrep-incomplete-analysis` (`sast`, `low`, `medium` above 20 percent) | files that failed to parse, timed out or were over the size cap; at `medium` it gates under `fail_on: medium` (a `low` one does not), for `semgrep-incomplete-analysis` and `opengrep-incomplete-analysis` alike | split or exclude the file |
| `built-in ignore: ON`, `your .semgrepignore is in effect (N files)` | Semgrep's own ignore list or your file is in effect | use the pinned version; edit your file |
| `N git-ignored paths not scanned` (summary and comment) | git-ignored paths are skipped by design | `--scan` presets or `paths.include` to read one |
| `N below min_severity` (comment) | rows hidden by the comment's `min_severity` | lower `min_severity` |
| `grounding skipped for N finding(s)` (summary; `run.grounding.skipped`) | grounding stops above 500 findings; advisory only | none |
| `redaction: <note>` (summary and comment; `run.redaction`) | a memory limit of the secret masking left some encoded forms of a secret unmasked; the secret values themselves are always masked (AD-555) | fewer registered secrets, or shorter ones |

**Controls details.** Test, spec and fixture files (`tests/`, `spec/`, `__tests__/`, `e2e/`, `cypress/`,
`*.test.*`, `*.spec.*`, `*_test.go`, `*Test.java`, `conftest.py`) are excluded from every check and
counted in the stage notes; `node_modules` and `vendor` stay out. Rate-limit coverage is per auth
route: a limiter counts only when it is applied to the route, to its router (Express routers are
followed across files and their mount paths are joined), to the app, to a controller or handler
(NestJS), or by a gateway rule whose path matches (an nginx `location` covers only its path). A
`--baseline` findings file is trusted input (the workflow must produce it from the base commit);
its accepted entries are still checked for shape, size and date and invalid ones are ignored with a
ledger line. The `controls` block records `gate` and `gate_ids`; a controls finding is advisory
unless the document says it is gated.

## Scan speed

The static stage overlaps independent tools and gives the CPU-heavy ones a share of the cores. It
never changes what is found: with the same tool versions, `--jobs 1` and the default produce the
same findings (equal `id`, `severity` and `state`), and `coverage` and the tool list keep the same
order.

| Phase | Tools | Rule |
| --- | --- | --- |
| A | `gitleaks`, `trufflehog` | run alone, one after the other, before anything else: the values they reveal are registered with the redactor early (`agent_config` and `supply-chain` register more later, in phase B, so the result cache writes only after every tool has finished, and only when every selected secret tool ended `ran`; otherwise the ledger says `cache_skipped: secret scan incomplete`) |
| B | every other tool (Trivy, Semgrep, Opengrep, CodeQL, zizmor, Checkov, kube-linter, licenses, supply-chain, agent-config) | run together, at most `--jobs` at a time |
| C | `osv`, `controls` | start when phase B is done: `osv` reads the supply-chain inventory, `controls` reads the CodeQL and Semgrep findings |

`--jobs N` (1 to 64; anything else exits `2`) defaults to `max(1, cores - 1)`. While tools overlap,
Semgrep and Opengrep run with `--jobs <share>` and CodeQL with `--threads=<share>`, so the heavy tools
together use at most `N` cores (CodeQL weight 3, Semgrep and Opengrep 2, Checkov 1; Checkov has no
thread flag and counts as one). `supply-chain` has weight 1 as well: its share (at most 4) is the number
of worker processes that run Assay's own file rules over the downloaded packages, so that
pure-Python work does not wait for the stage's interpreter lock (the workers start only when a
package is not in the package cache, hold no secret and write nothing, and start with `PATH` and
`HOME` only; if they cannot start the rules run in the stage's threads and the ledger says
`code rules run in threads`). Each tool gets its own folder under the run's work folder and the
tool environment is unchanged (`PATH` and `HOME` only, plus the registered exceptions).

`run.speed` in `findings.json` (additive) records `jobs`, `concurrent`, the `threads` each heavy
tool got and the wall `seconds` of each tool.

A Semgrep or Opengrep run that lost rules to a timeout under load carries the coverage note
`N rule timeout(s)`. Both tools run with `--timeout 30 --timeout-threshold 3` (the engine's own
default is 5 s per rule per file), so a rule rarely gives up under the CPU share of a parallel scan; a
run that still has a rule timeout is never stored in the result cache.
The worst case is longer than before: a rule may spend 30 s on a file, and a file is skipped only
after three of its rules timed out, so one file can cost up to about 90 s. The only overall bound is
the 1800 s tool timeout; a run that reaches it is a failed tool with that note in the coverage ledger.

## Result cache

A repeat scan of an unchanged tree reuses the output of Semgrep, Opengrep, zizmor, Checkov,
kube-linter and CodeQL (the SARIF file). The ledger says `from cache <key>` for a tool answered
from the cache and `run.speed.tools.<tool>` records `cache: hit|miss|skipped` with the reason; the
findings are the same as an uncached run (equal `id`, `severity`, `state`).

The key is a SHA-256 over the tool, its version, the argv shape (thread flags left out, volatile
paths replaced), the identity of the rules (the pinned Semgrep rules files, the Opengrep rules
folder, the CodeQL suite and the paths of the queries it resolves, which carry the pack version),
the hardening mode, the Assay version and the content of every scanned file plus the config and
ignore files a tool reads. Editing one byte of a scanned file, changing the scope or bumping a tool
misses; touching a file outside the scope hits.

Never cached: Gitleaks and TruffleHog; a run that failed, timed out or lost rules to a timeout; a
Semgrep run whose ruleset is a registry name instead of a pinned file; any output the run's
`Redactor` would change (a registered secret value is never written to disk), with one exception:
Semgrep and Opengrep print the matching source lines, so their JSON is stored with every string
masked by the `Redactor`, and only when replaying the masked text gives the same findings (every
field), rule-timeout count and coverage notes as the live text; otherwise it is refused with the
reason in `run.speed.tools`. At most 20 entries
per tool are kept (the newest). Entries live in `$ASSAY_CACHE_DIR/tools/<tool>/<key>/` or
`~/.assay/cache/tools/` (directories `0700`, files `0600`, written atomically); an entry whose key
or hash does not match is a miss and is replaced. The stored sha256 detects corruption (a
truncated or damaged file), not tampering: a local writer can change the entry and its hash
together, so the cache folder is trusted like `~/.assay/`, not verified against an attacker.

| Command | Does | Exit |
| --- | --- | --- |
| `assay scan --no-cache` | reads and writes no entry (`run.speed.cache: off`) | as `scan` |
| `assay cache stats [--json]` | entries and bytes per tool | `0` |
| `assay cache clear [--tool NAME] [--json]` | removes `tools/<tool>/` (or all) | `0`; `2` unknown tool |

### CodeQL: one key per language, languages in parallel

Each CodeQL language has its own key. Its content part covers every scanned file except the
sources that clearly belong to another language: a path is left out only when every one of its
suffixes (case ignored) is declared by another installed extractor (`file_types[].extensions` in the
bundle's `codeql-extractor.yml`, read at run time) and not by this one, and none is a config type
(`.json .yml .yaml .xml .html .htm .txt .toml .cfg .ini .lock .md .properties .gradle .config`).
Extensionless files, dot-files, shebang scripts and unknown suffixes are always in, and
`app/views/x.html.erb` stays in the javascript key through `.html`. cpp, c, csharp, swift and java
(with Kotlin) are never narrowed, and when any scanned language's extractor yml cannot be read no
language is narrowed in that run. Editing a `.py` file reruns python only; javascript and ruby are
hits. The rule is part of the key, so a change of it misses once.

Languages that miss the cache run at the same time, each with an equal part of CodeQL's thread
share (4 threads, 3 languages: 2, 1, 1; the sum never passes the share, and with a share smaller
than the number of languages only that many run at once). The merge follows language order, so
findings, notes and `codeql-incomplete-analysis` are the same as in a sequential run. CodeQL's
experimental incremental flags (`--overlay-base`, `--overlay-changes`, "[Wizards only!] experimental")
are never used.

## Per-file reuse for Semgrep and Opengrep

When a scan changes only a few files, the result cache no longer reruns Semgrep and Opengrep on the
whole tree. Both engines analyse each file on its own (Semgrep OSS and Opengrep have no cross-file
analysis; that is Semgrep Pro, which Assay never uses), so when the whole-content key misses but an
earlier run of the same tool version, argv shape, rules, `--harden` mode and Assay version is stored,
the engine reads only the changed and added files and the results of the unchanged files come from
that entry; results of deleted files are dropped. The ledger says `per-file reuse (N changed of M)`
(`run.speed.cache.tools.<tool>.reason`, and a run note `cache: per-file reuse (...)`).

It is on by default because it is equivalent to a full run; anything doubtful is a full run, with the
reason in the ledger: a config or ignore file (`.semgrepignore`, `.gitignore`, ...) added, changed or
deleted, a changed path that is not a plain name (only letters, digits and `._@+/=,-`), more than 400
changed files or more than half of them, a stored run that lost a rule to a timeout or has an error
naming no file, a narrowed run that timed out, read a file it was not asked for, or did not read again
a changed file the stored run had scanned. `--incremental` turns it off (it narrows the scope itself). CodeQL,
Checkov, zizmor and kube-linter are not reused file by file; their key still holds every file.

## Incremental scan

`assay scan --baseline <run> --incremental` is for the developer loop. Semgrep and Opengrep read only
the files that changed since the baseline run's commit (committed, staged, unstaged and untracked);
CodeQL, Trivy, supply-chain, OSV, the secret tools, zizmor and the IaC tools still run in full. It is
never the default, it needs `--baseline` (else exit `2`), and every incremental run prints
`incremental: Semgrep and Opengrep read only the files changed since the baseline; cross-file
findings outside those files were not re-checked`.

What it can miss: a finding in a changed file that depends on an unchanged file (a taint source or
sink, a rule that reads imports), and anything a rule change would add to unchanged files. Use a full
scan for a gate that must be complete (CI on the default branch).

It falls back to a full scan, with the reason on stderr and in `run.speed.incremental_detail.reason`
(`run.speed.incremental` is `false`), when: the baseline has no commit or its commit is not an
ancestor of HEAD (history rewrite, another branch, shallow clone); Assay, Semgrep or Opengrep changed
version; the tools, rulesets, history options or CodeQL suite differ from the baseline run; a scan
config or ignore file changed (`assay.yaml`, `.semgrepignore`, `.gitignore`, ...); nothing changed; a
changed path has glob characters; or more than 200 files changed.

## Start time

`assay --help`, `assay --version` and `assay scan --help` do not import the hunt, attack or chat
engines or the Anthropic and OpenAI SDKs; they load when a command that needs them runs. Importing
`assay.cli` takes about 0.3 s (it took 1.06 s). Do not add a top-level import of `assay.hunt.run`,
`assay.attack.run`, `assay.chat.engine`, `anthropic` or `openai` to a module the CLI imports at start
(`tests/test_speed_s5.py` fails if you do).

## Skipped tools, Trivy offline, OSV requests

- A selected tool whose input set is empty is skipped, never started: zizmor with no workflow, action
  or Dependabot file; Checkov and kube-linter with no Terraform, Kubernetes, CloudFormation,
  Dockerfile or pipeline file; CodeQL with no supported language. The decision comes from the files
  of the scanned scope, so a skip never changes the findings. `run.speed.skipped` maps each skipped
  tool to its reason, the ledger carries the same reason, and the scan prints one
  `assay: skipped tools (no input): ...` line on stderr. A tool you turned off is not listed.
- Trivy reads the repository with an empty home folder (it sees your Maven, Gradle, NuGet and Go
  package caches, not `~/.m2/settings.xml` or `~/.gitconfig`) and git can use no protocol, because a
  `pom.xml` or a Terraform module source chooses the server to ask. So private Maven repositories
  that need a password, and Terraform modules from git, are not resolved. With
  `--untrusted-repo-config` the scan also runs as with the next flag. One request remains in every
  mode: a Terraform module from a registry or an `https://` address is asked for, with no credential.
- `assay scan --trivy-offline` runs Trivy with `--offline-scan`: Trivy issues no API requests to
  identify dependencies (Maven Central answers `429` under load). Findings that need that lookup can
  be missing, so it is off by default and the ledger notes
  `offline: Trivy issues no API requests to identify dependencies (--offline-scan)`. When Trivy fails on a
  Maven `429` without the flag, the failure reason names `--trivy-offline`; the run stays `failed`.
- OSV `querybatch` and record requests (supply-chain and `osv`) run with at most 4 in flight, 1000
  queries per request, and follow `next_page_token` for the query that returned it. The results are
  the same as one request at a time.
