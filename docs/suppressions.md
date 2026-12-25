# Suppressions: accept a risk or mark a false positive

A note (`assay notes`) never changes the gate. A suppression does: the finding stops counting for
`--fail-on` until a date you choose, and it stays listed everywhere (terminal summary, `report.html`,
SARIF, `assay pr-comment`, `assay overview`, the dashboard). An expired suppression counts again,
and says so.

## Commands

```bash
assay suppress add (--finding ID | --rule RULE | --path GLOB) --status accepted|false_positive \
    --reason "why, 10 to 500 characters" [--until YYYY-MM-DD|never] [--owner NAME] \
    [--repo DIR] [--suppressions FILE] [--yes] [--json]
assay suppress list [--repo DIR] [--suppressions FILE] [--json]
assay suppress remove <sup-id> [--repo DIR] [--suppressions FILE]
assay suppress expire-check [--within N] [--repo DIR] [--suppressions FILE] [--json]
assay scan <target> --suppressions FILE
```

- Exit `0`; `2` for any refusal (message on stderr); `expire-check` exits `1` when a suppression
  has expired. Entries that expire within `--within` days (default 14, from 1 to 365) are listed and
  do not fail.
- A reason is mandatory. `accepted` without `--until` expires in 90 days; `never` is refused for
  it; `--until` runs from today to 365 days ahead. A `false_positive` on one finding may have no
  expiry.
- `--rule` and `--path` cover many findings, so they always need an expiry, never cover a
  `critical` finding (only `--finding` does, for at most 90 days) and show how many findings of the
  latest run they match. `--path` takes the gitignore-style glob of `paths.exclude`. A glob is refused by meaning, not by
  a list: after repeated `*` and `/` are collapsed it needs one path segment with a literal
  character other than `.`, so `*`, `**`, `**/*`, `**/**`, `***`, `*/**`, `**/`, `*.*` and `.`
  are all refused while `vendor/**` and `*.min.js` are kept.
- `reason`, `owner` and a finding's title are printed escaped. A control character (ESC, NUL, a
  newline) in a `reason` or `owner` is refused at `add` (exit 2, HTTP 422); bidirectional
  override characters are dropped.
- Writes take an exclusive lock (`<file>.lock`, released by the system when the holder dies), so
  the CLI and the dashboard never lose each other's updates.
- A verified credential (`secret`, `confirmed`) is never suppressed: rotate it.
- `add` asks `[y/N]` on a terminal and needs `--yes` without one.

## What a scan does

The gate leaves suppressed findings out and the reason ends with ` (N suppressed)`. `findings.json`
keeps every finding with its `state`, adds `finding.suppression` (`id`, `status`, `reason`,
`owner`, `until`, `state`: `active`, `expiring` or `expired`) and `run.suppressions` (counts and
`source`). An expired suppression makes the finding count again and the reason gains
`; N expired suppression(s): sup-... (until DAY)`. Under `--baseline` an expiry is only a warning
on stderr: a PR is not failed for a finding it did not introduce. `--hunt` applies the same
suppression snapshot to the findings the hunt adds and honours the recorded marks in its final
gate. A suppression added while a scan runs applies from the next scan.

SARIF gets `result.suppressions` (`kind: external`, `status: accepted`, the reason cut to 200
characters) for an active suppression; an expired one gets `properties.suppression_expired: true`.
`assay pr-comment` shows `Suppressed: <n>`, the ones expiring soon and the expired ones, and a
`suppressed` object in `--json`. `assay hook run`, `assay watch` and `assay schedule run` report
`suppressed` and `expired` and keep their fail-open behavior.

## The file

`~/.assay/suppressions/<slug>-<sha256 of the repository real path, 12 hex>.json` (`$ASSAY_HOME`
when set), mode `0600`, one file per repository:

```json
{"version": 1, "repo": "/abs/path", "entries": [
  {"id": "sup-1a2b3c4d5e", "scope": {"finding": "<id>"}, "status": "accepted",
   "reason": "internal tool only", "owner": "ana", "created": "2026-11-20",
   "until": "2027-02-18", "via": "cli"}]}
```

Entries are sorted by `id` (derived from the scope, so adding the same scope again replaces it),
dates have no time, so the file diffs cleanly. At most 500 entries and 256 KiB. Edit it by hand if
you like: an unreadable file, another `version`, or a `repo` that does not match means no
suppression applies (fail closed) and a warning, and a bad entry is skipped alone.

### A moved finding (`snippet_fp`)

A `--finding` suppression for a `sast` or `iac` finding also stores `snippet_fp`, `path` and
`rule` (the finding's second key, see `docs/architecture.md`). When a later scan has no finding
with the entry's id (an edit above moved the line, so the id changed) but exactly one live
finding with the same `path`, rule key and `snippet_fp`, that finding is matched: every rule above
still applies (expiry, the critical and verified-credential exclusions, the gate) and the mark
says `matched_by: snippet_fp` (`id` otherwise). If several findings share the snippet, none is
matched, they count as `untouched` and stderr says `suppression <id> is ambiguous`. Nothing is
stored for a secret or a credential CWE (798, 259, 321), and a live finding with the entry's own
id always wins, so a pasted copy of suppressed code does not inherit the suppression.
`--baseline` uses the same second key: a finding whose line moved counts as persistent, once per
base finding, unless its severity rose (`run.baseline.moved` counts them).

## The trust rule

The scanned repository is untrusted input. A scan reads suppressions only from the file above or
from `--suppressions FILE`, and never from the target: a `.assay/suppressions.json`,
`.assay-ignore` or `.assayignore` in the repository is not opened, only noticed with a warning. A
fork's pull request cannot silence its own findings.

## CI

Keep the file outside the checkout (a secret store, a separate repository, a runner path) and pass
it explicitly:

```bash
assay scan . --baseline base/findings.json --suppressions /etc/assay/team-suppressions.json
```

`--suppressions FILE` is refused (exit 2) when its real path, symbolic links followed, is inside
the target. It is used as is, without the `repo` check, and `run.suppressions.source` is `file`.
Run `assay suppress expire-check --suppressions FILE` in a scheduled job to find expired entries.

## Who can write a suppression

Only a command you run or, in the dashboard (`assay web`), your own click on the finding page
(`PUT`/`DELETE /api/suppressions`, behind the same Host, Origin and cookie checks as the notes). The chat assistant, the MCP server,
the hunter, triage and `assay hook run` never create, change or delete one; a test enforces it.
An agent with a shell can run `assay suppress add` like any command, so the confirmation or the
`--yes` stays with whoever called it: do not give `--yes` to a tool you do not trust to decide.
