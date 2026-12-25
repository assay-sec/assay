# Local triggers: scan on `git push` or `git commit`

Assay can start a scan by itself on your machine. Nothing here talks to a server, publishes
anything or leaves a process running. This page covers the git hook and run retention
(`assay runs prune`), `assay watch` and `assay schedule`.

## What the hook does

`assay hook install` writes one hook, `pre-push` by default (`--events pre-push,post-commit` for
both). When git runs it, the hook calls `assay hook run`, which

1. lists the files the push or commit changed,
2. runs a static scan of only those files (`assay scan ... --only sca,secret,sast,iac,supply-chain
   --restrict-to <files> --baseline <newest full run> --fail-on never --no-verification
   --no-history --trigger hook-pre-push`),
3. prints what is **new** against the newest full (unscoped) run on stderr, at most five lines:

```
assay: 2 new finding(s) in 3 file(s) vs 2026-11-20T10-00-00Z
  high  SQL built from user input  src/db.py:42
  medium  Weak hash  src/auth.py:9
```

Run `assay scan .` once first: without a full run to compare with, every finding counts as new
and the hook says so. The scan is a normal run in `.assay/runs/`; `assay runs`, the web mode and
`assay diff` show it, tagged `run.trigger` (`hook-pre-push`, `hook-post-commit`, `hook-manual`).
Runs that cover only a few files, and runs in which no tool ran (every tool failed or was
skipped), are never a baseline. A run where only some tools failed (say CodeQL is not installed) is
still a baseline: the findings of a tool the base could not run count as new, and the hook prints
`assay: baseline incomplete: <tools>; their findings count as new`. Scoped runs do not move `.assay/latest`, and `assay overview`, `finding` and `pr-comment`
without a run argument describe the newest full run. They are skipped as "the previous run" by
`overview`, `trends` and a finding's history.

## It never blocks, unless you say so

By default the hook always exits 0. To block a push on new findings, set this in
`~/.assay/config.yaml` (it is refused in a repository's `assay.yaml`, so a cloned repository cannot
block your pushes or change your timeout):

```yaml
triggers:
  block_on: high     # critical | high | medium | low | info; a pre-push only, never post-commit
  timeout: 60        # seconds, 5 to 600
  events: [pre-push] # the default of `assay hook install --events`
```

A blocked push prints `assay: push blocked: 1 new finding(s) at or above high; bypass once with:
git push --no-verify`. The hook fails open: a scan that fails, a tool that is missing, a timeout,
a bad config, a git error, a crash or an incomplete scan prints `assay: <why>; not blocking` and
exits 0. The hook file lets the push go on for every exit code of `assay` except an exact `1`, so an
`assay` that cannot run (a removed Python, a bad shebang) never blocks. Only a real new finding at or
above `block_on` blocks.

## Skipping it

`git push --no-verify` skips a pre-push hook once. `ASSAY_HOOK=0 git push` skips Assay's part
(the scan it starts, too) but still runs a hook you kept with `--chain`. `assay hook uninstall` removes it.

## Install, uninstall, status

```bash
assay hook install [REPO] [--events pre-push,post-commit] [--chain] [--dry-run] [--json]
assay hook uninstall [REPO] [--events ...] [--force] [--json]
assay hook status [REPO] [--json]
assay hook run --event pre-push|post-commit|manual [--since REV] [--repo DIR] [--timeout S] [--block-on SEV] [--json]
```

- Add `.assay/` to your `.gitignore`: every scan writes its runs there. From a linked worktree the
  hook goes to the shared hooks folder, so it applies to every worktree of the repository.
- The hook is written to the repository's own hooks folder (`git rev-parse --git-path hooks`),
  mode 0755, with a marker on its second line. Assay never runs `git config` and never writes to
  `~/.gitconfig` or `.git/config`.
- A hook that is **not** Assay's is never overwritten. `install` exits 2 and changes nothing;
  with `--chain` the foreign hook is renamed `<event>.pre-assay` and runs first, with the same
  arguments and the same stdin; if it fails, its exit code is the hook's and Assay does not run.
  `uninstall` puts it back.
- If `core.hooksPath` is set in any git scope, `install` exits 2 and prints the line to add to
  your own hook by hand. It will not change your git configuration.
- `install` records the absolute path of the `assay` that ran it. If that file is gone later, the
  hook prints `assay: <path> not found; hook skipped` and exits 0. Nothing is read from the
  repository: the repository root comes from `git rev-parse --show-toplevel` when the hook runs.
- A hook of ours you edited is not removed by `uninstall` (exit 2) unless you pass `--force`.
  `uninstall` with nothing installed prints `not installed` and exits 0.
- `status` prints `installed`, `chained`, `foreign`, `edited` or `absent` for each event, and
  `core.hooksPath` when set. Outside a git work tree every subcommand exits 2 with `not a git
  work tree`.
- `--dry-run` prints the path and the content of each file it would write, and writes nothing.

`assay hook run --event manual --since HEAD~3` runs the same scan by hand; it also takes
`--json`, which prints one object on stdout: `event`, `repo`, `paths`, `skipped_paths`,
`baseline`, `run`, `new`, `by_severity`, `top` (`id`, `severity`, `title`, `path`, `line`; `path` is the file, URL or package text without the line, and `line` is a number or `null`), `blocked`,
`reason`. Without `--from-hook` (which the installed hook adds) a usage error exits 2 and
incomplete coverage exits 3.

## Exit codes of `assay hook run`

| Code | Meaning |
| --- | --- |
| `0` | done (also with findings), nothing to scan, another trigger scan running, timeout, or any error under `--from-hook` |
| `1` | blocked: `block_on` is set, the event is `pre-push` and a new finding is at or above it |
| `2` | usage or configuration error (not with `--from-hook`) |
| `3` | incomplete coverage (not with `--from-hook`) |

## Safety

The hook runs the `git` and `assay` found on **your** `PATH`, nothing from the scanned
repository: it never reads commands from `assay.yaml` (the `run` recipe is not read by a trigger
scan, and no hunt, triage or fix guide runs), and every git call it makes, and every one the scan it starts makes, disables `core.fsmonitor`
(through `-c` and `GIT_CONFIG_*`), external diff drivers and textconv, so a hostile `.git/config`
executes nothing. Only one trigger
scan runs per repository at a time (`.assay/trigger.lock`); a second one exits 0 at once.
The lock file records the owner's pid and start time, so a pid that was reused by another process
does not keep a dead lock alive, and a stale lock is replaced under a single `.assay/trigger.lock.reap`
claim, so two scans that find it at once cannot both take it.
A merge commit scans the files it brought to the line it was made on: the diff against its first
parent.

## Keeping `.assay/runs/` small: retention and `assay runs prune`

Triggers create runs by themselves, so the history has an owner. After a hook scan, inside the
trigger lock, Assay deletes the oldest runs **its own triggers created** beyond a limit and prints
`assay: pruned <n> old run(s)` when it deleted any. The limits live in `~/.assay/config.yaml`
(refused in a repository's `assay.yaml`):

```yaml
retention:
  scoped: 20      # runs of hooks and watch to keep (default 20); null = never prune by itself
  scheduled: 30   # runs of `assay schedule` to keep (default 30); null = never prune by itself
```

Values are integers of 1 or more, or `null`. Manual runs (`assay scan` by hand) are never pruned
by themselves.

```bash
assay runs prune [--repo DIR] [--keep N] [--older-than DAYS] [--scoped-only] [--yes] [--json]
```

Without `--yes` it only shows what it would delete, what it protects and the space
(`would delete <n> runs, <size>`). With `--keep N` the pool is every run and only the `N` newest
stay; with `--older-than DAYS` runs that finished earlier go; with both, a run that meets either
condition goes. `--scoped-only` limits the pool to hook and watch runs. Without `--keep` and
`--older-than` it applies `retention` to trigger runs and leaves manual runs alone. Exit 0, 1 (a
folder could not be deleted; the others still were), 2 (usage).

What a prune deletes: a whole `.assay/runs/<id>/` folder (`findings.json`, `findings.run/`, SARIF
output), only when it is a real directory directly under `runs/` (never a symbolic link) named like
a run id. What it never deletes, even with `--yes`: the run `.assay/latest` points to (the `latest` link), a run in
progress, the newest base (the newest finished run that is not scoped), and everything else in
`.assay/` (notes, chats, memories). `--json` prints `dry_run`, `deleted`, `would_delete` (the
dry-run list), `bytes`, `kept`, `protected`, `skipped` (run-like entries that are links) and
`failed`.

## `assay watch`: rescan when files change

```bash
assay watch [REPO] [--debounce S] [--interval S] [--max-runs N] [--json]
```

A foreground process that rescans the files you save, until Ctrl-C. It works by polling, with no
new dependency: every `--interval` seconds (default 2, 1 to 60) it takes a snapshot of the
modification time and size of the files `git ls-files --cached --others --exclude-standard` lists,
so it needs a git work tree and honours `.gitignore`. `.assay/` and `.git/` are ignored. When no new
change has arrived for `--debounce` seconds (default 3, 1 to 60) the batch is scanned; if changes
keep coming, the batch is scanned 30 seconds after its first change. Changes that arrive during a
scan become one batch afterwards, a batch of only deleted files is not scanned, and only one scan
runs at a time. If another trigger scan holds `.assay/trigger.lock`, watch waits and retries every
interval without losing the batch.

Each batch is the same scan the hook runs (only the batch's files, static tools, `--no-verification`,
compared with the newest full run, tagged `run.trigger` = `watch`) and it never blocks anything. It
prints `<HH:MM:SS> <n> file(s) -> <new> new, <fixed> fixed (<run id>)` and then the top new
findings; `retention.scoped` is applied after each scan. `--json` prints one object per event on
stdout (`watching`, `scan`, `failed`, `stopped`, each with `at`). A failed scan prints `failed` and
watching goes on; five failures in a row exit 3. Polling a 30 000 file tree costs about 0.4 s and 130 MB
per poll. The Live tab of the web mode shows the running scan
and the run list shows it as `watch`.

Exit codes: 0 (Ctrl-C or SIGTERM, which interrupts the running scan and leaves no unfinished run,
or `--max-runs` reached), 2 (not a git work tree, or more than 50 000 files: `too many files to
watch; use a hook or a schedule`), 3 (five scans failed in a row). The first signal stops the scan and leaves no run or lock behind; a second one kills the scan and exits
at once, also leaving neither. Debounce: a change is seen at the next poll, so with continuous changes
the first scan starts about 31 s after the first change at `--interval 1`.
Watch does not replace the hook: it only sees changes while it runs, in the files of one working
tree, and a scan of a batch has the same limits as a hook scan (a scan of one batch can take up to
10 minutes before it is stopped).

## `assay schedule`: a full static scan on a timer

```bash
assay schedule install REPO [--every day|week] [--at HH:MM] [--weekday mon..sun] [--backend auto|launchd|cron] [--yes] [--json]
assay schedule uninstall REPO [--backend ...] [--yes] [--json]
assay schedule list [--json]
assay schedule run REPO [--json]        # what the scheduler calls
```

A schedule is one entry in your own scheduler that runs `assay schedule run REPO`, a full static
scan (the static tools, `--no-verification`, no container, no model provider, no hunt, triage or fix
guide, and never the repository's `run` recipe), compared with the newest full run and tagged
`run.trigger` = `schedule`. It catches what a hook cannot: a dependency that got a CVE or a `MAL-`
advisory since the last scan. Assay keeps no process running: the scheduler starts a command that ends.

- **Dry run first.** `install` and `uninstall` print the path, the full content and the commands they
  would run (`launchctl bootstrap gui/<uid> <plist>`, or `crontab -`), and change nothing, until you
  add `--yes`. The default is `--every day --at 03:00`; `--every week` also takes `--weekday`
  (default `mon`).
- **launchd** (the default on macOS): `~/Library/LaunchAgents/com.assay.schedule.<slug>.plist`, mode
  0644, label equal to the file name, the line `<!-- assay-schedule v1 -->`, `StartCalendarInterval`,
  no `KeepAlive` and no `RunAtLoad`, and an environment of only `PATH` and `HOME`. If `bootstrap`
  fails a new plist is removed again, and on a reinstall the previous one is put back. Installing twice does `launchctl bootout`, rewrites, and
  `bootstrap`. A file with that label that is not Assay's is never touched (exit 2).
  A Mac that sleeps through the time runs the job when it wakes.
- **cron** (the default elsewhere): a block between `# BEGIN assay-schedule <slug>` and
  `# END assay-schedule <slug>` in your crontab. Install and uninstall read `crontab -l`, change only
  that block, keep every other line byte for byte (CRLF and non-UTF-8 bytes included; a missing newline at the end
  is added), and write with `crontab -`. The job line starts with `PATH='<your PATH at install>'`,
  because cron's own `PATH` is only `/usr/bin:/bin`. cron does not run a
  job it missed while the machine was off. `%` in a path is escaped for cron; a path with a line
  break is refused.
- `<slug>` is `<folder name>-<8 hex of the sha256 of the absolute path>`, so two folders with the
  same name do not collide. The log is `~/.assay/schedule/<slug>.log`.
- It is user level only: run as root it exits 2 (`assay schedule is user-level only`), and it never
  writes outside your home.
- `schedule list` shows the schedules Assay installed (plists with the marker and crontab blocks);
  `--json` returns `[{slug, repo, backend, every, at, weekday, path}]`.
- `schedule run` applies `retention.scheduled` (default 30), prints the summary of a hook scan, and
  exits 0, or 3 when a tool failed (incomplete coverage); if another trigger scan holds the lock it
  prints `skipped` and exits 0. `--hunt`, `--triage` and `--fix-guide` are refused (exit 2).

To remove one by hand: for launchd, `launchctl bootout gui/$(id -u)/com.assay.schedule.<slug>` and
delete the plist; for cron, `crontab -e` and delete the block between the two marker lines.
Prefer `assay schedule uninstall REPO --yes`.
