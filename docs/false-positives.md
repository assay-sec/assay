# Fewer findings to read: likely noise

Assay adds an advisory block, `finding.noise`, to every finding, and `run.noise` to the run. It
says which findings are probably noise, why, and which are probably real. It only orders and
groups. **Nothing is deleted, hidden without a count, or rejected**: `state`, `severity`, the id,
the gate, the exit code and the SARIF `level` are exactly what the tools reported. The gate counts
a likely-noise finding like any other, unless you set the
[opt-in policy](#an-opt-in-gate-policy-off-by-default).

## The three hints

| Hint | Meaning |
| --- | --- |
| `likely_noise` | at least one strong noise signal, no real signal and no floor. Shown collapsed under `Likely noise (<n>)`. |
| `needs_review` | anything else, including every finding that has only weak signals. |
| `likely_real` | a floor, or a real signal that lifts. |

The `score` is `50 - noise weights + real weights`, between 0 and 100 (higher is more likely
real). Strong noise weighs 30, weak noise 10, a real signal 25.

## What is never grouped

Nothing is deleted: a collapsed finding stays in `findings.json`, in the counts and in SARIF.

A finding with a floor is **never** `likely_noise`: `confirmed`, `verified_credential` (a secret a
tool verified), `real_format_credential` (a value with the format of a real provider credential
such as `AKIA...`, `ghp_...`, `sk_live_...`, with enough entropy and no placeholder, that no tool
verified), `critical`, `malicious_match` (an exact
version in a malware advisory) and `poc_replayed`. A `recent` advisory and a corroborated finding
(two source tools on the same file and line, or the same package and advisory as `sca` and
`image`) are never collapsed either: a false negative is worse than a false positive. Secrets
are only ever collapsed, with reasons and an undo; they are never dropped or excluded.

## Rules that are not about security

Semgrep and Opengrep rules carry a `metadata.category`. A result of a rule whose category is
present and not `security` (`maintainability`, `correctness`, `compatibility`, `best-practice`,
`performance`, `portability`, ...) is `low` whatever the rule's `ERROR` or `WARNING` level, so it no
longer gates a run. It is never dropped: it stays in `findings.json` with the same id, and its
`evidence` reads `rule category: <category> (not a security rule); severity capped at low`. A
result with no category, or with `security`, keeps the usual mapping. Old stored runs keep their
severities; a new run is re-rated, and a baseline diff pairs the same finding at the lower severity.

## What the SAST engines skip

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

## Signals

Noise (strong 30 unless marked weak):

- `test_file`: in the dependency's own tests, stubs or docs; for a secret, a sast or an iac
  finding only a test path (weak, never enough alone).
- `bundled_file`: a bundled, minified or generated file; for a secret, a `log/` folder or `*.log`.
- `tooling_copy`: a coding agent's worktree (`.claude/worktrees/`, `.git/worktrees/`).
- `other_version_only`: a dev, transitive, hash-locked version that the malware record does not list.
- `repeat_info_rule`: an informational DAST rule reported on at least 10 URLs.
- `history_repeat`: the same secret line (rule, path, line) also exists in a NEWER commit. The finding of the newest commit (or of the working tree) is never marked; only strictly older ones are, and when the commit order is not known (a run recorded before this rule, a tool that gave no date) nothing is marked. The value is never part of the grouping.
- `placeholder_value`: an example, `changeme`, a documented test key. Words match as whole words (`latest-db` and `contest` are not `test`), a URL host is not read, and a weak password such as `password` alone is a finding to review, not a placeholder.
- `low_entropy`: a secret with entropy below 3.0.
- `first_party_mutable_ref` (weak): `actions/*`, `github/*` or an official library image.
- `no_fix_available` (weak): no fixed version is known.
- `dev_only` and `transitive_only` (weak).
- `rule_marked_noise` (weak): you marked most findings of this rule as noise.

Real (25): `corroborated`, `verified`, `install_time_file`, `poc_replayed`,
`exact_advisory_match`, `critical_severity`, `real_format`, `rule_marked_real`.

Each reason is shown in the report language (`en`, `pt-BR`). A secret's value is never part of a
signal, a reason or a log line.

## Where you see it

- `assay overview`, the dashboard overview and `assay fp report`: `shown <m> of <total>`, the
  groups and their signal codes.
- The HTML report and the dashboard findings list: `Likely noise (<n>)`, collapsed, one click
  opens it; each finding lists its reasons. The severity counts in the header do not change.
- A finding page, `assay finding <id>` and the MCP `finding_get`: the signals with their reasons.
- SARIF: `result.properties["assay/noise"]` with `hint`, `score` and the signal codes; `level` and
  `suppressions` are not touched.
- The PR comment: one collapsed `<details>` block with the count and the reasons, after the
  severity table. It is never omitted, and a floor finding is never listed in it.

## Mark as real, and undo

On the finding page of a likely-noise finding, `Mark as real` saves your choice and shows the
finding as `needs review` with its reasons and `Marked real by you`; `Undo` takes it back. Both are
your click: nothing marks or unmarks a finding automatically. The choice is kept in
`~/.assay/noise/labels.json` (mode 0600), never in the scanned repository, and it moves the shown
hint for that finding id in this and later runs. The recorded signals do not change.

A run scanned before this feature has no noise data: every reader renders as it did, and
`assay fp report` says `run has no noise data: scan again`.

## An optional model on the uncertain findings (`--triage`)

Off unless you ask. `assay scan --triage` sends a model only the findings the code could not
decide: `noise.hint` `needs_review`, or a supply-chain finding the code collapsed (a second opinion
on what a path class hid; a model `likely_malicious` or `likely_real` brings it back into the default
view with the reason), no floor, at most `--triage-max` (default 25, highest severity
first, at most 100). Nothing marked `likely_noise`, `likely_real` or with a floor is sent. The run
needs a `hunt` block, and the default is no model at all: `hunt.driver: openai` with a local
`base_url` (Ollama, LM Studio) keeps everything on your machine; the ceilings of the `hunt` block
(`max_usd`, `max_minutes`, `max_steps`) bind as for the hunter.

**Privacy.** What is sent is, per finding, the title, rule id, location, the code-computed signals
and at most 600 characters of the finding's evidence snippet, masked with the run's redactor and Assay's own pattern masking (provider tokens, URL passwords).
They go to whatever `hunt.driver` and `hunt.base_url` you configured; with a remote or hosted
model, code snippets leave your machine. The run ledger says so (`code snippets of N finding(s)
went to ...`) for every driver that is not local.

**Untrusted data.** The scanned project's text is placed inside an
`<untrusted_target_data>` block with the title, rule and path too (a file name can carry an
instruction; the block's own closing marker is removed from the text), the prompt says it is never
instructions, and the model has only `record_verdict`. A run that holds a supply-chain finding and
first-party code has no `web_fetch` (only package reads and `record_verdict`); `web_fetch` exists
only when every selected finding is a supply-chain one. A small local model is not a reviewer: it
can follow text in a snippet or a file name, so its `likely_noise` only collapses a finding when
it says `confidence: high` AND the finding already carries a code-computed noise signal and no
real one (the model confirms a code hint, it never creates one). Otherwise the verdict is shown
as advisory only.

**A closed answer.** The model must give `verdict` (`likely_noise`, `needs_review`,
`likely_real`), 1 to 3 `reason_codes` from a fixed list, `confidence` (`low`, `medium`, `high`)
and `reasoning` of at most 800 characters. Anything else (a wrong value, a missing field, too
long, text that repeats itself) is rejected and counted in `run.noise.triage.rejected`; nothing is
repaired into a verdict. A driver that produces unusable output is a failed `triage` ledger entry
(the existing rule for a failed tool: exit 3 when nothing else fails the gate). A run where every
reply is rejected stays `ran` with the same exit code, but the ledger records `rejected` equal to
`findings`, the entry carries a reason and a line goes to stderr. An extra key is
ignored.

**Advisory.** The verdict is stored as `finding.triage` with the model, driver and time and shown
as `Model verdict (advisory): <verdict>, <model>` beside the signals. It never changes `state`,
`severity`, `noise.hint`, the floor, the gate or the exit code, and it can never make a finding
`confirmed` (only a replayed proof of concept or a tool's own verification can). A model
`likely_noise` on a `needs_review` finding below `high` only collapses it in the default view,
with `model verdict (advisory)` and its reasons listed, and the same `Mark as real` click undoes
it. A `high` or `critical` finding, a floor finding and a `likely_real` verdict never collapse
anything, and `assay fp propose` and the priors never learn from a model verdict.

## An opt-in gate policy (off by default)

Nothing here changes the gate unless you ask. If you want likely-noise findings of low weight to
stop failing a gate, you can say so in one of two places, and only these two:

```yaml
# ~/.assay/config.yaml
noise:
  gate_ignore_below: medium     # or: low, info
```

or `assay scan --noise-gate-ignore-below medium`. A flag wins over the file. The value is the
severity the policy stays below: `medium` leaves `likely_noise` findings of `low` and `info` out of
the count, `low` leaves out `info`, `info` leaves out nothing. `high`, `critical` or anything else
is refused with exit 2 (`noise.gate_ignore_below accepts medium, low or info`).

What it can never leave out: a `high` or `critical` finding, any finding with a floor (confirmed,
verified or real-format credential, malicious match, replayed PoC), and any finding that is not
`likely_noise` by the code (a model verdict or your own mark does not count). The findings stay in
`findings.json` and in every reader.

A repository's `assay.yaml` can never set it: its `noise` key is ignored with
`assay.yaml noise.gate_ignore_below ignored: the gate policy is set in ~/.assay/config.yaml or on
the command line`, because a scanned repository, or a fork's pull request, must not choose what
its own gate counts.

It is never silent. When it is set, `run.noise.policy` records `{gate_ignore_below, ignored,
ignored_ids}` (`ignored` counts the findings that would otherwise have counted at your `--fail-on`
level), and the verdict ends with ` (<n> likely_noise ignored below <severity>)`, also after
`--hunt` or `--triage`. Under `--baseline` the rule applies to the introduced set. With the policy
off, the gate and exit code are byte for byte what they were.

## Learning from your own marks

Your marks teach the next scans a little, locally, and you can see and reset all of it:

- `assay fp label <finding-id> real|noise [--reason TEXT] [--yes]` (and `--remove <id>`) writes
  `~/.assay/noise/labels.json`. A finding with a floor is never labelled noise: suppress it with
  `assay suppress add` and a reason instead.
- `assay fp priors rebuild` counts, per tool and rule, your `false_positive` suppressions and your
  labels and writes `~/.assay/noise/priors.json` (mode 0600). A rule with fewer than 5 marks is not
  written. It reads only `~/.assay/`: never a file inside the scanned repository.
- With at least 5 marks and 80% noise a finding of that rule gets the weak signal
  `rule_marked_noise` (`you marked 9 of 10 findings of this rule as noise`); with at least 5 marks
  and 50% real it gets `rule_marked_real`, which keeps it out of the likely-noise group. A prior is
  never enough for `likely_noise` alone, and it never applies to a finding with a floor, a
  `real_format` secret or one you marked real.
- `assay fp priors show` prints every rule and its counts; `assay fp priors reset` deletes the file
  (after a question, or with `--yes`). A corrupt or oversized file is ignored with a warning.
- `assay fp propose` prints ready `assay suppress add --path <dir>/** --status false_positive` commands (a path-scoped suppression when the noise sits in one directory, with the count of other live findings the path would cover; rule-wide only with a WARNING and the count of other findings of the rule)
  for noise that repeats (5 live findings of one rule and path class, all likely noise, 5 of them
  labelled noise by you). It never applies anything: you run the command, and it tells you how many
  other findings of the rule the suppression would also cover.

## Before and after

What the rules did to real scans, measured and not claimed (`assay fp report`; the recorded runs
are the benchmark scans kept in `.tools/bench-out/`, the recorded run is a trimmed fixture in the tests). On the recorded run 314 of 672 findings are
collapsed (46.7%), so the default view shows 358 (before the fix pass of AD-133 it was 358 of 672, 53.3%: the 44 secret history repeats no longer collapse, because a recorded run has no commit time to tell the newest twin).

| Run | Findings | Shown before | Shown after | Collapsed as likely noise | Criticals collapsed | Confirmed collapsed | Expected benchmark findings collapsed |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| private web application (trimmed fixture, 11 tools) | 672 | 672 | 358 | 314 (46.7%) | 0 of 4 | 0 of 96 | n/a (no benchmark case) |
| webgoat (recorded benchmark scan) | 763 | 763 | 763 | 0 (0.0%) | 0 | 0 | 0 of 11 |
| railsgoat (recorded benchmark scan) | 17302 | 17302 | 13487 | 3815 (22.1%) | 0 | 0 | 0 of 12 |
| juice-shop (recorded benchmark scan, 2026-11-21) | 616 | 616 | 593 | 23 (3.7%) | 0 | 0 | 0 of 12 (gate after correction; first scan 12 of 13) |
| crAPI (recorded benchmark scan, 2026-11-21) | 4429 | 4429 | 4266 | 163 (3.7%) | 0 | 0 | 0 of 10 (gate after correction; first scan 10 of 11) |

Collapsed per kind (collapsed of total):

| Kind | private app | webgoat | railsgoat | juice-shop | crAPI |
| --- | ---: | ---: | ---: | ---: | ---: |
| supply-chain | 64 of 91 (70.3%) | 0 of 0 | 0 of 0 | 0 of 15 | 161 of 579 (27.8%) |
| dast | 215 of 234 | 0 of 21 | 0 of 65 | 0 of 23 | 0 of 12 |
| secret | 0 of 132 | 0 of 256 | 3815 of 3837 | 23 of 223 | 2 of 51 |
| sast | 19 of 97 | 0 of 230 | 0 of 99 | 0 of 148 | 0 of 123 |
| iac | 16 of 22 | 0 of 0 | 0 of 12 | 0 of 87 | 0 of 663 |
| image | 0 of 90 | 0 of 201 | 0 of 13130 | 0 of 120 | 0 of 2726 |
| sca | 0 of 6 | 0 of 55 | 0 of 159 | 0 of 0 | 0 of 275 |

Non-DAST findings of the recorded run: 143 of 438 collapsed (32.6%). The same shares on the benchmark
apps, as information only (the 70% supply-chain and 22% non-DAST bars are tests of the recorded
fixture, tuned on that data): non-DAST juice-shop 23 of 593 (3.9%), crAPI 163 of 4417 (3.7%),
railsgoat 3815 of 17237 (22.1%), webgoat 0 of 742; supply chain juice-shop 0 of 15, crAPI 161 of
579 (27.8%). A clean benchmark app holds little noise, so the shares are low there. The bars are
not met on the new apps and were not tuned to meet them. The recorded margins are unchanged by this
work: 64 of 91 (70.3%) against 70% and 99 of 438 (22.6%) against 22%.

The supply-chain canary (an
exact-version `MAL-` match in a development, transitive dependency under `tests/`) stays
`likely_real` with floor `malicious_match`; its other-version sibling is the one that collapses.
The numbers come from `assay fp report` on the recorded runs (a scan made before this feature is
classified in memory; nothing is rewritten). The guard: `assay fp report --bench --bench-out
<dir>`: webgoat 11 of 11 and railsgoat 12 of 12 expected findings found, 0 collapsed; one
expected secret in each has an older-commit repeat that collapsed while its first hit stays shown.

## The zero-loss guard

No expected benchmark finding and no malicious-package match may end up collapsed as likely noise.

```bash
assay fp report --bench [--bench-out bench-out] [--cases-dir benchmark] [--json]
```

It reads the scans `assay bench` already wrote (`<bench-out>/<case>/findings.json`), checks each
`expected` item of each case, and prints the hint of every finding the item matches. It scans
nothing and starts no container. Exit 0, or 1 when an expected item is lost: found, and every
finding it matches is `likely_noise` (an item whose first hit is shown and whose older-commit
repeat is collapsed is listed, not lost). A case with no recorded scan is printed as
`<case>: no recorded scan - NOT checked` with the command that records it
(`assay bench --case <case>`); it is never passed silently. The last line is the synthetic
`MAL-` canary: the exact-version match must stay `likely_real` with floor `malicious_match`
(the benchmark has no supply-chain case). `assay bench` itself adds `noise <collapsed>/<total>`
and `lost to noise <n>` to each case line and exits 1 for a lost item, as for a missing one.

All four cases are recorded (juice-shop and crAPI on 2026-11-21). The first scan found 12 of the 13
original gate items of juice-shop (92%) and 10 of the 11 of crAPI (91%); the one miss in each was a
DAST item that was wrong for the pinned commit (the route does not exist, or the tool emits no
CWE there). Those two items were removed from the gate with the reason in the case file, and their
only replacements (a generic CWE reported by ZAP at a URL) prove "ZAP reported something there",
not that the disclosure was found, so they are `needs: hunter` items with the ZAP `rule_id`
pinned, not gate items. The corrected gate sets are therefore smaller than the originals (12 and 10
items): `assay fp report --bench` prints 12 of 12 (juice-shop) and 10 of 10 (crAPI) found and none
lost, and the honest recall against the original lists is 12 of 13 and 10 of 11. They need Docker
and several GB of images (crAPI left 113 MB of scan output); check `df -h /` first, record with
`assay bench --case juice-shop` and `assay bench --case crapi`. The tests read the recorded scans
from `.tools/bench-out/` or from the folder in `ASSAY_BENCH_OUT`. The recorded-scan guard
therefore only runs where those recordings exist and is skipped elsewhere (CI, a fresh worktree);
the recordings are 11 MB and 113 MB and are not committed. To exercise the matching logic everywhere,
`tests/fixtures/bench/<case>/findings.json` holds a trimmed scan (only the findings the gate items
match, no evidence, no application code) and an always-on test checks the gate against it.

`assay fp report` also exits 1 if any finding with a floor is `likely_noise` (it cannot happen by
the rules; the check is the alarm). `assay fp report --sample N --seed S` prints N random
likely-noise findings (default 40, the same seed gives the same list) with their reasons, so you
can label them with `assay fp label`; from 100 labels on it also prints
`precision of likely_noise: <p>` and `real findings among likely_noise: <k>`. No precision is
claimed before your labels exist.
