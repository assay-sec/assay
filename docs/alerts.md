# Your projects and their alerts: `assay projects`, `assay alerts`

Every full scan of a local directory leaves a small private record of that project under
`~/.assay/projects/` (or `$ASSAY_HOME/projects/`). `assay alerts` reads those records to tell you
which of your projects use a package an advisory affects. `assay projects` does not use the
network; of `assay alerts` only `update` does. Neither changes a finding, a severity or the gate.

## What is stored

```
~/.assay/projects/index.json                    one row per project
~/.assay/projects/<slug>-<hash12>/snapshot.json the project's record
```

Folders are `0700`, files `0600`. The key is the folder name plus the first 12 hex characters of
the SHA-256 of the project's resolved path (the scheme of `~/.assay/suppressions/`).

A snapshot holds: the project `label` (folder name), its absolute `path`, `last_scan`, `run_id`,
`commit`, `assay_version`; `deps`, one `[ecosystem, name, version, scope, direct]` row for every
**public** dependency that can be looked up (`scope` is `p` or `d`, `direct` is `d`, `t` or `u`);
`private_count` (a number); `actions` (`[owner/repo, ref, pinned]`); `images` (public registries
only: `docker.io`, `ghcr.io`, `quay.io`, `mcr.microsoft.com`, `gcr.io`, `registry.k8s.io`); and
`known_ids`, the advisory ids the scan already reported; and `products`, `[name, version]` pairs
of public software names only (see below). A project with 1,500 dependencies is
under 100 KB.

`products` is built only from the public image names of the project's images (`nginx:1.27` gives
`["nginx", "1.27"]`), the runtime version files `.nvmrc`, `.node-version`, `.python-version`,
`.ruby-version`, the `go` line of `go.mod` and `.tool-versions` (a link or a file over 1 MiB is
ignored), and one entry without a version for the ecosystem of each dependency (`npm` gives
`node`). A name that is not in the closed product list of `src/assay/alerts/products.py` is dropped,
so a private image name never reaches the file.

**Never stored**: the git remote, lockfile paths, the names of private packages, registry URLs
(credentials included), the dependency chain, hashes, finding text or any secret.

What is stored, exactly: private **package** names are not stored (they are only counted in
`private_count`). The `owner/repo` of a GitHub Action and the name of a `docker.io` (Docker Hub)
image are stored, because they are public-registry names; that includes the action of a private
organization and a private Docker Hub image, which the scan cannot tell from a public one. Images
from any registry outside the six listed above are not stored.

A package is private when its lockfile says it comes from somewhere other than the public
registry: an npm `resolved` URL on another host, git or a path. For PyPI the registry is
conservative: a package from a private index, `--index-url`, `-i`, `--extra-index-url`,
`--find-links` or `-f` (in the requirements file or in a file it includes with `-r` or `-c`), a
poetry or uv source, or a Pipfile `[[source]]` that is not pypi.org carries `private_index` in
`inventory.json`, and the snapshot builder keeps it out and counts it in `private_count`. Because
pip may take any package of a requirements file from an extra index, **a requirements file that
names an extra index keeps all of its packages out of the registry snapshot, public ones
included**. The scan itself is not affected: `private_index` does not change what is public or
queryable, so those packages are still looked up in OSV and the registries as before. A package
from the default index (`https://pypi.org/simple`) is unaffected.

`assay projects add` and the scan refuse a `findings.json` or `inventory.json` whose fields do
not have the expected type, length or form (exit 2, one line, nothing written), or that holds more
than 20,000 dependencies or would make a snapshot over 2 MB; control and bidirectional characters
are removed from the label and path.

## Known limits

- A package whose source the lockfile does not record is read as public. npm, pnpm and yarn
  entries with no `resolved` URL are stored even when `.npmrc`, `.yarnrc` or `.yarnrc.yml` points
  the project at a private registry (those files are used only by the dependency policy at scan
  time, not by the snapshot builder).
- A pip setting outside the repository (`PIP_INDEX_URL`, `pip.conf`) cannot be seen; a pip-compile
  header that names no index and a requirements file with no lockfile source look public.
- An unreadable `-r` or `-c` include (a URL, an absolute path, `..` or a missing file) makes the
  whole requirements file private.
- A private GitHub Action or private Docker Hub image is stored by name (see above).
- Only the PyPI readers (`requirements*.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`) were
  changed to record `private_index`; the readers of the other ecosystems keep the source rules
  they had and were not re-audited.

- Each advisory record is stored whole for the packages of your snapshots. Only a safety bound of
  200,000 entries, ranges, events and versions per record cuts it; a cut record carries
  `truncated: true` and `alerts update` counts it under `unmatched ranges` with an example, never
  as "not affected".
- A PEP 440 local version part (`1.0+local`) is ignored by the strict order; this can only
  over-alert.
- NuGet prerelease labels compare case-insensitively (`1.0.0-Beta` equals `1.0.0-beta`), as NuGet
  does.
- Where an ecosystem's order cannot place two versions (Maven `1.0.0-1` against `1.0.0.1`), the
  scan's answer stands and the comparison is counted under `unmatched ranges`.

## When a scan writes it

A full scan of a local directory whose supply-chain tool ran. Nothing is written with
`assay scan --no-registry`, with `alerts: {registry: false}` in `~/.assay/config.yaml`, with
`--untrusted-repo-config`, `--baseline`, a trigger scan limited to changed files, `--restrict-to`,
or inside a container. If supply-chain failed or was skipped, the previous snapshot stays and one
line on stderr says so. A problem writing the registry is one stderr line and never changes the
scan's exit code.

Only `~/.assay/config.yaml` can set `alerts:`. A repository's `assay.yaml` that has it is ignored
and the scan prints `ignored: alerts in the repository config`.

## Commands

| Command | Does | Exit |
| --- | --- | --- |
| `assay projects list [--json]` | the projects: key, label, path, last scan, deps, private count, new alerts | `0` |
| `assay projects show KEY [--json]` | the counts by ecosystem and the private-package count | `0`, `2` unknown key |
| `assay projects add PATH [--json]` | registers PATH from its latest full run, without scanning | `0`, `2` no run (run `assay scan PATH`) |
| `assay projects forget KEY [--yes] [--json]` | deletes the project's folder and row; without `--yes` it only says what it would delete | `0`, `2` unknown key |

`--json` prints `{"v": 1, ...}`; `list` prints
`{"v":1,"projects":[{key,label,path,last_scan,deps,private_count,alerts_new}]}`.

## Turn it off, remove it

```yaml
# ~/.assay/config.yaml
alerts:
  registry: false
```

`assay projects forget KEY --yes` removes one project; deleting `~/.assay/projects/` removes all.

# Alerts: `assay alerts`

An alert is advice: a public advisory, a CISA KEV listing or an EPSS jump that hits a package
version one of your projects uses, found without a rescan. It names the command to run; it does
nothing by itself, never writes a `findings.json` and never changes a severity, a state or a gate.

## Update, and what is sent

`assay alerts update` is the only command of this feature that uses the network. Everything else
(`list`, `show`, `dismiss`, `affected`) reads files under `~/.assay/`.

| Mode | How to choose | What leaves the machine |
| --- | --- | --- |
| `local` (default) | nothing, or `alerts: {mode: local}` | Only these requests: OSV's public dump files for the ecosystems present in some project (`https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/all.zip`, then `<ECOSYSTEM>/modified_id.csv` and the `<ECOSYSTEM>/<ID>.json` of changed advisories), the CISA KEV file and the EPSS file. No request holds a package name, a project label or a path; the host only learns which ecosystems you use. |
| `api` (opt-in) | `--mode api` or `alerts: {mode: api}` in `~/.assay/config.yaml`; never a repository's `assay.yaml` | The ecosystem, name and version of the public dependencies of every project (for a GitHub Action, ecosystem and name) go to `api.osv.dev/v1/querybatch`, then one `GET` per advisory id. The count is printed to stderr before the first request (`alerts: api mode will send 120 packages (ecosystem, name, version) of 7 projects to api.osv.dev`). Private packages are never sent. It gives the same alerts as `local` for the same data. |

First sync in `local` mode (one download per ecosystem, measured 2026-11-22): PyPI 38 MB, Go
13 MB, npm 222 MB (RubyGems, Maven and crates.io were not measured). After that an update reads the
first few KB of `modified_id.csv` (a ranged request, down to the first timestamp already seen) and
fetches only the changed records. Only the records of packages your projects use are kept
(`~/.assay/vulndb/alerts/`, a few KB per ecosystem); a package new to a project makes the next
update read that ecosystem's dump again. The `Chainguard` and `Wolfi` ecosystems (CC-BY-NC-ND) are
never fetched and the summary says so. A dump is held in memory while it is read: `Http` returns whole bodies, so there is no stream and
the peak is the dump itself (up to 300 MiB, plus one entry of at most 1 MiB while it is parsed). A
dump over the cap is refused with a message naming the cap and `--mode api`. A full re-read is
announced on stderr first, with the reason and last time's size. An entry over 1 MiB, more than
1,000,000 entries or a name that is not a plain `<id>.json` is refused or skipped.

An `alerts.json` that cannot be read is never overwritten: `update` and `dismiss` move it to
`alerts.json.corrupt-<UTC>` (`0600`, kept) and say so on stderr before they continue with no
alerts for that project (its dismissals are not carried over; the exit code stays `0`). A
malformed entry is kept in `alerts.json.rejected`. A dismissal record that is not an object reads
as `new`, and `list` says so.

`--source osv|kev|epss` (repeatable) picks sources; `--force` reads the dumps again. Exit codes:
`0` done, `2` usage (bad flag or config value), `3` a requested source failed (its older data
stays, the others finish). A summary line says `alerts N created, M resolved, unmatched ranges: K`
followed by up to five `(ecosystem, name, version)` examples (`--json`: `unmatched_ranges` and
`unmatched_examples`). `K` counts every comparison that cannot be decided: an `affected` entry with
neither ranges nor versions, a commit (`GIT`) range with nothing else, and a bound this
ecosystem's order cannot place (a Maven, RubyGems or Packagist qualifier on the same release part,
a version that is not a version). The matcher asks a strict order of its own (`alerts/order.py`:
semver section 11 for npm, crates.io, Go, GitHub Actions, Hex, Pub, SwiftURL and NuGet; PEP 440
with epoch, pre, post and dev for PyPI; the numeric release part for the rest) as well as the
scan's comparator, which the scan keeps unchanged. Where the strict order decides, it wins, so
`1.0.0-1` is below a fix at `1.0.0` and `1!1.0` is above `2.0`; where it cannot decide, the scan's
answer stands and an unanswered case is counted, never silent.

## When an alert is raised

| Type | Raised when |
| --- | --- |
| `advisory` | an advisory affects a dependency's exact version, was modified after the project's `last_scan`, and neither its id nor an alias is in the project's `known_ids` |
| `malware` | the advisory is a `MAL-` id or a "Malware in" advisory, and the last scan did not report it (the `last_scan` date does not matter) |
| `kev` | a CVE of the advisory's aliases was added to CISA KEV after the project's last scan day |
| `epss` | the EPSS score of a matched CVE rose by 0.20 or crossed 0.50 between two updates (both values are shown) |
| `action` | the same as `advisory`, for a GitHub Action; a floating tag (`v3`) is flagged `floating` unless every release it can resolve to is affected |

A withdrawn advisory raises nothing and closes an alert already raised. A rescan closes an alert
as `upgraded`, `removed` or `reported_by_scan` at the next update. The first scan of a project
raises nothing for what that scan reported (`known_ids`). States are `new`, `seen`, `dismissed`
(`--reason`, `--until DATE`; after the date it is `new` again) and `resolved`. An alert id is the
first 12 hex of `sha256(project_key|ecosystem|name|version|canonical id|type)`, so the same data
gives the same ids and a second update with no new data creates none.

`assay alerts list` ranks by type (malware, kev, advisory, epss, action), production before
development, direct before transitive, severity, EPSS, date. Development-only alerts are listed and
counted apart (`development_only`). Projects whose last full scan is over 30 days old are listed
as `stale` with the command that rescans them. Text from advisories is cleaned of control and
bidirectional characters before it is printed, and links are built from the validated id only.

## Am I affected by CVE-X?

```
$ assay alerts affected CVE-2018-18074
2 of 2 projects affected by CVE-2018-18074
  blog  requests 2.19.1  production, direct  fix 2.20.0
  shop  requests 2.19.1  production, direct  fix 2.20.0
```

It uses the cached advisory data only, no network. An invalid id (not a CVE, GHSA, MAL or OSV id)
exits `2`; a valid id that is not in the cache exits `3` ("could not answer"), names
`assay alerts update` and never prints `0 of N`; `--json` carries `"answered": false`. When the
cache can answer (`"answered": true`) and no project is affected it prints
`0 of N projects affected`. The cache holds only the advisories of packages your projects use, so
"not cached" also covers a valid advisory that hits none of your packages.

## Sources

Every source is one row of one catalogue (`src/assay/alerts/sources.py`). `assay alerts sources`
lists them with their state; `assay alerts sources enable ID` and `disable ID` change it. The
choice is kept in the global `~/.assay/config.yaml` only (`alerts.source_state`); a repository file
cannot change it. Terms: `open` (read, and they allow local display), `unverified` (not read or
unclear: ships off, you may enable it), `forbidden` (cannot be enabled). A news source gives the
headline, the link and the date, never the body.

<!-- sources:begin -->
| id | group | format | yields | terms | default | where the terms were read |
| --- | --- | --- | --- | --- | --- | --- |
| `osv-npm` | packages | osv-dump | advisory | open | on | https://google.github.io/osv.dev/data/ lists the licence of each upstream database; read 2026-11-22; local display only, ids and links back to the record |
| `osv-pypi` | packages | osv-dump | advisory | open | on | https://google.github.io/osv.dev/data/ lists the licence of each upstream database; read 2026-11-22; local display only, ids and links back to the record |
| `osv-go` | packages | osv-dump | advisory | open | on | https://google.github.io/osv.dev/data/ lists the licence of each upstream database; read 2026-11-22; local display only, ids and links back to the record |
| `osv-rubygems` | packages | osv-dump | advisory | open | on | https://google.github.io/osv.dev/data/ lists the licence of each upstream database; read 2026-11-22; local display only, ids and links back to the record |
| `osv-maven` | packages | osv-dump | advisory | open | on | https://google.github.io/osv.dev/data/ lists the licence of each upstream database; read 2026-11-22; local display only, ids and links back to the record |
| `osv-swifturl` | packages | osv-dump | advisory | open | on | https://google.github.io/osv.dev/data/ lists the licence of each upstream database; read 2026-11-22; local display only, ids and links back to the record |
| `osv-pub` | packages | osv-dump | advisory | open | on | https://google.github.io/osv.dev/data/ lists the licence of each upstream database; read 2026-11-22; local display only, ids and links back to the record |
| `osv-cratesio` | packages | osv-dump | advisory | open | on | https://google.github.io/osv.dev/data/ lists the licence of each upstream database; read 2026-11-22; local display only, ids and links back to the record |
| `osv-packagist` | packages | osv-dump | advisory | open | on | https://google.github.io/osv.dev/data/ lists the licence of each upstream database; read 2026-11-22; local display only, ids and links back to the record |
| `osv-nuget` | packages | osv-dump | advisory | open | on | https://google.github.io/osv.dev/data/ lists the licence of each upstream database; read 2026-11-22; local display only, ids and links back to the record |
| `osv-github-actions` | packages | osv-dump | advisory | open | on | https://google.github.io/osv.dev/data/ lists the licence of each upstream database; read 2026-11-22; local display only, ids and links back to the record |
| `osv-debian` | servers | osv-dump | advisory | open | off | https://google.github.io/osv.dev/data/ lists the licence of each upstream database; read 2026-11-22; local display only, ids and links back to the record; needs distro package data in the snapshot (future); Ubuntu dump is 821 MB, over the cap |
| `osv-ubuntu` | servers | osv-dump | advisory | open | off | https://google.github.io/osv.dev/data/ lists the licence of each upstream database; read 2026-11-22; local display only, ids and links back to the record; needs distro package data in the snapshot (future); Ubuntu dump is 821 MB, over the cap |
| `osv-alpine` | servers | osv-dump | advisory | open | off | https://google.github.io/osv.dev/data/ lists the licence of each upstream database; read 2026-11-22; local display only, ids and links back to the record; needs distro package data in the snapshot (future); Ubuntu dump is 821 MB, over the cap |
| `osv-red-hat` | servers | osv-dump | advisory | open | off | https://google.github.io/osv.dev/data/ lists the licence of each upstream database; read 2026-11-22; local display only, ids and links back to the record; needs distro package data in the snapshot (future); Ubuntu dump is 821 MB, over the cap |
| `osv-rocky-linux` | servers | osv-dump | advisory | open | off | https://google.github.io/osv.dev/data/ lists the licence of each upstream database; read 2026-11-22; local display only, ids and links back to the record; needs distro package data in the snapshot (future); Ubuntu dump is 821 MB, over the cap |
| `osv-almalinux` | servers | osv-dump | advisory | open | off | https://google.github.io/osv.dev/data/ lists the licence of each upstream database; read 2026-11-22; local display only, ids and links back to the record; needs distro package data in the snapshot (future); Ubuntu dump is 821 MB, over the cap |
| `osv-suse` | servers | osv-dump | advisory | open | off | https://google.github.io/osv.dev/data/ lists the licence of each upstream database; read 2026-11-22; local display only, ids and links back to the record; needs distro package data in the snapshot (future); Ubuntu dump is 821 MB, over the cap |
| `kev` | exploited | json | advisory | open | on | https://www.cisa.gov/sites/default/files/licenses/kev/license.txt (CC0 1.0), read 2026-11-22 |
| `epss` | exploited | csv | advisory | open | on | https://www.first.org/epss/ ('freely and openly accessible'), read 2026-11-22; credit EPSS, FIRST |
| `endoflife` | software | json | advisory | open | on | https://raw.githubusercontent.com/endoflife-date/endoflife.date/master/LICENSE (MIT), read 2026-11-23 |
| `nodejs-security` | software | rss | headline | open | on | https://raw.githubusercontent.com/nodejs/nodejs.org/main/LICENSE (MIT, site repository), read 2026-11-23 |
| `kubernetes-cve` | servers | json | headline | open | on | https://raw.githubusercontent.com/kubernetes/website/main/LICENSE (CC BY 4.0, site repository), read 2026-11-23 |
| `go-blog` | software | atom | headline | open | on | https://go.dev/copyright (text under CC BY 4.0), read 2026-11-23 |
| `rust-blog` | software | atom | headline | open | on | https://raw.githubusercontent.com/rust-lang/blog.rust-lang.org/main/LICENSE-MIT (MIT or Apache-2.0, site repository), read 2026-11-23 |
| `nginx-releases` | servers | atom | headline | unverified | off | GitHub generates this feed: the repository's BSD licence (https://nginx.org/LICENSE) covers the code, not the feed; GitHub's terms on feed content not read, 2026-11-23 |
| `openssl-releases` | software | atom | headline | unverified | off | GitHub generates this feed: the repository's Apache-2.0 licence covers the code, not the feed; GitHub's terms on feed content not read, 2026-11-23 |
| `debian-dsa` | servers | rss | headline | open | on | https://www.debian.org/license: new material since 2012-01-25 under MIT (Expat) or GPL-2.0-or-later; older material under the Open Publication License (the feed carries recent advisories only), read 2026-11-23 |
| `postgresql-news` | servers | rss | headline | unverified | off | https://www.postgresql.org/about/licence/ covers the software, not the news pages; read 2026-11-23 |
| `django-weblog` | software | rss | headline | unverified | off | site repository is BSD-3 but the weblog text has no stated licence; read 2026-11-23 |
| `rails-security` | software | rss | headline | unverified | off | https://raw.githubusercontent.com/rails/rails/main/MIT-LICENSE covers the code, not the forum; read 2026-11-23 |
| `python-blog` | software | rss | headline | unverified | off | https://www.python.org/about/legal/ read 2026-11-23: no licence for the blog text found |
| `ubuntu-usn` | servers | rss | headline | unverified | off | https://ubuntu.com/legal/intellectual-property-policy read 2026-11-23: CC BY-SA covers the policy page only |
| `docker-security` | software | rss | headline | unverified | off | no terms page found (the website terms answered 404 on 2026-11-23) |
| `hashicorp-security` | software | rss | headline | unverified | off | no terms read; newest item 2026-06-25, so possibly stale; 2026-11-23 |
| `cisco-psirt` | government | rss | headline | unverified | off | no terms read; 2026-11-23 |
| `certcc` | government | atom | headline | unverified | off | terms not read (2026-11-22 research) |
| `thehackernews` | community | rss | headline | unverified | off | terms page not retrievable (403) on 2026-11-22 |
| `hackernews` | community | json | headline | unverified | off | https://github.com/HackerNews/API (MIT, 'no rate limit'); titles are user text; read 2026-11-22 |
| `nvd-recent` | government | json | advisory | unverified | off | https://nvd.nist.gov/developers/start-here: 5 requests per 30 s without a key; wording not read (2026-11-22) |
| `cve-delta` | government | json | advisory | unverified | off | CVE Program Terms of Use not read (2026-11-22) |
| `vulncheck-kev` | exploited | json | advisory | unverified | off | needs a token and its terms are not visible (2026-11-22) |
| `bleepingcomputer` | community | rss | headline | forbidden | off | https://www.bleepingcomputer.com/terms-of-use/ forbids storing or indexing its text without written permission, read 2026-11-22 |
| `redis` | software | rss | headline | forbidden | off | https://redis.io/legal/redis-website-terms-of-use/ section 7 (read 2026-11-23): "You may not modify, alter, republish, redistribute, resend, sell or broadcast any material on this Site to any other party or make such material available on-line or make the same available in hardcopy or on any other media without our prior written permission"; not fetched |
| `snyk-db` | packages | json | advisory | forbidden | off | https://snyk.io/policies/terms-of-service/ restricts reuse of its database; not fetched, checked 2026-11-22 |
| `aikido-db` | packages | json | advisory | forbidden | off | Aikido data is not licensed for local copies or redistribution; not fetched, checked 2026-11-22 |
| `chainguard-osv` | packages | osv-dump | advisory | forbidden | off | OSV lists Chainguard and Wolfi as CC-BY-NC-ND (AD-262), which forbids derived copies; skipped, read 2026-11-22 |
<!-- sources:end -->

## Alert commands

| Command | Does | Exit |
| --- | --- | --- |
| `assay alerts update [--source S]... [--mode local\|api] [--force] [--json]` | fetches the sources that are on (`osv`, `kev`, `epss`, `news`, `eol`, a group or a source id) and matches; the summary lists every source with its result, bytes and items | `0`, `2`, `3` |
| `assay alerts sources [--json]` | every source with terms, state (`on`, `off`, `off (not wired)`, `forbidden`), last fetch, result and bytes, the time of the last update and a note for every choice in the config that is ignored | `0` |
| `assay alerts sources enable\|disable ID` | turns a source on or off in the global config (only the `alerts.source_state` block is edited, under a lock; a file that is not valid YAML is refused and left alone); a `forbidden` or not wired source is refused | `0`, `2` |
| `assay alerts list [--state] [--type] [--project] [--since] [--json]` | the alerts, ranked, with counters and stale projects; `--type news` lists the headlines instead (also with `--since`: only items dated since); `--since` filters alerts by creation date only when given, and the output says how many open alerts it left out, each with the projects whose products it names | `0`, `2` |
| `assay alerts digest [--since DATE] [--out FILE] [--json]` | a markdown briefing from the stored alerts and headlines only (no network): see [The digest](#the-digest) | `0`, `2` |
| `assay alerts show ID [--json]` | one alert with facts and links; marks it `seen` | `0`, `2` |
| `assay alerts dismiss ID [--reason] [--until DATE]` | dismisses | `0`, `2` |
| `assay alerts affected ADVISORY-ID [--json]` | every project and package@version in range, with the fix | `0`, `2`, `3` |

```yaml
# ~/.assay/config.yaml
alerts:
  mode: local          # or api
  sources: [osv, kev, epss, news, eol]
  source_state: {certcc: "on"}   # written by `assay alerts sources enable ID`; global file only
  notify: false        # true: one desktop notification after a scheduled update that finds malware or KEV
```

Which news sources are fetched is decided only by `alerts.source_state` (the per-source state of
`assay alerts sources`); there is no separate news switch.

## The Alerts view and the MCP tool

The web mode (`assay web`) has an **Alerts** tab. It shows five counters (new, malware, KEV, EPSS,
projects), the ranked "Affects your projects" table (the order of `assay alerts list`), the time of
the last update, the detail of the selected alert (what happened, who is hit, the fixed version,
links built from the advisory id), an "Am I affected?" box and the projects whose last full scan is
over 30 days old. Selecting a new alert marks it `seen`; "Dismiss" asks for confirmation and moves
it to `dismissed` (the "dismissed" filter shows it again). Every label is in English and
Brazilian Portuguese. Every text that came from an advisory is put in the page as text, never as
HTML, and no remote image is loaded.

What the web never does: it never downloads advisory data and never starts `assay alerts update`.
The "Update" button only shows the command, to copy and run in a terminal, because the web server
has no network role. Rescan commands of stale projects are shown the same way.

| Route | Does |
| --- | --- |
| `GET /api/alerts?state=&type=&project=` | The `assay alerts list --json` payload (plus `projects`, `more` and `last_update`), at most 500 alerts. `project` is a project key. 400 on a bad filter |
| `GET /api/alerts/affected?id=` | The `assay alerts affected --json` payload from the local cache. `answered: false` when the cache cannot say |
| `POST /api/alerts/<id>/state` | Body `{"state": "seen"}` or `{"state": "dismissed"}`. 400 bad body or id, 404 unknown alert |

They use the dashboard's session cookie and, for the POST, the exact `Origin` check. `last_update`
is `{"at", "sources"}` as in `assay alerts sources --json`: the UTC time of the last complete update
(`null` before the first one) and, per source, `at`, `ok`, `items` and `error`. `assay alerts list
--json` carries the same `last_update` key. The view shows it as "last update 2 h ago", with a
"Sources" strip (ok or failed, items, age; the error is shown as text) and, before the first update,
"never updated" with `assay alerts update` ready to copy. Only `stale[].command` carries an absolute
path (to copy and run); no other field does. An unexpected error reading the alerts is a JSON `500`
body, never a bare one.

Links read "NVD", "CVE.org", "GitHub advisory", "OSV" or "endoflife.date" (the endoflife.date link
only for an `eol` alert, from the closed product list) and carry an accessible name with the id. An
`eol` alert shows its product, cycle, end-of-life date and days left; an alert type the page does
not know shows as a generic chip.

An `epss` value in `alerts.json` that is not `{"prev", "now"}` of finite numbers from 0 to 1 makes
the entry malformed: it is ignored on read (one stderr line) and kept in `alerts.json.rejected` on
the next rewrite; the next `assay alerts update` recreates the alert.

The MCP server has one read-only tool, `alerts_list(state?, project?)`. It returns the alerts with
every string that is not a closed vocabulary (state, type, project key, advisory ids and links) as
`{"text": ..., "untrusted": true}`, cut at 300 characters: summaries, names, dates, `resolved_reason`,
the `dismissed` reason, the `eol` fields and the error of each source in `last_update`. No MCP tool updates, dismisses or forgets an alert or runs `alerts update`.

## The wall

`assay web`, then open the Alerts tab and use **Wall** (or open `#/alerts/wall`): one dark, full-window screen for a monitor, readable from across a room. It has no navigation chrome and uses no remote resource. `Esc` or "Exit wall" returns to the Alerts view; `f` toggles full screen (nothing happens if the browser refuses); "Theme" switches dark and light.

What it shows, from one read-only route, `GET /api/alerts/wall` (also asked every 60 seconds without reloading the page; the bar shows the seconds since the last successful reload):

- the status bar: the overall state, a clock and the age of the last update;
- counters: new, malware, in KEV, EPSS up, end of life, projects (and how many are stale), sources (and how many failed);
- a tile per project, coloured by its worst open alert, with the label and the number of open alerts;
- "affects your projects": the 12 most important open alerts (ranked as in `alerts list`) and "+N more";
- the world feed: the 12 newest headlines from the enabled news sources, grouped as software, servers, packages, exploited, government and community, with product chips and "matches <project>" when a headline names a product one of your projects uses;
- a ticker of the 20 latest headlines (title and source only). It stops and shows a static list when the system asks for reduced motion, and pauses on hover and focus.

| State | Colour | Shown as | When |
| --- | --- | --- | --- |
| Critical | red | `CRITICAL` with a cross | an open `malware` or `kev` alert |
| Attention | amber | `ATTENTION` with a triangle | an open `advisory`, `action` or `eol` alert of high or critical severity |
| Notice | yellow | `NOTICE` with a dot | any other open alert |
| OK | green | `OK` with a check | no open alert |
| Stale | grey | `STALE` with a clock, and the age | the last complete `alerts update` is over 24 hours old or never happened, or the last reload of the wall failed (the last data stays on screen) |

A colour is never alone: every state carries its word and its symbol. When a new `malware` or `kev` alert appears between two reloads, its row and its project tile are outlined for 60 seconds (a steady outline when reduced motion is on). There is no sound unless `alerts.wall.sound` is `true`; even then a "Sound" button must be clicked once (a browser rule), and a short beep plays on a new malware or KEV alert.

Config, in `~/.assay/config.yaml` only (a repository config cannot set it; the keys are ignored with a line on stderr, like every `alerts` key):

```yaml
alerts:
  wall:
    show_labels: true   # false: tiles and rows say "project 1", "project 2"
    sound: false        # true: offer the opt-in beep
```

Privacy: the wall payload never carries a project path or key. With `show_labels: false` it carries no label either (the label is cut on the server), so the screen can be shared or left on a wall. Headlines are public text, cleaned on the server and written with `textContent`; the wall writes no link.

## News, products and end of life

`assay alerts update` stores the UTC time of the last update (`last update` in its summary, `last_update` in `--json` and in `assay alerts sources --json`): overall, and per source with its last success time, last result and error. The overall time moves only when no requested source failed.

A news source gives only the headline (200 characters, control and bidirectional characters
removed), the link (https, on the feed's own host or a short list) and the date; never the body. A
feed is fetched with one conditional `GET` (`If-None-Match`, `If-Modified-Since`), no cookie, no
token and the agent `assay-alerts`, at most once an hour unless `--force`, at most 1 MiB and 50
items, parsed with a parser that refuses any document type or entity. A feed that fails is reported
(exit 3) and the others finish; its last items stay. Headlines never reach a prompt of the hunter,
the triage or the memory brief.

Each item is tagged with the products it names (whole word, ignoring case: "NGINX 1.27 buffer
overflow" names `nginx`, "nodemailer" does not name `node`). An item whose products meet a
project's `products` shows that project under `matches`. A project's products come from its public images (Dockerfiles and compose files), its runtime version files and its ecosystems. An `eol` alert shows `eol` (`product`, `cycle`, `eol_date`, `days_left`) and a link to endoflife.date.

When a product version in a snapshot is past its end-of-life date in the endoflife.date data, or
within 60 days of it, the update raises an alert of type `eol` (ranked after `advisory`). Only
products found in snapshots are looked up, one `GET` of `https://endoflife.date/api/v1/products/<name>`
each, cached for a day. The alert resolves when the snapshot's version changes.

## The digest

`assay alerts digest [--since DATE] [--out FILE] [--json]` writes one markdown briefing from what
is already stored: every open alert (`new` and `seen`), whatever its age, and the headlines dated
since `DATE`. The date never hides an open alert. It never uses the network and never changes a
state. `--since` defaults to seven days before the last stored update (everything, if no update has
run).

- A header: the time of the last update, the date the briefing starts, the counts, and one line
  per source with `ok` or `failed` and the last error.
- `Stale projects`: projects whose last full scan is over 30 days old, with the rescan command.
- One section per alert type, in the order of `assay alerts list` (malware, KEV, advisories, end of
  life, EPSS, GitHub Actions). Each entry says what happened (the ids and summary), who is hit
  (project, package and version, ecosystem, production or development, direct or transitive) and
  what to do (`upgrade to X`, or that no fixed version exists, then `assay scan PATH`), with links.
- `Resolved since DATE`: the alerts resolved after the date with their reason, and one line with
  how many alerts were dismissed since (`resolved_since` and `dismissed_since` in `--json`).
- `Headlines`: title, source, date and link of each stored headline (30 at most); never a body.

Text that came from a feed or an advisory is cleaned again and every markdown character in it is
escaped (`[`, `]`, `(`, `)`, `<`, `>`, backticks, `|`, `#`, `!`, `*`, `_`, `~`), so a headline cannot
add a link, a heading, a table or code to the briefing. A bare URL, `www.` host or email address
in that text is put in a code span, so a renderer does not turn it into a link. Links are built from validated advisory
ids or are headline links on the source's own hosts. The same data and the same clock give the same
text. `--out FILE` writes the file with mode `0600` through a temporary file and a rename; it
refuses a directory and may be any path you give. `--json` prints the data instead of markdown.

## A scheduled update and a notification

```
assay schedule install-alerts --every day --at 08:00        # shows what it would write
assay schedule install-alerts --every day --at 08:00 --yes  # writes it
assay schedule status-alerts
assay schedule uninstall-alerts --yes
```

This is the schedule of [`assay schedule`](reference.md) without a repository: a user launchd agent
`com.assay.alerts` (`~/Library/LaunchAgents`) on macOS, or one crontab block `assay-schedule alerts`
elsewhere (`--backend launchd|cron`). The same rules apply: dry run until `--yes`, user level only
(never root), every value quoted, a plist or block that is not Assay's is never changed or removed,
and your other crontab lines are kept byte for byte. It runs `assay alerts update --scheduled` with
an environment of `PATH` and `HOME` only and appends to `~/.assay/schedule/alerts.log`. A run that
exits `3` (a source failed) is written to that log with its exit code and is not retried; the next
run is the next scheduled time. `--every week` also takes `--weekday mon..sun`. `assay doctor` lists
the schedule when it is installed. A crontab block with the Assay markers whose END marker is
missing, or whose command is not exactly the one Assay writes, is reported as
`damaged: <reason>` (by `status-alerts` and by `assay doctor`), never as installed; the exit line is
logged even when a scheduled run ends early with a usage error.

With `alerts.notify: true` in `~/.assay/config.yaml` (a repository cannot set it), a scheduled
update that created at least one `malware` or `kev` alert raises one desktop notification, for
example `Assay: 2 new alerts (malware or KEV) in 1 project`. The text holds two numbers and fixed
words, never a package, project or advisory name, because a notification can show on a locked
screen or a shared display. macOS uses `osascript`; Linux uses `notify-send` when it is installed
and otherwise logs one line and skips. Other types (advisory, EPSS, action, end of life) and an
update with nothing new never notify; an interactive `assay alerts update` never does.
