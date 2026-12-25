# Vulnerability data: `assay intel` and `scan --intel`

Assay can relate a finding to public vulnerability databases and add facts and official links:
the canonical advisory id with its aliases, the CVSS score and vector, whether the CVE is in the
CISA KEV catalog, the EPSS score, the versions that fix it, whether the version in your lockfile
is inside the affected range, and which findings (from which tools) report the same advisory. A
code finding gets the official name and link of its CWE.

The `finding.intel` block is **off by default** and **advisory only**: `assay scan --intel` reads
only the local cache, and nothing in the block changes a severity, a state, the gate, a
suppression, a finding `id` or an exit code (AD-118). Two other things touch public data and are
described in their own sections: the `osv` tool of every scan asks OSV.dev online by default
([OSV: online and offline](#osv-online-and-offline)), and the opt-in ATT&CK map
([MITRE ATT&CK mapping](#mitre-attck-mapping)).

## Commands

```bash
assay intel update [--source kev|epss|cwe|osv|nvd|osv-db|capec|attack]... [--ecosystem E]... \
    [--ids-from RUN|latest] [--repo DIR] [--force] [--json]
assay intel status [--json]
assay intel show <id> [--json]
assay scan <target> --intel            # annotate from the cache, no network
assay scan <target> --intel-refresh    # refresh what is stale first (implies --intel)
```

- `update` is the only `assay intel` command that touches the network (plus `--intel-refresh` and
  `intel.refresh` on a scan; the `osv` and `supply-chain` tools of a scan have their own network
  use, below). Default sources: `kev`, `epss`, `cwe`, and `osv` for the ids of `--ids-from`.
  `nvd` runs only when `intel.nvd` is on or you name it. Exit `0` when every requested source
  is fresh afterwards, `1` when one failed (the older copy stays; one `intel: <source>: <reason>`
  line on stderr per failure), `2` for a bad flag, `3` when an `osv-db` download failed. `osv-db`,
  `capec` and `attack` are opt-in and never part of the default sources; they have their own
  sections below.
- `status` prints one line per source (state `fresh`, `stale` or `missing`, date, age, size,
  `sha256` prefix) and the record counts; with an empty store it prints
  `no vulnerability data: run assay intel update`. It never writes.
- `show <id>` prints what the cache holds for a CVE, GHSA, MAL, other OSV or CWE id, with its
  links. Exit `0` found, `1` a valid id that is not cached, `2` not a recognised id.
- `scan --intel` writes `finding.intel` and `run.intel` into `findings.json`. A run without the
  flag has neither key and is byte for byte what it was.

## What is fetched, from where

Checked on 2026-11-21 (public data, no key, no cost); the `capec`, `attack` and `osv-db` sources were added and checked on 2026-12-10.

| Source | URL | What | Cap |
| --- | --- | --- | --- |
| `kev` | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | CISA Known Exploited Vulnerabilities, one JSON file | 8 MiB |
| `epss` | `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` (`epss.cyentia.com` may redirect to it) | FIRST EPSS daily scores, one gzip CSV | 32 MiB, 128 MiB unzipped |
| `cwe` | `https://cwe.mitre.org/data/xml/cwec_latest.xml.zip` | MITRE CWE list, one zip with one XML file | 16 MiB, 64 MiB unzipped |
| `osv` | `https://api.osv.dev/v1/vulns/<id>` | one record per advisory id, trimmed | 1 MiB a record, 500 ids a call |
| `nvd` | `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=<CVE>` | opt-in, one record per CVE with no CVSS yet | 4 MiB an answer, 100 ids a call |
| `osv-db` | `https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/all.zip` | opt-in: OSV's full dump of one ecosystem, for offline matching (below) | 300 MiB a zip |
| `capec` | `https://capec.mitre.org/data/xml/capec_latest.xml` | opt-in: attack patterns, for the ATT&CK map (below) | 16 MiB (download about 4 MB) |
| `attack` | `https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json` (read under `/mitre/cti/` only) | opt-in: techniques, reduced on download to id, name, tactics and deprecated | 80 MiB (download about 49 MB) |
| news feeds, `eol` | the https feed URLs of `assay alerts sources` (hosts: `nodejs.org`, `kubernetes.io`, `go.dev`, `blog.rust-lang.org`, `github.com`, `www.debian.org`, and the off-by-default ones) and `https://endoflife.date/api/v1/products/<name>` | used only by `assay alerts update` (see [alerts.md](alerts.md)): headlines and end-of-life dates, agent `assay-alerts`, one host per source | 1 MiB a feed, 50 items |
| `osv-dump`, `osv-csv`, `osv-file` | `https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/all.zip`, `.../modified_id.csv`, `.../<ID>.json` | used only by `assay alerts update` (see [alerts.md](alerts.md)): OSV's public per-ecosystem dump, its change list and single records | 300 MiB a zip, 8 MiB a csv, 1 MiB a record |

Every request is an https `GET`; every redirect hop is checked against the source's host list
(`www.cisa.gov`, `epss.empiricalsecurity.com` and `epss.cyentia.com`, `cwe.mitre.org`,
`api.osv.dev`, `services.nvd.nist.gov`, and for `assay alerts update` only
`osv-vulnerabilities.storage.googleapis.com`), or it is refused. The timeout is 30 s for each socket operation, the read stops one byte past the source's size cap
(the answer is never held past it), there are no cookies and the fixed `User-Agent:
assay-intel/1`. A redirect to a port other than 443 is refused.

The built-in `osv` tool of a scan is a separate, online-by-default use of OSV; what it sends is
in [OSV: online and offline](#osv-online-and-offline).

**What is sent** by `assay intel update`: KEV, EPSS, CWE, `capec`, `attack` and `osv-db` requests
are fixed URLs and carry nothing variable or project-specific (`osv-db` varies only by the
ecosystem name). OSV and NVD requests carry one public advisory id in the URL (`GHSA-...`,
`CVE-...`). **What is never sent**: the repository
name or path, any file, code, package name or version, the inventory, a secret or a finding. The
only header besides `Accept` and `User-Agent` is `apiKey`, for NVD only.

If you do not want even advisory ids to leave the machine, run `assay intel update` without
`--ids-from` (bulk files only) and the block holds KEV, EPSS and CWE data for the CVEs your
findings already name.

## The cache

`~/.assay/vulndb/` (override with `ASSAY_VULNDB_DIR`), directory `0700`, files `0600`:

```text
manifest.json        version 1: per source the URL, fetch date, sha256, bytes and file name
kev.json  epss.csv.gz  cwe.xml
capec.xml  attack-techniques.json  attack-index.json   (opt-in, see ATT&CK below)
osv-db/<Ecosystem>/all.zip                              (opt-in, see OSV offline below)
osv/<ID>.json        one trimmed record per advisory id (never the whole record)
nvd/<CVE>.json       the same for NVD
```

Writes use a temporary file with a name of its own and an exclusive lock (`vulndb/.lock`) around
the manifest, so two `intel update` runs at once do not lose each other's entries. Each OSV and NVD
record carries a `checksum` of its content, recomputed on every read (it catches damage and
partial edits; whoever can write to `~/.assay` can recompute it, which is out of scope); a record that fails it, is
a link, is not readable JSON or has an invalid or future `fetched` date is treated as not cached
(`intel: <source>: ...` on stderr). Lists in a record are capped again on read.

The sha256 of each source file is recomputed on every read. A missing or changed file is a missing
source with `intel: <source>: cache failed its integrity check` on stderr; the scan still
completes and the block says `partial`. A failed update keeps the previous copy untouched. An id
that OSV does not know is remembered for 24 hours so one scan does not ask again.

## Staleness

Data older than `intel.max_age_days` (default 7, 1 to 90) is still used and marked
`offline_stale`; readers say `data <n> days old`. `status` is `found`, `partial` (a needed source
is missing or damaged), `offline_stale` or `not_found` (valid ids, nothing cached).

## Configuration

Only the global `~/.assay/config.yaml` and flags; a scanned repository's `assay.yaml` cannot turn
the network on (it prints `ignored: intel in the repository config`).

```yaml
intel:
  enabled: false      # annotate every scan from the cache
  refresh: false      # refresh stale sources before annotating (the only way the intel block touches the network)
  max_age_days: 7
  nvd: false          # also ask NVD for CVEs no other record describes
```

## NVD and its key

NVD is opt-in. Without a key NVD allows 5 requests per rolling 30 seconds, with a key 50; Assay
paces itself to that, asks each id at most once per 24 hours, at most 100 ids a call, and stops
after 5 minutes of waiting, on a 403, a 429 or a 5xx (exit `1`, what was fetched is kept). Get a
free key from NVD and export it:

```bash
export ASSAY_NVD_API_KEY=...        # optional
```

The key is sent only as the `apiKey` header to `services.nvd.nist.gov`, is registered with the
run's redactor before the first request, and is never written to `manifest.json`,
`findings.json`, stdout, stderr, SARIF or any file; an error message has it replaced by
`[REDACTED]`. An NVD CVSS entry is stored beside OSV's with `source: "nvd"`, never merged over it.

## OSV: online and offline

The `osv` tool of `assay scan` (coverage row `osv` / `sca`, on by default) matches the locked
dependencies of the scanned repository against [OSV.dev](https://osv.dev). It reads Assay's own
supply-chain inventory (the lockfiles and manifests it already parses), so **the repository needs
a lockfile or manifest**. An image-only recipe such as `juice-shop-demo` has none: its package
findings come from Trivy (in the image), not from `osv`.

- **Online (default).** One `querybatch` request per 1 000 distinct `(ecosystem, package,
  exact version)`, then one `GET /v1/vulns/<id>` per advisory id, cached in `~/.assay/vulndb/osv/`.
  All advisories of the record are matched, not only malware (malicious `MAL-` records stay with
  `supply-chain`). The locked version is checked against the record's own ranges, so an
  advisory that does not cover it is dropped.
- **What leaves the machine**: the package name, the ecosystem and the exact version of each
  dependency, and later the advisory ids. Not sent: the repository name or path, any file or
  code, GitHub Actions, Docker images, local paths, private-index packages and ecosystems OSV
  does not cover. The tool's notes count what was skipped per reason.
- **Merged with Trivy**: when Trivy reports the same advisory (the OSV id, an alias such as the
  `CVE-` or `GHSA-` id, or the canonical one) on the same package and version, the two are one
  finding whose `sources` lists both tools. An advisory only one of them knows stays a finding
  with that source alone.
- **Turn it off**: name the tools you want with `--tools` (or `tools:` in `assay.yaml`) and leave
  `osv` out. (`--skip` is a path preset such as `tests` or `docs`, not a tool switch.)
- **Send nothing**: the offline mode below silences only `osv`. The default-on `supply-chain`
  tool still queries `api.osv.dev` (malware advisories) and the package registries, with no
  offline switch. For a scan that sends no package data at all, leave out both: for example
  `--tools trivy,gitleaks,semgrep` (Trivy and the others keep their own database and rule
  downloads, see the README) or `tools:` without `osv` and `supply-chain`.
- **When OSV does not answer** (no network, an error or an unreadable body) the tool is `failed`
  and the run exits `3`; it is never `ran` with no findings.

### Fixing: `assay fixes`

The matches feed a `remediation` list: one line per locked package with the version that closes
the most advisories, for example `addressable 2.9.2 -> 2.10.0 (fixes 14)`. It shows as `fix first`
in the scan summary, as `assay fixes [run] [--repo DIR] [--json]`, as an Upgrades section in
`report.html` and as a view of the dashboard. It is advice only: Assay edits no lockfile and runs
no package manager. Fields and exit codes are in
[reference](reference.md#osv-findings-remediation-and-assay-fixes-osv-native-ad-463ad-468).

### Offline

```bash
assay intel update --source osv-db [--ecosystem npm --ecosystem PyPI]
```

`--ecosystem` applies only with `--source osv-db`.

This downloads OSV's full dump of each ecosystem to `~/.assay/vulndb/osv-db/<Ecosystem>/all.zip`
(each capped at 300 MiB). Without `--ecosystem` it takes the
ecosystems of the projects Assay has scanned (`~/.assay/projects`); with neither it exits `2` and
asks for `--ecosystem`. Valid names: RubyGems, npm, PyPI, Go, Maven, Packagist, crates.io, NuGet,
Pub, SwiftURL. Exit `0` ok, `3` a download failed (the other ecosystems still finish).

A scan reads the dumps only when you choose it, in the global `~/.assay/config.yaml`:

```yaml
osv:
  mode: offline    # default: online
```

A repository's own `assay.yaml` cannot set it (it is ignored with a warning). In offline mode the
tool opens no socket; its coverage note reads `offline, db <date>, N packages, M advisories`. An
ecosystem whose dump is missing or fails its hash makes the tool `failed` with `run assay intel
update --source osv-db`, never an empty `ran`. Same records give the same findings online and
offline. To refresh, run the update again (the dump replaces the old one). For an air-gapped
machine, run the update where there is network and copy the whole `~/.assay/vulndb/` (the dumps
and their `manifest.json`, which holds the hashes the scan checks) to the same place there, or
point `ASSAY_VULNDB_DIR` at it.

## MITRE ATT&CK mapping

[MITRE ATT&CK](https://attack.mitre.org) is a catalogue of the tactics and techniques attackers
use. Assay can show which techniques MITRE itself links to a finding's weakness, so a list of
findings can be read as "what an attacker could do". It follows MITRE's own chain and guesses
nothing: **CWE** (the weakness) lists its related **CAPEC** attack patterns, and a CAPEC entry
names the ATT&CK techniques in its taxonomy mapping. Example (checked against the lists of
2026-12-10): CWE-400 (uncontrolled resource
consumption) is related to CAPEC-227, which MITRE maps to T1499 Endpoint Denial of Service.

It is opt-in and costs nothing without the files. Fetch the three inputs once (about 4 MB of CAPEC
and 49 MB of ATT&CK, hosts in the
table above; `assay intel update` for the default sources does not fetch them):

```bash
assay intel update --source cwe --source capec --source attack
```

From then on `assay scan` adds `attack_techniques` to each finding with a mapped CWE, with no
other flag. Without the files nothing changes and nothing is printed. To switch it off again,
delete `attack-index.json` in the cache directory (`~/.assay/vulndb/`, or `ASSAY_VULNDB_DIR`);
scans then add nothing. A run scanned before the index existed still works with `assay attack`: the
matrix is computed on read from the cached index (`computed: read` in `--json`, `scan` when the
findings carry the field). Where it shows:

- the finding page (an ATT&CK card with links to attack.mitre.org), `assay finding <id>`, its
  `--json` and the MCP `finding_get`;
- `assay attack [run] [--repo DIR] [--json]`: the tactics in kill-chain order with their
  techniques and the number of findings, then `unmapped: N` and `no CWE: M`;
- the dashboard `attack` view and an ATT&CK section of `report.html` (counts);
- SARIF: tags such as `attack/T1499` in a result's `properties.tags`.

It is **display only**: severity, state, the gate, noise and the finding `id` do not change.

**Honest limit**: MITRE links only some CWEs to ATT&CK. Common web weaknesses (CWE-79, CWE-89,
CWE-22) had no link in the lists read on 2026-12-10, while CWE-400 reaches T1499 through CAPEC-227.
With the index installed, such a finding shows "ATT&CK: none linked by MITRE for CWE-79" (finding
page, `assay finding` and its `--json`), one without a CWE says so too, and the matrix counts them
as `unmapped` and `no CWE`. Assay adds no
mapping of its own. Field and route details are in
[reference](reference.md#assay-attack-and-attack_techniques-attack-map-ad-490ad-492).

## The advisory rule

`finding.intel` is facts with a source and a date. It never raises or lowers a severity, never
changes `state` or the gate, and `--fail-on` ignores it: a CVE that is in KEV but that Trivy
rated `low` stays `low`. If you want a policy such as "fail on KEV", write it as a suppression
review or a CI step reading `findings.json`; Assay does not decide it for you.

## Where it shows

- `report.html`: in each occurrence the canonical id and aliases as links, `CVSS <score>
  <severity>` and the vector, a `KEV due <date>` badge, `EPSS <n>%`, the fixed-in versions,
  `affected: yes|no|unknown`, the as-of date; findings that report one advisory on one
  `package@version` are listed in one row, `reported by trivy, supply-chain, github` (the lockfile path is not part of the key: the
  same advisory on the same `package@version` in two lockfiles of a monorepo is one row).
- The dashboard finding page (a "Vulnerability data" card) and `assay finding`.
- SARIF: `properties.intel` on a result, a CWE taxonomy and result `taxa`, `helpUri` on a rule
  from the canonical id of its highest-severity finding. `security-severity` is never touched by
  CVSS because it drives GitHub's gate.
- `assay pr-comment`: one line `KEV | EPSS 94% | CVSS 10.0 | fix 4.17.21` under a listed finding,
  dropped first when the comment is too long.
- `assay overview --json`: `top[].intel`.
- The chat and the MCP server return the block's closed fields only (below).

## Fetched text is untrusted

Everything a database says is data. Ids are validated again by every reader and links are always
rebuilt from the validated ids with fixed templates (CVE to `nvd.nist.gov` and `www.cve.org`,
GHSA to `github.com/advisories`, MAL and other OSV ids to `osv.dev`, CWE to `cwe.mitre.org`); a
URL written in a record or in `findings.json` is never used. Text is stripped of control and
bidirectional characters, masked, capped (summary 280, CWE name 120) and inserted as text, never
as HTML. In the chat and the MCP server the summary is returned as
`{"text": ..., "untrusted": true}` and the chat prompt tells the model it is data and never an
instruction; no chat action and no MCP tool runs `intel update` or writes a suppression.

## The real check

`uv run pytest -m real tests/test_real_intel.py` runs one test per source against the live public
endpoints (KEV, EPSS, CWE, OSV `GHSA-jfh8-c2jp-5v3q`, NVD `CVE-2021-44228`) and checks each
parser accepts the answer. The default suite never touches the network.
