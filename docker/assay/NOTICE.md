# Third-party software in the assay image

The `assay` image redistributes the programs below, unmodified, at the pinned
versions set in `docker/assay/Dockerfile`. Each keeps its own license. Their license files are
under `/usr/share/doc/assay/licenses/` where the release archive ships one.

| Program | Version | License | Source |
| --- | --- | --- | --- |
| Trivy | 0.74.0 | Apache-2.0 | https://github.com/aquasecurity/trivy |
| Gitleaks | 8.30.1 | MIT | https://github.com/gitleaks/gitleaks |
| TruffleHog | 3.97.5 | AGPL-3.0 | https://github.com/trufflesecurity/trufflehog |
| Semgrep (CE) | 1.176.0 | LGPL-2.1 | https://github.com/semgrep/semgrep |
| zizmor | 1.32.0 | MIT | https://github.com/zizmorcore/zizmor |
| GuardDog | 3.2.0 | Apache-2.0 | https://github.com/DataDog/guarddog |
| pygit2 (a dependency of GuardDog) | 1.18.2 | GPL-2.0 with a linking exception | https://github.com/libgit2/pygit2 |
| Nuclei | v3.11.1 | MIT | https://github.com/projectdiscovery/nuclei |
| Docker CLI and Compose plugin | 28.3.0 | Apache-2.0 | https://github.com/docker/cli |

The base is `python:3.12-slim` (Debian). Its packages keep their own licences, many of them GPL or
LGPL: see `/usr/share/doc/*/copyright` in the image and https://sources.debian.org for the source.

## TruffleHog (AGPL-3.0)

TruffleHog is shipped as the upstream release binary, without modification. The complete
corresponding source for this version is the `v3.97.5` tag of
https://github.com/trufflesecurity/trufflehog. `assay` runs it as a separate process and does not
link against it.

## Semgrep (LGPL-2.1)

Semgrep is installed unmodified from PyPI (`semgrep==1.176.0`) into its own virtual
environment and runs as a separate process. Its source is at https://github.com/semgrep/semgrep.
The Semgrep rule registry content has its own terms (Semgrep Rules License v1.0); do not
republish the rules.

## zizmor (MIT)

zizmor is installed unmodified from PyPI (`zizmor==1.32.0`, every file checked with
`pip --require-hashes`) into its own virtual environment and runs as a separate process, offline.
Its source is at https://github.com/zizmorcore/zizmor.

## Opengrep (LGPL-2.1) and opengrep-rules, not redistributed

Neither is in this image. `assay install --tools opengrep` downloads, on the user's machine, the
release binary `v1.33.1` (https://github.com/opengrep/opengrep, LGPL-2.1, sha256 pinned per
platform) and the `opengrep/opengrep-rules` tarball at commit
`f1d2b562b414783763fd02a6ed2736eaed622efa` (sha256 pinned). The rules repository is LGPL-2.1
under the Commons Clause (no right to "Sell" a product whose value derives substantially from
the software) and says it is "intended for research, testing & benchmarking". Semgrep's registry
rules (Semgrep Rules License v1.0: internal business use for the Semgrep analysis tool, no
redistribution) are never used with Opengrep. A commercial offer that bundles the rules needs a
legal read first.

## Checkov (Apache-2.0) and kube-linter (Apache-2.0), not in this image

Neither is in this image. `assay install --tools checkov,kube-linter` installs, on the user's
machine, Checkov 3.4.3 from PyPI (https://github.com/bridgecrewio/checkov, Apache-2.0, every wheel
hash pinned in `src/assay/tools/requirements/checkov-3.4.3.txt`) and the kube-linter v0.8.3 release
binary (https://github.com/stackrox/kube-linter, Apache-2.0, sha256 pinned per platform). Assay runs
them as separate programs, opt-in, offline, and does not copy or import their code.

## sqlmap (GPL-2.0), not redistributed

sqlmap is not in this image. `assay install --tools sqlmap` installs the PyPI release
`sqlmap==1.10.11` into the user's own `~/.assay/tools/` with `--require-hashes`, and a scan with
`--tools sqlmap` copies that tree into a short-lived volume that a `python:3.12-slim-bookworm` container mounts
read-only and runs it there as a separate program. Assay never copies, vendors or imports its code. Its source
is at https://github.com/sqlmapproject/sqlmap.

## Not included

CodeQL is not in the image: its license does not allow redistribution. Install or mount a
licensed CodeQL and list it in `tools` to use it.

## dalfox (MIT), not redistributed

dalfox is not in this image. `assay install --tools dalfox` downloads the pinned v3.3.0 musl release archive
(sha256 checked before extraction) into the user's own `~/.assay/tools/`, and a scan with `--tools dalfox`
copies the binary into a short-lived volume that a `python:3.12-slim-bookworm` container mounts read-only and
runs it there, opt-in and for detection only. Its source is at https://github.com/hahwul/dalfox.
