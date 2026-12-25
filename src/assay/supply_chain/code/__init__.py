"""Supply-chain S3: download, verify and analyse the code of every dependency, without running it.

Pipeline per dependency (`stage.analyze`)::

    Fetcher.download  ->  Fetcher.verify  ->  extract (door 4)  ->  every Analyzer  ->  cache

Nothing is executed and no package manager is called: a `Fetcher` speaks HTTPS through the
injected `Http` seam, `extract` writes plain files (never permission bits, never symlinks), and an
`Analyzer` only reads the extracted directory.

Extension points (one registry each, in `api.py`; import your module from `registry.py`)
-----------------------------------------------------------------------------------------

* `Fetcher` - one per ecosystem, keyed by the inventory ecosystem name (`model.NPM`, ...).
  `download(dep, http) -> Download` fetches the exact version from the official registry only
  (door 7; use `api.fetch_url`, which enforces https, a host allow-list and the size cap) and
  `verify(dep, download) -> Verification` compares the bytes with `dep.hash` (`match`,
  `mismatch` or `unverified`). The default extractor handles `tar` (tar, tar.gz) and `zip`;
  a `Download.format` of `gem` is the RubyGems wrapper. Add a format with `register_extractor`.
  Register with `register_fetcher(Fetcher(...))`. A package that ships no source (Maven jar
  without `-sources.jar`) raises `Skip` from `download`: it is not counted as analysed.
* `Analyzer` - a name, `applies(ecosystem)`, `version(runner)` (goes in the cache key, so a new
  version re-analyses) and `analyze(job) -> AnalyzerResult`. GuardDog (`guarddog.py`) and the
  Assay rules (`rules.py`) are the two built in. `register_analyzer(...)` adds another.
* `FileRule` - the lightest extension: a per-file check (`rules.py`). Ecosystem rule packs
  (Gradle scripts, `Package.swift`, `Podfile`, Composer scripts, NuGet targets) are lists of
  `FileRule` added with `register_rules(ecosystems, rules)`. Rule names start with `assay-`.
  Adding or changing a rule changes `rules.rules_version()`, which re-analyses cached packages.

Output rules fixed by the plan: a signal is `needs_validation`, `medium` (criterion 17) and its
excerpt (at most 2 000 characters) goes to `findings.run/supply-chain/evidence/` (criterion 14);
a lockfile hash that does not match the download is `confirmed`, `critical`, `hash-mismatch`
(criterion 12); a failed package is `analysis failed: <reason>` and more than half failed makes
the tool `failed` (criterion 18). The cache (door 5) lives in `cache.py`.
"""
