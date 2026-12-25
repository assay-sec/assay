# Contributing

```bash
uv sync
uv run pytest -n auto         # no network and no Docker
uv run ruff check . && uv run ruff format --check .
```

All three must pass. `git config core.hooksPath .githooks` runs them before every `git push` (skip
once with `git push --no-verify`). `uv run pytest -m real` runs the real scanners and `-m docker`
the dynamic stage; both are optional.

While you work, `uv run python scripts/affected_tests.py` runs only the tests your change can affect.
The first run is the whole suite. It runs the whole suite again when it cannot tell, for example
after a change in a JSON file or in a constant. `--quick` leaves the tests that start a program (the
slow ones) for the next run without it. The command leaves out the tests marked `speed`, so it
does not replace the full run before a push.

- One change per pull request, with [Conventional Commits](https://www.conventionalcommits.org/).
- A new capability is an `assay` command or flag first; the action, the web mode and MCP call it.
- Write the test from the behaviour you want. A fixture is real tool output with names, paths and
  keys replaced (`sample-app`, `example.com`).
- Everything is in English. The rules in full, for people and coding agents, are in
  [AGENTS.md](AGENTS.md).

- `AD-123` in a comment or a page is the number of a maintainer decision. The text beside it says what
  was decided; you never need the number.

## Add a scanner

A new scanner starts as opt-in: it runs only when someone names it in `--tools`. `kube-linter` is a
small, complete example; search for its name in `src/assay/`.

1. `src/assay/tools/<name>.py`: build the argv, run it through the injected `Runner`, and parse the
   output with a pure function that returns `Finding`s. Check each flag in the tool's own `--help`.
   A crash, a timeout or an output you do not recognise is `fail(reason)`, never an empty result.
2. Register it: `TOOLS` and `OPT_IN_TOOLS` in `config.py`, the list of static tools in `scan.py`, the log
   source in `runlog.py`, the severity map in `severity.py`, its version command in `doctor.py`.
3. `src/assay/tools/manifest.json`: the pinned version, the download for each platform with its sha256, and the
   licence notice.
4. If the scanned repository can carry a config or ignore file for the tool, add it to
   `repo_tool_config.py`: a pull request must not turn a rule off.
5. Tests with real recorded output in `tests/fixtures/<name>/`: findings, no findings, a crash, an
   unknown format, and a hostile config file. Rewrite rule messages in your own words if the rules have a
   licence of their own.
6. `docs/scanners.md`, and `docker/assay/NOTICE.md` if the image ships it.

A tool that needs the network, runs code of the repository, or has a licence that limits its use needs
an issue first.

## The documentation site

`docs/` is the site too: `PYTHONPATH=scripts uv run --only-group docs mkdocs serve`. A page
`name.pt-BR.md` is the Brazilian Portuguese version of `name.md`; when you change a section, change both. A
translated heading keeps the English id (`{#exit-codes}`), and a page without a translation shows in English.

By contributing you agree that your work is under the [Apache-2.0 licence](LICENSE).
