# Jenkins

Status: this Jenkinsfile follows the documented plugin and CLI behaviour, but it has **not been run
on a real Jenkins yet**. Two options: run `assay` from a checkout on the agent, or run the Docker image.

Needs: the Warnings Next Generation plugin (`recordIssues` with the `sarif` parser), and either Docker
on the agent or Python 3.12 with `uv`.

## Declarative Jenkinsfile, Docker agent

Copy [`examples/ci/Jenkinsfile`](../../examples/ci/Jenkinsfile). It runs one `docker run`, reads the
code only (`--static-only`), and on a change request gates only what the change introduces
(`--baseline-ref origin/$CHANGE_TARGET`). Exit `1` fails the build, `3` marks it unstable, and
`recordIssues` shows the SARIF with `sarif(pattern: ...)`.

To run an image you built (see [the CLI page](cli.md#install)), set `ASSAY_IMAGE` to its name, such as
`assay:local`.

Notes:

- DAST: on a branch you trust, add `-v /var/run/docker.sock:/var/run/docker.sock` to the `docker run`
  and replace `--static-only` with `--trust-repo-recipe`; the repository needs a `run` recipe. It builds and starts the code of
  the branch with the agent's Docker, so never do it for change requests from strangers.
- The files are written by root inside the container; add `--user "$(id -u):$(id -g)"` if the next
  build cannot delete them (not tested).
- Gitleaks and TruffleHog read the history, so the checkout must not be shallow: add the
  `CloneOption(shallow: false)` extension to `checkout`, or run `git fetch --unshallow`.
- Add `--html` to write `report.html` beside `findings.json`. It makes no model call. Publish it with
  the HTML Publisher plugin if you use it.
- Without Docker on the agent, replace the `docker run` with a checkout install:
  `uv run --project "$HOME/assay" assay scan . --out assay-out/findings.json --sarif
  assay-out/findings.sarif --fail-on high` (see [the CLI page](cli.md#install)).
- Keep `~/.assay/` on a persistent agent or volume so tools and supply-chain analyses are not
  downloaded every build. In the image they live under `/root`: add
  `-v assay-home:/root/.assay -v assay-trivy:/root/.cache`.

## Credentials for a model

Only the hunter, `--triage` and `--fix-guide` use a model. Hand the key over as an environment
variable and give Assay the *name* of that variable in the global config; never write the key into
`assay.yaml`. Run `config` and `scan` in the same container so the global config exists for the scan:

```groovy
withCredentials([string(credentialsId: 'openrouter-key', variable: 'OPENROUTER_API_KEY')]) {
  sh '''
    docker run --rm -e OPENROUTER_API_KEY \
      -v "$WORKSPACE:/src" -v /var/run/docker.sock:/var/run/docker.sock \
      --entrypoint sh assay:local -c '
        assay config --driver openai --model qwen/qwen3-coder \
          --base-url https://openrouter.ai/api/v1 --api-key-env OPENROUTER_API_KEY \
          --max-usd 2 --max-minutes 20 --max-steps 60 \
          --price-input 0.5 --price-output 1.5 --yes &&
        assay scan /src --out /src/assay-out/findings.json --triage --no-memory'
  '''
}
```

`--triage` needs no `run` recipe; `--hunt` does. A repository's own `assay.yaml` cannot choose the key
variable or a non-loopback endpoint, so a hostile pull request cannot redirect your credential; see
[scanning untrusted code](cli.md#scanning-untrusted-code-in-ci-what-a-repository-cannot-decide).
Do not run model features on builds of untrusted forks.

## What Warnings NG shows

The SARIF has one `result` per finding, with `level` and `properties.security-severity`; see the
[reference](reference.md#sarif-mapping). `enabledForFailure: true` keeps the issues visible when the
build is already failing.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | passed: complete scan, gate passed |
| `1` | gate failed: a non-rejected finding at the threshold or above, or a verified credential |
| `2` | usage or configuration error (no `findings.json` is written) |
| `3` | incomplete: the gate did not fail, but a tool `failed`, no tool ran, or a pull request changed files the scan never reads |
| `4` | internal error: assay crashed (set `ASSAY_DEBUG=1` for the traceback); the gate result is unknown |
