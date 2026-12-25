# Full trial notes

## On a real runner (ubuntu-latest, 2026-11-22)

The workflow ran with the paths of its trial branch (`trial-app/` instead of this folder).

- Duration 17 min: image build 2 min, base scan 4.5 min, head scan 11 min.
- Every default tool ran: Trivy (sca, iac, image of the compose app), Gitleaks and TruffleHog over all
  refs (verification off), Semgrep, supply chain, agent config, ZAP (baseline and AJAX spider) and
  Nuclei. CodeQL is off by default in the image; sqlmap is opt-in and its tree is not in the image.
- 1009 findings: sca 121, secret 186, sast 106, iac 14, image 396, supply chain 168, dast 18
  (6 medium, 8 low, 4 info).
- The gate failed as expected (exit 1, new-only vs base): 157 new findings at or above high, mostly
  image CVEs of `python:3.12-slim`, which the base run has no image for.
- The PR comment was posted with one inline comment (the Semgrep SQL injection on `app.py` line 38) and
  the Check run was `neutral` with 97 annotations.
- Disk: 15 GB free before, 5.8 GB after. A larger app or image can run out of space.
- Grounding was skipped for 509 findings (its limit is 500); it is advisory.

Seen in this run and handed to follow-ups: image CVEs filled the top of the comment's New list ahead of
the code findings, and a guarddog finding inside the `requests` package was placed on line 1562 of the
one-line `requirements.txt`.

## Validated locally first (Colima)

- Host mode, `assay scan . --config <this folder>/assay.yaml --tools zap,sqlmap`: ZAP and sqlmap ran;
  14 findings (1 high from sqlmap), 3m19s.
- Container mode, the same shape as the Action (`docker run -v $PWD:/src -v
  /var/run/docker.sock:/var/run/docker.sock assay:local scan /src --config ... --tools zap,nuclei
  --no-verification`): 16 findings (6 medium, 8 low, 2 info), 5m17s, nothing left behind.
- Why the container mode works: files go in and out of the tool containers with `docker cp`, readiness
  is probed by a curl container on the compose network, and relative binds are refused in sibling mode.

## Not tested yet

Fork pull requests, removing `pull-requests: write`, `fail-on: never`, `upload-sarif`, a required check,
and sqlmap on a runner.
