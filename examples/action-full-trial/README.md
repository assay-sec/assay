# Example: full trial of the Assay Action (static tools and DAST)

A deliberately vulnerable app (SQL injection, reflected XSS, a made-up token, no security headers,
an old dependency) with an Assay `run` recipe, and the workflow that scanned it end to end on a real
GitHub runner. **Never deploy the app.** Its findings are intentional, so Assay's own scans of this
repository report them too.

| File | What it is |
| --- | --- |
| `app.py`, `Dockerfile`, `requirements.txt` | the app (Python standard library HTTP server, SQLite in memory) |
| `compose.yaml`, `assay.yaml` | the `run` recipe that turns on the DAST stage (ZAP, Nuclei) |
| `assay-full-trial.yml` | the workflow: image build, base scan, head scan, PR comment, inline comments, Check run |
| `NOTES.md` | what was validated locally and on the runner, timings, disk, and what is still untested |

The workflow is kept outside `.github/workflows/` so it never runs here. To run it, copy it to
`.github/workflows/` on a throwaway branch and open a pull request; one run takes about 17 minutes of
Actions time. See [GitHub Actions](../../docs/integrations/github-actions.md) for every input.
