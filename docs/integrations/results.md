# Where the results show

One scan writes every file. What you do with them depends on the platform.

| Platform | Report to download | Native security view | In the pull request |
| --- | --- | --- | --- |
| GitHub | Artifacts of the run (`upload-report: "true"`) | Security tab, Code scanning (`upload-sarif: "true"`): public repositories, or private ones with GitHub Code Security | comment, inline comments, or a Check |
| GitLab | job artifacts | pipeline Security tab and vulnerability report from SARIF: Ultimate, GitLab 19.2 or later | Code Quality widget: every plan |
| Bitbucket Cloud | step artifacts, kept 14 days | none that takes SARIF | Code Insights report with annotations: every plan |
| Jenkins | archived artifacts | SARIF in the Warnings NG plugin | see [Jenkins](jenkins.md) |

The platform rules on this page come from the official documentation (links at the end), read on
2026-12-21. The GitLab and Bitbucket templates were tested with fakes and **have not run on a real server
yet**.

**Who can read a report.** An artifact can be downloaded by everyone who can read the repository or
the pipeline. In a public repository that means everyone, including the findings that are not fixed yet.
Secrets are masked in every file.

## The files

```bash
assay scan . --sarif findings.sarif --report html,txt,json   # beside findings.json
assay report findings.json --format txt --out -              # from an existing run, to stdout
```

| `--report` / `--format` | File | For |
| --- | --- | --- |
| `html` | `report.html` | people: one offline page with filters and a fix per problem |
| `txt` | `report.txt` | a terminal, a job log, an e-mail |
| `json` | `report.json` | scripts: one entry per problem with its fix and places. `findings.json` stays the full record, with a published schema |
| `gitlab` | `gl-code-quality-report.json` | GitLab Code Quality |
| `bitbucket` | `bitbucket-report.json` | the body of a Bitbucket Code Insights report |
| `bitbucket-annotations` | `bitbucket-annotations.json` | its annotations: the 100 most severe, which is one request |

SARIF has its own flag, `--sarif FILE`. A report never changes the exit code of the scan. `--format
json` has `schema: "assay-report"` and `version: 1`; within version 1 fields are only added.

## GitHub

### Artifacts

```yaml
      - uses: assay-sec/assay@<commit-sha> # v0.1.0
        with:
          upload-report: "true"
```

After the run, open **Actions**, the run, and **Artifacts** at the end of the page: `assay-report` has
`report.html`, `report.txt`, `report.json`, `findings.json` and `findings.sarif`. The text report is
also on the page of the run (job summary). It works when the gate fails, which is when you need it. How
long it is kept is the retention setting of the repository. Two jobs of one run need two names:
`report-name: assay-api`.

### Security tab

```yaml
permissions:
  contents: read
  security-events: write # to upload
  actions: read # private repositories only
# ...
      - uses: assay-sec/assay@<commit-sha> # v0.1.0
        with:
          upload-sarif: "true"
```

The findings are under **Security**, **Code scanning**.

- A private repository needs GitHub Code Security (or Advanced Security) enabled. Without it the
  upload fails, and so does the job: use the artifact and the pull request comment instead.
- In a pull request from a fork the token is read-only, so expect the upload to fail there. That case
  is not confirmed yet.
- GitHub shows at most 5,000 results of a file, the most severe first, and refuses more than 10 MB
  compressed.

## GitLab

Copy [`examples/ci/gitlab-ci.yml`](../../examples/ci/gitlab-ci.yml).

- **Artifacts:** open the job, **Browse**, `assay-report/`. The merge request also links it as
  "Assay report".
- **Code Quality widget:** on every plan. GitLab compares the merge request with the target branch, so
  the template also runs on the default branch. The file has the old findings too, because GitLab shows
  a missing one as fixed: suppressing a finding shows there as a fix. A finding with no file in the
  repository (an image, a running application) is only in the artifact.
- **Security tab:** remove the `#` from the `sarif:` line. GitLab reads security findings only from a
  job that **succeeded**, also with `allow_failure: true`. That is why the template has two jobs: `assay`
  writes the result, and `assay-gate` fails the pipeline.

## Bitbucket Cloud

Copy [`examples/ci/bitbucket-pipelines.yml`](../../examples/ci/bitbucket-pipelines.yml).

- **Code Insights:** the pull request shows an "Assay security scan" report with the counts, and up
  to 100 annotations, the most severe findings that are in a file. In a pull request it holds only what the change introduces. No token is
  needed: Pipelines signs the requests through its own proxy.
- **Artifacts:** open the step **Assay**, **Artifacts**.
- The template has two steps so a failed gate still posts its report: `Assay` writes the result, `Assay
  gate` posts it and fails the pipeline.

If the image is private, give its credentials under `image:` with `name`, `username` and `password`, from
secured repository variables.

## Any other platform

Run the [CLI](cli.md), keep the exit code, archive the files, and exit with the code at the end. For
comments on the lines of a change on other platforms, see
[reviewdog](github-actions.md#reviewdog-post-the-findings-with-reviewdog).

## Sources

- GitHub: [uploading a SARIF file](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/uploading-a-sarif-file-to-github),
  [SARIF support and limits](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning),
  [`actions/upload-artifact`](https://github.com/actions/upload-artifact)
- GitLab: [SARIF reports](https://docs.gitlab.com/user/application_security/detect/sarif/),
  [`artifacts:reports`](https://docs.gitlab.com/ci/yaml/artifacts_reports/),
  [Code Quality](https://docs.gitlab.com/ci/testing/code_quality/)
- Bitbucket: [Code Insights](https://support.atlassian.com/bitbucket-cloud/docs/code-insights/),
  [artifacts](https://support.atlassian.com/bitbucket-cloud/docs/use-bitbucket-artifacts-in-step/),
  [API definition](https://api.bitbucket.org/swagger.json)
