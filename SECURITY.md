# Security policy

## Report a vulnerability

Use **Report a vulnerability** in the Security tab of this repository. Do not open a public issue.
Say which version or commit, what an attacker controls (the scanned repository, a pull request, a
configuration file), and how to reproduce it. Never include a real credential.

## What counts

Assay reads code it does not trust. These are vulnerabilities:

- a scanned repository that makes Assay run its code in the static stage, or reach outside the
  network of the dynamic stage;
- a secret value written to `findings.json`, SARIF, a log, the terminal or a comment;
- a pull request that hides a finding or passes the gate by changing its own configuration, where
  the documentation says it cannot;
- a token that reaches a scanner or a container that does not need it.

A false positive or a missed finding is a normal issue.

## Supported versions

Only the latest release and the default branch.
