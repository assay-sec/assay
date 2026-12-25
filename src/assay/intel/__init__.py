"""Vulnerability intelligence (AD-118): public advisory data related to a finding, advisory only.

Pure rules live here (`ids`, `links`, `cvss`, `text`, `resolve`, `group`); `store` and `fetch`
are the only code that touches the disk cache and the injected `Http`. Nothing in this package
changes a severity, a state, a gate, a suppression or a finding id."""
