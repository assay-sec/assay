"""Supply-chain detection: the dependency inventory and the known-malicious-version match.

`inventory` reads the lockfiles; `osv` and `github` match exact versions against malware
advisories. Later slices add the code analysis per ecosystem on top of the inventory."""
