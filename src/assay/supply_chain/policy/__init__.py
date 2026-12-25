"""Dependency policy: advisory warnings on locked dependencies that need no advisory (published
less than a cooldown ago, deprecated or yanked, no release for a long time), and the pre-install
check `dependency_check` for coding agents. The decisions are pure functions in `rules`; the
only network is the injected `Http` seam, to hosts `fetchers.py` already allows (AD-225)."""
