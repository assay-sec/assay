"""Advisory noise signals (AD-119, door 1): `finding.noise` and `run.noise`.

A signal explains why a finding is probably noise or probably real. It only orders and groups:
no module here changes `state`, `severity`, `sources`, the id or the order of `findings`, and the
gate never reads the block (AD-119). Everything is computed from the findings of one document
(paths, lockfile scope flags, rule ids, versions), never from free text, files or the network.
"""

from assay.noise.engine import (
    HINTS,
    NOISE_VERSION,
    classify_added,
    classify_document,
    classify_findings,
    finding_floor,
    has_noise,
)

__all__ = [
    "HINTS",
    "NOISE_VERSION",
    "classify_added",
    "classify_document",
    "classify_findings",
    "finding_floor",
    "has_noise",
]
