"""Dynamic probes of the controls stage (app-controls S3b): bounded, closed requests sent only to
the container Assay started on its internal network, judged by pure functions, replayed without a
model. No module here imports a model driver."""

from __future__ import annotations

METHOD = "probe"  # value of the `method` key of a control table row that a probe decided
