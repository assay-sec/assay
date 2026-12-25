"""App controls (app-controls S3a): a closed catalogue of application security controls, each
decided `passed`, `failed` or `unknown` from the files of the scanned repository.

The stage reads files only through bounded, symlink-refusing readers. It never builds, installs or
runs target code and never opens the network (AGENTS.md hard rule: the static stage). Controls are
named by ASVS requirement id and our own short wording; no ASVS sentence is quoted
(CC BY-SA 4.0)."""

from __future__ import annotations

NAME = "controls"
KIND = "sast"  # finding kind: no new schema value (door 1)
STANDARD = "ASVS 5.0.0"
LEVEL = 1
SKIP_REASON = "no source file in scope"
