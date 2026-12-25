# The hunter

An LLM agent that looks for what the scan missed, inside an attack box that sees only the target.

- `assay hunt <findings.json | run folder | scanned folder>` hunts on a finished scan;
  `assay scan <target> --hunt` scans and hunts in one command. A run recipe in `assay.yaml` is
  required (the target runs as a container on an `--internal` network).
- The model has three tools (`box_exec`, `report_finding`, `target_restart`). Every candidate
  carries a proof of concept that Assay does a replay of without any LLM, against the target
  restarted clean; only a reproduced candidate becomes a finding (`needs_validation`, source
  `hunter`).
- Ceilings: `--max-usd`, `--max-minutes`, `--max-steps`. Memory notes can be turned off with
  `--no-memory`.
- Modules: `session.py` (box and network), `agent.py` and the `*_driver.py` files (drivers),
  `replay.py` (PoC replay), `caps.py` (ceilings), `run.py` (the command), `brief.py` (the
  scan brief given to the model).

See docs/ai.md.
