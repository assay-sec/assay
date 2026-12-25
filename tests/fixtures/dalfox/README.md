reflected.json and clean.json are CONSTRUCTED from the dalfox v3.3.0 source (the `-f json` envelope
`{"meta": {...}, "findings": [...]}` of src/cmd/scan/output.rs and the per-finding fields of
src/scanning/result/format_json.rs), NOT recorded from a real run: this host cannot run the Linux
binary and Docker is unusable here. Re-record both against Assay's purpose-made vulnerable page
(criterion 30) on a host with Docker; the parser tests then run against the real bytes.
