---
description: Audit Milestone 1 readiness before wrapping up lakewatch-local
---
Verify every Milestone 1 gate before producing the final Walkthrough artifact:

- [ ] lw-parser enforces all Lakewatch YAML constraints (top-level time block, <=256 KiB, <=512 fields, reserved column guards, Cribl _raw unwrapping, sorted/deduped lw_observables)
- [ ] lw-engine executes streaming and scheduled SQL / Pipe Syntax rules via DataFusion with deterministic TIMERANGE_NOW() and exact + CIDR system.lakewatch.lookup UDF
- [ ] lw-sigma compiles core Sigma YAML rules into Lakewatch SQL / pipe YAML preserving MITRE ATT&CK tags
- [ ] lw-attack computes MITRE ATT&CK Enterprise + ATLAS coverage and exports ATT&CK Navigator JSON + Markdown reports
- [ ] packs/agent-security/ ships at least 12 rules with passing positive and negative fixture tests
- [ ] replay-investigation correlates alerts into structured investigation bundles

Run `/verify` and confirm zero warnings, zero skipped core tests, and zero network calls required for `cargo test --workspace`.
