# AGENTS.md — lakewatch-local

`lakewatch-local` is an offline Rust + Apache DataFusion Detection-as-Code runtime, Lakewatch YAML parser validator, Sigma-to-Lakewatch compiler, MITRE ATT&CK/ATLAS coverage analyzer, and open-source AI-Agent SIEM rule pack for Databricks Lakewatch.

## Workspace Layout
- `crates/lw-parser`: Lakewatch YAML parser validator and JSONL classifier (`time`, `lw_id`, `lw_meta`, `lw_observables`).
- `crates/lw-engine`: Embedded DataFusion detection engine (streaming + scheduled SQL/Pipe Syntax, `TIMERANGE_NOW()`, CIDR `system.lakewatch.lookup` UDF, `replay-investigation`).
- `crates/lw-sigma`: Sigma YAML -> Lakewatch SQL / Pipe Syntax rule compiler.
- `crates/lw-attack`: MITRE ATT&CK Enterprise + ATLAS coverage analyzer and Navigator JSON exporter.
- `crates/lw-cli`: `lakewatch-local` binary (`parse`, `run`, `test`, `compile-sigma`, `coverage`, `replay-investigation`).
- `packs/agent-security/`: Open-source Lakewatch parser + 12+ detection rules targeting Unity Gateway Unified Traces, MCP tool abuse, and coding-agent CLIs.
