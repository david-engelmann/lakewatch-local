Read `AGENTS.md`, `SPEC.md`, `packs/agent-security/`, and all files under `.agent/rules/` before modifying code.

Execute **Milestone 1** for `lakewatch-local` completely offline ($0 cloud spend): a fast Rust + DataFusion Detection-as-Code runtime, Lakewatch YAML custom parser engine, Sigma compiler, MITRE ATT&CK/ATLAS coverage analyzer, and open-source AI-Agent SIEM rule pack for Databricks Lakewatch.

### Execution Steps
1. **Plan & wire dependencies:** Produce an Implementation Plan artifact, add compatible `datafusion` (and Parquet/Arrow) crates to `crates/lw-engine/Cargo.toml`, and confirm `cargo check --workspace` passes cleanly. Check if `../pipesql-rs/crates/pipesql-core` exists locally; if not, keep the clean `PipeSqlCompiler` trait with a working built-in pipe-syntax lowering adapter that swaps to `pipesql-core` in one line.
2. **Implement `lw-parser`:**
   - Strict validation of Databricks Lakewatch YAML custom parsers: mandatory top-level `time` block (not inside `fields`), 256 KiB document limit, 512 total field limit (including nested `STRUCT`/`VARIANT`/`ARRAY`), case-insensitive unique field/member names, reserved column protection (`time`, `_lw_source_file`, `lw_id`, `lw_meta`, `lw_observables`), and ordered first-match classification routing invalid/missing-required rows to unmatched counts.
   - Support Cribl `_raw` JSON unwrapping and canonical `lw_observables` generation (normalized, deduplicated, sorted arrays per observable type, always present even when empty, with explicit `equals`/`ends_with` recursive `VARIANT` key matching).
3. **Implement `lw-engine`:**
   - Execute both streaming (per-row) and scheduled SQL / Pipe Syntax (`|>`) rules over local Parquet/Delta/JSONL via DataFusion.
   - Register deterministic `TIMERANGE_NOW()` clock injection and the `system.lakewatch.lookup` DataFusion UDF supporting both exact string lookups and IPv4/IPv6 CIDR matching over local CSV/Parquet tables.
   - Implement `replay-investigation` to correlate related alerts across principals/IPs/trace IDs within a configurable time window into structured investigation bundles.
4. **Implement `lw-sigma` & `lw-attack`:**
   - Compile Sigma YAML rules (`contains`, `startswith`, `endswith`, `re`, `cidr`, `all`, boolean condition expressions) into Lakewatch streaming or scheduled pipe-syntax YAML preserving MITRE ATT&CK tags.
   - Compute MITRE ATT&CK Enterprise + MITRE ATLAS technique coverage and export Markdown reports plus valid ATT&CK Navigator JSON layers.
5. **Author `packs/agent-security/` & wire `lw-cli`:**
   - Expand `packs/agent-security/` to at least 12 high-signal detection rules covering Unity Gateway Unified Traces, repeated `DENY`/`ASK` guardrail bypass loops, MCP tool abuse/path traversal, coding-agent CLI exfiltration, prompt-injection patterns, payload truncation abuse (`>3 MiB`), and bad CIDR matches.
   - Pair every single rule with positive (must alert) and negative (must not alert) JSONL fixture tests passing under `lakewatch-local test`.
   - Wire all CLI subcommands (`parse`, `run`, `test`, `compile-sigma`, `coverage`, `replay-investigation`).
6. **Test & Verify:**
   - Update `README.md` with concrete CLI examples and the shipped agent rule pack table.
   - Run `/verify` and `/milestone-1-check`, fix every warning, and deliver a Walkthrough artifact showing real test and coverage output.
