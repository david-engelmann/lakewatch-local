# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-13

### Added
- **Lakewatch YAML parser validator & classifier (`lw-parser`)**:
  - Aligned schema with Databricks CLI `v1.31.0` Lakewatch Beta (`time.coalesce[]`, `time.sources[]`, `time_formats` including `#rfc3339`/`#unix`/`#extended`/`epoch_{s,ms,us,ns}` and Java `DateTimeFormatter` patterns, `regexp` + `match_group_index` including `(?!)`, `SMALLINT`, `copy_event`, `ARRAY.element`, `VARIANT.fields`, inline `scan_for_observables`, `validate.contains_any`, `#[serde(deny_unknown_fields)]` rejecting unknown keys such as `cribl_unwrap_raw`, `18` `ObservableType` variants + `LwObservables.other`, and `hash` observable tag matching live server verdicts).
  - Expanded observable taxonomy (`18` `ObservableType` variants plus `LwObservables.other` map) and recursive observable extraction across structs, variants, and typed array elements.
  - Single-pass Java-to-chrono timestamp pattern translator avoiding overlapping character rewrites.
  - Strict validation limits (256 KiB parser size, 512 field cap, reserved column protection, case-insensitive field uniqueness, and `proptest` fuzzing).
- **Embedded DataFusion detection engine (`lw-engine`)**:
  - Streaming and scheduled SQL / Pipe Syntax (`|>`) execution behind the swappable `PipeSqlCompiler` trait (`BuiltinPipeSqlCompiler`).
  - Deterministic `TIMERANGE_NOW()` scalar UDF, pre-indexed exact and IPv4/IPv6 CIDR `system.lakewatch.lookup` UDF over CSV/Parquet, local Parquet/Delta (`_delta_log` `add`/`remove` replay)/JSONL ingestion, and time-windowed `replay-investigation` alert correlation.
- **Sigma-to-Lakewatch compiler (`lw-sigma`)**:
  - Compiles Sigma rules into Lakewatch `streaming`, `scheduled-sql`, or `scheduled-pipe` YAML with MITRE ATT&CK and ATLAS tag mapping.
  - Explicit `SigmaError::UnsupportedFeature` errors for unsupported Sigma constructs (`correlation:`, `near`, and `base64`/`windash`/`utf16`/`wide`/`expand` encoding modifiers).
- **MITRE ATT&CK Enterprise + ATLAS analyzer (`lw-attack`)**:
  - Pinned validation against MITRE ATT&CK Enterprise `v16.1` and MITRE ATLAS `v4.6.0`, exporting Markdown, JSON, and ATT&CK Navigator v4.5 JSON layers.
- **CLI & Agent Security Rule Pack (`lw-cli`, `packs/agent-security/`)**:
  - `lakewatch-local` subcommands (`parse`, `validate`, `run`, `test` with `--json`, `compile-sigma`, `coverage`, `replay-investigation`) with documented exit codes (`0`, `1`, `2`).
  - `12` AI-agent security rules covering Unity Gateway traces, MCP tool abuse, and coding-agent CLIs with positive/negative fixtures, severity levels, `false_positives` notes, pinned `mitre_version`, and [packs/agent-security/README.md](packs/agent-security/README.md).
- **Pure-Rust Security, Supply Chain & Quality Polish**:
  - Migrated all YAML parsing/serialization from deprecated `serde_yaml` (`RUSTSEC-2024-0449`) to pure-Rust `serde-saphyr` `3.1`, patched `arrow`/`parquet` to `59.3.3` (`RUSTSEC-2026-0595`), and configured `deny.toml` (`cargo deny check` + `cargo audit`).
  - Cached hot-path static regexes with `std::sync::OnceLock` across `lw-engine` and `lw-sigma`, and added runnable Rustdoc doc-tests across all 4 library crates.
- **Live Databricks conformance corpus & scrubber (`tests/conformance/lakewatch/`, `scripts/`)**:
  - Captured and scrubbed 488 live artifacts from Databricks CLI `v1.31.0` and Serverless SQL, including all 153 official Databricks built-in parser definitions (`153/153` passing local validation).
  - Hardened `scripts/scrub_conformance.py` with quote-preserving email redaction, RFC 5737/3849/1918 IP preservation, secret/host scrubbing, `--self-test`, and `--check-leaks`.
  - Supply-chain policy (`deny.toml`), CI/release workflows, and end-to-end CLI secret-safety tests.
