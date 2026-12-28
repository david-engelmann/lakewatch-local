# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.3] - 2026-12-28

### Added
- **Flagship README, visual assets & interactive GitHub Pages demo**: Published `hero-banner.png`, real `demo.gif` terminal showcase, `architecture.svg`, `benchmarks.svg`, and `mitre-heatmap.svg`, plus the live interactive Rule Playground, Sigma-to-Pipe compiler, and MITRE ATT&CK/ATLAS explorer at <https://david-engelmann.github.io/lakewatch-local/>.

### Changed
- **Sync flagship README & demo homepage to crates.io**: Pointed workspace `homepage` to `https://david-engelmann.github.io/lakewatch-local/` and updated published README metadata across all 5 crates.
- **GitHub Actions upgrades**: Upgraded `github/codeql-action` (`v3 -> v4`), `actions/attest-build-provenance` (`v2 -> v4`), `actions/configure-pages` (`v5 -> v6`), `actions/upload-pages-artifact` (`v3 -> v5`), and `actions/deploy-pages` (`v4 -> v5`).
- **Dependency updates**: Updated `thiserror` (`2.0.21 -> 2.0.27`), opt-in `pipesql-core` (`0.2.0 -> 0.2.2`), `tokio` (`1.55.0 -> 1.55.1`), `serde-saphyr` (`3.1.0 -> 3.2.0`), `uuid` (`1.29.3 -> 1.30.0`), and compatible lockfile patch releases within MSRV `1.94.0`.

## [0.2.2] - 2026-12-21

### Security
- **Least-privilege GitHub Actions permissions**: Set top-level `permissions: {}` across `ci.yml`, `release.yml`, and `security.yml` with minimal explicit per-job permissions.
- **SLSA build provenance attestations**: Added `actions/attest-build-provenance@v2` to `release.yml` covering all release tarballs and `SHA256SUMS.txt` (`gh attestation verify`).
- **Continuous CodeQL & supply-chain auditing**: Added `.github/workflows/security.yml` (weekly + push/PR **CodeQL for Rust**, `cargo deny check`, `cargo deny --all-features check`, and `cargo audit`) and added `cargo audit` directly into CI.
- **Updated `SECURITY.md`**: Added Supported Versions table, direct link to GitHub Private Vulnerability Reporting, release artifact checksum & attestation verification instructions, and documented active ruleset protections.

### Changed
- Upgraded dependencies cleanly within MSRV `1.94.0` (`datafusion` `55.2.0 -> 55.3.0`, `tokio` `1.54.1 -> 1.55.0`, opt-in `pipesql-core` `0.1.0 -> 0.2.0`, plus compatible patch updates).
- Set `unused-allowed-license = "allow"` in `deny.toml` so default-feature `cargo deny check` reports zero warnings for `ISC` (used under `--all-features` via `pipesql-core`).

## [0.2.1] - 2026-12-21

### Added
- **`cargo-binstall` metadata & crates.io homepage**: Added `[package.metadata.binstall]` to `lw-cli` so users can install prebuilt release binaries (`--features pipesql` included) with `cargo binstall lw-cli`, and set workspace `homepage = "https://crates.io/crates/lw-cli"`.
- **Full Lakewatch rule metadata on `packs/agent-security/`**: Added `fidelity`, `category`, `objective`, and `runbook` URLs to all 12 rules, plus `deduplication: true` and `deduplication_time_window` on all 4 scheduled aggregation rules.
- **GitHub repository polish & community health (`100%`)**: Added [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), structured YAML issue templates, PR template, Dependabot grouping/MSRV ignore rules, README badges, and full GitHub URLs in `README.md` so every link renders cleanly on crates.io.

### Changed
- Upgraded `chrono` from `0.4.45` to `0.4.46`.
- Upgraded GitHub Actions workflows to Node 24-native action releases (`actions/checkout@v7`, `actions/setup-python@v7`, `actions/upload-artifact@v7`, `actions/download-artifact@v8`).
- Replaced `dev`-profile benchmark numbers in `README.md` with measured optimized `--release` throughput and latency numbers.

## [0.2.0] - 2026-12-14

### Added
- **Optional `pipesql-core` Engine Adapter & Extended Built-in Pipe Operators (`lw-engine`)**:
  - Added opt-in `pipesql` Cargo feature enabling `PipesqlCoreCompiler` (`pipesql-core` `0.1.0`, targeting `Dialect::DataFusion` / `PipeDialect::Databricks`) cleanly behind the swappable `PipeSqlCompiler` trait while keeping MSRV `1.94.0` intact for default builds.
  - Extended `BuiltinPipeSqlCompiler` with `UNION` / `UNION ALL`, `INTERSECT`, `EXCEPT`, and `QUALIFY` (both inline `OVER (...)` window predicates and preceding `EXTEND` alias predicates).
- **Lakewatch CLI `v1.31.0` Rule Metadata Parity, Suppression/Dedup & SARIF 2.1.0 (`lw-engine`)**:
  - Added `fidelity`, `category`, `objective`, `runbook`, `deduplication`, `deduplication_time_window`, and `suppress_until_time` fields to `DetectionRule` (and propagated metadata onto `Alert`).
  - Enforced `suppress_until_time` active-window suppression, `deduplication_time_window` validation, and sliding-window entity deduplication at execution time.
  - Added standard **SARIF 2.1.0** exporter (`render_sarif`) with severity-mapped levels, `helpUri`/`help` runbooks, `partialFingerprints`, and MITRE properties.
- **Sigma Field-Map Presets, Modifiers & Batch Compilation (`lw-sigma`)**:
  - Added `FieldMapPreset` (`identity`, `unity-gateway`, `ocsf`), custom JSON/YAML field map loading (`load_field_map_file`), recursive directory compilation (`compile_sigma_dir`), and `|windash` + `|base64` modifier support (preserving exact base64 casing).
- **MITRE Gap Reporting & ATLAS Navigator Export (`lw-attack`)**:
  - Added `CoverageGap`, `attack_gaps`, and `atlas_gaps` computed against pinned MITRE ATT&CK `v16.1` and MITRE ATLAS `v4.6.0` catalogs (including Markdown gap tables).
  - Added native **MITRE ATLAS Navigator v4.5** layer export (`render_atlas_navigator_json`) via a shared Navigator layer serializer.
- **CLI Developer Experience (`lw-cli`)**:
  - Added `lakewatch-local init` starter pack scaffolder, `export-cli` Databricks CLI JSON generator, and `completions` shell script generator (`bash`, `zsh`, `fish`, `powershell`, `elvish`).
  - Added `--pipe-compiler <builtin|pipesql>` on `run`/`validate`/`test`, `run --format <jsonl|json|sarif>`, `compile-sigma --profile <identity|unity-gateway|ocsf> --field-map <PATH>` + batch directory mode, and `coverage --format atlas-navigator-json`.
- **Runtime Conformance, Reproducible Benchmark & Node 24 CI (`lw-cli`, `.github/workflows/`)**:
  - Added runtime event classification conformance tests against captured official Databricks built-in parser definitions (`fluentd_syslog3164`, `microsoft365_audit_sharepoint`, `microsoftdefenderxdr_advanced_hunting`).
  - Added reproducible 10,000-event offline benchmark (`cargo run --release --example bench`).
  - Upgraded CI/release actions to Node 24-compatible `v6` (`setup-python@v6`, `upload-artifact@v6`, `download-artifact@v6`), added a dedicated `pipesql-feature` CI job + `cargo deny --all-features check`, and built release binaries with `--features pipesql`.
  - Documented the release roadmap in [ROADMAP.md](ROADMAP.md).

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
