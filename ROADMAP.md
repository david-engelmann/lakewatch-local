# `lakewatch-local` Roadmap

`lakewatch-local` is an offline Detection-as-Code runtime for Databricks Lakewatch built in Rust over Apache DataFusion.

## `v0.1.0` — Offline Conformance Foundation (Shipped)

- **Lakewatch YAML Parser Validator (`lw-parser`)**: Field classification (`time`, `lw_id`, `lw_meta`, `lw_observables`), schema validation aligned with live Databricks Lakewatch CLI `v1.31.0` conformance captures, and built-in official parser compatibility.
- **Embedded DataFusion Engine (`lw-engine`)**: Streaming & scheduled rule execution, Pipe Syntax compilation via the swappable `PipeSqlCompiler` trait, `TIMERANGE_NOW()` scalar UDF, `system.lakewatch.lookup` CIDR/exact-match table provider, and multi-rule investigation replay.
- **Sigma Compiler (`lw-sigma`)**: Sigma YAML → Lakewatch Pipe Syntax / SQL compilation with field modifiers (`contains`, `startswith`, `endswith`, `re`, `cidr`, `lt`/`lte`/`gt`/`gte`), boolean condition AST, and aggregations.
- **MITRE Coverage (`lw-attack`)**: Pinned MITRE ATT&CK (`v16.1`) and MITRE ATLAS (`v4.6.0`) mapping validation, Markdown matrix reporting, and ATT&CK Navigator JSON export.
- **AI-Agent Security Pack (`packs/agent-security`)**: Open-source Unity Gateway & MCP security parser plus 12 detection rules with positive and negative fixture tests.

## `v0.2.0` — Production Compiler, Rule Parity, SARIF & CLI DX (Shipped)

1. **`pipesql-core` Integration & Pipe Set/Window Operators**
   - Opt-in `pipesql` Cargo feature wiring `pipesql_core` into `PipesqlCoreCompiler` behind the `PipeSqlCompiler` trait.
   - Extend `BuiltinPipeSqlCompiler` with `UNION` / `UNION ALL`, `INTERSECT`, `EXCEPT`, and `QUALIFY`.
2. **Lakewatch CLI `v1.31.0` Rule Parity, Alert Control & SARIF 2.1.0**
   - Model `fidelity`, `category`, `objective`, `runbook`, `deduplication`, `deduplication_time_window`, and `suppress_until_time` on `DetectionRule`.
   - Enforce `suppress_until_time` suppression and time-bucketed deduplication at rule execution time.
   - Export alerts as standard **SARIF 2.1.0** (`--format sarif`) for GitHub Code Scanning and CI security gates.
3. **Sigma Presets, Modifiers & Batch Compilation**
   - Built-in field mapping presets (`unity-gateway`, `ocsf`) and custom YAML/JSON field maps.
   - Additional Sigma modifiers (`|windash`, `|base64`) and recursive batch directory compilation.
4. **MITRE Gap Analysis & ATLAS Navigator Export**
   - Report uncovered tactics/techniques (`attack_gaps`, `atlas_gaps`) against pinned ATT&CK `v16.1` and ATLAS `v4.6.0` catalogs.
   - Export native **MITRE ATLAS Navigator** JSON alongside ATT&CK Navigator JSON.
5. **CLI Developer Experience**
   - `lakewatch-local init` project scaffolding with parser, rule, and positive/negative fixture templates.
   - `lakewatch-local export-cli` generating `databricks lakewatch create-parser` / `create-rule` JSON payloads.
   - `lakewatch-local completions` shell completions (`bash`, `zsh`, `fish`, `powershell`, `elvish`) via `clap_complete`.
   - `--pipe-compiler <builtin|pipesql>` flag on `run`, `test`, and `replay-investigation`.
6. **Runtime Parser Conformance, Reproducible Benchmarks & CI/Release Modernization**
   - Runtime event-classification conformance tests across captured official Databricks built-in parsers.
   - Reproducible throughput/latency benchmark (`cargo run --release --example bench`).
   - Node 24 CI action upgrades (`setup-python@v6`, `upload-artifact@v6`, `download-artifact@v6`) plus `--features pipesql` CI and release coverage.

## `v0.3.0+` / `v1.0.0` — Future Horizon

- **Stateful Cross-Rule Correlation Windows**: Multi-stage attack graphs across Unity Gateway, CloudTrail, and MCP telemetry with session-scoped joins.
- **Databricks Asset Bundles (DABs) Bridge**: Bi-directional sync and drift detection between local `packs/` and Databricks DAB targets.
- **Sigma Correlation Rules**: Native multi-rule Sigma `correlation` (`event_count`, `value_count`, `temporal`, `temporal_ordered`) lowered into Lakewatch Pipe Syntax / SQL.
- **LSP & IDE Diagnostics**: Language Server Protocol validation for Lakewatch YAML parsers and Sigma/Lakewatch rules inside VS Code and Neovim.
