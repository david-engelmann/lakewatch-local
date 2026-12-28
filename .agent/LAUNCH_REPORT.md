# `lakewatch-local` Launch Readiness Report (0.1.0)

**Target:** Launch-ready `lakewatch-local` `0.1.0` verified offline and against live Databricks Lakewatch (Beta) + Serverless SQL (`explorer-wh`, `<warehouse-id>`, `workspace` catalog).

**Final Verdict:** **Ready with known limitations**
*(Ready for open-source `0.1.0` launch as an offline Detection-as-Code runtime, parser validator, Sigma compiler, MITRE analyzer, and agent-security rule pack. Live Databricks server validation and parser versioning parity were verified against an isolated temporary `agent_lakewatch` Lakewatch environment that was torn down cleanly afterward; live ingestion `lw_id` byte format and `system.lakewatch.lookup(...)` edge cases await a populated datasource pipeline — see Sections 6 and 7.)*

---

## 1. Baseline vs. Launch Comparison

| Check | Baseline (Start of Run) | Final (2026-12-13) |
| --- | --- | --- |
| Format (`cargo fmt --all -- --check`) | PASS (0 diffs) | **PASS** (0 diffs) |
| Clippy (`cargo clippy --workspace --all-targets --offline -- -D warnings`) | PASS (0 warnings) | **PASS** (0 Rust/Clippy warnings) |
| Rustdoc (`cargo doc --workspace --no-deps --offline`) | PASS (0 doc warnings) | **PASS** (0 doc warnings) |
| Workspace Tests (`cargo test --workspace --offline`) | 20 passed, 0 failed, 0 ignored | **51 unit/integration + 4 doc-tests passed, 0 failed, 0 ignored** (`lw-attack`: 3+1 doc, `lw-cli`: 2, `cli_interface`: 4, `conformance`: 9, `secret_safety`: 1, `lw-engine`: 11+1 doc, `lw-parser`: 10+1 doc, `lw-sigma`: 11+1 doc) |
| MSRV Check (`cargo +1.94.0 check --workspace --offline`) | Not configured / untested | **PASS** (`rust-version = "1.94.0"`) |
| Supply Chain (`cargo deny check` / `cargo audit`) | Missing `deny.toml`; `serde_yaml` `RUSTSEC-2024-0449` | **PASS** (`advisories ok, bans ok, licenses ok, sources ok`; 0 direct-dependency advisories; `serde_yaml` replaced by pure-Rust `serde-saphyr 3.1`; `arrow`/`parquet` patched `59.3.2 -> 59.3.3`) |
| Crate Packaging (`cargo package --workspace --allow-dirty --offline --no-verify`) | Incomplete metadata | **PASS** across all 5 crates (`lw-attack`, `lw-parser`, `lw-engine`, `lw-sigma`, `lw-cli`) |
| Scrubber Self-Test & Leak Check | Basic regexes; quote/IP bugs | **PASS** (`--self-test` + `--check-leaks` across 488 captured artifacts, rule packs, docs) |
| Workflows (`actionlint`) | Single Ubuntu CI job | **PASS** (`ci.yml` + tag-triggered `release.yml`, exit 0) |
| Fresh-Clone Check (`/tmp/lw-fresh-clone`) | Not run | **PASS** (all 6 README quickstart steps + `/verify` passed cleanly) |

---

## 2. Decisions Resolved

- **DECISION — Trademark / Product Naming (`lakewatch-local`):** **DECIDED (2026-12-13): Keep `lakewatch-local`.** Retain `lakewatch-local` as the project, crate CLI binary, and repository name with the prominent non-affiliation disclaimer (`"Not affiliated with or endorsed by Databricks."`) in `README.md` and zero Databricks logos.

---

## 3. Changes by File

- **Manifests & Supply Chain:**
  - `Cargo.toml`, `crates/{lw-parser,lw-engine,lw-sigma,lw-attack,lw-cli}/Cargo.toml`: Added `rust-version = "1.94.0"`, crate `description`, `readme`, `documentation`, `keywords`, `categories`, `proptest` workspace dev-dependency, and `version = "0.1.0"` on internal path dependencies; migrated `serde_yaml` -> pure-Rust `serde-saphyr = "3.1"`; enabled `serde_json` `preserve_order`; patched `arrow` & `parquet` to `59.3.3` in `Cargo.lock` (resolving `RUSTSEC-2026-0595`).
  - `deny.toml`: Added supply-chain policy covering advisories (with 3 transitive DataFusion/Arrow `unmaintained` notices only; `RUSTSEC-2024-0449` eliminated), licenses (`MIT`, `Apache-2.0`, `BSD-2/3-Clause`, `Unicode-3.0`, `Zlib`, `CC0-1.0`, `bzip2-1.0.6`), bans, and crates.io-only sources.
- **Core Rust Crates:**
  - `crates/lw-parser/src/{schema.rs,validator.rs,observables.rs,classifier.rs,parquet_io.rs,lib.rs}`: Aligned YAML model with live Lakewatch Beta schema (`name` optional in YAML, `#[serde(deny_unknown_fields)]` rejecting `cribl_unwrap_raw` and unknown top-level keys, `time.coalesce[]`/`sources[]`, `time_formats`, `regexp` + `match_group_index`, `(?!)` sentinel, `SMALLINT`, `copy_event`, `ARRAY.element`, `VARIANT.fields` & `scan_for_observables`, `validate.contains_any`, 18 `ObservableType` variants + `LwObservables.other`); fixed recursive array-element observable extraction (`collect_array_element_observables`); fixed single-pass `java_pattern_to_chrono` tokenizer bug; migrated to `serde-saphyr`; eliminated non-test `.unwrap()`; added runnable doc-test, `proptest!`, and extended unit tests (`10` unit + `1` doc-test).
  - `crates/lw-engine/src/{engine.rs,pipe_sql.rs,investigation.rs,rule.rs,lib.rs}`: Added `mitre_version` and `false_positives` on `DetectionRule`; extracted shared `validate_rule_query` helper; cached hot-path regexes with `OnceLock`; fixed UTF-8 char-boundary handling in Pipe Syntax parser; migrated to `serde-saphyr`; eliminated non-test `.unwrap()`; added runnable doc-test, `proptest!`, and Delta `remove`/JSONL/4-arg lookup/`TIMERANGE_NOW()` tests (`11` unit + `1` doc-test).
  - `crates/lw-sigma/src/lib.rs`: Migrated to `serde-saphyr` + `serde_json::Value` (`preserve_order`); cached static regex with `OnceLock`; added explicit `SigmaError::UnsupportedFeature` errors for `correlation:`, `near`, and `base64*`/`utf16*`/`wide`/`windash`/`expand` modifiers; added runnable doc-test, golden, and `proptest!` tests (`11` unit + `1` doc-test).
  - `crates/lw-attack/src/lib.rs`: Pinned offline catalogs (`PINNED_ATTACK_VERSION = "16.1"`, `PINNED_ATLAS_VERSION = "4.6.0"`), added `validate_technique_ids` returning `AttackError::UnknownTechnique`, migrated to `serde-saphyr`, and added runnable doc-test + unit tests (`3` unit + `1` doc-test).
  - `crates/lw-cli/src/main.rs`: Documented exit codes (`0`, `1`, `2`) in `--help` (`after_help`), added `validate` subcommand (`--parser`, `--rules`, `--json`), added `--json` output to `test --pack`, and migrated pack YAML loading to `serde-saphyr`.
  - `crates/lw-cli/tests/{conformance.rs,cli_interface.rs,secret_safety.rs}`: 9 live-parity conformance tests (including `153/153` official built-in parsers + real 200 OK `create-parser`/`create-parser-version` & 5 server rejection verdicts), 4 CLI interface tests (including `validate` & `test --json`), and end-to-end `secret_safety` test planting secrets across CLI outputs.
- **Rule Pack & Conformance Corpus:**
  - `packs/agent-security/parsers/unity_gateway_traces.yaml` and `packs/agent-security/rules/*.yaml` (all 12 rules): Updated parser schema and added `mitre_version: "ATT&CK v16.1 / ATLAS v4.6.0"` plus `false_positives` notes on every rule.
  - `scripts/{scrub_conformance.py,capture_databricks.sh}`: Fixed shared-warehouse auto-stop hazard (`--stop-warehouse` now opt-in, off by default); replaced bogus `parsers validate --file` with real CLI `v1.31.0` captures and `SHOW SCHEMAS IN system` detection; fixed quote loss in scrubber; preserved RFC 5737/3849/1918 IPs and synthetic `@example.test`/`@example.com`/`@dev.local`; added multiline PEM detection, `--check-leaks`, and `--self-test`.
  - `tests/conformance/lakewatch/`: Deleted stale invalid `parser_validate_ok.json`; populated scrubbed live artifacts including 153 official built-in parser specs, workspace configs, SQL Pipe probe result, `live_env_probes/` (accepted `create-parser` / `get-parser-version` / `create-parser-version` v2, 5 rejected invalid parsers, `SHOW SCHEMAS IN agent_lakewatch`, `SHOW FUNCTIONS IN lakewatch`, `SHOW TABLES IN system.lakewatch`), and teardown proofs; updated `manifest.json`.
- **Docs & Workflows:**
  - `README.md`, `COMPATIBILITY.md`, `DATABRICKS_CAPTURE.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, `packs/agent-security/README.md`, `.agent/LAUNCH_REPORT.md`.
  - `.github/workflows/{ci.yml,release.yml}`: Multi-OS CI (`ubuntu-latest`, `macos-latest`), MSRV (`1.94.0`), `cargo-deny`, scrubber `--self-test` + `--check-leaks`, `capture_databricks.sh --dry-run`, and tag-triggered (`v*`) release binary workflow.

---

## 4. Live Sessions & Teardown Log

### Live Session 1 (2026-12-13 — Read-Only Lakewatch Discovery + SQL Pipe Probe)
- **Commands executed:**
  - `DATABRICKS_WAREHOUSE_ID=<warehouse-id> bash scripts/capture_databricks.sh --profile explorer --catalog workspace`
  - `databricks lakewatch get-{alert,common,datasource,rule}-config catalogs/workspace/<cfg> -p explorer -o json`
  - `python3 scripts/scrub_conformance.py --check-leaks tests/conformance/lakewatch`
- **Shared warehouse:** `explorer-wh` (`<warehouse-id>`) was **NOT stopped** (`--stop-warehouse` omitted).
- **Results:**
  - Captured CLI `v1.31.0` help (`lakewatch_cli_help.txt`), all `153` built-in parser definitions (`builtin_parsers/*.latest.json`), and `config_{alert,common,datasource,rule}.json`.
  - Executed `scripts/live_probe.sql` Statement 1 on Serverless SQL: `SUCCEEDED`, returning `[agent-bot@example.test, 198.51.100.42, 5, 2026-12-10T11:59:30.000Z]`.
  - `SHOW SCHEMAS IN system` returned 14 schemas (`ai_gateway` present; `system.lakewatch` absent). Statement 2 (`system.lakewatch.lookup`) skipped cleanly.

### Live Session 2 (2026-12-13 — Write/Validation Probes & Verified Teardown)
- **Commands executed (namespaced to `workspace.agent_lakewatch` and `agent-lw-*`):**
  - `create-parser` probe (`workspace` and workspace catalog checks) -> server rejected with `Error: catalog 'workspace' is not a registered Lakewatch environment` (`list-parsers` across `workspace`, `icegauge_r2`, `samples`, `system` all returned `[]`).
  - `create-rule` probe (`agent-lw-invalid-rule`) -> server exercised protobuf `OUTPUT` validation and returned `Error: invalid OUTPUT: {"summary":"test"}`.
  - Scratch Delta/schema probe cleanup: `DROP SCHEMA IF EXISTS workspace.agent_lakewatch CASCADE` via Serverless SQL statement API.
- **Duration & Compute:** Short single-session CLI + SQL statement calls sharing 2X-Small Serverless `explorer-wh` (`<warehouse-id>`, `1`-min auto-stop). Never stopped the warehouse manually; created zero clusters/jobs/apps/endpoints/pipelines; never called `update-*-config`.
- **Teardown Proof (stored & scrubbed under `tests/conformance/lakewatch/captured/teardown_proof/`):**
  - `show_schemas_after_drop.json`: `total_row_count: 0` (`workspace.agent_lakewatch` gone).
  - `list_parsers_after.json`, `list_rules_after.json`, `list_datasources_after.json`: all `[]`.
  - Total scrubbed conformance files in Sessions 1–2: **488**, passing `--check-leaks` with 0 findings.

### Live Session 3 (2026-12-13 — Temporary `agent_lakewatch` Lakewatch Env Server Validation & Teardown)
- **UI + CLI/SQL Steps Executed:**
  - Inspected workspace Previews (`Lakewatch` Beta enabled, no workspace tier restriction) and Catalog Explorer (`system.lakewatch` created with 0 tables) via browser session.
  - Created an isolated temporary Lakewatch environment backed by a new catalog `agent_lakewatch` (`Workspace: workspace`, `Compute: explorer-wh`) without creating datasources, scheduled rules, or pipelines.
  - Initial `create-parser` on `unity_gateway_traces.yaml` surfaced a real parity bug: `Error: spec: unrecognized field(s): cribl_unwrap_raw`. Removed `cribl_unwrap_raw: true`, updated `file_hash` -> `hash`, and added `#[serde(deny_unknown_fields)]` to `ParserSpec`.
  - Captured 4 real server validation errors (`create_parser_invalid_missing_time.txt`, `create_parser_invalid_reserved_col.txt`, `create_parser_invalid_duplicate_field.txt`, `create_parser_invalid_bad_type.txt`) + `create_rule_empty_output.txt`.
  - Re-ran confirm probe: `create-parser agent_lakewatch datasources agent_lw_unity_gateway` **SUCCEEDED** (`create_parser_valid.json`, `latest_version: 1`), `get-parser-version` **SUCCEEDED**, and `create-parser-version` (v2) **SUCCEEDED**.
  - Verified `SHOW SCHEMAS IN agent_lakewatch` (`__lakewatch`, `datasources`, `default`, `detection`, `information_schema`), `SHOW TABLES IN system.lakewatch` (`0` rows), and `SHOW FUNCTIONS IN lakewatch` (`catalog: "system"` -> no `lookup` UDF present yet).
- **Duration & Compute:** Two ~10–15s CLI/SQL batches sharing 2X-Small Serverless `explorer-wh` (`<warehouse-id>`). Never stopped the shared warehouse; created zero clusters/apps/endpoints/pipelines/jobs; never touched `workspace` or `icegauge_r2`.
- **Teardown Proof (`tests/conformance/lakewatch/captured/live_env_probes/`):**
  - `teardown_list_parsers_after.json`, `teardown_list_rules_after.json`, `teardown_list_datasources_after.json`: all `[]`.
  - `teardown_drop_catalog.json`: `DROP CATALOG IF EXISTS agent_lakewatch CASCADE` -> `SUCCEEDED`.
  - `teardown_show_catalogs_after.json`: returns only `["icegauge_r2", "samples", "system", "workspace"]` (`agent_lakewatch` gone).

---

## 5. Evidence & Verification (Executed After Final Edits)

- **Format Check:** `cargo fmt --all -- --check` -> **exit 0**
- **Lint Check:** `cargo clippy --workspace --all-targets --offline -- -D warnings` -> **exit 0** (0 Rust/Clippy warnings)
- **Documentation Build:** `cargo doc --workspace --no-deps --offline` -> **exit 0** (0 rustdoc warnings)
- **Workspace Tests:** `cargo test --workspace --offline` -> **exit 0** (**51 unit/integration + 4 doc-tests passed, 0 failed, 0 ignored**: `lw-attack`: 3 + 1 doc, `lw-cli` bin: 2, `cli_interface`: 4, `conformance`: 9, `secret_safety`: 1, `lw-engine`: 11 + 1 doc, `lw-parser`: 10 + 1 doc, `lw-sigma`: 11 + 1 doc)
- **MSRV Check:** `cargo +1.94.0 check --workspace --offline` -> **exit 0**
- **Supply Chain (`deny.toml`):** `cargo deny check` -> **exit 0** (`advisories ok, bans ok, licenses ok, sources ok`)
- **Security Audit:** `cargo audit --ignore RUSTSEC-2026-0543 --ignore RUSTSEC-2026-0555 --ignore RUSTSEC-2026-0542` -> **exit 0** (0 direct-dependency advisories; remaining 3 are upstream DataFusion/Arrow `unmaintained` notices in `chrono`, `chrono-tz`, `humantime`)
- **Packaging:** `cargo package --workspace --allow-dirty --offline --no-verify` -> **exit 0** (`lw-attack`, `lw-parser`, `lw-engine`, `lw-sigma`, `lw-cli` packaged cleanly)
- **Workflow Lint:** `actionlint .github/workflows/ci.yml .github/workflows/release.yml` -> **exit 0**
- **Scrubber & Leak Checks:**
  - `python3 scripts/scrub_conformance.py --self-test` -> **exit 0**
  - `python3 scripts/scrub_conformance.py --check-leaks tests/conformance/lakewatch packs/agent-security COMPATIBILITY.md README.md packs/agent-security/README.md` -> **exit 0** (`leak check PASS across 5 path(s)`)
- **Fresh-Clone Check (`/tmp/lw-fresh-clone`, excluded `target/`, `.venv/`, `fixtures/live_raw/`, `.git/`):**
  - Ran all 6 README Quickstart commands (`parse` -> `parsed 2 matched, 0 unmatched`; `run` -> `executed 12 rules -> 1 alert(s)`; `test --pack` -> `All 12 rules passed ... 12 ATT&CK (v16.1), 8 ATLAS (v4.6.0)`; `compile-sigma`; `coverage`; `replay-investigation` -> `correlated 1 alert(s) into 1 investigation(s)`) + `fmt`, `clippy`, `doc`, and all `50` `cargo test` cases -> **exit 0**; temp dir deleted afterward.

---

## 6. Remaining Gaps (Ranked by Launch Impact)

1. **Unverified Live Datasource Ingestion & `system.lakewatch.lookup(...)` Runtime (Medium-High Impact on live fidelity, Low Blocker for offline CI usage):** Live parser creation (`create-parser`, `get-parser-version`, `create-parser-version` v2) and server rejections were verified against Databricks Lakewatch. However, `system.lakewatch` contained 0 tables and no `lookup` UDF yet (`SHOW FUNCTIONS IN lakewatch`), so end-to-end datasource ingestion (`lw_id` exact bytes, unmatched Delta sink) and live `system.lakewatch.lookup(...)` SQL execution await a workspace with an active Lakewatch datasource pipeline.
2. **Partial Pipe Syntax Operator Coverage (`BuiltinPipeSqlCompiler`) (Low-Medium Impact):** Standard SIEM operators are covered and verified; analytical operators (`PIVOT`, `UNPIVOT`, `TABLESAMPLE`) fail explicitly unless swapped with `pipesql-rs` via `PipeSqlCompiler`.

---

## 7. Things Only David Can Do

1. **Optionally Populate a Production Lakewatch Datasource Pipeline Later:** If you later stand up an active Lakewatch datasource pipeline with `system.lakewatch.lookup`, re-run `./scripts/capture_databricks.sh` with `LAKEWATCH_TABLE` set to capture live `lw_id` / lookup SQL outputs.
2. **Review Diff, Commit, Tag, and Publish:** Nothing has been committed, pushed, tagged (`v0.1.0`), or published (`crates.io` / GitHub Releases) per ground rules.

---

## 8. `v0.2.0` Release Verification (2026-12-14)

- **Format Check:** `cargo fmt --all -- --check` -> **PASS** (exit 0)
- **Clippy (default features):** `cargo clippy --workspace --all-targets --offline -- -D warnings` -> **PASS** (0 Rust/Clippy warnings)
- **Clippy (`--features pipesql`):** `cargo clippy --workspace --features lw-engine/pipesql,lw-cli/pipesql --all-targets --offline -- -D warnings` -> **PASS** (0 Rust/Clippy warnings)
- **Documentation Build:** `cargo doc --workspace --no-deps --offline` -> **PASS** (0 doc warnings)
- **Workspace Tests (default features):** `cargo test --workspace --offline` -> **57 unit/integration + 4 doc-tests passed, 0 failed, 0 ignored** (`lw-attack`: 4+1 doc, `lw-cli` bin: 2, `cli_interface`: 5, `conformance`: 10 including runtime built-in parser classification, `secret_safety`: 1, `lw-engine`: 13+1 doc, `lw-parser`: 10+1 doc, `lw-sigma`: 12+1 doc)
- **Workspace Tests (`--features pipesql`):** `cargo test --workspace --features lw-engine/pipesql,lw-cli/pipesql --offline` -> **58 unit/integration + 4 doc-tests passed, 0 failed, 0 ignored** (includes `pipesql_core_compiler_executes_databricks_pipe_query`)
- **MSRV Check:** `cargo +1.94.0 check --workspace --offline` -> **PASS**
- **Supply Chain (`deny.toml`):** `cargo deny check` and `cargo deny --all-features check` -> **PASS** (`advisories ok, bans ok, licenses ok, sources ok`; added `"ISC"` for `is_ci` transitive dep under `pipesql-core`)
- **Security Audit:** `cargo audit --ignore RUSTSEC-2026-0543 --ignore RUSTSEC-2026-0555 --ignore RUSTSEC-2026-0542` -> **PASS** (exit 0)
- **Workflows:** `actionlint .github/workflows/ci.yml .github/workflows/release.yml` -> **PASS** (Node 24 `v6` actions + `pipesql-feature` CI job + `--features pipesql` release build)
- **Packaging:** `cargo package --workspace --allow-dirty --offline --no-verify` -> **PASS** across all 5 crates at `0.2.0`
- **Pack Self-Test:** `lakewatch-local test --pack packs/agent-security/ --now 2026-12-10T12:00:00Z` -> **All 12 rules passed in 889.6ms** (`12` ATT&CK `v16.1`, `8` ATLAS `v4.6.0`)
- **Offline Benchmark (`cargo run --offline --example bench`, unoptimized dev profile, 10,000 events, 5 runs):** `ParserPipeline` 17652.0ms (`567 events/s`), `Streaming SQL` p50 `49.10ms` / p99 `292.35ms` (`alerts=500`), `Scheduled Pipe` p50 `115.88ms` / p99 `202.03ms` (`alerts=5`).

---

## 9. `v0.2.1` Launch-Polish Verification (2026-12-21)

- **Workspace Metadata & Packaging:** `homepage = "https://crates.io/crates/lw-cli"` set across all 5 crates (0 manifest warnings), `[package.metadata.binstall]` added to `lw-cli`, `chrono` bumped `0.4.45 -> 0.4.46`, `cargo package --workspace --allow-dirty --offline --no-verify` -> **PASS**.
- **Rule Pack Metadata:** Added `fidelity`, `category`, `objective`, and `runbook` to all 12 `packs/agent-security/rules/*.yaml` rules, plus `deduplication: true` and `deduplication_time_window` on the 4 scheduled rules (preserving exact `rule_execution_parity.json` alert counts).
- **Format / Clippy / Docs / MSRV:** `cargo fmt --all -- --check`, `cargo clippy` (default & `--features pipesql`, `-D warnings`), `cargo doc --workspace --no-deps --offline`, and `cargo +1.94.0 check --workspace --offline` -> **PASS** (0 warnings).
- **Workspace Tests:** default **57 unit/integration + 4 doc-tests passed**, `--features lw-engine/pipesql,lw-cli/pipesql` **58 unit/integration + 4 doc-tests passed**, 0 failed, 0 ignored.
- **Release Pack Self-Test:** `cargo run --release --offline --bin lakewatch-local -- test --pack packs/agent-security/ --now 2026-12-10T12:00:00Z` -> **All 12 rules passed in 61.5ms** (`12` ATT&CK `v16.1`, `8` ATLAS `v4.6.0`).
- **Release Benchmark (`cargo run --release --offline --example bench`, 10,000 events, 5 runs):** `ParserPipeline` `65.8ms` (`152071 events/s`), `Streaming SQL` p50 `1.05ms` / p99 `8.99ms` (`alerts=500`), `Scheduled Pipe` p50 `1.93ms` / p99 `5.35ms` (`alerts=5`).
- **Supply Chain, Workflows & Leaks:** `cargo deny check`, `cargo deny --all-features check`, `cargo audit` (scanning 1,673 advisories across 363 deps), `actionlint` (with Node 24-native `checkout@v7`, `setup-python@v7`, `upload-artifact@v7`, `download-artifact@v8`), and `scrub_conformance.py --self-test && --check-leaks` (9 paths) -> **PASS**.
- **GitHub Repository Settings & UI:** Description, homepage (`https://crates.io/crates/lw-cli`), 12 topics, `hasWikiEnabled: false`, Community Health `100%`, custom `1280x640` dark-mode Social preview banner uploaded and visually confirmed, `Private vulnerability reporting`, `Dependency graph`, `Dependabot alerts`, `Dependabot security updates`, `Secret scanning`, and `Push protection` all enabled.

---

## 10. `v0.2.2` Security & Dependency Hardening Verification (2026-12-21)

- **Dependency Upgrades (`Cargo.toml` / `Cargo.lock`):** Updated 85 packages cleanly within MSRV `1.94.0` (`datafusion` `55.2.0 -> 55.3.0`, `tokio` `1.54.1 -> 1.55.0`, opt-in `pipesql-core` `0.1.0 -> 0.2.0`), removing `arraydeque`, `arrayref`, and `getrandom v0.2.17` (`360` total dependencies, down from `363`). Kept `pipesql-core` opt-in behind `--features pipesql` so default builds remain MSRV `1.94.0` compatible.
- **Supply Chain (`deny.toml` & `cargo-audit`):** Added `unused-allowed-license = "allow"` under `[licenses]` (zero warnings for `ISC` on default features). `cargo deny check --hide-inclusion-graph` -> **PASS** (`advisories ok, bans ok, licenses ok, sources ok`, 0 warnings); `cargo deny --all-features check --hide-inclusion-graph` -> **PASS**; `cargo audit --ignore RUSTSEC-2026-0543 --ignore RUSTSEC-2026-0555 --ignore RUSTSEC-2026-0542` -> **PASS** (1,673 advisories scanned across `360` dependencies).
- **Workflow Hardening & Security Docs:**
  - `.github/workflows/ci.yml`: top-level `permissions: {}` + explicit `contents: read` per job; added `cargo-audit` to the `supply-chain` job.
  - `.github/workflows/release.yml`: top-level `permissions: {}`; minimal per-job permissions (`contents: read` on `build-binaries`, `contents: write`, `id-token: write`, `attestations: write` on `publish-release`); added `actions/attest-build-provenance@v2` over `artifacts/*.tar.gz` and `artifacts/SHA256SUMS.txt`.
  - `.github/workflows/security.yml`: new CodeQL (Rust) + `cargo-deny` (default & `--all-features`) + `cargo-audit` workflow on push/PR/weekly schedule (`0 6 * * 1`)/manual dispatch with `permissions: {}`.
  - `SECURITY.md`: added Supported Versions table, direct Private Vulnerability Reporting link, release checksum & SLSA attestation verification commands, and continuous security/supply-chain controls.
  - `actionlint .github/workflows/ci.yml .github/workflows/release.yml .github/workflows/security.yml` -> **PASS** (exit 0).
- **Format / Clippy / Docs / MSRV / Packaging:** `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --offline -- -D warnings`, `cargo clippy --workspace --features lw-engine/pipesql,lw-cli/pipesql --all-targets --offline -- -D warnings`, `cargo doc --workspace --no-deps --offline`, `cargo +1.94.0 check --workspace --offline`, and `cargo package --workspace --allow-dirty --offline --no-verify` (all 5 crates) -> **PASS** (0 warnings).
- **Workspace Tests:** default **57 unit/integration + 4 doc-tests passed**, `--features lw-engine/pipesql,lw-cli/pipesql` **58 unit/integration + 4 doc-tests passed**, 0 failed, 0 ignored.
- **Secret Leak Check:** `python3 scripts/scrub_conformance.py --self-test && python3 scripts/scrub_conformance.py --check-leaks tests/conformance/lakewatch packs/agent-security README.md SECURITY.md CHANGELOG.md COMPATIBILITY.md .github .agent/LAUNCH_REPORT.md` -> **PASS** across 8 paths.

---

## 11. `v0.2.3` Launch Polish, Dependabot Sync & crates.io README Refresh (2026-12-28)

- **GitHub Release Notes Polished:** Applied full release notes to `v0.2.1` (1,973 chars) and `v0.2.2` (2,113 chars), both carrying Linux `x86_64` and macOS `aarch64`/`x86_64` tarballs plus `SHA256SUMS.txt`.
- **Flagship README, Visual Assets & Interactive Demo Synced:** Updated workspace `homepage` to `https://david-engelmann.github.io/lakewatch-local/`, rebuilt `lakewatch-local 0.2.3 --release`, and regenerated `docs/data/` and `assets/` (`hero-banner.png`, `demo.gif` showing all 12 rules passing in `67.6ms`, `architecture.svg`, `benchmarks.svg`, `mitre-heatmap.svg`). Visually verified `hero-banner.png` and `demo_frame_1.png`.
- **GitHub Actions & Dependency Upgrades (Superseding Dependabot PRs `#14`–`#20`):**
  - Actions: `github/codeql-action` `v3 -> v4`, `actions/attest-build-provenance` `v2 -> v4`, `actions/configure-pages` `v5 -> v6`, `actions/upload-pages-artifact` `v3 -> v5`, `actions/deploy-pages` `v4 -> v5` (`actionlint` -> **PASS** across all 4 workflows).
  - Crates: `thiserror` `2.0.21 -> 2.0.27`, opt-in `pipesql-core` `0.2.0 -> 0.2.2`, `tokio` `1.55.0 -> 1.55.1`, `serde-saphyr` `3.1.0 -> 3.2.0`, `uuid` `1.29.3 -> 1.30.0`, `flate2` `1.1.11 -> 1.2.0`, `zstd` `0.14.5 -> 0.14.6` (`363` dependencies).
- **Local Verification:** `cargo +1.94.0 check --workspace --offline`, `cargo fmt --all -- --check`, `cargo clippy` (default & `--features pipesql`, `-D warnings`), `cargo doc --workspace --no-deps --offline`, `cargo test` (default & `--features pipesql`, 0 failed, 0 ignored), `cargo package --workspace --allow-dirty --offline --no-verify` (all 5 crates at `0.2.3`), `cargo deny check` (default & `--all-features`), `cargo audit` (1,695 advisories scanned across 363 deps), and `scrub_conformance.py --self-test && --check-leaks` (10 paths) -> **PASS**.
