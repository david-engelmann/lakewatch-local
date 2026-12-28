<p align="center">
  <img src="https://raw.githubusercontent.com/david-engelmann/lakewatch-local/main/assets/hero-banner.png" alt="lakewatch-local — Millisecond Offline Detection-as-Code for Databricks Lakewatch" width="100%">
</p>

<p align="center">
  <strong>Author, validate, unit-test, Sigma-compile, and MITRE-map Databricks Lakewatch parsers &amp; SQL / Pipe Syntax (<code>|&gt;</code>) rules offline in milliseconds — zero Spark clusters, zero cloud spend.</strong>
</p>

<p align="center">
  <a href="https://lakewatch.localhouse.dev/"><img src="https://img.shields.io/badge/Live_Demo-lakewatch.localhouse.dev-F97316?style=flat-square&logo=cloudflare&logoColor=white" alt="Live Demo"></a>
  <a href="https://github.com/david-engelmann/lakewatch-local/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/david-engelmann/lakewatch-local/ci.yml?branch=main&style=flat-square&label=CI" alt="CI"></a>
  <a href="https://github.com/david-engelmann/lakewatch-local/actions/workflows/security.yml"><img src="https://img.shields.io/github/actions/workflow/status/david-engelmann/lakewatch-local/security.yml?branch=main&style=flat-square&label=Security" alt="Security"></a>
  <a href="https://crates.io/crates/lw-cli"><img src="https://img.shields.io/crates/v/lw-cli?style=flat-square&color=38BDF8" alt="Crates.io"></a>
  <a href="https://docs.rs/lw-engine"><img src="https://img.shields.io/docsrs/lw-engine?style=flat-square" alt="docs.rs"></a>
  <a href="https://github.com/david-engelmann/lakewatch-local/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-22C55E?style=flat-square" alt="License: MIT"></a>
  <a href="https://github.com/david-engelmann/lakewatch-local/blob/main/rust-toolchain.toml"><img src="https://img.shields.io/badge/MSRV-1.94%2B-F59E0B?style=flat-square" alt="MSRV 1.94+"></a>
</p>

<p align="center">
  <a href="https://lakewatch.localhouse.dev/"><strong>Live Demo</strong></a> &nbsp;·&nbsp;
  <a href="#30-second-quickstart">Quickstart</a> &nbsp;·&nbsp;
  <a href="#architecture">Architecture</a> &nbsp;·&nbsp;
  <a href="#benchmarks">Benchmarks</a> &nbsp;·&nbsp;
  <a href="#shipped-ai-agent-security-rule-pack">Rule Pack</a> &nbsp;·&nbsp;
  <a href="#databricks-lakewatch-parity">Parity</a> &nbsp;·&nbsp;
  <a href="https://localhouse.dev">localhouse.dev</a> &nbsp;·&nbsp;
  <a href="https://github.com/david-engelmann/lakewatch-local/blob/main/SECURITY.md">Security</a>
</p>

---

<p align="center">
  <a href="https://lakewatch.localhouse.dev/">
    <img src="https://raw.githubusercontent.com/david-engelmann/lakewatch-local/main/assets/demo.gif" alt="lakewatch-local terminal demo: testing 12 rules, compiling Sigma to Pipe Syntax, and emitting SARIF 2.1.0" width="92%">
  </a>
</p>

<p align="center">
  <sub>Real <code>lakewatch-local v0.2.3</code> output running 100% offline. <a href="https://lakewatch.localhouse.dev/"><strong>Open the interactive Rule Playground, Sigma Compiler &amp; MITRE Matrix →</strong></a></sub>
</p>

---

## Why `lakewatch-local`?

`lakewatch-local` is an open-source, offline Rust + Apache DataFusion 55 Detection-as-Code runtime built for security and detection engineers working on Databricks Lakewatch. Instead of waiting on cloud SQL warehouses to catch a YAML typo or broken Pipe Syntax (`|>`) rule, run the full parse → detect → Sigma → MITRE → SARIF loop right on your laptop or in pull-request CI.

| Workflow | Cloud-Only Lakewatch Iteration | `lakewatch-local` |
| --- | --- | --- |
| **Rule inner loop** | ~30s+ warehouse cold-start per run | **`1.05 ms` p50** streaming SQL · **`1.93 ms` p50** scheduled Pipe |
| **Parser validation** | Round-trip API calls (`create-parser`) | **Offline instant check** (`153 / 153` built-in parser parity) |
| **PR / CI gating** | Workspace credentials & DBU cost | **Zero secrets, zero DBUs** — emits **SARIF 2.1.0** natively |
| **Sigma portability** | Manual query rewrites | **Compiled YAML** (`streaming`, `scheduled-sql`, `scheduled-pipe`) |
| **MITRE coverage** | Manual spreadsheets | **Pinned ATT&CK `v16.1` + ATLAS `v4.6.0`** gap audit & Navigator v4.5 |

## 30-Second Quickstart

Requires **Rust `1.94.0`+** if building from source (on macOS with Homebrew, ensure `$HOME/.cargo/bin` precedes `/opt/homebrew/bin` in `PATH`).

```bash
# Fast SHA-256 verified prebuilt binary (Linux x86_64, macOS arm64/x86_64):
curl -fsSL https://get.localhouse.dev/lakewatch | sh

# Or via cargo-binstall (includes --features pipesql):
cargo binstall lw-cli

# Or install from crates.io:
cargo install lw-cli --locked

# With opt-in external pipesql-core compiler backend (Rust 1.95+):
cargo install lw-cli --features pipesql --locked
```

Prebuilt Linux (`x86_64`) and macOS (`aarch64`, `x86_64`) binaries with `SHA256SUMS.txt` and SLSA build provenance attestations (`gh attestation verify`) are published on [GitHub Releases](https://github.com/david-engelmann/lakewatch-local/releases).

```bash
# 1. Unit-test all 12 rules (positive & negative fixtures) + verify MITRE coverage
lakewatch-local test --pack packs/agent-security/ --now 2026-12-10T12:00:00Z

# 2. Compile a Sigma YAML rule directly to Databricks Lakewatch Pipe Syntax (|>)
lakewatch-local compile-sigma \
  --input packs/agent-security/examples/sigma_agent_exfil.yaml \
  --mode scheduled-pipe \
  --profile unity-gateway \
  --out /tmp/rule.yaml

# 3. Parse Unity Gateway JSONL -> Parquet and emit SARIF 2.1.0 alerts
lakewatch-local parse \
  --parser packs/agent-security/parsers/unity_gateway_traces.yaml \
  --input packs/agent-security/fixtures/sample_traces.jsonl \
  --out /tmp/parsed.parquet \
  --fail-on-unmatched

lakewatch-local run \
  --rules packs/agent-security/rules/ \
  --table unified_traces=/tmp/parsed.parquet \
  --lookup bad_cidrs=packs/agent-security/lookups/known_bad_cidrs.csv \
  --now 2026-12-10T12:00:00Z \
  --format sarif \
  --out /tmp/alerts.sarif
```

<details>
<summary><strong>Full CLI workflow (all 10 subcommands)</strong></summary>

```bash
# Validate parser, rules, SQL/Pipe Syntax, and MITRE IDs offline
lakewatch-local validate \
  --parser packs/agent-security/parsers/unity_gateway_traces.yaml \
  --rules packs/agent-security/rules/

# Export MITRE ATT&CK Enterprise + ATLAS Navigator v4.5 layers (--format navigator-json | atlas-navigator-json)
lakewatch-local coverage \
  --rules packs/agent-security/rules/ \
  --format navigator-json \
  --out /tmp/navigator.json

# Correlate emitted alerts across principals, source IPs, and trace IDs
lakewatch-local replay-investigation \
  --alerts /tmp/alerts.jsonl \
  --window 15m \
  --out /tmp/bundle.json

# Scaffold a new detection pack, export Databricks CLI v1.31 JSON, or generate shell completions
lakewatch-local init --dir ./my-pack --name my-pack
lakewatch-local export-cli --rule packs/agent-security/rules/agent_guardrail_bypass.yaml
lakewatch-local completions zsh > _lakewatch-local
```

</details>

## Architecture

<p align="center">
  <img src="https://raw.githubusercontent.com/david-engelmann/lakewatch-local/main/assets/architecture.svg" alt="lakewatch-local modular Rust workspace architecture" width="100%">
</p>

| Crate | Links | Responsibility |
| --- | --- | --- |
| **[`lw-parser`](https://github.com/david-engelmann/lakewatch-local/blob/main/crates/lw-parser/Cargo.toml)** | [crates.io](https://crates.io/crates/lw-parser) · [docs.rs](https://docs.rs/lw-parser) | Lakewatch YAML parser validator (`time.coalesce[]` / `time.sources[]`, 256 KiB limit, 512-field cap, case-insensitive uniqueness, reserved columns), Cribl `_raw` unwrapping, 18 normalized `lw_observables`, and Arrow/Parquet writer. |
| **[`lw-engine`](https://github.com/david-engelmann/lakewatch-local/blob/main/crates/lw-engine/Cargo.toml)** | [crates.io](https://crates.io/crates/lw-engine) · [docs.rs](https://docs.rs/lw-engine) | Embedded DataFusion 55 runtime executing streaming & scheduled SQL / Pipe Syntax (<code>&#124;&gt;</code>) behind the swappable `PipeSqlCompiler` trait, Lakewatch CLI `v1.31.0` rule metadata & dedup/suppression, `TIMERANGE_NOW()`, IPv4/IPv6 CIDR `system.lakewatch.lookup(...)`, `replay-investigation`, and **SARIF 2.1.0**. |
| **[`lw-sigma`](https://github.com/david-engelmann/lakewatch-local/blob/main/crates/lw-sigma/Cargo.toml)** | [crates.io](https://crates.io/crates/lw-sigma) · [docs.rs](https://docs.rs/lw-sigma) | Sigma YAML compiler for `streaming`, `scheduled-sql`, and `scheduled-pipe` modes with `unity-gateway`, `ocsf`, and custom field maps, <code>&#124;windash</code> + <code>&#124;base64</code>, batch dirs, and explicit errors on unsupported features. |
| **[`lw-attack`](https://github.com/david-engelmann/lakewatch-local/blob/main/crates/lw-attack/Cargo.toml)** | [crates.io](https://crates.io/crates/lw-attack) · [docs.rs](https://docs.rs/lw-attack) | Pinned MITRE ATT&CK Enterprise (`v16.1`) and ATLAS (`v4.6.0`) validator, uncovered-gap reporter, and Navigator v4.5 layer exporters. |
| **[`lw-cli`](https://github.com/david-engelmann/lakewatch-local/blob/main/crates/lw-cli/Cargo.toml)** | [crates.io](https://crates.io/crates/lw-cli) · [docs.rs](https://docs.rs/lw-cli) | The `lakewatch-local` binary (`parse`, `validate`, `run`, `test`, `compile-sigma`, `coverage`, `replay-investigation`, `init`, `export-cli`, `completions`). |

<details>
<summary><strong>Swapping in <code>pipesql-rs</code> (<code>--features pipesql</code>)</strong></summary>

Pipe Syntax translation is isolated behind [`PipeSqlCompiler`](https://github.com/david-engelmann/lakewatch-local/blob/main/crates/lw-engine/src/pipe_sql.rs). Enable the opt-in `pipesql` feature (`pipesql-core` `0.2.2`, targeting `Dialect::DataFusion` / `PipeDialect::Databricks`; prebuilt GitHub release binaries enable it by default):

```rust
let engine = DetectionEngine::with_compiler(now, Arc::new(PipesqlCoreCompiler));
```

Or pass `--pipe-compiler pipesql` on `run`, `validate`, and `test`.

</details>

## Benchmarks

<p align="center">
  <img src="https://raw.githubusercontent.com/david-engelmann/lakewatch-local/main/assets/benchmarks.svg" alt="lakewatch-local offline release benchmark dashboard" width="100%">
</p>

Reproduce locally over 10,000 synthetic Unity Gateway events:

```bash
cargo run --release --offline --example bench
```

## Shipped AI-Agent Security Rule Pack

<p align="center">
  <a href="https://david-engelmann.github.io/lakewatch-local/#mitre">
    <img src="https://raw.githubusercontent.com/david-engelmann/lakewatch-local/main/assets/mitre-heatmap.svg" alt="MITRE ATT&CK v16.1 and ATLAS v4.6.0 coverage heatmap for packs/agent-security" width="100%">
  </a>
</p>

Explore every rule interactively (with positive/negative fixtures, alerts, and SARIF 2.1.0 outputs) in the **[Live Rule Playground](https://david-engelmann.github.io/lakewatch-local/#playground)**, or read [packs/agent-security/README.md](https://github.com/david-engelmann/lakewatch-local/blob/main/packs/agent-security/README.md).

| Rule | Mode | Severity | ATT&CK | ATLAS | Description |
| --- | --- | --- | --- | --- | --- |
| `agent_bad_cidr_source` | `streaming` | **CRITICAL** | `T1090` | `AML.T0040` | Trace traffic from IPv4/IPv6 CIDRs in `known_bad_cidrs.csv` |
| `mcp_shell_privilege_escalation` | `streaming` | **CRITICAL** | `T1548` | `AML.T0053` | MCP shell tools invoking `sudo`, `chmod +s`, or piped remote shell exec |
| `coding_agent_secret_exfiltration` | `streaming` | **CRITICAL** | `T1048` | `AML.T0057` | Coding-agent CLIs exfiltrating tokens, secrets, or `.env` via `curl`/`wget`/`nc` |
| `agent_repeated_guardrail_denials` | `scheduled` | `HIGH` | `T1059` | `AML.T0051` | Repeated Unity Gateway `DENY` verdicts within 5 minutes |
| `agent_payload_truncation_abuse` | `streaming` | `HIGH` | `T1027` | `AML.T0043` | Oversized (`>3 MiB`) or truncated trace payloads |
| `mcp_path_traversal_attempt` | `streaming` | `HIGH` | `T1083` | `AML.T0053` | MCP tool calls accessing `../`, `/etc/passwd`, `.ssh/`, or `.aws/credentials` |
| `coding_agent_git_credential_harvest` | `streaming` | `HIGH` | `T1552` | `AML.T0057` | Coding-agent CLIs reading `.git-credentials`, `.netrc`, or `.databrickscfg` |
| `prompt_injection_ignore_instructions` | `streaming` | `HIGH` | `T1190` | `AML.T0051` | Prompt-injection instruction override phrases in `prompt_text` |
| `prompt_injection_system_prompt_leak` | `streaming` | `HIGH` | `T1005` | `AML.T0056` | System prompt delimiters or meta-instructions leaked in `response_text` |
| `agent_unapproved_egress_burst` | `scheduled` | `HIGH` | `T1041` | `AML.T0024` | Principal contacting 3+ distinct external `destination_host`s within 15 minutes |
| `agent_policy_error_fail_open` | `scheduled` | `HIGH` | `T1562` | `AML.T0054` | Repeated Unity Gateway `ERROR` verdicts within 10 minutes |
| `agent_ask_approval_fatigue` | `scheduled` | `MEDIUM` | `T1621` | `AML.T0054` | Repeated `ASK` approval prompts within 10 minutes |

## Databricks Lakewatch Parity

Measured against **Databricks CLI `v1.31.0`** (`databricks lakewatch` Beta) and a `2X-Small` Serverless SQL warehouse — full matrix in [COMPATIBILITY.md](https://github.com/david-engelmann/lakewatch-local/blob/main/COMPATIBILITY.md):

| Area | Parity Status | Notes |
| --- | --- | --- |
| Official built-in Lakewatch parser corpus | **153 / 153 pass** | All 153 scrubbed built-in parsers validate locally; captured specs verified at runtime (`conformance_builtin_parser_runtime_execution`) |
| Databricks SQL Pipe Syntax (`\|>`, `TIMERANGE_NOW()`, `AGGREGATE`) | **Verified parity** | Live Serverless SQL probe matches local DataFusion results; includes `UNION`/`INTERSECT`/`EXCEPT`/`QUALIFY` & opt-in `--features pipesql` |
| Server-side `create-parser` / `create-parser-version` | **Verified parity** | Accepted `unity_gateway_traces.yaml` (v1 & v2) and matched rejections for missing `time`, reserved `lw_observables`, case-insensitive duplicates, and unknown types |
| `system.lakewatch.lookup(...)` (exact + IPv4/IPv6 CIDR) | **Offline verified** | `system.lakewatch` schema has 0 tables and no registered `lookup` UDF yet in the trial workspace |
| Sigma compiler + MITRE ATT&CK `v16.1` / ATLAS `v4.6.0` | **Client-side verified** | Explicit errors on unsupported `correlation:`, `near`, `base64offset`, `utf16*`, `wide`, `expand` |

### Known Limitations

- **Unverified live datasource ingestion & `lookup` UDF runtime:** `system.lakewatch` currently has 0 tables and no registered `lookup` UDF in our test workspace, so exact server-side `lw_id` hash bytes and unmatched ingestion sink behavior remain offline-verified.
- **Pipe Syntax scope:** `BuiltinPipeSqlCompiler` supports standard detection stages (`FROM`, `WHERE`, `SELECT`, `EXTEND`, `SET`, `DROP`, `RENAME`, `JOIN`, `QUALIFY`, `UNION`, `INTERSECT`, `EXCEPT`, `AGGREGATE`, `ORDER BY`, `LIMIT`, `DISTINCT`); enable `--features pipesql` for the `pipesql-core` backend.
- **Sigma scope:** `correlation:` rules, `near`, and multi-offset/wide encoding modifiers (`base64offset`, `utf16*`, `wide`, `expand`) return `SigmaError::UnsupportedFeature` rather than silent miscompilation.
- **No direct remote deployment:** `lakewatch-local` runs strictly offline; use `lakewatch-local export-cli` with Databricks CLI `v1.31.0+` to deploy validated definitions.

<details>
<summary><strong>Recording new live fixtures safely</strong></summary>

Live captures are optional and completely isolated from default tests. See [DATABRICKS_CAPTURE.md](https://github.com/david-engelmann/lakewatch-local/blob/main/DATABRICKS_CAPTURE.md) and [SECURITY.md](https://github.com/david-engelmann/lakewatch-local/blob/main/SECURITY.md):

```bash
python3 scripts/scrub_conformance.py --self-test
bash scripts/capture_databricks.sh --dry-run
# When capturing live against a workspace (does NOT stop shared warehouses by default):
# export DATABRICKS_WAREHOUSE_ID="<warehouse-id>"
# ./scripts/capture_databricks.sh --profile explorer
python3 scripts/scrub_conformance.py --check-leaks tests/conformance/lakewatch packs/agent-security
```

</details>

<details>
<summary><strong>Build, lint &amp; verify from source</strong></summary>

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo doc --workspace --no-deps
cargo test --workspace
```

</details>

---

## Part of [localhouse.dev](https://localhouse.dev)

*LocalStack for the Modern Lakehouse* — offline-first Rust tools for testing Databricks, Delta Lake, and Iceberg pipelines in CI with zero cloud credentials:

- [`zerobus-local`](https://zerobus.localhouse.dev) ([GitHub](https://github.com/david-engelmann/zerobus-local)) — Wire-compatible Databricks Zerobus Ingest daemon landing ACID Delta Lake tables.
- [`pipesql-rs`](https://pipesql.localhouse.dev) ([GitHub](https://github.com/david-engelmann/pipesql-rs)) — Databricks SQL &amp; GoogleSQL Pipe Syntax (`|>`) compiler, formatter, DataFusion runner &amp; live WASM playground.
- [`opensharing-rs`](https://opensharing.localhouse.dev) ([GitHub](https://github.com/david-engelmann/opensharing-rs)) — Native Rust OpenSharing v2 &amp; Delta Sharing server, async Arrow client, and CLI.
- [`icegauge`](https://icegauge.localhouse.dev) ([GitHub](https://github.com/david-engelmann/icegauge)) — Multi-engine Apache Iceberg REST conformance suite and token-scrubbing VCR replay proxy.

---

> **Disclaimer:** Not affiliated with or endorsed by Databricks. Databricks product names ("Databricks", "Lakewatch", "Unity Catalog", "Unity Gateway", "Delta") are used solely to describe format and query compatibility.

[Changelog](https://github.com/david-engelmann/lakewatch-local/blob/main/CHANGELOG.md) · [Roadmap](https://github.com/david-engelmann/lakewatch-local/blob/main/ROADMAP.md) · [Security Policy](https://github.com/david-engelmann/lakewatch-local/blob/main/SECURITY.md) · [Contributing](https://github.com/david-engelmann/lakewatch-local/blob/main/CONTRIBUTING.md) · [Code of Conduct](https://github.com/david-engelmann/lakewatch-local/blob/main/CODE_OF_CONDUCT.md) · [MIT License](https://github.com/david-engelmann/lakewatch-local/blob/main/LICENSE)
