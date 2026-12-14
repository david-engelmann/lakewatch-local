# `lakewatch-local`

`lakewatch-local` is an open-source, offline Rust and Apache DataFusion Detection-as-Code runtime for security and detection engineers building on Databricks Lakewatch. Author, validate, unit-test, Sigma-compile, and MITRE-map Lakewatch YAML parsers and SQL / Pipe Syntax (`|>`) detection rules locally or in CI in milliseconds with zero Spark clusters or Databricks workspaces.

> Not affiliated with or endorsed by Databricks.

Databricks product names ("Databricks", "Lakewatch", "Unity Catalog", "Unity Gateway", "Delta") are used solely to describe format and query compatibility.

## Architecture

```text
packs/agent-security/
  ├── parsers/unity_gateway_traces.yaml ──▶ lw-parser (validate, Cribl _raw, lw_observables, Parquet/Arrow)
  ├── lookups/known_bad_cidrs.csv       ──▶ lw-engine (pre-indexed system.lakewatch.lookup: exact + CIDR)
  ├── rules/*.yaml (12 rules)           ──▶ lw-engine (DataFusion 55 SQL + PipeSqlCompiler + TIMERANGE_NOW())
  ├── examples/sigma_agent_exfil.yaml   ──▶ lw-sigma  (Sigma YAML -> Streaming / Scheduled SQL / Pipe YAML)
  └── fixtures/*_{positive,negative}.jsonl
                                        ──▶ lw-attack (MITRE ATT&CK v16.1 + ATLAS v4.6.0 & Navigator v4.5)
                                        ──▶ lw-cli    (`lakewatch-local` binary)
```

## Workspace Crates

- **[`crates/lw-parser`](crates/lw-parser/Cargo.toml)**: Lakewatch YAML parser validator (`time.coalesce[]` / `time.sources[]`, 256 KiB doc limit, 512 field cap, case-insensitive field uniqueness, reserved columns `time`, `_lw_source_file`, `lw_id`, `lw_meta`, `lw_observables`), first-match JSONL classifier with Cribl `_raw` unwrapping, normalized `lw_observables` (`18` types + recursive `VARIANT`/`ARRAY` extraction), and Arrow/Parquet writer.
- **[`crates/lw-engine`](crates/lw-engine/Cargo.toml)**: Embedded Apache DataFusion 55 runtime executing streaming and scheduled SQL / Pipe Syntax (`|>`) rules behind the swappable `PipeSqlCompiler` trait, deterministic `TIMERANGE_NOW()`, pre-indexed exact + IPv4/IPv6 CIDR `system.lakewatch.lookup(...)` UDF, local Parquet/Delta/JSONL ingestion, and `replay-investigation` correlation.
- **[`crates/lw-sigma`](crates/lw-sigma/Cargo.toml)**: Sigma YAML compiler targeting Lakewatch `streaming`, `scheduled-sql`, and `scheduled-pipe` modes with explicit errors on unsupported Sigma features (`correlation:`, `near`, `base64*`, `utf16*`, `wide`, `windash`, `expand`).
- **[`crates/lw-attack`](crates/lw-attack/Cargo.toml)**: Pinned MITRE ATT&CK Enterprise (`v16.1`) and MITRE ATLAS (`v4.6.0`) technique validator, Markdown/JSON reporter, and Navigator v4.5 layer exporter.
- **[`crates/lw-cli`](crates/lw-cli/Cargo.toml)**: `lakewatch-local` CLI (`parse`, `validate`, `run`, `test`, `compile-sigma`, `coverage`, `replay-investigation`).

### Swapping in `pipesql-rs`

Pipe Syntax translation is isolated behind [`PipeSqlCompiler`](crates/lw-engine/src/pipe_sql.rs). Plug in an external compiler implementation cleanly:

```rust
let engine = DetectionEngine::with_compiler(now, Arc::new(PipesqlCoreCompiler));
```

## Install & Quickstart

Requires **Rust `1.94.0`+** (on macOS with Homebrew, ensure `$HOME/.cargo/bin` precedes `/opt/homebrew/bin` in `PATH`).

```bash
cargo install lw-cli
# Or from a local checkout:
cargo install --path crates/lw-cli
```

Or run directly from a repository checkout using `cargo run --bin lakewatch-local --`:

```bash
# 1. Validate a Lakewatch YAML parser and classify JSONL traces into Parquet
cargo run --quiet --bin lakewatch-local -- parse \
  --parser packs/agent-security/parsers/unity_gateway_traces.yaml \
  --input packs/agent-security/fixtures/sample_traces.jsonl \
  --out /tmp/parsed.parquet \
  --fail-on-unmatched
# -> parsed 2 matched, 0 unmatched (parsers: {"unity_gateway_traces": 2})

# 2. Execute all 12 rules against local Parquet/Delta/JSONL tables and CSV/Parquet lookups
cargo run --quiet --bin lakewatch-local -- run \
  --rules packs/agent-security/rules/ \
  --table unified_traces=/tmp/parsed.parquet \
  --lookup bad_cidrs=packs/agent-security/lookups/known_bad_cidrs.csv \
  --now 2026-12-10T12:00:00Z \
  --out /tmp/alerts.jsonl
# -> executed 12 rules -> 1 alert(s) written to /tmp/alerts.jsonl

# 3. Validate parser, rules, SQL/Pipe Syntax, and MITRE IDs offline
cargo run --quiet --bin lakewatch-local -- validate \
  --parser packs/agent-security/parsers/unity_gateway_traces.yaml \
  --rules packs/agent-security/rules/
# -> validated 1 parser(s) and 12 rule(s) successfully

# 4. Run positive & negative fixture unit tests and validate MITRE coverage across the pack (supports --json)
cargo run --quiet --bin lakewatch-local -- test \
  --pack packs/agent-security/ \
  --now 2026-12-10T12:00:00Z
# -> All 12 rules passed positive and negative fixture tests in ...ms.
# -> MITRE Coverage: 12 ATT&CK (v16.1) [T1005, T1027, T1041, T1048, T1059, T1083, T1090, T1190, T1548, T1552, T1562, T1621], 8 ATLAS (v4.6.0) [AML.T0024, AML.T0040, AML.T0043, AML.T0051, AML.T0053, AML.T0054, AML.T0056, AML.T0057]

# 5. Compile a Sigma YAML rule into Lakewatch Scheduled Pipe Syntax
cargo run --quiet --bin lakewatch-local -- compile-sigma \
  --input packs/agent-security/examples/sigma_agent_exfil.yaml \
  --mode scheduled-pipe \
  --out /tmp/rule.yaml
# -> compiled Sigma rule -> /tmp/rule.yaml

# 6. Export MITRE ATT&CK Enterprise + ATLAS coverage as Navigator JSON or Markdown
cargo run --quiet --bin lakewatch-local -- coverage \
  --rules packs/agent-security/rules/ \
  --format navigator-json \
  --out /tmp/navigator.json
# -> wrote coverage report -> /tmp/navigator.json

# 7. Correlate emitted alerts across principals, source IPs, and trace IDs
cargo run --quiet --bin lakewatch-local -- replay-investigation \
  --alerts /tmp/alerts.jsonl \
  --window 15m \
  --out /tmp/bundle.json
# -> correlated 1 alert(s) into 1 investigation(s) -> /tmp/bundle.json
```

## Feature & Compatibility Matrix

Measured against **Databricks CLI `v1.31.0`** (`databricks lakewatch` Beta) and a `2X-Small` Serverless SQL warehouse (full details in [COMPATIBILITY.md](COMPATIBILITY.md)):

| Area | Parity Status | Notes |
| --- | --- | --- |
| Official built-in Lakewatch parser corpus | **153/153 pass** | All 153 scrubbed official built-in parsers under `tests/conformance/lakewatch/captured/builtin_parsers/` validate locally |
| Databricks SQL Pipe Syntax (`\|>`, `TIMERANGE_NOW()`, `AGGREGATE ... GROUP BY`) | **Verified parity** | Live Serverless SQL probe in `tests/conformance/lakewatch/captured/sql_pipe_probe.json` matches local DataFusion results |
| `system.lakewatch.lookup(...)` (exact + IPv4/IPv6 CIDR) | **Offline verified** | `system.lakewatch` schema exists with 0 tables and no registered `lookup` UDF yet (`SHOW FUNCTIONS IN lakewatch`), so live UDF comparison awaits populated workspace tables |
| Server-side `create-parser` / `create-parser-version` | **Verified parity** | Live probes accepted `unity_gateway_traces.yaml` (v1 & v2) and matched local rejections for `cribl_unwrap_raw`, missing `time`, reserved `lw_observables`, case-insensitive duplicates, and unknown field types |
| Sigma compiler + MITRE ATT&CK `v16.1` / ATLAS `v4.6.0` | **Client-side verified** | Explicit errors on unsupported Sigma correlation/`near`/encoding modifiers; offline-pinned MITRE validation |

## Known Limitations

- **Unverified live Lakewatch datasource ingestion & `system.lakewatch.lookup(...)` runtime:** Live `create-parser`, `get-parser-version`, `create-parser-version`, and invalid-parser rejections were verified against an isolated Lakewatch environment (`agent_lakewatch`, dropped after testing). However, `system.lakewatch` had 0 tables and no `lookup` UDF registered yet, so exact server-side `lw_id` hash bytes and unmatched ingestion sink behavior remain offline-verified only.
- **Pipe Syntax subset:** `BuiltinPipeSqlCompiler` supports standard detection stages (`FROM`, `WHERE`, `SELECT`, `EXTEND`, `SET`, `DROP`, `RENAME`, `JOIN`, `AGGREGATE`, `ORDER BY`, `LIMIT`, `DISTINCT`); analytical pipe operators outside that subset fail explicitly so `pipesql-rs` can replace it cleanly.
- **Sigma scope:** Sigma `correlation:` rules, `near`, and encoding modifiers (`base64*`, `utf16*`, `wide`, `windash`, `expand`) return `SigmaError::UnsupportedFeature` rather than silent miscompilation.
- **No direct remote deployment:** `lakewatch-local` runs purely offline; use Databricks CLI `v1.31.0+` (`databricks lakewatch create-parser`, `create-rule`, etc.) to deploy validated definitions.

## Shipped Agent Security Rule Pack (`packs/agent-security/`)

See [packs/agent-security/README.md](packs/agent-security/README.md) for pack architecture and tuning guidance.

| Rule | Mode | Severity | MITRE ATT&CK | MITRE ATLAS | Description |
| --- | --- | --- | --- | --- | --- |
| `agent_repeated_guardrail_denials` | scheduled | HIGH | T1059 | AML.T0051 | Repeated Unity Gateway `DENY` verdicts within 5 minutes |
| `agent_ask_approval_fatigue` | scheduled | MEDIUM | T1621 | AML.T0054 | Repeated `ASK` approval prompts within 10 minutes |
| `agent_bad_cidr_source` | streaming | CRITICAL | T1090 | AML.T0040 | Trace traffic from IPv4/IPv6 CIDRs in `known_bad_cidrs.csv` |
| `agent_payload_truncation_abuse` | streaming | HIGH | T1027 | AML.T0043 | Oversized (`>3 MiB`) or truncated trace payloads |
| `mcp_path_traversal_attempt` | streaming | HIGH | T1083 | AML.T0053 | MCP tool calls accessing `../`, `/etc/passwd`, `.ssh/`, or `.aws/credentials` |
| `mcp_shell_privilege_escalation` | streaming | CRITICAL | T1548 | AML.T0053 | MCP shell tools invoking `sudo`, `chmod +s`, or piped remote shell exec |
| `coding_agent_secret_exfiltration` | streaming | CRITICAL | T1048 | AML.T0057 | Coding-agent CLIs exfiltrating tokens, secrets, or `.env` via `curl`/`wget`/`nc` |
| `coding_agent_git_credential_harvest` | streaming | HIGH | T1552 | AML.T0057 | Coding-agent CLIs reading `.git-credentials`, `.netrc`, or `.databrickscfg` |
| `prompt_injection_ignore_instructions` | streaming | HIGH | T1190 | AML.T0051 | Prompt-injection instruction override phrases in `prompt_text` |
| `prompt_injection_system_prompt_leak` | streaming | HIGH | T1005 | AML.T0056 | System prompt delimiters or meta-instructions leaked in `response_text` |
| `agent_unapproved_egress_burst` | scheduled | HIGH | T1041 | AML.T0024 | Principal contacting 3+ distinct external `destination_host`s within 15 minutes |
| `agent_policy_error_fail_open` | scheduled | HIGH | T1562 | AML.T0054 | Repeated Unity Gateway `ERROR` verdicts within 10 minutes |

## Recording New Live Fixtures Safely

Live captures are optional and isolated from default tests. See [DATABRICKS_CAPTURE.md](DATABRICKS_CAPTURE.md) and [SECURITY.md](SECURITY.md):

```bash
python3 scripts/scrub_conformance.py --self-test
bash scripts/capture_databricks.sh --dry-run
# When capturing live against a workspace (does NOT stop shared warehouses by default):
# export DATABRICKS_WAREHOUSE_ID="<warehouse-id>"
# ./scripts/capture_databricks.sh --profile explorer
python3 scripts/scrub_conformance.py --check-leaks tests/conformance/lakewatch packs/agent-security
```

## Build, Lint & Verify

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo doc --workspace --no-deps
cargo test --workspace
```

See [CHANGELOG.md](CHANGELOG.md), [CONTRIBUTING.md](CONTRIBUTING.md), and [LICENSE](LICENSE).
