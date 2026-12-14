# Live Databricks Capture Guide (`lakewatch-local`)

**Design Rule:** Run live captures only when verifying compatibility against a real workspace. Default CI and local tests run 100% offline against scrubbed conformance fixtures under [tests/conformance/lakewatch/](tests/conformance/lakewatch/).

---

## 0. Cost & Shared-Workspace Safety Controls

1. **No Classic All-Purpose Clusters:** Only target an existing `2X-Small` Serverless SQL Warehouse (`auto_stop_mins: 1`).
2. **Do NOT Stop Shared Warehouses:** `scripts/capture_databricks.sh` leaves the warehouse running on exit by default (so serverless auto-stop handles idle shutdown without aborting concurrent queries). Pass `--stop-warehouse` only when you own the warehouse exclusively.
3. **Never Modify Workspace Configs:** The capture script only invokes read-only `list-*` / `get-*` Lakewatch commands (`list-builtin-parsers`, `get-builtin-parser`, `get-builtin-parser-version`, `list-parsers`, `list-rules`, `list-datasources`, `get-alert-config`, `get-common-config`, `get-datasource-config`, `get-rule-config`), `SHOW` metadata probes, and optional namespace-scoped CRUD probes prefixed with `agent-lw-` that delete created test resources before exit. It never calls `update-*-config`.
4. **Pre-test Everything Offline First (`$0`):**
   ```bash
   python3 scripts/scrub_conformance.py --self-test
   bash scripts/capture_databricks.sh --dry-run
   cargo test --workspace --offline
   ```

---

## 1. Databricks CLI Setup (CLI `v1.31.0+`)

```bash
brew install databricks/tap/databricks
databricks auth login -p explorer --host https://<your-workspace>.cloud.databricks.com
```

Verify profile authentication and inspect available `2X-Small` Serverless SQL warehouses:

```bash
databricks current-user me -p explorer
databricks warehouses list -p explorer -o json | jq -r '.[] | "\(.id)\t\(.name)\t\(.cluster_size)\t\(.state)"'
```

---

## 2. Running the Capture Script

```bash
export DATABRICKS_WAREHOUSE_ID="<your-2xs-warehouse-id>"
# Optional if your workspace has a Lakewatch-parsed table populated:
# export LAKEWATCH_TABLE="system.lakewatch.unified_traces"

./scripts/capture_databricks.sh --profile explorer --catalog workspace
# Pass --stop-warehouse only if nobody else shares DATABRICKS_WAREHOUSE_ID:
# ./scripts/capture_databricks.sh --profile explorer --stop-warehouse
```

What `scripts/capture_databricks.sh` captures into `fixtures/live_raw/` (gitignored) and scrubs into `tests/conformance/lakewatch/captured/`:

1. CLI version (`databricks --version`) and Lakewatch Beta CLI help (`databricks lakewatch --help`).
2. Read-only Lakewatch Beta state: `list-builtin-parsers`, every built-in parser metadata + latest version YAML (`builtin_parsers/*.json`), `list-parsers`, `list-rules`, `list-datasources`, and workspace read-only configs (`config_{alert,common,datasource,rule}.json`).
3. Warehouse metadata probes (`SHOW CATALOGS`, `SHOW SCHEMAS IN system`, `SHOW TABLES IN system.ai_gateway`) to detect whether `system.lakewatch` exists.
4. Statement 1 of [scripts/live_probe.sql](scripts/live_probe.sql) verifying Databricks SQL Pipe Syntax (`|>`, `TIMERANGE_NOW()`, `INTERVAL 5 MINUTE`, `AGGREGATE ... GROUP BY ...`) parity.
5. Conditional Statement 2 (`system.lakewatch.lookup(...)`) when `system.lakewatch` is present and `LAKEWATCH_TABLE` is set; skipped cleanly with a clear notice when `system.lakewatch` is absent.

*(Note: Live JSONL ingestion of `scripts/conformance_corpus.jsonl` and end-to-end rule alert capture require a catalog registered as a Lakewatch environment; until a workspace catalog is enrolled, those checks remain documented in [COMPATIBILITY.md](COMPATIBILITY.md) as a workspace limitation.)*

---

## 3. Mandatory Scrub & Leak Verification Before Committing

`scripts/capture_databricks.sh` automatically invokes [scripts/scrub_conformance.py](scripts/scrub_conformance.py) from `fixtures/live_raw/` into `tests/conformance/lakewatch/captured/`. Before staging any update:

```bash
python3 scripts/scrub_conformance.py --check-leaks tests/conformance/lakewatch packs/agent-security
cargo test -p lw-cli --test conformance --offline
```

Ensure:
- `fixtures/live_raw/` remains untracked (`.gitignore`d).
- `tests/conformance/lakewatch/` passes `--check-leaks` with zero findings.
- No temporary `agent-lw-*` Lakewatch objects or scratch schemas remain in the workspace.
