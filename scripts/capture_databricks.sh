#!/usr/bin/env bash
set -euo pipefail

# Credit-minimizing live Databricks capture harness for lakewatch-local (Milestone 2).
# Runs read-only Lakewatch API discovery + single-shot Serverless SQL probe,
# scrubs all sensitive identifiers, and checks for secret leaks.
#
# IMPORTANT: Never stops the SQL warehouse by default because sibling repos share
# `explorer-wh`. Pass `--stop-warehouse` only if you own the warehouse exclusively.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RAW_DIR="${ROOT_DIR}/fixtures/live_raw"
CONF_DIR="${ROOT_DIR}/tests/conformance/lakewatch"
DRY_RUN=false
STOP_WAREHOUSE=false
PROFILE="${DATABRICKS_CONFIG_PROFILE:-explorer}"
CATALOG="${LAKEWATCH_CATALOG:-workspace}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=true
      shift
      ;;
    --stop-warehouse)
      STOP_WAREHOUSE=true
      shift
      ;;
    --profile)
      PROFILE="${2:?--profile requires a value}"
      shift 2
      ;;
    --catalog)
      CATALOG="${2:?--catalog requires a value}"
      shift 2
      ;;
    -h|--help)
      cat << 'USAGE'
Usage: scripts/capture_databricks.sh [OPTIONS]

Environment variables (for live mode):
  DATABRICKS_CONFIG_PROFILE  CLI profile name (default: explorer)
  DATABRICKS_WAREHOUSE_ID    ID of a 2X-Small Serverless SQL Warehouse
  LAKEWATCH_CATALOG          Unity Catalog catalog name (default: workspace)

Options:
  --dry-run          Validate local prep artifacts, scrubber, and print planned commands ($0 spend)
  --profile <NAME>   Databricks CLI profile (default: explorer)
  --catalog <NAME>   Unity Catalog catalog (default: workspace)
  --stop-warehouse   Opt-in: stop the SQL warehouse on EXIT (DO NOT use on shared warehouses)
USAGE
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 1
      ;;
  esac
done

echo "[1/6] Verifying local prep artifacts..."
test -f "${ROOT_DIR}/packs/agent-security/parsers/unity_gateway_traces.yaml"
test -f "${ROOT_DIR}/packs/agent-security/lookups/known_bad_cidrs.csv"
test -f "${ROOT_DIR}/scripts/conformance_corpus.jsonl"
test -f "${ROOT_DIR}/scripts/live_probe.sql"
python3 "${ROOT_DIR}/scripts/scrub_conformance.py" --self-test

if [[ "$DRY_RUN" == "true" ]]; then
  echo "[2/6] Dry-run: validating local corpus & scrubber (\$0 spend)..."
  echo "  Profile: ${PROFILE} | Catalog: ${CATALOG} | Stop warehouse on exit: ${STOP_WAREHOUSE}"
  echo "  Planned live commands (skipped in --dry-run):"
  echo "    - databricks current-user me -p ${PROFILE} -o json > fixtures/live_raw/whoami.json"
  echo "    - databricks lakewatch list-builtin-parsers -p ${PROFILE} -o json > fixtures/live_raw/builtin_parsers.json"
  echo "    - databricks lakewatch list-parsers ${CATALOG} -p ${PROFILE} -o json > fixtures/live_raw/parsers_workspace.json"
  echo "    - databricks lakewatch list-rules ${CATALOG} -p ${PROFILE} -o json > fixtures/live_raw/rules_workspace.json"
  echo "    - databricks lakewatch list-datasources ${CATALOG} -p ${PROFILE} -o json > fixtures/live_raw/datasources_workspace.json"
  echo "    - databricks api post /api/2.0/sql/statements (SHOW SCHEMAS IN system + Pipe Syntax probe)"
  echo "    - python3 scripts/scrub_conformance.py fixtures/live_raw tests/conformance/lakewatch/captured"
  echo "    - python3 scripts/scrub_conformance.py --check-leaks tests/conformance/lakewatch"
  echo "[3/6] Dry-run complete. Zero cloud credits used."
  exit 0
fi

if ! command -v databricks >/dev/null 2>&1; then
  echo "error: databricks CLI not found. Install via: brew install databricks/tap/databricks" >&2
  exit 1
fi

mkdir -p "${RAW_DIR}/builtin_parsers"

cleanup() {
  if [[ "$STOP_WAREHOUSE" == "true" && -n "${DATABRICKS_WAREHOUSE_ID:-}" ]]; then
    echo "[teardown] Stopping warehouse ${DATABRICKS_WAREHOUSE_ID} (--stop-warehouse enabled)..."
    databricks warehouses stop "${DATABRICKS_WAREHOUSE_ID}" -p "${PROFILE}" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

echo "[2/6] Capturing Databricks auth & Lakewatch read-only control plane..."
databricks --version > "${RAW_DIR}/cli_version.txt"
databricks current-user me -p "${PROFILE}" -o json > "${RAW_DIR}/whoami.json"
databricks lakewatch --help > "${RAW_DIR}/lakewatch_cli_help.txt" 2>&1

databricks lakewatch list-builtin-parsers -p "${PROFILE}" -o json > "${RAW_DIR}/builtin_parsers.json"
databricks lakewatch list-parsers "${CATALOG}" -p "${PROFILE}" -o json > "${RAW_DIR}/parsers_${CATALOG}.json"
databricks lakewatch list-rules "${CATALOG}" -p "${PROFILE}" -o json > "${RAW_DIR}/rules_${CATALOG}.json"
databricks lakewatch list-datasources "${CATALOG}" -p "${PROFILE}" -o json > "${RAW_DIR}/datasources_${CATALOG}.json"

echo "[3/6] Capturing built-in parser specs & catalog configs..."
python3 - << 'PY' "${RAW_DIR}/builtin_parsers.json" "${RAW_DIR}/builtin_parsers" "${PROFILE}"
import json, subprocess, sys
from pathlib import Path

parsers_path = Path(sys.argv[1])
out_dir = Path(sys.argv[2])
profile = sys.argv[3]
data = json.loads(parsers_path.read_text(encoding="utf-8"))
items = data if isinstance(data, list) else data.get("builtin_parsers", data.get("parsers", []))
for item in items:
    name = item.get("name") or item.get("parser_name")
    if not name:
        continue
    safe = name.replace("/", "_")
    for suffix, cmd in [
        ("meta", ["databricks", "lakewatch", "get-builtin-parser", name, "-p", profile, "-o", "json"]),
        ("versions", ["databricks", "lakewatch", "list-builtin-parser-versions", name, "-p", profile, "-o", "json"]),
        ("latest", ["databricks", "lakewatch", "get-builtin-parser-version", f"{name}/versions/latest", "-p", profile, "-o", "json"]),
    ]:
        res = subprocess.run(cmd, capture_output=True, text=True)
        (out_dir / f"{safe}.{suffix}.json").write_text(res.stdout or res.stderr, encoding="utf-8")
print(f"captured {len(items)} built-in parser(s)")
PY

if [[ -n "${DATABRICKS_WAREHOUSE_ID:-}" ]]; then
  echo "[4/6] Checking system schemas & running Serverless SQL Pipe Syntax probe..."
  SCHEMAS_PAYLOAD="$(python3 -c 'import json,sys; print(json.dumps({"warehouse_id": sys.argv[1], "statement": "SHOW SCHEMAS IN system", "wait_timeout": "30s"}))' "${DATABRICKS_WAREHOUSE_ID}")"
  databricks api post /api/2.0/sql/statements -p "${PROFILE}" --json "${SCHEMAS_PAYLOAD}" > "${RAW_DIR}/show_schemas_system.json"

  PROBE_SQL="$(sed '/^-- Statement 2/,$d' "${ROOT_DIR}/scripts/live_probe.sql" | grep -v '^[[:space:]]*--' | tr '\n' ' ')"
  PAYLOAD="$(python3 -c 'import json,sys; print(json.dumps({"warehouse_id": sys.argv[1], "statement": sys.argv[2], "wait_timeout": "30s"}))' "${DATABRICKS_WAREHOUSE_ID}" "${PROBE_SQL}")"
  databricks api post /api/2.0/sql/statements -p "${PROFILE}" --json "${PAYLOAD}" > "${RAW_DIR}/sql_pipe_probe.json"

  if grep -q '"lakewatch"' "${RAW_DIR}/show_schemas_system.json"; then
    echo "  system.lakewatch schema present; running CIDR lookup probe..."
    LOOKUP_SQL="$(sed -n '/^-- Statement 2/,$p' "${ROOT_DIR}/scripts/live_probe.sql" | grep -v '^[[:space:]]*--' | tr '\n' ' ')"
    L_PAYLOAD="$(python3 -c 'import json,sys; print(json.dumps({"warehouse_id": sys.argv[1], "statement": sys.argv[2], "wait_timeout": "30s"}))' "${DATABRICKS_WAREHOUSE_ID}" "${LOOKUP_SQL}")"
    databricks api post /api/2.0/sql/statements -p "${PROFILE}" --json "${L_PAYLOAD}" > "${RAW_DIR}/sql_lookup_probe.json" || true
  else
    echo "  Note: system.lakewatch schema is absent in this workspace; skipping lookup UDF probe cleanly."
  fi
else
  echo "[4/6] DATABRICKS_WAREHOUSE_ID not set; skipping SQL probes."
fi

echo "[5/6] Scrubbing raw captures into ${CONF_DIR}/captured..."
rm -rf "${CONF_DIR}/captured"
python3 "${ROOT_DIR}/scripts/scrub_conformance.py" "${RAW_DIR}" "${CONF_DIR}/captured"

echo "[6/6] Running leak check across captured fixtures..."
python3 "${ROOT_DIR}/scripts/scrub_conformance.py" --check-leaks "${CONF_DIR}"
echo "Capture complete. Run: cargo test --test conformance"
