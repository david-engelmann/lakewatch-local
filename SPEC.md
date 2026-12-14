# Technical Specification — lakewatch-local

## CLI Contract (`lakewatch-local`)
- `lakewatch-local parse --parser packs/agent-security/parsers/unity_gateway_traces.yaml --input logs.jsonl --out parsed.parquet`
- `lakewatch-local run --rules packs/agent-security/rules/ --table unified_traces=parsed.parquet --lookup bad_cidrs=packs/agent-security/lookups/known_bad_cidrs.csv --now 2026-12-10T12:00:00Z`
- `lakewatch-local test --pack packs/agent-security/`
- `lakewatch-local compile-sigma --input sigma.yaml --mode scheduled-pipe --out rule.yaml`
- `lakewatch-local coverage --rules packs/agent-security/rules/ --format navigator-json`
- `lakewatch-local replay-investigation --alerts alerts.jsonl --window 15m --out bundle.json`
