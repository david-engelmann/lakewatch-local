# Agent Security Detection Pack (`packs/agent-security`)

Open-source AI-Agent SIEM detection pack for Databricks Lakewatch targeting Databricks Unity Gateway Unified Traces, MCP tool abuse, and coding-agent CLIs.

## Pack Contents

- **`pack.yaml`**: Declares table `unified_traces`, parser `parsers/unity_gateway_traces.yaml`, lookup `bad_cidrs` (`lookups/known_bad_cidrs.csv`), and deterministic clock `2026-12-10T12:00:00Z`.
- **`parsers/unity_gateway_traces.yaml`**: Custom Lakewatch YAML parser mapping OTel Unity Gateway attributes (`trace_id`, `span_id`, `principal_email`, `source_ip`, `tool_name`, `policy_outcome`, `payload_truncated`, `tool_args`, `mcp_server`, `prompt_text`, `response_text`, `model_name`, `payload_bytes`, `cli_command`, `destination_url`, `destination_host`, `file_path`, `file_hash`, `token_count`, and recursive `extra_attrs` `VARIANT` observable rules), with automatic Cribl `_raw` unwrapping at ingestion time.
- **`rules/*.yaml`**: `12` detection rules tagged with `mitre_attack` (`v16.1`), `mitre_atlas` (`v4.6.0`), `mitre_version`, `severity`, and `false_positives` notes.
- **`fixtures/*_{positive,negative}.jsonl` & `sample_traces.jsonl`**: Positive (must alert) and negative (must not alert) unit-test fixtures for every rule using synthetic `@example.test` / `@example.com` emails and RFC 5737 / RFC 3849 IPs.
- **`examples/sigma_agent_exfil.yaml`**: Sample Sigma rule compiling to Lakewatch Scheduled Pipe Syntax via `lakewatch-local compile-sigma`.

## Validate, Test & Coverage Commands

```bash
# Validate parser YAML, SQL/Pipe Syntax compilation, and MITRE IDs offline
lakewatch-local validate \
  --parser packs/agent-security/parsers/unity_gateway_traces.yaml \
  --rules packs/agent-security/rules/

# Run all 12 positive/negative rule fixture tests (add --json for CI output)
lakewatch-local test --pack packs/agent-security/

# Export MITRE ATT&CK v16.1 + ATLAS v4.6.0 coverage report or Navigator JSON layer
lakewatch-local coverage --rules packs/agent-security/rules/ --format markdown
lakewatch-local coverage --rules packs/agent-security/rules/ --format navigator-json --out navigator.json
```

## Tuning & False-Positive Guidance

Each rule file carries a dedicated `false_positives:` list. Key operational tuning levers before deploying live:

1. **Gateway verdict thresholds (`agent_repeated_guardrail_denials`, `agent_ask_approval_fatigue`, `agent_policy_error_fail_open`):** Adjust the sliding window (`INTERVAL 5 MINUTE` / `INTERVAL 10 MINUTE`) or `COUNT(*)` threshold for noisy sandboxed developer tenants.
2. **CIDR & egress enrichment (`agent_bad_cidr_source`, `agent_unapproved_egress_burst`):** Populate `lookups/known_bad_cidrs.csv` from your internal threat-intel feed and add approved internal/CI NAT hosts to your allowlist filters.
3. **Coding-agent CLI & MCP tool rules (`coding_agent_*`, `mcp_*`):** Scope out authorized DevSecOps automation principals or CI service accounts via `principal_email` exclusions.
4. **Payload truncation (`agent_payload_truncation_abuse`):** Baseline large benign multimodal / document-ingestion workflows (>3 MiB) by `model_name` or `mcp_server`.
