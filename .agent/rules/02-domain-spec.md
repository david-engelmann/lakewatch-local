---
trigger: model_decision
description: Apply when implementing Lakewatch YAML parsers, lw_observables, lookup UDFs, or rule specs
---
# Databricks Lakewatch Technical Specification Reference

- **Custom YAML Parser constraints (Nov 2026 spec):**
  - Top-level `time` block is MANDATORY (not inside `fields`).
  - Document size limit: 256 KiB max. Total declared fields limit: 512 max (counting nested `STRUCT`/`VARIANT`/`ARRAY`).
  - Top-level field names must be unique case-insensitively and CANNOT collide with reserved names: `time`, `_lw_source_file`, `lw_id`, `lw_meta`, `lw_observables`.
  - First matching parser wins; Cribl `_raw` unwrapping supported.
- **`lw_observables` managed STRUCT column:**
  - Always present on every parsed row even when empty (`[]`).
  - Values are normalized, deduplicated, and sorted per observable array field (`ip_addresses`, `hostnames`, `emails`, `urls`, `file_hashes`, `mitre_attack_technique_ids`).
  - Recursive key matching on `VARIANT` fields via explicit `equals` / `ends_with` key rules.
- **Detection Rules & Enrichments:**
  - Streaming (per-row) + scheduled SQL / Pipe Syntax (`|>`) with `TIMERANGE_NOW()`.
  - `system.lakewatch.lookup` UDF supporting exact match + IPv4/IPv6 CIDR range matching (Dec 4, 2026).
  - MITRE ATT&CK Enterprise + MITRE ATLAS technique tags (Dec 8, 2026).
