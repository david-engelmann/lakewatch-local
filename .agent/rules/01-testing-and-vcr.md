---
trigger: model_decision
description: Apply when writing detection unit tests, parser classification tests, or live Lakewatch conformance tests
---
# Detection Testing & Conformance Rules

- Always inject deterministic timestamps via `TIMERANGE_NOW()` override in tests so lookback windows never flake.
- If an event misses a `required: true` field, fails type conversion, or fails a `validate` rule, route it to unmatched rows and never silently coerce it.
- Scrub all workspace IDs, bearer tokens, and real principal emails in live conformance fixtures.
