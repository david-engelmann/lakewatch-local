---
trigger: always_on
---
# Architecture Rules for lakewatch-local

- Build a fast, millisecond-latency offline SIEM engine over Apache DataFusion so security engineers can author, lint, and unit-test Databricks Lakewatch parsers and rules in CI with zero Spark or Databricks workspace.
- Keep SQL pipe-syntax compilation behind a clean `PipeSqlCompiler` trait so sibling `pipesql-rs` plugs in with one line while keeping this repo independently buildable.
- Every shipped rule in `packs/agent-security/` must have both positive (must alert) and negative (must not alert) fixture tests.
