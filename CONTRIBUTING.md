# Contributing to `lakewatch-local`

Thank you for helping improve `lakewatch-local`!

## Local Development Setup

- Install Rust `1.94.0` or newer via [rustup](https://rustup.rs/). On macOS, ensure `$HOME/.cargo/bin` appears before `/opt/homebrew/bin` in `PATH`.
- All unit, integration, and conformance tests run completely offline with zero cloud dependencies:

```bash
export PATH="$HOME/.cargo/bin:$PATH"
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo doc --workspace --no-deps --offline
cargo test --workspace --offline
```

## Architecture & Coding Standards

- Keep Pipe Syntax translation decoupled behind `PipeSqlCompiler` in [crates/lw-engine/src/pipe_sql.rs](crates/lw-engine/src/pipe_sql.rs).
- Avoid `.unwrap()` or `.expect()` on any input-driven code path; return typed `thiserror` errors instead.
- Add `proptest` or boundary unit tests for every new parser construct, SQL pipe operator, or Sigma modifier.
- Validate any change to CLI outputs against `scripts/scrub_conformance.py --self-test` and ensure zero secret leaks across committed fixtures.

## Contributing Rules to `packs/agent-security/`

Every detection rule under [packs/agent-security/rules/](packs/agent-security/rules/) must include:

1. Both positive (`<rule>_positive.jsonl`) and negative (`<rule>_negative.jsonl`) fixture files verifying exact alert vs zero-alert behavior.
2. Accurate `severity` (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`, or `INFO`).
3. Actionable `false_positives` tuning notes.
4. Validated MITRE ATT&CK (`v16.1`) and/or MITRE ATLAS (`v4.6.0`) technique IDs with `mitre_version` set.
5. Passing `lakewatch-local test --pack packs/agent-security/`.

Only use synthetic fixture data: `@example.test` / `@example.com` emails and RFC 5737 / RFC 3849 documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`).

## Recording Live Databricks Fixtures

If updating [tests/conformance/lakewatch/](tests/conformance/lakewatch/) from a live workspace:

- Follow [DATABRICKS_CAPTURE.md](DATABRICKS_CAPTURE.md) and always run `scripts/scrub_conformance.py` on raw captures before placing anything into `tests/conformance/lakewatch/`.
- Never commit `fixtures/live_raw/`, `.env`, tokens, workspace hostnames, or un-scrubbed outputs.
- Verify with `python3 scripts/scrub_conformance.py --check-leaks tests/conformance/lakewatch packs/agent-security`.
