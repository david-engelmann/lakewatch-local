## Summary

<!-- Describe what this PR changes and why. -->

## Checklist

- [ ] `cargo fmt --all -- --check` passes
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes
- [ ] `cargo test --workspace` passes (including positive and negative fixture tests for any new rules)
- [ ] `python3 scripts/scrub_conformance.py --check-leaks tests/conformance/lakewatch packs/agent-security` passes with zero leaks
- [ ] Updated docs / `CHANGELOG.md` if user-facing behavior changed
