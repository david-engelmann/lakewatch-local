# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.2.x` | :white_check_mark: |
| `< 0.2.0` | :x: |

## Reporting a Vulnerability

Please report security vulnerabilities (such as parser/decoder panics on untrusted input, SQL injection in query compilers, or accidental secret retention in fixture scrubbers) privately rather than opening a public issue:

- Submit a private report via [GitHub Private Vulnerability Reporting](https://github.com/david-engelmann/lakewatch-local/security/advisories/new) with reproduction steps, affected crate/version, and minimal sanitized proof-of-concept input.
- Avoid including real Databricks tokens, workspace IDs, hostnames, or private email addresses in any report or reproduction payload.

## Verifying Release Artifacts

Every tagged GitHub Release (`v*`) publishes `SHA256SUMS.txt` and SLSA build provenance attestations (`actions/attest-build-provenance`):

```bash
# Verify SHA-256 checksums
shasum -a 256 -c SHA256SUMS.txt

# Verify SLSA build provenance attestation via GitHub CLI
gh attestation verify lakewatch-local-v0.2.2-*.tar.gz --owner david-engelmann
```

## Continuous Security & Supply-Chain Controls

- **Least-privilege GitHub Actions:** All workflows set top-level `permissions: {}` and grant minimal per-job permissions.
- **Static analysis:** Weekly and PR/push **CodeQL** analysis for Rust (`.github/workflows/security.yml`).
- **Supply-chain gates:** `cargo deny check`, `cargo deny --all-features check` (`deny.toml`), and `cargo audit` run in both CI and weekly security scans.
- **Dependency hygiene:** **Dependabot alerts**, **Dependabot security updates**, and grouped weekly version PRs (`.github/dependabot.yml`) with MSRV `1.94.0` guards.
- **Secret protection:** GitHub **Secret scanning** and **Push protection** are enabled on the repository alongside `scripts/scrub_conformance.py --check-leaks` in CI.
- **Repository protection:** Active GitHub Rulesets guard `main` and `refs/tags/v*` against deletion, force pushes, and failing status checks.

## Conformance Scrubber & Secret-Safety Guarantees

`scripts/scrub_conformance.py` sanitizes live Databricks captures before they are committed to `tests/conformance/lakewatch/` and enforces leak checks in CI (`--check-leaks`).

### What the Scrubber Redacts or Masks

- **Databricks PATs** (`dapi...`) -> `REDACTED_DATABRICKS_TOKEN`
- **HTTP Bearer credentials** (`Bearer <token>`) -> `Bearer REDACTED_BEARER_TOKEN`
- **JSON Web Tokens** (`eyJ...`) -> `REDACTED_JWT_TOKEN`
- **AWS access keys** (`AKIA...`, `ASIA...`) -> `REDACTED_AWS_KEY`
- **Pre-signed URL query parameters** (`X-Amz-Signature`, `X-Amz-Security-Token`, `X-Amz-Credential`, `X-Amz-SignedHeaders`, `sig`, `se`) -> `<param>=REDACTED_SIG`
- **PEM private key blocks** (including multiline blocks) -> `REDACTED_PRIVATE_KEY`
- **Databricks workspace hosts**:
  - AWS (`dbc-*.cloud.databricks.com`) -> `dbc-00000000-0000.cloud.databricks.com`
  - Azure (`adb-*.azuredatabricks.net`) -> `adb-0000000000000000.0.azuredatabricks.net`
  - GCP (`*.gcp.databricks.com`) -> `0000000000000000.0.gcp.databricks.com`
- **Workspace/metastore/account/tenant identifiers** (`workspace_id`, `org_id`, `account_id`, `metastore_id`, `subscription_id`, `tenant_id`, SCIM `Groups/<id>`) -> deterministic zeroed placeholders
- **Sensitive JSON secret keys** (`token`, `access_token`, `refresh_token`, `api_key`, `authorization`, `secret`, `client_secret`, `aws_secret_access_key`, `aws_session_token`) -> `REDACTED_SECRET`
- **Real principal emails** -> deterministic `scrubbed-user-<N>@example.test` (preserving surrounding quotes)
- **Public IPv4 / IPv6 addresses** -> `198.51.100.254` / `2001:db8::ffff`

### What the Scrubber Intentionally Preserves

- Synthetic test email domains: `@example.test`, `@example.com`, `@dev.local`
- RFC 5737 IPv4 documentation blocks (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), RFC 3849 IPv6 documentation block (`2001:db8::/32`), RFC 1918 private ranges, loopback, and link-local addresses

### Running the Leak Checker Locally

```bash
python3 scripts/scrub_conformance.py --self-test
python3 scripts/scrub_conformance.py --check-leaks tests/conformance/lakewatch packs/agent-security
cargo test -p lw-cli --test secret_safety --offline
```
