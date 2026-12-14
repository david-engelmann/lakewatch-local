use std::path::PathBuf;
use std::process::Command;
use tempfile::TempDir;

fn bin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_lakewatch-local"))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn scrubber_path() -> PathBuf {
    repo_root().join("scripts/scrub_conformance.py")
}

/// Plants fake secret-shaped values (PAT, Bearer/JWT, AWS access key, pre-signed URL signature,
/// real email, AWS & Azure workspace hosts, public IPv4, PEM private key) plus safe synthetic
/// values (`@example.test`, RFC 5737 `203.0.113.10`) into every CLI output file, then verifies
/// that `scrub_conformance.py --check-leaks` catches the un-scrubbed outputs and passes once
/// scrubbed while keeping safe synthetic values intact.
#[test]
fn all_cli_outputs_fail_leak_check_before_scrub_and_pass_after_scrub() {
    let tmp = TempDir::new().unwrap();
    let inputs = tmp.path().join("inputs");
    let raw = tmp.path().join("raw");
    let clean = tmp.path().join("clean");
    std::fs::create_dir_all(&inputs).unwrap();
    std::fs::create_dir_all(&raw).unwrap();

    let pat_owned = ["dapi", "0123456789abcdef", "0123456789abcdef"].concat();
    let pat = pat_owned.as_str();
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig12345678";
    let bearer = format!("Bearer {jwt}");
    let aws_key = "AKIAIOSFODNN7EXAMPLE";
    let presigned = "https://s3.amazonaws.com/bucket/key?X-Amz-Signature=deadbeef12345678";
    let real_email = "alice.smith@acme-corp.io";
    let safe_email = "agent-bot@example.test";
    let aws_host = "https://dbc-a1b2c3d4-e5f6.cloud.databricks.com";
    let azure_host = "https://adb-444555666777.8.azuredatabricks.net";
    let public_ip = "8.8.8.8";
    let safe_ip = "203.0.113.10";
    let pem_line = "-----BEGIN RSA PRIVATE KEY-----MIIBOgIBAAJBAKJH-----END RSA PRIVATE KEY-----";

    let parser_path = inputs.join("parser.yaml");
    std::fs::write(
        &parser_path,
        r##"
name: secret_test_parser
time:
  coalesce:
    - path: ts
      time_formats: ["#rfc3339"]
fields:
  - name: trace_id
    type: STRING
    required: true
  - name: principal_email
    type: STRING
    observables: [email]
  - name: source_ip
    type: STRING
    observables: [ip]
  - name: payload
    type: STRING
"##,
    )
    .unwrap();

    let events_path = inputs.join("events.jsonl");
    let row = serde_json::json!({
        "ts": "2026-12-10T11:58:00Z",
        "trace_id": "t-secret-1",
        "principal_email": real_email,
        "source_ip": public_ip,
        "payload": format!(
            "pat={pat} auth={bearer} key={aws_key} url={presigned} aws={aws_host} azure={azure_host} safe_mail={safe_email} safe_ip={safe_ip} pem={pem_line}"
        ),
    });
    std::fs::write(&events_path, format!("{row}\n")).unwrap();

    // 1. CLI `parse` JSONL output
    let parsed_jsonl = raw.join("parsed.jsonl");
    let status = Command::new(bin_path())
        .args([
            "parse",
            "--parser",
            parser_path.to_str().unwrap(),
            "--input",
            events_path.to_str().unwrap(),
            "--out",
            parsed_jsonl.to_str().unwrap(),
            "--fail-on-unmatched",
        ])
        .status()
        .unwrap();
    assert!(status.success());

    // 2. CLI `run` alerts JSONL output
    let rule_dir = inputs.join("rules");
    std::fs::create_dir_all(&rule_dir).unwrap();
    let rule_path = rule_dir.join("planted_rule.yaml");
    std::fs::write(
        &rule_path,
        format!(
            r#"
kind: Rule
name: "detect {real_email} {aws_key} {aws_host} {public_ip}"
mode: streaming
severity: HIGH
mitre_attack: [T1552]
mitre_atlas: [AML.T0051]
description: "Detects {aws_host} and {azure_host}"
false_positives:
  - "Synthetic {safe_email} using {safe_ip}"
query: "SELECT time, trace_id, principal_email, source_ip, payload FROM events"
enabled: true
"#
        ),
    )
    .unwrap();

    let alerts_jsonl = raw.join("alerts.jsonl");
    let status = Command::new(bin_path())
        .args([
            "run",
            "--rules",
            rule_dir.to_str().unwrap(),
            "--table",
            &format!("events={}", parsed_jsonl.display()),
            "--now",
            "2026-12-10T12:00:00Z",
            "--out",
            alerts_jsonl.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());

    // 3. CLI `replay-investigation` JSON output
    let investigation_json = raw.join("investigation.json");
    let status = Command::new(bin_path())
        .args([
            "replay-investigation",
            "--alerts",
            alerts_jsonl.to_str().unwrap(),
            "--window",
            "15m",
            "--out",
            investigation_json.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());

    // 4. CLI `compile-sigma` YAML output
    let sigma_in = inputs.join("sigma.yaml");
    std::fs::write(
        &sigma_in,
        format!(
            r#"
title: "Planted Secret Detection for {real_email}"
description: "Matches {pat} or {presigned} against {aws_host}"
level: high
tags:
  - attack.t1552
detection:
  selection:
    payload|contains:
      - "{aws_key}"
      - "{public_ip}"
  condition: selection
"#
        ),
    )
    .unwrap();

    let compiled_yaml = raw.join("compiled.yaml");
    let status = Command::new(bin_path())
        .args([
            "compile-sigma",
            "--input",
            sigma_in.to_str().unwrap(),
            "--mode",
            "streaming",
            "--out",
            compiled_yaml.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());

    // 5. CLI `coverage` Markdown and JSON outputs
    let coverage_md = raw.join("coverage.md");
    let status = Command::new(bin_path())
        .args([
            "coverage",
            "--rules",
            rule_dir.to_str().unwrap(),
            "--format",
            "markdown",
            "--out",
            coverage_md.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());

    let coverage_json = raw.join("coverage.json");
    let status = Command::new(bin_path())
        .args([
            "coverage",
            "--rules",
            rule_dir.to_str().unwrap(),
            "--format",
            "json",
            "--out",
            coverage_json.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());

    // Every single raw output file must trigger the leak checker BEFORE scrubbing.
    for raw_file in [
        &parsed_jsonl,
        &alerts_jsonl,
        &investigation_json,
        &compiled_yaml,
        &coverage_md,
        &coverage_json,
    ] {
        let check = Command::new("python3")
            .args([
                scrubber_path().to_str().unwrap(),
                "--check-leaks",
                raw_file.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            !check.status.success(),
            "expected leak checker to fail on un-scrubbed {}",
            raw_file.display()
        );
    }

    // Scrub raw/ -> clean/
    let scrub = Command::new("python3")
        .args([
            scrubber_path().to_str().unwrap(),
            raw.to_str().unwrap(),
            clean.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        scrub.status.success(),
        "scrubber failed: {}",
        String::from_utf8_lossy(&scrub.stderr)
    );

    // Leak checker must pass cleanly across all scrubbed CLI artifacts.
    let clean_check = Command::new("python3")
        .args([
            scrubber_path().to_str().unwrap(),
            "--check-leaks",
            clean.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        clean_check.status.success(),
        "leak detected after scrubbing: {}",
        String::from_utf8_lossy(&clean_check.stderr)
    );

    // Confirm safe synthetic artifacts remain intact while sensitive values are gone.
    let scrubbed_alerts = std::fs::read_to_string(clean.join("alerts.jsonl")).unwrap();
    assert!(scrubbed_alerts.contains(safe_email));
    assert!(scrubbed_alerts.contains(safe_ip));
    for forbidden in [
        pat,
        jwt,
        aws_key,
        "deadbeef12345678",
        real_email,
        "dbc-a1b2c3d4-e5f6",
        "adb-444555666777",
        public_ip,
        "MIIBOgIBAAJBAKJH",
    ] {
        assert!(
            !scrubbed_alerts.contains(forbidden),
            "forbidden token {forbidden} survived scrubbing in alerts.jsonl"
        );
    }
}
