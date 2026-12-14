use std::path::PathBuf;
use std::process::Command;

fn bin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_lakewatch-local"))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn top_level_help_and_version_document_exit_codes() {
    let help = Command::new(bin_path()).arg("--help").output().unwrap();
    assert!(help.status.success());
    let stdout = String::from_utf8_lossy(&help.stdout);
    assert!(stdout.contains("parse"));
    assert!(stdout.contains("validate"));
    assert!(stdout.contains("run"));
    assert!(stdout.contains("test"));
    assert!(stdout.contains("compile-sigma"));
    assert!(stdout.contains("coverage"));
    assert!(stdout.contains("replay-investigation"));
    assert!(stdout.contains("Exit codes:"));
    assert!(stdout.contains("0  Success"));
    assert!(stdout.contains("1  Validation, rule test, or runtime error"));
    assert!(stdout.contains("2  Invalid CLI arguments"));

    let ver = Command::new(bin_path()).arg("--version").output().unwrap();
    assert!(ver.status.success());
    let ver_out = String::from_utf8_lossy(&ver.stdout);
    assert!(ver_out.contains("lakewatch-local 0.1.0"));
}

#[test]
fn every_subcommand_help_succeeds() {
    for sub in [
        "parse",
        "validate",
        "run",
        "test",
        "compile-sigma",
        "coverage",
        "replay-investigation",
    ] {
        let out = Command::new(bin_path())
            .args([sub, "--help"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{sub} --help failed");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("Usage:"),
            "{sub} --help missing Usage block: {stdout}"
        );
    }
}

#[test]
fn invalid_cli_args_exit_2_and_runtime_errors_exit_1() {
    let invalid = Command::new(bin_path())
        .args(["--not-a-flag"])
        .output()
        .unwrap();
    assert_eq!(invalid.status.code(), Some(2));

    let missing_pack = Command::new(bin_path())
        .args(["test", "--pack", "/nonexistent/lakewatch-pack-dir"])
        .output()
        .unwrap();
    assert_eq!(missing_pack.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&missing_pack.stderr);
    assert!(stderr.contains("error:"), "expected error prefix: {stderr}");

    let missing_parser = Command::new(bin_path())
        .args([
            "parse",
            "--parser",
            "/nonexistent/parser.yaml",
            "--input",
            "/nonexistent/input.jsonl",
        ])
        .output()
        .unwrap();
    assert_eq!(missing_parser.status.code(), Some(1));
}

#[test]
fn cli_test_pack_and_coverage_subcommands_run_cleanly() {
    let pack = repo_root().join("packs/agent-security");
    let rules = pack.join("rules");

    let test_out = Command::new(bin_path())
        .args([
            "test",
            "--pack",
            pack.to_str().unwrap(),
            "--now",
            "2026-12-10T12:00:00Z",
        ])
        .output()
        .unwrap();
    assert!(
        test_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&test_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&test_out.stdout);
    assert!(stdout.contains("All 12 rules passed positive and negative fixture tests"));
    assert!(stdout.contains("MITRE Coverage:"));
    assert!(stdout.contains("ATT&CK (v16.1)"));
    assert!(stdout.contains("ATLAS (v4.6.0)"));

    let cov_out = Command::new(bin_path())
        .args([
            "coverage",
            "--rules",
            rules.to_str().unwrap(),
            "--format",
            "markdown",
        ])
        .output()
        .unwrap();
    assert!(cov_out.status.success());
    let cov_md = String::from_utf8_lossy(&cov_out.stdout);
    assert!(cov_md.contains("v16.1") && cov_md.contains("v4.6.0"));

    let sigma_out = Command::new(bin_path())
        .args([
            "compile-sigma",
            "--input",
            pack.join("examples/sigma_agent_exfil.yaml")
                .to_str()
                .unwrap(),
            "--mode",
            "scheduled-pipe",
        ])
        .output()
        .unwrap();
    assert!(sigma_out.status.success());
    let sigma_yaml = String::from_utf8_lossy(&sigma_out.stdout);
    assert!(sigma_yaml.contains("kind: Rule"));
    assert!(sigma_yaml.contains("TIMERANGE_NOW()"));

    let val_out = Command::new(bin_path())
        .args([
            "validate",
            "--parser",
            pack.join("parsers/unity_gateway_traces.yaml")
                .to_str()
                .unwrap(),
            "--rules",
            rules.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        val_out.status.success(),
        "validate failed: {}",
        String::from_utf8_lossy(&val_out.stderr)
    );
    let val_json: serde_json::Value = serde_json::from_slice(&val_out.stdout).unwrap();
    assert_eq!(val_json["status"], "ok");
    assert_eq!(val_json["parser_count"], 1);
    assert_eq!(val_json["rule_count"], 12);

    let val_empty = Command::new(bin_path())
        .args(["validate"])
        .output()
        .unwrap();
    assert_eq!(val_empty.status.code(), Some(1));

    let test_json_out = Command::new(bin_path())
        .args([
            "test",
            "--pack",
            pack.to_str().unwrap(),
            "--now",
            "2026-12-10T12:00:00Z",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(test_json_out.status.success());
    let test_json: serde_json::Value = serde_json::from_slice(&test_json_out.stdout).unwrap();
    assert_eq!(test_json["total_rules"], 12);
    assert_eq!(test_json["passed"], 12);
    assert_eq!(test_json["results"].as_array().unwrap().len(), 12);
}
