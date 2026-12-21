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
    assert!(stdout.contains("init"));
    assert!(stdout.contains("export-cli"));
    assert!(stdout.contains("completions"));
    assert!(stdout.contains("Exit codes:"));
    assert!(stdout.contains("0  Success"));
    assert!(stdout.contains("1  Validation, rule test, or runtime error"));
    assert!(stdout.contains("2  Invalid CLI arguments"));

    let ver = Command::new(bin_path()).arg("--version").output().unwrap();
    assert!(ver.status.success());
    let ver_out = String::from_utf8_lossy(&ver.stdout);
    assert!(ver_out.contains("lakewatch-local 0.2.2"));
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
        "init",
        "export-cli",
        "completions",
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

#[test]
fn cli_v02_features_init_export_completions_sarif_presets_atlas_and_compiler_flag() {
    let tmp = tempfile::TempDir::new().unwrap();
    let starter = tmp.path().join("my-pack");

    // 1. `init` + `test --pack`
    let init_out = Command::new(bin_path())
        .args([
            "init",
            "--dir",
            starter.to_str().unwrap(),
            "--name",
            "My Starter",
        ])
        .output()
        .unwrap();
    assert!(
        init_out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_test = Command::new(bin_path())
        .args([
            "test",
            "--pack",
            starter.to_str().unwrap(),
            "--now",
            "2026-12-10T12:00:00Z",
        ])
        .output()
        .unwrap();
    assert!(
        init_test.status.success(),
        "starter pack test failed: {}",
        String::from_utf8_lossy(&init_test.stderr)
    );
    assert!(String::from_utf8_lossy(&init_test.stdout).contains("All 1 rules passed"));

    // 2. `export-cli` for parser and rule
    let exp_parser = Command::new(bin_path())
        .args([
            "export-cli",
            "--parser",
            starter
                .join("parsers/my_starter_events.yaml")
                .to_str()
                .unwrap(),
        ])
        .output()
        .unwrap();
    assert!(exp_parser.status.success());
    let exp_parser_json: serde_json::Value = serde_json::from_slice(&exp_parser.stdout).unwrap();
    assert_eq!(exp_parser_json["parser_name"], "my_starter_events");
    assert!(exp_parser_json["spec"].as_str().unwrap().contains("time:"));

    let exp_rule = Command::new(bin_path())
        .args([
            "export-cli",
            "--rule",
            starter
                .join("rules/sample_deny_spike.yaml")
                .to_str()
                .unwrap(),
        ])
        .output()
        .unwrap();
    assert!(exp_rule.status.success());
    let exp_rule_json: serde_json::Value = serde_json::from_slice(&exp_rule.stdout).unwrap();
    assert_eq!(exp_rule_json["name"], "sample_deny_spike");
    assert_eq!(exp_rule_json["fidelity"], "HIGH");

    // 3. `completions zsh`
    let comp = Command::new(bin_path())
        .args(["completions", "zsh"])
        .output()
        .unwrap();
    assert!(comp.status.success());
    assert!(String::from_utf8_lossy(&comp.stdout).contains("#compdef lakewatch-local"));

    // 4. `parse` starter fixture -> `run --format sarif`
    let pack = repo_root().join("packs/agent-security");
    let parsed_parquet = tmp.path().join("starter.parquet");
    let parse_starter = Command::new(bin_path())
        .args([
            "parse",
            "--parser",
            starter
                .join("parsers/my_starter_events.yaml")
                .to_str()
                .unwrap(),
            "--input",
            starter
                .join("fixtures/sample_deny_spike_positive.jsonl")
                .to_str()
                .unwrap(),
            "--out",
            parsed_parquet.to_str().unwrap(),
            "--fail-on-unmatched",
        ])
        .output()
        .unwrap();
    assert!(
        parse_starter.status.success(),
        "parse starter failed: {}",
        String::from_utf8_lossy(&parse_starter.stderr)
    );

    let sarif_path = tmp.path().join("alerts.sarif");
    let run_sarif = Command::new(bin_path())
        .args([
            "run",
            "--rules",
            starter
                .join("rules/sample_deny_spike.yaml")
                .to_str()
                .unwrap(),
            "--table",
            &format!("unified_traces={}", parsed_parquet.display()),
            "--now",
            "2026-12-10T12:00:00Z",
            "--format",
            "sarif",
            "--out",
            sarif_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        run_sarif.status.success(),
        "run sarif failed: {}",
        String::from_utf8_lossy(&run_sarif.stderr)
    );
    let sarif: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&sarif_path).unwrap()).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 1);

    // 5. `compile-sigma` with `--profile unity-gateway` and batch directory output
    let sigma_src_dir = tmp.path().join("sigma_src");
    let sigma_out_dir = tmp.path().join("sigma_out");
    std::fs::create_dir_all(&sigma_src_dir).unwrap();
    std::fs::write(
        sigma_src_dir.join("ps_encoded.yml"),
        "title: Encoded Tool Arg\ndetection:\n  sel:\n    CommandLine|windash|contains: -enc\n    User: bot@example.test\n  condition: sel\n",
    )
    .unwrap();
    let sigma_batch = Command::new(bin_path())
        .args([
            "compile-sigma",
            "--input",
            sigma_src_dir.to_str().unwrap(),
            "--profile",
            "unity-gateway",
            "--out",
            sigma_out_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        sigma_batch.status.success(),
        "batch compile-sigma failed: {}",
        String::from_utf8_lossy(&sigma_batch.stderr)
    );
    let compiled_file =
        std::fs::read_to_string(sigma_out_dir.join("encoded_tool_arg.yaml")).unwrap();
    assert!(compiled_file.contains("tool_args"));
    assert!(compiled_file.contains("principal_email"));

    // 6. `coverage --format atlas-navigator-json`
    let atlas_nav = Command::new(bin_path())
        .args([
            "coverage",
            "--rules",
            pack.join("rules").to_str().unwrap(),
            "--format",
            "atlas-navigator-json",
        ])
        .output()
        .unwrap();
    assert!(atlas_nav.status.success());
    let atlas_json: serde_json::Value = serde_json::from_slice(&atlas_nav.stdout).unwrap();
    assert_eq!(atlas_json["domain"], "mitre-atlas");
    assert!(!atlas_json["techniques"].as_array().unwrap().is_empty());

    // 7. `--pipe-compiler` flag behavior
    let pipesql_check = Command::new(bin_path())
        .args([
            "validate",
            "--rules",
            starter
                .join("rules/sample_deny_spike.yaml")
                .to_str()
                .unwrap(),
            "--pipe-compiler",
            "pipesql",
        ])
        .output()
        .unwrap();
    if cfg!(feature = "pipesql") {
        assert!(
            pipesql_check.status.success(),
            "pipesql validate failed: {}",
            String::from_utf8_lossy(&pipesql_check.stderr)
        );
    } else {
        assert_eq!(pipesql_check.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&pipesql_check.stderr).contains("--features pipesql"));
    }
}
