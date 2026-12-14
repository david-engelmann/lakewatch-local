use chrono::{DateTime, Utc};
use lw_attack::{analyze_rule_dir, render_navigator_json};
use lw_engine::{load_rules_from_dir, DetectionEngine, DetectionRule, RuleMode, Severity};
use lw_parser::{load_parser_file, validate_parser_yaml, LwObservables, ParserPipeline};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn conformance_dir() -> PathBuf {
    repo_root()
        .join("tests")
        .join("conformance")
        .join("lakewatch")
}

#[derive(Deserialize)]
struct ParserParityFixture {
    expected_matched_count: usize,
    expected_unmatched_count: usize,
    expected_cribl_unwrapped_count: usize,
    expected_rows_by_trace_id: BTreeMap<String, ExpectedParsedRow>,
}

#[derive(Deserialize)]
struct ExpectedParsedRow {
    cribl_unwrapped: bool,
    lw_observables: LwObservables,
}

#[derive(Deserialize)]
struct LookupParityFixture {
    lookup_name: String,
    cases: Vec<LookupCase>,
}

#[derive(Deserialize)]
struct LookupCase {
    input: String,
    expected_threat_tag: Option<String>,
}

#[derive(Deserialize)]
struct RuleExecutionParityFixture {
    now_rfc3339: String,
    expected_rule_alert_counts: BTreeMap<String, usize>,
}

#[derive(Deserialize)]
struct AttackCoverageParityFixture {
    expected_total_rules: usize,
    expected_attack_techniques: Vec<String>,
    expected_atlas_techniques: Vec<String>,
}

#[derive(Deserialize)]
struct BuiltinParserVersionCapture {
    parser_name: String,
    spec: String,
}

#[test]
fn conformance_all_153_builtin_parsers_validate_locally() {
    let builtin_dir = conformance_dir().join("captured").join("builtin_parsers");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&builtin_dir)
        .expect("captured builtin_parsers directory must exist")
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.ends_with(".latest.json"))
        })
        .collect();
    files.sort();

    assert!(
        files.len() >= 153,
        "expected at least 153 built-in parser specs, found {}",
        files.len()
    );

    let mut failures = Vec::new();
    for path in &files {
        let raw = std::fs::read_to_string(path).unwrap();
        let cap: BuiltinParserVersionCapture = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("invalid JSON in {}: {e}", path.display()));
        if let Err(err) = validate_parser_yaml(&cap.spec) {
            failures.push(format!("{} ({}): {err}", cap.parser_name, path.display()));
        }
    }

    assert!(
        failures.is_empty(),
        "built-in Lakewatch parser validation failures ({}/{}):\n{}",
        failures.len(),
        files.len(),
        failures.join("\n")
    );
}

#[test]
fn conformance_server_validation_and_teardown_captures() {
    let captured = conformance_dir().join("captured");
    let sv_dir = captured.join("server_validation");

    // Ensure no bogus CLI usage/unknown-flag error files remain in captured/
    assert!(
        !captured.join("parser_validate_ok.json").exists(),
        "legacy bogus parser_validate_ok.json must remain removed"
    );

    for entry in std::fs::read_dir(&sv_dir).expect("server_validation dir must exist") {
        let path = entry.unwrap().path();
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(
            !raw.contains("Error: unknown flag"),
            "{} contains a CLI usage error instead of a real Lakewatch verdict",
            path.display()
        );
    }

    let create_parser_resp =
        std::fs::read_to_string(sv_dir.join("create_parser_valid.json")).unwrap();
    assert!(
        create_parser_resp.contains("not a registered Lakewatch environment")
            || create_parser_resp.contains("\"name\""),
        "unexpected create_parser_valid.json response: {create_parser_resp}"
    );

    let teardown = captured.join("teardown_proof");
    for list_file in [
        "list_parsers_after.json",
        "list_rules_after.json",
        "list_datasources_after.json",
    ] {
        let content = std::fs::read_to_string(teardown.join(list_file)).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&content).unwrap();
        assert_eq!(
            parsed.as_array().map(|a| a.len()),
            Some(0),
            "{list_file} must be empty after teardown"
        );
    }

    let show_after: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(teardown.join("show_schemas_after_drop.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(show_after["status"]["state"], "SUCCEEDED");
    assert_eq!(show_after["manifest"]["total_row_count"], 0);
}

#[tokio::test]
async fn conformance_live_sql_pipe_probe_parity() {
    let captured = conformance_dir().join("captured");
    let probe: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(captured.join("sql_pipe_probe.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(probe["status"]["state"], "SUCCEEDED");
    let live_row = &probe["result"]["data_array"][0];
    assert_eq!(live_row[0], "agent-bot@example.test");
    assert_eq!(live_row[1], "198.51.100.42");
    assert_eq!(live_row[2], "5");

    // Execute the exact same Pipe Syntax query locally via lw-engine and assert row parity
    let root = repo_root();
    let parser =
        load_parser_file(&root.join("packs/agent-security/parsers/unity_gateway_traces.yaml"))
            .unwrap();
    let report = ParserPipeline::new(vec![parser.clone()])
        .parse_jsonl_file(&root.join("scripts/conformance_corpus.jsonl"))
        .unwrap();

    let now = DateTime::parse_from_rfc3339("2026-12-10T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let engine = DetectionEngine::new(now);
    engine
        .register_parsed_rows("unified_traces", &parser, &report.matched_rows)
        .unwrap();

    let rule = DetectionRule {
        kind: "Rule".into(),
        name: "live_pipe_probe_parity".into(),
        mode: RuleMode::Scheduled,
        severity: Severity::High,
        mitre_attack: vec![],
        mitre_atlas: vec![],
        description: "Parity check with live Databricks SQL Pipe Syntax probe".into(),
        query: r#"
            FROM unified_traces
            |> WHERE policy_outcome = 'DENY' AND time >= TIMERANGE_NOW() - INTERVAL 5 MINUTE
            |> AGGREGATE COUNT(*) AS deny_count, MAX(time) AS event_time GROUP BY principal_email, source_ip
            |> WHERE deny_count >= 5
        "#
        .into(),
        enabled: true,
        false_positives: vec![],
        mitre_version: None,
        ..Default::default()
    };

    let alerts = engine.execute_rule(&rule).await.unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].principal.as_deref(), live_row[0].as_str());
    assert_eq!(alerts[0].source_ip.as_deref(), live_row[1].as_str());
    assert_eq!(
        alerts[0].fields.get("deny_count"),
        Some(&serde_json::json!(5))
    );
    assert_eq!(
        alerts[0].event_time.to_rfc3339(),
        "2026-12-10T11:59:00+00:00"
    );
}

#[test]
fn conformance_live_configs_and_system_schemas() {
    let captured = conformance_dir().join("captured");

    let alert_cfg: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(captured.join("config_alert.json")).unwrap())
            .unwrap();
    assert_eq!(alert_cfg["name"], "catalogs/workspace/alertConfig");

    let rule_cfg: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(captured.join("config_rule.json")).unwrap())
            .unwrap();
    assert!(rule_cfg["effective_detection_categories"]
        .as_array()
        .is_some_and(|a| a.len() >= 5));

    let sys_schemas: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(captured.join("show_schemas_system.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(sys_schemas["status"]["state"], "SUCCEEDED");
    let schemas: Vec<&str> = sys_schemas["result"]["data_array"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r[0].as_str())
        .collect();
    assert!(schemas.contains(&"ai_gateway"));
    assert!(
        !schemas.contains(&"lakewatch"),
        "expected system.lakewatch to be absent in trial workspace; update tests if Databricks enables it"
    );
}

#[test]
fn conformance_parser_and_observables_parity() {
    let root = repo_root();
    let fixture: ParserParityFixture = serde_json::from_str(
        &std::fs::read_to_string(conformance_dir().join("parser_parity.json")).unwrap(),
    )
    .unwrap();

    let parser =
        load_parser_file(&root.join("packs/agent-security/parsers/unity_gateway_traces.yaml"))
            .unwrap();
    let pipeline = ParserPipeline::new(vec![parser]);
    let report = pipeline
        .parse_jsonl_file(&root.join("scripts/conformance_corpus.jsonl"))
        .unwrap();

    assert_eq!(report.matched_count, fixture.expected_matched_count);
    assert_eq!(report.unmatched_count, fixture.expected_unmatched_count);

    let unwrapped_count = report
        .matched_rows
        .iter()
        .filter(|r| r.lw_meta.cribl_unwrapped)
        .count();
    assert_eq!(unwrapped_count, fixture.expected_cribl_unwrapped_count);

    for (trace_id, expected) in &fixture.expected_rows_by_trace_id {
        let actual = report
            .matched_rows
            .iter()
            .find(|r| r.fields.get("trace_id").and_then(|v| v.as_str()) == Some(trace_id.as_str()))
            .unwrap_or_else(|| panic!("missing trace_id '{trace_id}' in parsed rows"));
        assert_eq!(
            actual.lw_meta.cribl_unwrapped, expected.cribl_unwrapped,
            "cribl_unwrapped mismatch for {trace_id}"
        );
        assert_eq!(
            actual.lw_observables, expected.lw_observables,
            "lw_observables mismatch for {trace_id}"
        );
    }

    let unique_ids: BTreeSet<&str> = report
        .matched_rows
        .iter()
        .map(|r| r.lw_id.as_str())
        .collect();
    assert_eq!(unique_ids.len(), report.matched_rows.len());
}

#[tokio::test]
async fn conformance_lookup_cidr_parity() {
    let root = repo_root();
    let fixture: LookupParityFixture = serde_json::from_str(
        &std::fs::read_to_string(conformance_dir().join("lookup_cidr_parity.json")).unwrap(),
    )
    .unwrap();

    let now = DateTime::parse_from_rfc3339("2026-12-10T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let engine = DetectionEngine::new(now);
    engine
        .register_lookup_csv(
            &fixture.lookup_name,
            &root.join("packs/agent-security/lookups/known_bad_cidrs.csv"),
        )
        .unwrap();

    let parser =
        load_parser_file(&root.join("packs/agent-security/parsers/unity_gateway_traces.yaml"))
            .unwrap();
    let pipeline = ParserPipeline::new(vec![parser.clone()]);
    let one_row = pipeline.parse_jsonl_str(
        r#"{"start_time":"2026-12-10T11:59:00Z","trace_id":"probe-1","span_id":"s-1"}"#,
        "probe.jsonl",
    );
    engine
        .register_parsed_rows("probe_tbl", &parser, &one_row.matched_rows)
        .unwrap();

    for case in &fixture.cases {
        let query = format!(
            "SELECT system.lakewatch.lookup('{}', '{}', 'threat_tag') AS tag FROM probe_tbl",
            fixture.lookup_name, case.input
        );
        let rule = DetectionRule {
            kind: "Rule".into(),
            name: "lookup_probe".into(),
            mode: RuleMode::Streaming,
            severity: Severity::Info,
            mitre_attack: vec![],
            mitre_atlas: vec![],
            description: "probe".into(),
            query,
            enabled: true,
            false_positives: vec![],
            mitre_version: None,
            ..Default::default()
        };
        let alerts = engine.execute_rule(&rule).await.unwrap();
        assert_eq!(alerts.len(), 1);
        let actual_tag = alerts[0]
            .fields
            .get("tag")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        assert_eq!(
            actual_tag, case.expected_threat_tag,
            "lookup parity mismatch for input '{}'",
            case.input
        );
    }
}

#[tokio::test]
async fn conformance_rule_execution_parity() {
    let root = repo_root();
    let fixture: RuleExecutionParityFixture = serde_json::from_str(
        &std::fs::read_to_string(conformance_dir().join("rule_execution_parity.json")).unwrap(),
    )
    .unwrap();

    let now = DateTime::parse_from_rfc3339(&fixture.now_rfc3339)
        .unwrap()
        .with_timezone(&Utc);
    let parser =
        load_parser_file(&root.join("packs/agent-security/parsers/unity_gateway_traces.yaml"))
            .unwrap();
    let report = ParserPipeline::new(vec![parser.clone()])
        .parse_jsonl_file(&root.join("scripts/conformance_corpus.jsonl"))
        .unwrap();

    let engine = DetectionEngine::new(now);
    engine
        .register_parsed_rows("unified_traces", &parser, &report.matched_rows)
        .unwrap();
    engine
        .register_lookup_csv(
            "bad_cidrs",
            &root.join("packs/agent-security/lookups/known_bad_cidrs.csv"),
        )
        .unwrap();

    let rules = load_rules_from_dir(&root.join("packs/agent-security/rules")).unwrap();
    let mut actual_counts = BTreeMap::new();
    for rule in &rules {
        let alerts = engine.execute_rule(rule).await.unwrap();
        actual_counts.insert(rule.name.clone(), alerts.len());
    }

    assert_eq!(actual_counts, fixture.expected_rule_alert_counts);
}

#[test]
fn conformance_attack_and_atlas_coverage_parity() {
    let root = repo_root();
    let fixture: AttackCoverageParityFixture = serde_json::from_str(
        &std::fs::read_to_string(conformance_dir().join("attack_coverage_parity.json")).unwrap(),
    )
    .unwrap();

    let report = analyze_rule_dir(&root.join("packs/agent-security/rules")).unwrap();
    assert_eq!(report.summary.total_rules, fixture.expected_total_rules);
    assert_eq!(
        report.summary.attack_techniques,
        fixture.expected_attack_techniques
    );
    assert_eq!(
        report.summary.atlas_techniques,
        fixture.expected_atlas_techniques
    );

    let nav_raw = render_navigator_json(&report).unwrap();
    let nav: serde_json::Value = serde_json::from_str(&nav_raw).unwrap();
    assert_eq!(nav["domain"], "enterprise-attack");
    assert_eq!(nav["versions"]["layer"], "4.5");
    assert_eq!(
        nav["techniques"].as_array().unwrap().len(),
        fixture.expected_attack_techniques.len()
    );
}

#[test]
fn conformance_live_server_parser_verdicts_and_teardown() {
    let probes = conformance_dir().join("captured").join("live_env_probes");

    // 1. Accepted create-parser, get-parser-version, and create-parser-version (v2)
    let created: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(probes.join("create_parser_valid.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(created["parser_name"], "agent_lw_unity_gateway");
    assert_eq!(created["catalog_name"], "agent_lakewatch");
    assert_eq!(created["schema_name"], "datasources");
    assert!(created["name"]
        .as_str()
        .is_some_and(|n| n.starts_with("parsers/")));

    let v1: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(probes.join("get_parser_version_valid.json")).unwrap(),
    )
    .unwrap();
    let v1_spec = v1["spec"].as_str().expect("v1 spec must be present");
    assert!(
        validate_parser_yaml(v1_spec).is_ok(),
        "server-accepted v1 spec must validate cleanly offline"
    );

    let v2: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(probes.join("create_parser_version_valid.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(v2["version"], 2);
    let v2_spec = v2["spec"].as_str().expect("v2 spec must be present");
    assert!(validate_parser_yaml(v2_spec).is_ok());

    // 2. Rejected specs on Databricks Lakewatch server MUST also fail offline validation
    let cribl_err =
        std::fs::read_to_string(probes.join("create_parser_valid_cribl_rejected.txt")).unwrap();
    assert!(cribl_err.contains("unrecognized field(s): cribl_unwrap_raw"));
    assert!(validate_parser_yaml(
        "cribl_unwrap_raw: true\ntime:\n  coalesce:\n    - path: ts\nfields: []\n"
    )
    .is_err());

    let missing_time_err =
        std::fs::read_to_string(probes.join("create_parser_invalid_missing_time.txt")).unwrap();
    assert!(missing_time_err.contains("top-level 'time' configuration is required"));
    assert!(validate_parser_yaml("fields:\n  - name: trace_id\n    type: STRING\n").is_err());

    let reserved_err =
        std::fs::read_to_string(probes.join("create_parser_invalid_reserved_col.txt")).unwrap();
    assert!(reserved_err.contains("field name 'lw_observables' is reserved"));
    assert!(validate_parser_yaml(
        "time:\n  coalesce:\n    - path: start_time\nfields:\n  - name: lw_observables\n    type: STRING\n"
    )
    .is_err());

    let dup_err =
        std::fs::read_to_string(probes.join("create_parser_invalid_duplicate_field.txt")).unwrap();
    assert!(dup_err.contains("duplicates another top-level field name"));
    assert!(validate_parser_yaml(
        "time:\n  coalesce:\n    - path: start_time\nfields:\n  - name: Trace_Id\n    type: STRING\n  - name: trace_id\n    type: STRING\n"
    )
    .is_err());

    let bad_type_err =
        std::fs::read_to_string(probes.join("create_parser_invalid_bad_type.txt")).unwrap();
    assert!(bad_type_err.contains("unknown type `BOGUS_TYPE`"));
    assert!(validate_parser_yaml(
        "time:\n  coalesce:\n    - path: start_time\nfields:\n  - name: weird\n    type: BOGUS_TYPE\n"
    )
    .is_err());

    // 3. Lakewatch environment schema provisioning + empty system.lakewatch state
    let env_schemas: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(probes.join("sql_show_schemas_agent_lakewatch.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(env_schemas["status"]["state"], "SUCCEEDED");
    let schema_names: Vec<&str> = env_schemas["result"]["data_array"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r.get(0).and_then(|v| v.as_str()))
        .collect();
    assert!(schema_names.contains(&"__lakewatch"));
    assert!(schema_names.contains(&"datasources"));
    assert!(schema_names.contains(&"detection"));

    let sys_funcs: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(probes.join("sql_show_functions_system_lakewatch.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(sys_funcs["status"]["state"], "SUCCEEDED");

    // 4. Full teardown verification: temporary parsers/rules/datasources/catalog removed
    assert_eq!(
        std::fs::read_to_string(probes.join("teardown_list_parsers_after.json"))
            .unwrap()
            .trim(),
        "[]"
    );
    assert_eq!(
        std::fs::read_to_string(probes.join("teardown_list_rules_after.json"))
            .unwrap()
            .trim(),
        "[]"
    );
    assert_eq!(
        std::fs::read_to_string(probes.join("teardown_list_datasources_after.json"))
            .unwrap()
            .trim(),
        "[]"
    );
    let drop_cat: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(probes.join("teardown_drop_catalog.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(drop_cat["status"]["state"], "SUCCEEDED");

    let cats_after: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(probes.join("teardown_show_catalogs_after.json")).unwrap(),
    )
    .unwrap();
    let catalogs: Vec<&str> = cats_after["result"]["data_array"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r.get(0).and_then(|v| v.as_str()))
        .collect();
    assert!(
        !catalogs.contains(&"agent_lakewatch"),
        "temporary catalog agent_lakewatch must be dropped: {catalogs:?}"
    );
}

#[test]
fn conformance_builtin_parser_runtime_execution() {
    let builtin_dir = conformance_dir().join("captured").join("builtin_parsers");
    let cases = [
        (
            "builtin-parsers_06aef9b0-d63a-4c82-adb2-8d5db4dbc906.latest.json",
            "fluentd_syslog3164",
            serde_json::json!({
                "time": "2026-12-10 11:58:00 +0000",
                "host": "edge-gw.example.test",
                "ident": "sshd",
                "message": "Accepted publickey for agent-bot",
                "tag": "syslog.auth",
                "pri": 38,
                "pid": 4242
            }),
            Some("edge-gw.example.test"),
            None,
        ),
        (
            "builtin-parsers_07d93a26-0210-429f-9b3f-7c6d71435cbc.latest.json",
            "microsoft365_audit_sharepoint",
            serde_json::json!({
                "CreationTime": "2026-12-10T11:59:00Z",
                "Id": "sp-evt-1",
                "Operation": "FileAccessed",
                "UserId": "agent-bot@example.test",
                "ClientIP": "198.51.100.42",
                "SiteUrl": "https://sharepoint.example.test/sites/eng",
                "TargetUserOrGroupName": "auditor@example.test"
            }),
            None,
            Some("198.51.100.42"),
        ),
        (
            "builtin-parsers_0517a896-c59e-49cd-bc35-c4d928f3ba0f.latest.json",
            "microsoftdefenderxdr_advanced_hunting",
            serde_json::json!({
                "time": "2026-12-10T11:59:30Z",
                "tenantId": "tenant-001",
                "category": "AdvancedHunting-DeviceProcessEvents",
                "properties": {
                    "Timestamp": "2026-12-10T11:59:30Z",
                    "AccountUpn": "agent-bot@example.test",
                    "RemoteIP": "198.51.100.77",
                    "RemoteUrl": "https://exfil.example.test/drop",
                    "SHA256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                }
            }),
            None,
            Some("198.51.100.77"),
        ),
    ];

    for (filename, expected_name, event_val, expected_host, expected_ip) in cases {
        let raw = std::fs::read_to_string(builtin_dir.join(filename)).unwrap();
        let cap: BuiltinParserVersionCapture = serde_json::from_str(&raw).unwrap();
        let mut spec = validate_parser_yaml(&cap.spec)
            .unwrap_or_else(|e| panic!("failed to validate {expected_name}: {e}"));
        if spec.name.is_none() {
            spec.name = Some(cap.parser_name.clone());
        }
        assert_eq!(spec.effective_name(), expected_name);

        let pipeline = ParserPipeline::new(vec![spec]);
        let report = pipeline.parse_jsonl_str(&event_val.to_string(), expected_name);
        assert_eq!(
            report.matched_count, 1,
            "failed runtime classification for {expected_name}: {:?}",
            report.unmatched_rows
        );
        let row = &report.matched_rows[0];
        assert_eq!(row.lw_meta.parser_name, expected_name);
        assert!(!row.lw_id.is_empty());
        assert_eq!(row.time.format("%Y-%m-%d").to_string(), "2026-12-10");
        if let Some(host) = expected_host {
            assert!(
                row.lw_observables.hostnames.contains(&host.to_string()),
                "{expected_name} missing hostname observable '{host}': {:?}",
                row.lw_observables
            );
        }
        if let Some(ip) = expected_ip {
            assert!(
                row.lw_observables.ip_addresses.contains(&ip.to_string()),
                "{expected_name} missing IP observable '{ip}': {:?}",
                row.lw_observables
            );
        }
    }
}
