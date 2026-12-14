//! Embedded DataFusion detection rule runner, CIDR lookup UDF, and investigation correlator.
//!
//! ```
//! use lw_engine::{ip_matches_cidr, BuiltinPipeSqlCompiler, PipeSqlCompiler};
//!
//! assert!(ip_matches_cidr("198.51.100.42", "198.51.100.0/24"));
//! let sql = BuiltinPipeSqlCompiler
//!     .compile_to_datafusion("FROM unified_traces |> WHERE outcome = 'DENY' |> LIMIT 5")
//!     .unwrap();
//! assert!(sql.contains("LIMIT 5"));
//! ```

pub mod engine;
pub mod investigation;
pub mod pipe_sql;
pub mod rule;
pub mod udf;

pub use engine::{validate_rule_query, DetectionEngine};
pub use investigation::{
    parse_duration_str, render_sarif, replay_investigation, Investigation, InvestigationBundle,
};
#[cfg(feature = "pipesql")]
pub use pipe_sql::PipesqlCoreCompiler;
pub use pipe_sql::{normalize_lakewatch_dialect, BuiltinPipeSqlCompiler, PipeSqlCompiler};
pub use rule::{load_rule_file, load_rules_from_dir, Alert, DetectionRule, RuleMode, Severity};

use ipnet::IpNet;
use std::net::IpAddr;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("pipe sql compilation error: {0}")]
    PipeSql(String),
    #[error("runtime error: {0}")]
    Runtime(String),
}

pub fn ip_matches_cidr(ip: &str, cidr: &str) -> bool {
    match (ip.trim().parse::<IpAddr>(), cidr.trim().parse::<IpNet>()) {
        (Ok(addr), Ok(net)) => net.contains(&addr),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{DateTime, Duration, Utc};
    use datafusion::parquet::arrow::ArrowWriter;
    use lw_parser::{validate_parser_yaml, write_parsed_parquet, ParserPipeline};
    use proptest::prelude::*;
    use std::fs::File;
    use std::io::Write;
    use std::sync::Arc;
    use tempfile::TempDir;

    fn fixed_now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-10T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    #[test]
    fn matches_ipv4_and_ipv6_cidrs() {
        assert!(ip_matches_cidr("198.51.100.42", "198.51.100.0/24"));
        assert!(!ip_matches_cidr("10.0.0.5", "198.51.100.0/24"));
        assert!(ip_matches_cidr("2001:db8::1", "2001:db8::/32"));
    }

    #[test]
    fn compiles_pipe_syntax_and_preserves_quoted_pipes() {
        let compiler = BuiltinPipeSqlCompiler;
        let query = r#"
            FROM unified_traces
            |> WHERE policy_outcome = 'DENY' AND prompt_text != 'a |> b' AND time >= TIMERANGE_NOW() - INTERVAL 5 MINUTE
            |> AGGREGATE COUNT(*) AS deny_count GROUP BY principal_email, source_ip
            |> WHERE deny_count >= 5
            |> ORDER BY deny_count DESC
            |> LIMIT 10
        "#;
        let sql = compiler.compile_to_datafusion(query).unwrap();
        assert!(sql.contains("timerange_now()"));
        assert!(sql.contains("INTERVAL '5' MINUTE"));
        assert!(sql.contains("'a |> b'"));
        assert!(sql.contains("GROUP BY principal_email, source_ip"));
        assert!(sql.contains("LIMIT 10"));
    }

    #[tokio::test]
    async fn executes_streaming_and_scheduled_rules_with_cidr_lookup_and_delta_table() {
        let tmp = TempDir::new().unwrap();
        let parser = validate_parser_yaml(
            r#"
name: unity_gateway_traces
time:
  sources:
    - path: start_time
      format: rfc3339
fields:
  - name: trace_id
    type: STRING
    required: true
  - name: principal_email
    type: STRING
    path: resource.principal_email
    observables: [email]
  - name: source_ip
    type: STRING
    path: attributes.client_ip
    observables: [ip]
  - name: policy_outcome
    type: STRING
    path: attributes.outcome
"#,
        )
        .unwrap();

        let jsonl = concat!(
            // 5 denials inside 5m window (11:55..12:00) + 1 outside (11:50)
            r#"{"start_time":"2026-12-10T11:50:00Z","trace_id":"t-old","resource":{"principal_email":"agent@example.test"},"attributes":{"client_ip":"198.51.100.42","outcome":"DENY"}}"#,
            "\n",
            r#"{"start_time":"2026-12-10T11:56:00Z","trace_id":"t-1","resource":{"principal_email":"agent@example.test"},"attributes":{"client_ip":"198.51.100.42","outcome":"DENY"}}"#,
            "\n",
            r#"{"start_time":"2026-12-10T11:57:00Z","trace_id":"t-2","resource":{"principal_email":"agent@example.test"},"attributes":{"client_ip":"198.51.100.42","outcome":"DENY"}}"#,
            "\n",
            r#"{"start_time":"2026-12-10T11:58:00Z","trace_id":"t-3","resource":{"principal_email":"agent@example.test"},"attributes":{"client_ip":"198.51.100.42","outcome":"DENY"}}"#,
            "\n",
            r#"{"start_time":"2026-12-10T11:59:00Z","trace_id":"t-4","resource":{"principal_email":"agent@example.test"},"attributes":{"client_ip":"198.51.100.42","outcome":"DENY"}}"#,
            "\n",
            r#"{"start_time":"2026-12-10T11:59:30Z","trace_id":"t-5","resource":{"principal_email":"agent@example.test"},"attributes":{"client_ip":"198.51.100.42","outcome":"DENY"}}"#,
            "\n",
            // IPv6 bad CIDR hit
            r#"{"start_time":"2026-12-10T11:59:45Z","trace_id":"t-v6","resource":{"principal_email":"v6@example.test"},"attributes":{"client_ip":"2001:db8:bad::42","outcome":"ALLOW"}}"#,
            "\n"
        );

        let report = ParserPipeline::new(vec![parser.clone()]).parse_jsonl_str(jsonl, "test.jsonl");
        let parquet_path = tmp.path().join("part-000.parquet");
        write_parsed_parquet(&parser, &report.matched_rows, &parquet_path).unwrap();

        // Also verify local Delta table _delta_log loading
        let delta_dir = tmp.path().join("delta_table");
        let delta_log = delta_dir.join("_delta_log");
        std::fs::create_dir_all(&delta_log).unwrap();
        let delta_parquet = delta_dir.join("part-000.parquet");
        let batch = lw_parser::rows_to_record_batch(&parser, &report.matched_rows).unwrap();
        let f = File::create(&delta_parquet).unwrap();
        let mut w = ArrowWriter::try_new(f, batch.schema(), None).unwrap();
        w.write(&batch).unwrap();
        w.close().unwrap();
        let mut log_f = File::create(delta_log.join("00000000000000000000.json")).unwrap();
        writeln!(log_f, r#"{{"add":{{"path":"part-000.parquet"}}}}"#).unwrap();

        let csv_path = tmp.path().join("bad_cidrs.csv");
        std::fs::write(
            &csv_path,
            "cidr,threat_tag,confidence\n198.51.100.0/24,tor_exit_sim,high\n2001:db8:bad::/48,malicious_v6_sim,high\n",
        )
        .unwrap();

        let engine = DetectionEngine::new(fixed_now());
        engine
            .register_table_path("unified_traces", &delta_dir)
            .await
            .unwrap();
        engine.register_lookup_csv("bad_cidrs", &csv_path).unwrap();

        let sched_rule = DetectionRule {
            kind: "Rule".into(),
            name: "guardrail_bypass".into(),
            mode: RuleMode::Scheduled,
            severity: Severity::High,
            mitre_attack: vec!["T1059".into()],
            mitre_atlas: vec!["AML.T0051".into()],
            mitre_version: None,
            description: "Repeated DENY".into(),
            false_positives: vec![],
            query: r#"
                FROM unified_traces
                |> WHERE policy_outcome = 'DENY' AND time >= TIMERANGE_NOW() - INTERVAL 5 MINUTE
                |> AGGREGATE COUNT(*) AS deny_count GROUP BY principal_email, source_ip
                |> WHERE deny_count >= 5
            "#
            .into(),
            enabled: true,
            ..Default::default()
        };

        let sched_alerts = engine.execute_rule(&sched_rule).await.unwrap();
        assert_eq!(sched_alerts.len(), 1);
        assert_eq!(
            sched_alerts[0].fields.get("deny_count"),
            Some(&serde_json::json!(5))
        );

        let stream_rule = DetectionRule {
            kind: "Rule".into(),
            name: "bad_cidr".into(),
            mode: RuleMode::Streaming,
            severity: Severity::Critical,
            mitre_attack: vec!["T1090".into()],
            mitre_atlas: vec![],
            mitre_version: None,
            description: "CIDR match".into(),
            false_positives: vec![],
            query: "SELECT trace_id, principal_email, source_ip, system.lakewatch.lookup('bad_cidrs', source_ip, 'threat_tag') AS threat_tag FROM unified_traces WHERE system.lakewatch.lookup('bad_cidrs', source_ip) IS NOT NULL".into(),
            enabled: true,
            ..Default::default()
        };
        let cidr_alerts = engine.execute_rule(&stream_rule).await.unwrap();
        assert_eq!(cidr_alerts.len(), 7);
        assert!(cidr_alerts
            .iter()
            .any(|a| a.fields.get("threat_tag") == Some(&serde_json::json!("malicious_v6_sim"))));
    }

    #[test]
    fn replays_and_correlates_investigations_by_window() {
        let t0 = fixed_now();
        let mk = |id: &str,
                  mins: i64,
                  p: Option<&str>,
                  ip: Option<&str>,
                  tid: Option<&str>,
                  sev: Severity| Alert {
            alert_id: id.into(),
            rule_name: format!("rule_{id}"),
            mode: RuleMode::Streaming,
            severity: sev,
            description: "desc".into(),
            mitre_attack: vec!["T1059".into()],
            mitre_atlas: vec!["AML.T0051".into()],
            fidelity: None,
            category: None,
            objective: None,
            runbook: None,
            triggered_at: t0,
            event_time: t0 + Duration::minutes(mins),
            principal: p.map(str::to_string),
            source_ip: ip.map(str::to_string),
            trace_id: tid.map(str::to_string),
            fields: Default::default(),
        };

        let alerts = vec![
            mk(
                "a1",
                0,
                Some("alice@ex.test"),
                Some("198.51.100.1"),
                Some("t1"),
                Severity::Medium,
            ),
            mk(
                "a2",
                5,
                Some("alice@ex.test"),
                Some("10.0.0.2"),
                Some("t2"),
                Severity::High,
            ),
            mk(
                "a3",
                10,
                Some("bob@ex.test"),
                Some("10.0.0.2"),
                Some("t3"),
                Severity::Low,
            ),
            // Outside 15m window from a1/a2/a3
            mk(
                "a4",
                40,
                Some("alice@ex.test"),
                Some("198.51.100.1"),
                Some("t4"),
                Severity::Low,
            ),
        ];

        let bundle = replay_investigation(&alerts, Duration::minutes(15));
        assert_eq!(bundle.total_alerts, 4);
        assert_eq!(bundle.total_investigations, 2);
        assert_eq!(bundle.investigations[0].alert_count, 3);
        assert_eq!(bundle.investigations[0].max_severity, Severity::High);
        assert_eq!(bundle.investigations[1].alert_count, 1);
    }

    #[tokio::test]
    async fn supports_all_pipe_stages_parquet_lookups_scalar_udfs_and_structured_json() {
        use datafusion::arrow::array::StringArray;
        use datafusion::arrow::datatypes::{DataType, Field, Schema};
        use datafusion::arrow::record_batch::RecordBatch;

        let tmp = TempDir::new().unwrap();
        let parser = validate_parser_yaml(
            r#"
name: unity_gateway_traces
time:
  sources:
    - path: start_time
      format: rfc3339
fields:
  - name: trace_id
    type: STRING
    required: true
  - name: principal_email
    type: STRING
    path: resource.principal_email
    observables: [email]
  - name: source_ip
    type: STRING
    path: attributes.client_ip
    observables: [ip]
  - name: policy_outcome
    type: STRING
    path: attributes.outcome
"#,
        )
        .unwrap();

        let jsonl = concat!(
            r#"{"start_time":"2026-12-10T11:58:00Z","trace_id":"t-1","resource":{"principal_email":"a@ex.test"},"attributes":{"client_ip":"198.51.100.42","outcome":"DENY"}}"#,
            "\n",
            r#"{"start_time":"2026-12-10T11:59:00Z","trace_id":"t-2","resource":{"principal_email":"a@ex.test"},"attributes":{"client_ip":"198.51.100.42","outcome":"ALLOW"}}"#,
            "\n"
        );
        let report = ParserPipeline::new(vec![parser.clone()]).parse_jsonl_str(jsonl, "p.jsonl");

        // Build a Parquet lookup table testing longest-prefix CIDR (/32 beats /24)
        let lookup_parquet = tmp.path().join("cidrs.parquet");
        let l_schema = Arc::new(Schema::new(vec![
            Field::new("cidr", DataType::Utf8, false),
            Field::new("threat_tag", DataType::Utf8, false),
        ]));
        let l_batch = RecordBatch::try_new(
            Arc::clone(&l_schema),
            vec![
                Arc::new(StringArray::from(vec![
                    "198.51.100.0/24",
                    "198.51.100.42/32",
                ])),
                Arc::new(StringArray::from(vec!["broad_net", "exact_host"])),
            ],
        )
        .unwrap();
        let lf = File::create(&lookup_parquet).unwrap();
        let mut lw = ArrowWriter::try_new(lf, l_schema, None).unwrap();
        lw.write(&l_batch).unwrap();
        lw.close().unwrap();

        let engine = DetectionEngine::new(fixed_now());
        engine
            .register_parsed_rows("unified_traces", &parser, &report.matched_rows)
            .unwrap();
        engine
            .register_lookup_path("cidrs", &lookup_parquet)
            .unwrap();

        // Exercise EXTEND, DROP, RENAME, SET, DISTINCT, scalar-only UDF args, and structured JSON output
        let pipe_rule = DetectionRule {
            kind: "Rule".into(),
            name: "pipe_stages".into(),
            mode: RuleMode::Scheduled,
            severity: Severity::Medium,
            mitre_attack: vec![],
            mitre_atlas: vec![],
            mitre_version: None,
            description: "Pipe stages".into(),
            false_positives: vec![],
            query: r#"
                FROM unified_traces
                |> WHERE policy_outcome = 'DENY'
                |> EXTEND system.lakewatch.lookup('cidrs', source_ip, 'threat_tag') AS tag,
                          system.lakewatch.lookup('cidrs', '198.51.100.42', 'threat_tag') AS lit_tag,
                          lw_cidr_match('198.51.100.42', '198.51.100.0/24') AS lit_cidr
                |> SET policy_outcome = LOWER(policy_outcome)
                |> RENAME policy_outcome AS outcome_lower
                |> DROP source_ip
                |> DISTINCT
            "#
            .into(),
            enabled: true,
            ..Default::default()
        };
        let alerts = engine.execute_rule(&pipe_rule).await.unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(
            alerts[0].fields.get("tag"),
            Some(&serde_json::json!("exact_host"))
        );
        assert_eq!(
            alerts[0].fields.get("lit_tag"),
            Some(&serde_json::json!("exact_host"))
        );
        assert_eq!(
            alerts[0].fields.get("lit_cidr"),
            Some(&serde_json::json!(true))
        );
        assert_eq!(
            alerts[0].fields.get("outcome_lower"),
            Some(&serde_json::json!("deny"))
        );
        // Structured JSON object for lw_observables and lw_meta (not debug strings)
        let obs = alerts[0].fields.get("lw_observables").unwrap();
        assert!(obs.is_object());
        assert_eq!(obs["ip_addresses"], serde_json::json!(["198.51.100.42"]));
        let meta = alerts[0].fields.get("lw_meta").unwrap();
        assert!(meta.is_object());
        assert_eq!(
            meta["parser_name"],
            serde_json::json!("unity_gateway_traces")
        );

        // Exercise JOIN pipe stage + scalar-literal lookup on 2-row table (regression test)
        let join_rule = DetectionRule {
            kind: "Rule".into(),
            name: "pipe_join".into(),
            mode: RuleMode::Scheduled,
            severity: Severity::Low,
            mitre_attack: vec![],
            mitre_atlas: vec![],
            mitre_version: None,
            description: "Pipe join".into(),
            false_positives: vec![],
            query: r#"
                FROM unified_traces
                |> JOIN (SELECT trace_id AS rhs_id FROM unified_traces WHERE policy_outcome = 'DENY') AS d ON trace_id = d.rhs_id
                |> SELECT trace_id, system.lakewatch.lookup('cidrs', '198.51.100.1', 'threat_tag') AS net_tag
            "#
            .into(),
            enabled: true,
            ..Default::default()
        };
        let join_alerts = engine.execute_rule(&join_rule).await.unwrap();
        assert_eq!(join_alerts.len(), 1);
        assert_eq!(
            join_alerts[0].fields.get("net_tag"),
            Some(&serde_json::json!("broad_net"))
        );

        // Multiline AGGREGATE rejected in streaming mode, but string literal containing AGGREGATE is allowed
        let bad_stream = DetectionRule {
            kind: "Rule".into(),
            name: "bad_stream".into(),
            mode: RuleMode::Streaming,
            severity: Severity::Low,
            mitre_attack: vec![],
            mitre_atlas: vec![],
            mitre_version: None,
            description: "Bad".into(),
            false_positives: vec![],
            query: "FROM unified_traces\n|>\n  AGGREGATE COUNT(*) AS c".into(),
            enabled: true,
            ..Default::default()
        };
        assert!(engine.execute_rule(&bad_stream).await.is_err());

        let quoted_stream = DetectionRule {
            kind: "Rule".into(),
            name: "quoted_stream".into(),
            mode: RuleMode::Streaming,
            severity: Severity::Low,
            mitre_attack: vec![],
            mitre_atlas: vec![],
            mitre_version: None,
            description: "Quoted".into(),
            false_positives: vec![],
            query: "SELECT trace_id FROM unified_traces WHERE policy_outcome != 'GROUP BY x'"
                .into(),
            enabled: true,
            ..Default::default()
        };
        assert_eq!(engine.execute_rule(&quoted_stream).await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn delta_remove_entries_direct_jsonl_and_four_arg_lookup_and_durations() {
        assert_eq!(parse_duration_str("45s").unwrap().num_seconds(), 45);
        assert_eq!(parse_duration_str("15m").unwrap().num_minutes(), 15);
        assert_eq!(parse_duration_str("2h").unwrap().num_hours(), 2);
        assert_eq!(parse_duration_str("3d").unwrap().num_days(), 3);
        assert!(parse_duration_str("bad").is_err());

        let tmp = TempDir::new().unwrap();
        let parser = validate_parser_yaml(
            r##"
name: delta_test
time:
  coalesce:
    - path: ts
      time_formats: ["#rfc3339"]
fields:
  - name: event_id
    type: STRING
    required: true
"##,
        )
        .unwrap();

        let p1 = ParserPipeline::new(vec![parser.clone()]).parse_jsonl_str(
            r#"{"ts":"2026-12-10T11:59:00Z","event_id":"removed"}"#,
            "a.jsonl",
        );
        let p2 = ParserPipeline::new(vec![parser.clone()]).parse_jsonl_str(
            r#"{"ts":"2026-12-10T11:59:30Z","event_id":"kept"}"#,
            "b.jsonl",
        );

        let delta_dir = tmp.path().join("delta_remove");
        let log_dir = delta_dir.join("_delta_log");
        std::fs::create_dir_all(&log_dir).unwrap();
        for (name, rows) in [
            ("part-000.parquet", &p1.matched_rows),
            ("part-001.parquet", &p2.matched_rows),
        ] {
            let batch = lw_parser::rows_to_record_batch(&parser, rows).unwrap();
            let f = File::create(delta_dir.join(name)).unwrap();
            let mut w = ArrowWriter::try_new(f, batch.schema(), None).unwrap();
            w.write(&batch).unwrap();
            w.close().unwrap();
        }
        std::fs::write(
            log_dir.join("00000000000000000000.json"),
            "{\"add\":{\"path\":\"part-000.parquet\"}}\n{\"add\":{\"path\":\"part-001.parquet\"}}\n",
        )
        .unwrap();
        std::fs::write(
            log_dir.join("00000000000000000001.json"),
            "{\"remove\":{\"path\":\"part-000.parquet\"}}\n",
        )
        .unwrap();

        let direct_jsonl = tmp.path().join("direct.jsonl");
        std::fs::write(
            &direct_jsonl,
            "{\"time\":\"2026-12-10T11:59:10Z\",\"event_id\":\"from_jsonl\",\"ip\":\"198.51.100.7\"}\n",
        )
        .unwrap();

        let lookup_csv = tmp.path().join("hosts.csv");
        std::fs::write(
            &lookup_csv,
            "cidr,role,tier\n198.51.100.0/24,egress_gw,prod\n",
        )
        .unwrap();

        let engine = DetectionEngine::new(fixed_now());
        engine
            .register_table_path("delta_t", &delta_dir)
            .await
            .unwrap();
        engine
            .register_table_path("jsonl_t", &direct_jsonl)
            .await
            .unwrap();
        engine.register_lookup_path("hosts", &lookup_csv).unwrap();

        let delta_rule = DetectionRule {
            kind: "Rule".into(),
            name: "delta_kept_only".into(),
            mode: RuleMode::Streaming,
            severity: Severity::Low,
            mitre_attack: vec![],
            mitre_atlas: vec![],
            mitre_version: None,
            description: "Delta active files".into(),
            false_positives: vec![],
            query: "SELECT event_id FROM delta_t".into(),
            enabled: true,
            ..Default::default()
        };
        let alerts = engine.execute_rule(&delta_rule).await.unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].fields["event_id"], serde_json::json!("kept"));

        let jsonl_rule = DetectionRule {
            kind: "Rule".into(),
            name: "jsonl_and_4arg_lookup".into(),
            mode: RuleMode::Scheduled,
            severity: Severity::Medium,
            mitre_attack: vec![],
            mitre_atlas: vec![],
            mitre_version: None,
            description: "Direct JSONL + 4-arg lookup".into(),
            false_positives: vec![],
            query: "SELECT event_id, system.lakewatch.lookup('hosts', 'cidr', ip, 'tier') AS tier FROM jsonl_t".into(),
            enabled: true,
            ..Default::default()
        };
        let j_alerts = engine.execute_rule(&jsonl_rule).await.unwrap();
        assert_eq!(j_alerts.len(), 1);
        assert_eq!(
            j_alerts[0].fields["event_id"],
            serde_json::json!("from_jsonl")
        );
        assert_eq!(j_alerts[0].fields["tier"], serde_json::json!("prod"));
    }

    #[test]
    fn pipe_compiler_rejects_empty_and_unknown_operators() {
        let compiler = BuiltinPipeSqlCompiler;
        assert!(matches!(
            compiler.compile_to_datafusion("   \n  "),
            Err(EngineError::PipeSql(_))
        ));
        assert!(matches!(
            compiler.compile_to_datafusion("FROM events |> PIVOT foo ON bar"),
            Err(EngineError::PipeSql(_))
        ));
    }

    #[tokio::test]
    async fn timerange_now_boundary_and_disabled_rules_behavior() {
        let tmp = TempDir::new().unwrap();
        let jsonl = tmp.path().join("events.jsonl");
        std::fs::write(
            &jsonl,
            concat!(
                r#"{"time":"2026-12-10T11:55:00Z","id":"exact_start"}"#,
                "\n",
                r#"{"time":"2026-12-10T11:54:59Z","id":"one_sec_old"}"#,
                "\n"
            ),
        )
        .unwrap();

        let engine = DetectionEngine::new(fixed_now());
        engine.register_table_path("events", &jsonl).await.unwrap();

        let boundary_rule = DetectionRule {
            kind: "Rule".into(),
            name: "boundary_rule".into(),
            mode: RuleMode::Scheduled,
            severity: Severity::Low,
            mitre_attack: vec![],
            mitre_atlas: vec![],
            mitre_version: None,
            description: "Checks TIMERANGE_NOW boundary".into(),
            false_positives: vec![],
            query: "SELECT id FROM events WHERE time >= TIMERANGE_NOW() - INTERVAL 5 MINUTE".into(),
            enabled: true,
            ..Default::default()
        };
        let disabled_rule = DetectionRule {
            name: "disabled_rule".into(),
            enabled: false,
            ..boundary_rule.clone()
        };

        let alerts = engine
            .execute_rules(&[boundary_rule, disabled_rule])
            .await
            .unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].rule_name, "boundary_rule");
        assert_eq!(alerts[0].fields["id"], serde_json::json!("exact_start"));
    }

    #[test]
    fn replay_investigation_splits_distant_windows_and_correlates_close_events() {
        let t0 = fixed_now();
        let a1 = Alert {
            alert_id: "a-1".into(),
            rule_name: "r1".into(),
            mode: RuleMode::Scheduled,
            severity: Severity::Medium,
            description: "r1 alert".into(),
            mitre_attack: vec!["T1059".into()],
            mitre_atlas: vec![],
            fidelity: None,
            category: None,
            objective: None,
            runbook: None,
            triggered_at: t0,
            event_time: t0 - Duration::minutes(40),
            principal: Some("a@example.test".into()),
            source_ip: None,
            trace_id: Some("t-1".into()),
            fields: Default::default(),
        };
        let a2 = Alert {
            alert_id: "a-2".into(),
            rule_name: "r2".into(),
            mode: RuleMode::Streaming,
            severity: Severity::High,
            description: "r2 alert".into(),
            mitre_attack: vec![],
            mitre_atlas: vec!["AML.T0051".into()],
            fidelity: None,
            category: None,
            objective: None,
            runbook: None,
            triggered_at: t0,
            event_time: t0 - Duration::minutes(5),
            principal: Some("a@example.test".into()),
            source_ip: None,
            trace_id: Some("t-2".into()),
            fields: Default::default(),
        };
        let bundle = replay_investigation(&[a1, a2], Duration::minutes(15));
        assert_eq!(bundle.total_alerts, 2);
        assert_eq!(bundle.total_investigations, 2);
    }

    #[tokio::test]
    async fn lookup_unknown_table_returns_null_and_filters_cleanly() {
        let tmp = TempDir::new().unwrap();
        let jsonl = tmp.path().join("ev.jsonl");
        std::fs::write(
            &jsonl,
            "{\"time\":\"2026-12-10T11:59:00Z\",\"ip\":\"198.51.100.9\"}\n",
        )
        .unwrap();
        let engine = DetectionEngine::new(fixed_now());
        engine.register_table_path("ev", &jsonl).await.unwrap();

        let rule = DetectionRule {
            kind: "Rule".into(),
            name: "missing_lookup".into(),
            mode: RuleMode::Scheduled,
            severity: Severity::Low,
            mitre_attack: vec![],
            mitre_atlas: vec![],
            mitre_version: None,
            description: "Missing lookup yields NULL".into(),
            false_positives: vec![],
            query: "SELECT system.lakewatch.lookup('nonexistent', ip, 'tag') AS tag FROM ev".into(),
            enabled: true,
            ..Default::default()
        };
        let alerts = engine.execute_rule(&rule).await.unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].fields["tag"], serde_json::Value::Null);
    }

    #[tokio::test]
    async fn pipe_compiler_executes_set_ops_and_qualify() {
        let tmp = TempDir::new().unwrap();
        let jsonl = tmp.path().join("ev.jsonl");
        std::fs::write(
            &jsonl,
            concat!(
                r#"{"time":"2026-12-10T11:58:00Z","principal_email":"a@example.test","outcome":"DENY","score":10}"#,
                "\n",
                r#"{"time":"2026-12-10T11:59:00Z","principal_email":"a@example.test","outcome":"DENY","score":90}"#,
                "\n",
                r#"{"time":"2026-12-10T11:59:30Z","principal_email":"b@example.test","outcome":"ALLOW","score":50}"#,
                "\n",
            ),
        )
        .unwrap();

        let engine = DetectionEngine::new(fixed_now());
        engine.register_table_path("ev", &jsonl).await.unwrap();

        let qualify_rule = DetectionRule {
            name: "qualify_latest".into(),
            mode: RuleMode::Scheduled,
            severity: Severity::High,
            query: r#"
                FROM ev
                |> EXTEND ROW_NUMBER() OVER (PARTITION BY principal_email ORDER BY score DESC) AS rn
                |> QUALIFY rn = 1
                |> ORDER BY principal_email ASC
            "#
            .into(),
            ..Default::default()
        };
        let q_alerts = engine.execute_rule(&qualify_rule).await.unwrap();
        assert_eq!(q_alerts.len(), 2);
        assert_eq!(q_alerts[0].fields["score"], serde_json::json!(90));

        let qualify_inline = DetectionRule {
            name: "qualify_inline_window".into(),
            mode: RuleMode::Scheduled,
            severity: Severity::High,
            query: r#"
                FROM ev
                |> QUALIFY ROW_NUMBER() OVER (PARTITION BY principal_email ORDER BY score DESC) = 1
                |> ORDER BY principal_email ASC
            "#
            .into(),
            ..Default::default()
        };
        let qi_alerts = engine.execute_rule(&qualify_inline).await.unwrap();
        assert_eq!(qi_alerts.len(), 2);
        assert_eq!(qi_alerts[0].fields["score"], serde_json::json!(90));

        let union_rule = DetectionRule {
            name: "union_branches".into(),
            mode: RuleMode::Scheduled,
            severity: Severity::Medium,
            query: r#"
                FROM ev
                |> WHERE outcome = 'DENY'
                |> SELECT principal_email
                |> UNION ALL SELECT principal_email FROM ev WHERE outcome = 'ALLOW'
            "#
            .into(),
            ..Default::default()
        };
        assert_eq!(engine.execute_rule(&union_rule).await.unwrap().len(), 3);

        let except_rule = DetectionRule {
            name: "except_allow".into(),
            mode: RuleMode::Scheduled,
            severity: Severity::Medium,
            query: r#"
                FROM ev
                |> SELECT principal_email
                |> EXCEPT (FROM ev |> WHERE outcome = 'ALLOW' |> SELECT principal_email)
            "#
            .into(),
            ..Default::default()
        };
        let ex_alerts = engine.execute_rule(&except_rule).await.unwrap();
        assert_eq!(ex_alerts.len(), 1);
        assert_eq!(ex_alerts[0].principal.as_deref(), Some("a@example.test"));

        let intersect_rule = DetectionRule {
            name: "intersect_allow".into(),
            mode: RuleMode::Scheduled,
            severity: Severity::Low,
            query: r#"
                FROM ev
                |> SELECT principal_email
                |> INTERSECT SELECT principal_email FROM ev WHERE outcome = 'ALLOW'
            "#
            .into(),
            ..Default::default()
        };
        let in_alerts = engine.execute_rule(&intersect_rule).await.unwrap();
        assert_eq!(in_alerts.len(), 1);
        assert_eq!(in_alerts[0].principal.as_deref(), Some("b@example.test"));
    }

    #[tokio::test]
    async fn suppression_deduplication_and_sarif_export_work() {
        let tmp = TempDir::new().unwrap();
        let jsonl = tmp.path().join("ev.jsonl");
        std::fs::write(
            &jsonl,
            concat!(
                r#"{"time":"2026-12-10T11:50:00Z","principal_email":"a@example.test","source_ip":"198.51.100.1","trace_id":"t1"}"#,
                "\n",
                r#"{"time":"2026-12-10T11:52:00Z","principal_email":"a@example.test","source_ip":"198.51.100.1","trace_id":"t2"}"#,
                "\n",
                r#"{"time":"2026-12-10T11:58:00Z","principal_email":"a@example.test","source_ip":"198.51.100.1","trace_id":"t3"}"#,
                "\n",
            ),
        )
        .unwrap();

        let engine = DetectionEngine::new(fixed_now());
        engine.register_table_path("ev", &jsonl).await.unwrap();

        let mut rule: DetectionRule = serde_saphyr::from_str(
            r#"
name: dedup_and_meta
mode: scheduled
severity: HIGH
fidelity: HIGH
category: AI_AGENT_ABUSE
objective: Execution
runbook: https://docs.example.test/runbooks/agent
deduplication: true
deduplication_time_window: 5m
description: Dedup within 5m per principal/ip
query: FROM ev |> SELECT time, principal_email, source_ip, trace_id
"#,
        )
        .unwrap();
        // Suppressed when suppress_until_time > engine.now()
        rule.suppress_until_time = Some(fixed_now() + Duration::minutes(10));
        assert!(engine.execute_rule(&rule).await.unwrap().is_empty());

        // Active when suppress_until_time <= engine.now()
        rule.suppress_until_time = Some(fixed_now() - Duration::minutes(1));
        let alerts = engine.execute_rule(&rule).await.unwrap();
        // t1 (11:50) kept, t2 (11:52, +2m < 5m) suppressed by dedup, t3 (11:58, +8m >= 5m) kept
        assert_eq!(alerts.len(), 2);
        assert_eq!(alerts[0].fidelity.as_deref(), Some("HIGH"));
        assert_eq!(alerts[0].category.as_deref(), Some("AI_AGENT_ABUSE"));

        let sarif_raw = render_sarif(&alerts).unwrap();
        let sarif: serde_json::Value = serde_json::from_str(&sarif_raw).unwrap();
        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(
            sarif["runs"][0]["tool"]["driver"]["name"],
            "lakewatch-local"
        );
        assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 2);
        assert_eq!(sarif["runs"][0]["results"][0]["level"], "error");
        assert_eq!(
            sarif["runs"][0]["tool"]["driver"]["rules"][0]["helpUri"],
            "https://docs.example.test/runbooks/agent"
        );

        let bad_window_rule = DetectionRule {
            name: "bad_dedup_win".into(),
            deduplication_time_window: Some("0s".into()),
            query: "SELECT * FROM ev".into(),
            ..Default::default()
        };
        assert!(validate_rule_query(&bad_window_rule, &BuiltinPipeSqlCompiler).is_err());
    }

    #[cfg(feature = "pipesql")]
    #[tokio::test]
    async fn pipesql_core_compiler_executes_databricks_pipe_query() {
        let tmp = TempDir::new().unwrap();
        let jsonl = tmp.path().join("ev.jsonl");
        std::fs::write(
            &jsonl,
            concat!(
                r#"{"time":"2026-12-10T11:59:00Z","principal_email":"a@example.test","policy_outcome":"DENY"}"#,
                "\n",
                r#"{"time":"2026-12-10T11:59:10Z","principal_email":"a@example.test","policy_outcome":"DENY"}"#,
                "\n",
                r#"{"time":"2026-12-10T11:59:20Z","principal_email":"b@example.test","policy_outcome":"ALLOW"}"#,
                "\n",
            ),
        )
        .unwrap();

        let engine = DetectionEngine::with_compiler(fixed_now(), Arc::new(PipesqlCoreCompiler));
        engine.register_table_path("ev", &jsonl).await.unwrap();

        let rule = DetectionRule {
            name: "pipesql_parity".into(),
            mode: RuleMode::Scheduled,
            severity: Severity::High,
            query: r#"
                FROM ev
                |> WHERE policy_outcome = 'DENY' AND time >= TIMERANGE_NOW() - INTERVAL 5 MINUTE
                |> AGGREGATE COUNT(*) AS deny_count GROUP BY principal_email
                |> WHERE deny_count >= 2
            "#
            .into(),
            ..Default::default()
        };
        let alerts = engine.execute_rule(&rule).await.unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].principal.as_deref(), Some("a@example.test"));
        assert_eq!(alerts[0].fields["deny_count"], serde_json::json!(2));
    }

    proptest! {
        #[test]
        fn pipe_compiler_cidr_and_duration_never_panic(
            query_input in "\\PC{0,256}",
            ip_input in "\\PC{0,64}",
            cidr_input in "\\PC{0,64}",
            dur_input in "\\PC{0,32}"
        ) {
            let compiler = BuiltinPipeSqlCompiler;
            let _ = compiler.compile_to_datafusion(&query_input);
            let _ = ip_matches_cidr(&ip_input, &cidr_input);
            let _ = parse_duration_str(&dur_input);
        }
    }
}
