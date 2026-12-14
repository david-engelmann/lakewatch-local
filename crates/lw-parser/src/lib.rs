//! Lakewatch YAML custom parser validator and JSONL classifier.
//!
//! ```
//! use lw_parser::{validate_parser_yaml, ParserPipeline};
//!
//! let yaml = "name: demo\ntime:\n  coalesce:\n    - path: ts\n      time_formats: [\"#rfc3339\"]\nfields:\n  - name: src_ip\n    type: STRING\n    observables: [ip]\n";
//! let spec = validate_parser_yaml(yaml).unwrap();
//! let report = ParserPipeline::new(vec![spec])
//!     .parse_jsonl_str(r#"{"ts":"2026-12-10T12:00:00Z","src_ip":"198.51.100.7"}"#, "demo.jsonl");
//! assert_eq!(report.matched_count, 1);
//! assert_eq!(report.matched_rows[0].lw_observables.ip_addresses, vec!["198.51.100.7"]);
//! ```

pub mod classifier;
pub mod observables;
pub mod parquet_io;
pub mod schema;
pub mod validator;

pub use classifier::ParserPipeline;
pub use observables::{extract_observables, normalize_observable};
pub use parquet_io::{
    parser_arrow_schema, rows_to_record_batch, write_parsed_jsonl, write_parsed_parquet,
};
pub use schema::{
    ArrayElementSpec, FieldSpec, FieldType, MatchCondition, ObservableType, ParserSpec,
    TimeSourceSpec, TimeSpec, ValidationRule, VariantKeyMatchers, VariantObservableRule,
};
pub use validator::{
    load_parser_file, validate_field_names, validate_parser_yaml, ParserValidationError,
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub const MAX_PARSER_BYTES: usize = 256 * 1024;
pub const MAX_DECLARED_FIELDS: usize = 512;
pub const RESERVED_COLUMNS: [&str; 5] = [
    "time",
    "_lw_source_file",
    "lw_id",
    "lw_meta",
    "lw_observables",
];

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LwObservables {
    pub ip_addresses: Vec<String>,
    pub hostnames: Vec<String>,
    pub emails: Vec<String>,
    pub urls: Vec<String>,
    pub file_hashes: Vec<String>,
    pub mitre_attack_technique_ids: Vec<String>,
    /// Extended Lakewatch Beta observable types (e.g., `username`, `actor_id`, `trace_id`, `aws_arn`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub other: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LwMeta {
    pub parser_name: String,
    pub ingested_at: DateTime<Utc>,
    pub cribl_unwrapped: bool,
    pub line_number: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParsedRow {
    pub time: DateTime<Utc>,
    #[serde(rename = "_lw_source_file")]
    pub lw_source_file: String,
    pub lw_id: String,
    pub lw_meta: LwMeta,
    pub lw_observables: LwObservables,
    #[serde(flatten)]
    pub fields: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnmatchedRow {
    pub line_number: usize,
    pub reason: String,
    pub raw: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParseReport {
    pub matched_count: usize,
    pub unmatched_count: usize,
    pub per_parser_counts: BTreeMap<String, usize>,
    pub matched_rows: Vec<ParsedRow>,
    pub unmatched_rows: Vec<UnmatchedRow>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
    use proptest::prelude::*;
    use std::fs::File;
    use tempfile::NamedTempFile;

    const BASE_PARSER: &str = r##"
description: Test parser using official Lakewatch coalesce & scan_for_observables syntax
time:
  coalesce:
    - path: start_time
      time_formats: ["#rfc3339"]
fields:
  - name: trace_id
    type: STRING
    required: true
    observables: [trace_id]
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
    validate:
      in: ["ALLOW", "DENY", "ASK"]
  - name: payload_truncated
    type: BOOLEAN
  - name: extra
    type: VARIANT
    scan_for_observables:
      ip:
        equals: [remote_ip]
      email:
        ends_with: [_email]
      url:
        ends_with: [_url]
"##;

    #[test]
    fn rejects_reserved_and_duplicate_fields() {
        assert!(matches!(
            validate_field_names(&["trace_id", "lw_observables"]),
            Err(ParserValidationError::ReservedColumn(_))
        ));
        assert!(matches!(
            validate_field_names(&["Trace_Id", "trace_id"]),
            Err(ParserValidationError::DuplicateField(_))
        ));
        assert!(validate_field_names(&["trace_id", "span_id"]).is_ok());
    }

    #[test]
    fn enforces_256kib_and_time_block_and_512_fields() {
        let oversized = format!(
            "name: big\ntime:\n  coalesce:\n    - path: ts\nfields: []\n# {}",
            "a".repeat(MAX_PARSER_BYTES)
        );
        assert!(matches!(
            validate_parser_yaml(&oversized),
            Err(ParserValidationError::DocumentTooLarge(_))
        ));

        let no_time = "name: no_time\nfields:\n  - name: a\n    type: STRING\n";
        assert!(matches!(
            validate_parser_yaml(no_time),
            Err(ParserValidationError::MissingTimeBlock)
        ));

        let mut many_fields = String::from(
            "name: many\ntime:\n  coalesce:\n    - path: ts\nfields:\n  - name: root\n    type: STRUCT\n    fields:\n",
        );
        for i in 0..512 {
            many_fields.push_str(&format!("      - name: f_{i}\n        type: STRING\n"));
        }
        assert!(matches!(
            validate_parser_yaml(&many_fields),
            Err(ParserValidationError::TooManyFields(513))
        ));

        let dup_nested = r#"
name: dup_nested
time:
  coalesce:
    - path: ts
fields:
  - name: meta
    type: STRUCT
    fields:
      - name: Foo
        type: STRING
      - name: foo
        type: STRING
"#;
        assert!(matches!(
            validate_parser_yaml(dup_nested),
            Err(ParserValidationError::DuplicateField(_))
        ));

        let reserved_mixed = r#"
name: reserved_mixed
time:
  coalesce:
    - path: ts
fields:
  - name: LW_Meta
    type: STRING
"#;
        assert!(matches!(
            validate_parser_yaml(reserved_mixed),
            Err(ParserValidationError::ReservedColumn(_))
        ));
    }

    #[test]
    fn cribl_raw_unwrapping_and_strict_unmatched_routing() {
        let spec = validate_parser_yaml(BASE_PARSER).expect("valid parser");
        let pipeline = ParserPipeline::new(vec![spec]);

        let jsonl = concat!(
            r#"{"_raw":"{\"start_time\":\"2026-12-10T11:58:00Z\",\"trace_id\":\"t-1\",\"resource\":{\"principal_email\":\"Agent@Example.COM\"},\"attributes\":{\"client_ip\":\"198.51.100.42\",\"outcome\":\"DENY\"},\"payload_truncated\":false}"}"#,
            "\n",
            r#"{"start_time":"2026-12-10T11:58:00Z","attributes":{"outcome":"ALLOW"}}"#,
            "\n",
            r#"{"start_time":"2026-12-10T11:58:00Z","trace_id":"t-2","payload_truncated":"false"}"#,
            "\n",
            r#"{"start_time":"2026-12-10T11:58:00Z","trace_id":"t-3","attributes":{"outcome":"UNKNOWN"}}"#,
            "\n"
        );

        let report = pipeline.parse_jsonl_str(jsonl, "sample.jsonl");
        assert_eq!(report.matched_count, 1);
        assert_eq!(report.unmatched_count, 3);
        let row = &report.matched_rows[0];
        assert!(row.lw_meta.cribl_unwrapped);
        assert_eq!(
            row.lw_observables.emails,
            vec!["agent@example.com".to_string()]
        );
        assert_eq!(
            row.lw_observables.ip_addresses,
            vec!["198.51.100.42".to_string()]
        );
        assert_eq!(
            row.lw_observables.other.get("trace_id"),
            Some(&vec!["t-1".to_string()])
        );
    }

    #[test]
    fn first_match_classification_and_variant_observables_and_parquet_roundtrip() {
        let p1 = validate_parser_yaml(
            r##"
name: special_parser
match_conditions:
  - path: event_kind
    equals: special
time:
  coalesce:
    - path: ts
      time_formats: ["#unix"]
fields:
  - name: event_id
    type: STRING
    required: true
"##,
        )
        .unwrap();

        let p2 = validate_parser_yaml(BASE_PARSER).unwrap();
        let pipeline = ParserPipeline::new(vec![p1, p2.clone()]);

        let jsonl = concat!(
            r#"{"event_kind":"special","ts":1796903880000,"event_id":"sp-1"}"#,
            "\n",
            r#"{"start_time":"2026-12-10T11:58:00Z","trace_id":"t-9","resource":{"principal_email":"b@example.test"},"attributes":{"client_ip":"2001:db8:0:0::1","outcome":"ALLOW"},"extra":{"nested":{"remote_ip":"192.0.2.10","admin_email":"A@EXAMPLE.TEST","callback_url":"https://evil.example/cb"},"arr":[{"backup_email":"b@example.test"}]}}"#,
            "\n"
        );

        let report = pipeline.parse_jsonl_str(jsonl, "multi.jsonl");
        assert_eq!(report.matched_count, 2);
        assert_eq!(report.unmatched_count, 0);
        assert_eq!(report.per_parser_counts.get("special_parser"), Some(&1));
        assert_eq!(report.per_parser_counts.get("unnamed_parser"), Some(&1));

        assert!(report.matched_rows[0]
            .lw_observables
            .ip_addresses
            .is_empty());

        let obs = &report.matched_rows[1].lw_observables;
        assert_eq!(obs.ip_addresses, vec!["192.0.2.10", "2001:db8::1"]);
        assert_eq!(obs.emails, vec!["a@example.test", "b@example.test"]);
        assert_eq!(obs.urls, vec!["https://evil.example/cb"]);

        let tmp = NamedTempFile::new().unwrap();
        write_parsed_parquet(&p2, &[report.matched_rows[1].clone()], tmp.path()).unwrap();
        let file = File::open(tmp.path()).unwrap();
        let reader = ParquetRecordBatchReaderBuilder::try_new(file)
            .unwrap()
            .build()
            .unwrap();
        let batches: Vec<_> = reader.map(|r| r.unwrap()).collect();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].num_rows(), 1);
        assert!(batches[0]
            .schema()
            .field_with_name("lw_observables")
            .is_ok());
    }

    #[test]
    fn rejects_empty_field_names_and_handles_empty_parquet_and_epoch_s_rounding() {
        let empty_field_yaml = r#"
name: bad_field
time:
  sources:
    - path: ts
fields:
  - name: "   "
    type: STRING
"#;
        assert!(matches!(
            validate_parser_yaml(empty_field_yaml),
            Err(ParserValidationError::EmptyFieldName)
        ));

        let empty_nested_yaml = r#"
name: bad_nested
time:
  sources:
    - path: ts
fields:
  - name: parent
    type: STRUCT
    fields:
      - name: ""
        type: STRING
"#;
        assert!(matches!(
            validate_parser_yaml(empty_nested_yaml),
            Err(ParserValidationError::EmptyFieldName)
        ));

        let spec = validate_parser_yaml(BASE_PARSER).unwrap();
        let tmp = NamedTempFile::new().unwrap();
        write_parsed_parquet(&spec, &[], tmp.path()).unwrap();
        let file = File::open(tmp.path()).unwrap();
        let reader = ParquetRecordBatchReaderBuilder::try_new(file)
            .unwrap()
            .build()
            .unwrap();
        let batches: Vec<_> = reader.map(|r| r.unwrap()).collect();
        let total_rows: usize = batches.iter().map(|b| b.num_rows()).sum();
        assert_eq!(total_rows, 0);

        let epoch_spec = validate_parser_yaml(
            r#"
name: epoch_test
time:
  sources:
    - path: ts
      format: epoch_s
fields:
  - name: id
    type: STRING
    required: true
"#,
        )
        .unwrap();
        let pipeline = ParserPipeline::new(vec![epoch_spec]);
        let report =
            pipeline.parse_jsonl_str(r#"{"ts":1700000000.9999999999,"id":"e1"}"#, "e.jsonl");
        assert_eq!(report.matched_count, 1);
        assert_eq!(report.matched_rows[0].time.timestamp(), 1_700_000_001);
        assert_eq!(report.matched_rows[0].time.timestamp_subsec_nanos(), 0);
    }

    #[test]
    fn supports_contains_any_unix_units_java_dates_regexp_smallint_and_copy_event() {
        let yaml = r##"
description: Extended parser features
time:
  coalesce:
    - path: epoch_ms
      time_formats: ["epoch_ms"]
    - path: java_ts
      time_formats: ["yyyy-MM-dd HH:mm:ss"]
    - path: msg
      regexp: "ts=([0-9T:\\-]+Z)"
      match_group_index: 1
      time_formats: ["#rfc3339"]
fields:
  - name: raw_line
    type: STRING
    copy_event: whole
  - name: status_code
    type: SMALLINT
  - name: tool_names
    type: ARRAY
    element:
      type: STRING
  - name: meta
    type: VARIANT
    fields:
      - name: action
        type: STRING
        validate:
          contains_any: ["ALLOW", "DENY"]
"##;
        let spec = validate_parser_yaml(yaml).unwrap();
        let pipeline = ParserPipeline::new(vec![spec]);

        let ok_ms = r#"{"epoch_ms":1700000000500,"status_code":200,"tool_names":["read","write"],"meta":{"action":"POLICY_ALLOW"}}"#;
        let ok_java = r#"{"java_ts":"2026-12-10 11:55:00","status_code":-32768,"tool_names":["exec"],"meta":{"action":"POLICY_DENY"}}"#;
        let ok_regex_ts = r#"{"msg":"logged ts=2026-12-10T11:56:00Z ok","status_code":201,"meta":{"action":"ALLOW"}}"#;
        let bad_smallint =
            r#"{"epoch_ms":1700000000000,"status_code":40000,"meta":{"action":"ALLOW"}}"#;
        let bad_contains =
            r#"{"epoch_ms":1700000000000,"status_code":1,"meta":{"action":"MAYBE"}}"#;

        let report = pipeline.parse_jsonl_str(
            &format!("{ok_ms}\n{ok_java}\n{ok_regex_ts}\n{bad_smallint}\n{bad_contains}\n"),
            "ext.jsonl",
        );
        assert_eq!(report.matched_count, 3);
        assert_eq!(report.unmatched_count, 2);
        assert_eq!(
            report.matched_rows[0].time.to_rfc3339(),
            "2023-11-14T22:13:20.500+00:00"
        );
        assert_eq!(
            report.matched_rows[0].fields["raw_line"]["meta"]["action"],
            "POLICY_ALLOW"
        );
        assert_eq!(
            report.matched_rows[1].time.to_rfc3339(),
            "2026-12-10T11:55:00+00:00"
        );
        assert_eq!(report.matched_rows[1].fields["status_code"], -32768);
        assert_eq!(
            report.matched_rows[2].time.to_rfc3339(),
            "2026-12-10T11:56:00+00:00"
        );
        assert_eq!(report.matched_rows[2].fields["status_code"], 201);

        let us_spec = validate_parser_yaml(
            "name: us_ns\ntime:\n  coalesce:\n    - path: ts_us\n      time_formats: [\"#unix\"]\n    - path: ts_ns\n      time_formats: [\"epoch_ns\"]\nfields: []\n",
        )
        .unwrap();
        let us_report = ParserPipeline::new(vec![us_spec]).parse_jsonl_str(
            "{\"ts_us\":1700000000000000}\n{\"ts_ns\":1700000000000000000}\n",
            "u.jsonl",
        );
        assert_eq!(us_report.matched_count, 2);
        assert_eq!(us_report.matched_rows[0].time.timestamp(), 1_700_000_000);
        assert_eq!(us_report.matched_rows[1].time.timestamp(), 1_700_000_000);
    }

    #[test]
    fn normalizes_and_deduplicates_observables_and_extended_other() {
        let yaml = r##"
name: obs_norm
time:
  coalesce:
    - path: ts
      time_formats: ["#rfc3339"]
fields:
  - name: ips
    type: ARRAY
    element:
      type: STRING
      observables: [ip]
  - name: url_val
    type: STRING
    observables: [url]
  - name: hash_val
    type: STRING
    observables: [hash]
  - name: technique
    type: STRING
    observables: [mitre_attack_technique_id]
  - name: actor
    type: STRING
    observables: [actor_id]
"##;
        let spec = validate_parser_yaml(yaml).unwrap();
        let pipeline = ParserPipeline::new(vec![spec]);
        let line = r#"{"ts":"2026-12-10T12:00:00Z","ips":["198.51.100.1","198.51.100.1","2001:0DB8::1"],"url_val":"HTTPS://Example.COM/Path","hash_val":"ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789","technique":"t1059.001","actor":"svc-agent-01"}"#;
        let report = pipeline.parse_jsonl_str(line, "obs.jsonl");
        assert_eq!(report.matched_count, 1);
        let obs = &report.matched_rows[0].lw_observables;
        assert_eq!(obs.ip_addresses, vec!["198.51.100.1", "2001:db8::1"]);
        assert_eq!(obs.urls, vec!["https://example.com/Path"]);
        assert_eq!(
            obs.file_hashes,
            vec!["abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"]
        );
        assert_eq!(obs.mitre_attack_technique_ids, vec!["T1059.001"]);
        assert_eq!(
            obs.other.get("actor_id"),
            Some(&vec!["svc-agent-01".to_string()])
        );
    }

    #[test]
    fn routes_invalid_regex_in_and_missing_required_to_unmatched() {
        let yaml = r##"
name: strict_val
time:
  coalesce:
    - path: ts
      time_formats: ["#rfc3339"]
fields:
  - name: session_id
    type: STRING
    required: true
    validate:
      regex: "^sess-[0-9]+$"
  - name: env
    type: STRING
    validate:
      in: ["prod", "staging"]
"##;
        let spec = validate_parser_yaml(yaml).unwrap();
        let pipeline = ParserPipeline::new(vec![spec]);
        let input = concat!(
            "{\"ts\":\"2026-12-10T12:00:00Z\",\"session_id\":\"sess-42\",\"env\":\"prod\"}\n",
            "{\"ts\":\"2026-12-10T12:00:00Z\",\"env\":\"prod\"}\n",
            "{\"ts\":\"2026-12-10T12:00:00Z\",\"session_id\":\"bad\",\"env\":\"prod\"}\n",
            "{\"ts\":\"2026-12-10T12:00:00Z\",\"session_id\":\"sess-99\",\"env\":\"dev\"}\n",
        );
        let report = pipeline.parse_jsonl_str(input, "strict.jsonl");
        assert_eq!(report.matched_count, 1);
        assert_eq!(report.unmatched_count, 3);
    }

    #[test]
    fn first_match_wins_across_multiple_parsers_with_counts_and_deterministic_id() {
        let p_first = validate_parser_yaml(
            r##"
name: first_parser
match_conditions:
  - path: kind
    equals: "agent"
time:
  coalesce:
    - path: ts
      time_formats: ["#rfc3339"]
fields:
  - name: kind
    type: STRING
"##,
        )
        .unwrap();
        let p_second = validate_parser_yaml(
            r##"
name: fallback_parser
time:
  coalesce:
    - path: ts
      time_formats: ["#rfc3339"]
fields:
  - name: kind
    type: STRING
"##,
        )
        .unwrap();
        let pipeline = ParserPipeline::new(vec![p_first, p_second]);
        let input = "{\"ts\":\"2026-12-10T12:00:00Z\",\"kind\":\"agent\"}\n{\"ts\":\"2026-12-10T12:01:00Z\",\"kind\":\"gateway\"}\n";
        let r1 = pipeline.parse_jsonl_str(input, "multi.jsonl");
        let r2 = pipeline.parse_jsonl_str(input, "multi.jsonl");
        assert_eq!(r1.matched_count, 2);
        assert_eq!(r1.per_parser_counts.get("first_parser"), Some(&1));
        assert_eq!(r1.per_parser_counts.get("fallback_parser"), Some(&1));
        assert_eq!(r1.matched_rows[0].lw_id, r2.matched_rows[0].lw_id);
        assert_ne!(r1.matched_rows[0].lw_id, r1.matched_rows[1].lw_id);
    }

    proptest! {
        #[test]
        fn parser_validator_and_classifier_never_panic(
            yaml_input in "\\PC{0,256}",
            jsonl_input in "\\PC{0,256}",
            obs_input in "\\PC{0,128}"
        ) {
            let _ = validate_parser_yaml(&yaml_input);
            let _ = normalize_observable(ObservableType::Ip, &obs_input);
            let _ = normalize_observable(ObservableType::Hostname, &obs_input);
            let _ = normalize_observable(ObservableType::Url, &obs_input);
            let _ = normalize_observable(ObservableType::Email, &obs_input);

            if let Ok(spec) = validate_parser_yaml(BASE_PARSER) {
                let pipeline = ParserPipeline::new(vec![spec]);
                let report = pipeline.parse_jsonl_str(&jsonl_input, "fuzz.jsonl");
                assert_eq!(report.matched_count, report.matched_rows.len());
                assert_eq!(report.unmatched_count, report.unmatched_rows.len());
            }
        }
    }
}
