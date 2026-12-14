use crate::pipe_sql::{BuiltinPipeSqlCompiler, PipeSqlCompiler};
use crate::rule::{Alert, DetectionRule, RuleMode};
use crate::udf::{CidrMatchUdf, LakewatchLookupUdf, LookupRegistry, LookupTable, TimerangeNowUdf};
use crate::EngineError;
use chrono::{DateTime, Utc};
use datafusion::arrow::array::{
    Array, ArrayRef, BooleanArray, BooleanBuilder, Float32Array, Float64Array, Float64Builder,
    Int32Array, Int64Array, Int64Builder, LargeListArray, ListArray, RecordBatchReader,
    StringBuilder, StructArray, TimestampMicrosecondArray, TimestampMicrosecondBuilder,
    UInt32Array, UInt64Array,
};
use datafusion::arrow::datatypes::{DataType, Field, Schema, TimeUnit};
use datafusion::arrow::record_batch::RecordBatch;
use datafusion::datasource::MemTable;
use datafusion::logical_expr::ScalarUDF;
use datafusion::parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use datafusion::prelude::{ParquetReadOptions, SessionContext};
use lw_parser::{rows_to_record_batch, ParsedRow, ParserSpec};
use regex::Regex;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Embedded Apache DataFusion detection runtime for Databricks Lakewatch rules.
pub struct DetectionEngine {
    ctx: SessionContext,
    now: DateTime<Utc>,
    lookups: Arc<LookupRegistry>,
    compiler: Arc<dyn PipeSqlCompiler>,
}

impl DetectionEngine {
    pub fn new(now: DateTime<Utc>) -> Self {
        Self::with_compiler(now, Arc::new(BuiltinPipeSqlCompiler))
    }

    pub fn with_compiler(now: DateTime<Utc>, compiler: Arc<dyn PipeSqlCompiler>) -> Self {
        let ctx = SessionContext::new();
        let lookups = Arc::new(LookupRegistry::default());

        ctx.register_udf(ScalarUDF::from(TimerangeNowUdf::new(now)));
        ctx.register_udf(ScalarUDF::from(LakewatchLookupUdf::new(Arc::clone(
            &lookups,
        ))));
        ctx.register_udf(ScalarUDF::from(CidrMatchUdf::new()));

        Self {
            ctx,
            now,
            lookups,
            compiler,
        }
    }

    pub fn now(&self) -> DateTime<Utc> {
        self.now
    }

    pub fn register_lookup_csv(&self, name: &str, path: &Path) -> Result<(), EngineError> {
        let table = LookupTable::from_csv_path(path)?;
        self.lookups.insert(name, table);
        Ok(())
    }

    pub fn register_lookup_parquet(&self, name: &str, path: &Path) -> Result<(), EngineError> {
        let table = LookupTable::from_parquet_path(path)?;
        self.lookups.insert(name, table);
        Ok(())
    }

    pub fn register_lookup_path(&self, name: &str, path: &Path) -> Result<(), EngineError> {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ext == "parquet" {
            self.register_lookup_parquet(name, path)
        } else {
            self.register_lookup_csv(name, path)
        }
    }

    pub fn register_parsed_rows(
        &self,
        table_name: &str,
        parser: &ParserSpec,
        rows: &[ParsedRow],
    ) -> Result<(), EngineError> {
        let batch = rows_to_record_batch(parser, rows)
            .map_err(|e| EngineError::Runtime(format!("failed to build RecordBatch: {e}")))?;
        let schema = batch.schema();
        let mem = MemTable::try_new(schema, vec![vec![batch]])
            .map_err(|e| EngineError::Runtime(e.to_string()))?;
        self.ctx
            .register_table(table_name, Arc::new(mem))
            .map_err(|e| EngineError::Runtime(e.to_string()))?;
        Ok(())
    }

    /// Register a local Parquet file, Parquet directory, local Delta table (`_delta_log`), or JSONL file.
    pub async fn register_table_path(
        &self,
        table_name: &str,
        path: &Path,
    ) -> Result<(), EngineError> {
        if path.is_dir() {
            let delta_log = path.join("_delta_log");
            if delta_log.is_dir() {
                return self.register_delta_table(table_name, path, &delta_log);
            }
            let path_str = path
                .to_str()
                .ok_or_else(|| EngineError::Runtime("non-UTF8 directory path".into()))?;
            self.ctx
                .register_parquet(table_name, path_str, ParquetReadOptions::default())
                .await
                .map_err(|e| {
                    EngineError::Runtime(format!("failed to register parquet dir: {e}"))
                })?;
            return Ok(());
        }

        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        if ext == "parquet" {
            let path_str = path
                .to_str()
                .ok_or_else(|| EngineError::Runtime("non-UTF8 parquet path".into()))?;
            self.ctx
                .register_parquet(table_name, path_str, ParquetReadOptions::default())
                .await
                .map_err(|e| EngineError::Runtime(format!("failed to register parquet: {e}")))?;
            Ok(())
        } else if ext == "jsonl" || ext == "ndjson" || ext == "json" {
            self.register_jsonl_file(table_name, path)
        } else {
            Err(EngineError::Runtime(format!(
                "unsupported table format for {}",
                path.display()
            )))
        }
    }

    fn register_delta_table(
        &self,
        table_name: &str,
        table_dir: &Path,
        delta_log: &Path,
    ) -> Result<(), EngineError> {
        let mut log_files: Vec<PathBuf> = std::fs::read_dir(delta_log)
            .map_err(|e| EngineError::Runtime(format!("failed to read _delta_log: {e}")))?
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| {
                p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("json"))
            })
            .collect();
        log_files.sort();

        let mut active_files = BTreeSet::new();
        for log_file in log_files {
            let raw = std::fs::read_to_string(&log_file)
                .map_err(|e| EngineError::Runtime(format!("failed to read delta log: {e}")))?;
            for line in raw.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let val: Value = serde_json::from_str(trimmed).map_err(|e| {
                    EngineError::Runtime(format!("invalid delta log action JSON: {e}"))
                })?;
                if let Some(p) = val
                    .get("add")
                    .and_then(|a| a.get("path"))
                    .and_then(|v| v.as_str())
                {
                    active_files.insert(p.to_string());
                }
                if let Some(p) = val
                    .get("remove")
                    .and_then(|r| r.get("path"))
                    .and_then(|v| v.as_str())
                {
                    active_files.remove(p);
                }
            }
        }

        if active_files.is_empty() {
            return Err(EngineError::Runtime(format!(
                "delta table {} has no active parquet files",
                table_dir.display()
            )));
        }

        let mut batches = Vec::new();
        let mut schema = None;
        for rel_path in active_files {
            let full_path = table_dir.join(&rel_path);
            let file = File::open(&full_path).map_err(|e| {
                EngineError::Runtime(format!(
                    "failed to open delta parquet {}: {e}",
                    full_path.display()
                ))
            })?;
            let reader = ParquetRecordBatchReaderBuilder::try_new(file)
                .map_err(|e| EngineError::Runtime(e.to_string()))?
                .build()
                .map_err(|e| EngineError::Runtime(e.to_string()))?;
            if schema.is_none() {
                schema = Some(reader.schema());
            }
            for batch in reader {
                batches.push(batch.map_err(|e| EngineError::Runtime(e.to_string()))?);
            }
        }

        let schema = schema.ok_or_else(|| EngineError::Runtime("empty delta table".into()))?;
        let mem = MemTable::try_new(schema, vec![batches])
            .map_err(|e| EngineError::Runtime(e.to_string()))?;
        self.ctx
            .register_table(table_name, Arc::new(mem))
            .map_err(|e| EngineError::Runtime(e.to_string()))?;
        Ok(())
    }

    fn register_jsonl_file(&self, table_name: &str, path: &Path) -> Result<(), EngineError> {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            EngineError::Runtime(format!("failed to read JSONL {}: {e}", path.display()))
        })?;
        let mut objects: Vec<Map<String, Value>> = Vec::new();
        let mut col_types: BTreeMap<String, JsonColKind> = BTreeMap::new();

        for (idx, line) in raw.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let val: Value = serde_json::from_str(trimmed).map_err(|e| {
                EngineError::Runtime(format!(
                    "invalid JSON on line {} of {}: {e}",
                    idx + 1,
                    path.display()
                ))
            })?;
            let obj = val.as_object().ok_or_else(|| {
                EngineError::Runtime(format!("expected JSON object on line {}", idx + 1))
            })?;
            for (k, v) in obj {
                if v.is_null() {
                    continue;
                }
                let kind = infer_json_col_kind(k, v);
                col_types
                    .entry(k.clone())
                    .and_modify(|existing| *existing = merge_col_kinds(*existing, kind))
                    .or_insert(kind);
            }
            objects.push(obj.clone());
        }

        let fields: Vec<Field> = col_types
            .iter()
            .map(|(name, kind)| Field::new(name, kind.to_arrow_type(), true))
            .collect();
        let schema = Arc::new(Schema::new(fields));

        let mut columns: Vec<ArrayRef> = Vec::with_capacity(col_types.len());
        for (col_name, kind) in &col_types {
            columns.push(build_jsonl_column(&objects, col_name, *kind));
        }

        let batch = RecordBatch::try_new_with_options(
            Arc::clone(&schema),
            columns,
            &datafusion::arrow::record_batch::RecordBatchOptions::new()
                .with_row_count(Some(objects.len())),
        )
        .map_err(|e| EngineError::Runtime(e.to_string()))?;

        let mem = MemTable::try_new(schema, vec![vec![batch]])
            .map_err(|e| EngineError::Runtime(e.to_string()))?;
        self.ctx
            .register_table(table_name, Arc::new(mem))
            .map_err(|e| EngineError::Runtime(e.to_string()))?;
        Ok(())
    }

    /// Compile and execute a single Lakewatch detection rule via DataFusion.
    pub async fn execute_rule(&self, rule: &DetectionRule) -> Result<Vec<Alert>, EngineError> {
        if !rule.enabled {
            return Ok(Vec::new());
        }
        if rule
            .suppress_until_time
            .is_some_and(|until| self.now < until)
        {
            return Ok(Vec::new());
        }

        let compiled_sql = validate_rule_query(rule, self.compiler.as_ref())?;
        let df = self.ctx.sql(&compiled_sql).await.map_err(|e| {
            EngineError::Runtime(format!(
                "rule '{}' SQL error: {e} (sql: {compiled_sql})",
                rule.name
            ))
        })?;
        let batches = df.collect().await.map_err(|e| {
            EngineError::Runtime(format!("rule '{}' execution error: {e}", rule.name))
        })?;

        let mut alerts = Vec::new();
        for batch in batches {
            let schema = batch.schema();
            for row_idx in 0..batch.num_rows() {
                let mut fields = BTreeMap::new();
                for (col_idx, field) in schema.fields().iter().enumerate() {
                    let json_val = arrow_cell_to_json(batch.column(col_idx), row_idx);
                    fields.insert(field.name().clone(), json_val);
                }

                let event_time = extract_event_time_from_fields(&fields).unwrap_or(self.now);
                let principal = first_non_empty_str(
                    &fields,
                    &["principal_email", "principal", "user_email", "actor"],
                );
                let source_ip =
                    first_non_empty_str(&fields, &["source_ip", "client_ip", "src_ip", "ip"]);
                let trace_id = first_non_empty_str(&fields, &["trace_id", "lw_id"]);

                let alert_id = compute_alert_id(&rule.name, alerts.len(), &fields);

                alerts.push(Alert {
                    alert_id,
                    rule_name: rule.name.clone(),
                    mode: rule.mode,
                    severity: rule.severity,
                    description: rule.description.clone(),
                    mitre_attack: rule.mitre_attack.clone(),
                    mitre_atlas: rule.mitre_atlas.clone(),
                    fidelity: rule.fidelity.clone(),
                    category: rule.category.clone(),
                    objective: rule.objective.clone(),
                    runbook: rule.runbook.clone(),
                    triggered_at: self.now,
                    event_time,
                    principal,
                    source_ip,
                    trace_id,
                    fields,
                });
            }
        }

        if rule.deduplication == Some(true) {
            let window_raw = rule.deduplication_time_window.as_deref().unwrap_or("1h");
            let window = crate::investigation::parse_duration_str(window_raw)?;
            alerts = deduplicate_alerts(alerts, window);
        }

        Ok(alerts)
    }

    pub async fn execute_rules(&self, rules: &[DetectionRule]) -> Result<Vec<Alert>, EngineError> {
        let mut all_alerts = Vec::new();
        for rule in rules {
            let mut rule_alerts = self.execute_rule(rule).await?;
            all_alerts.append(&mut rule_alerts);
        }
        Ok(all_alerts)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JsonColKind {
    Timestamp,
    Boolean,
    Int64,
    Float64,
    Utf8,
}

impl JsonColKind {
    fn to_arrow_type(self) -> DataType {
        match self {
            JsonColKind::Timestamp => {
                DataType::Timestamp(TimeUnit::Microsecond, Some(Arc::from("UTC")))
            }
            JsonColKind::Boolean => DataType::Boolean,
            JsonColKind::Int64 => DataType::Int64,
            JsonColKind::Float64 => DataType::Float64,
            JsonColKind::Utf8 => DataType::Utf8,
        }
    }
}

fn infer_json_col_kind(col_name: &str, val: &Value) -> JsonColKind {
    match val {
        Value::Bool(_) => JsonColKind::Boolean,
        Value::Number(n) => {
            if n.is_i64() {
                JsonColKind::Int64
            } else {
                JsonColKind::Float64
            }
        }
        Value::String(s) => {
            let lower = col_name.to_ascii_lowercase();
            if (lower == "time"
                || lower == "start_time"
                || lower == "timestamp"
                || lower == "event_time")
                && DateTime::parse_from_rfc3339(s).is_ok()
            {
                JsonColKind::Timestamp
            } else {
                JsonColKind::Utf8
            }
        }
        _ => JsonColKind::Utf8,
    }
}

fn merge_col_kinds(a: JsonColKind, b: JsonColKind) -> JsonColKind {
    if a == b {
        a
    } else if (a == JsonColKind::Int64 && b == JsonColKind::Float64)
        || (a == JsonColKind::Float64 && b == JsonColKind::Int64)
    {
        JsonColKind::Float64
    } else {
        JsonColKind::Utf8
    }
}

fn build_jsonl_column(
    objects: &[Map<String, Value>],
    col_name: &str,
    kind: JsonColKind,
) -> ArrayRef {
    match kind {
        JsonColKind::Timestamp => {
            let mut b = TimestampMicrosecondBuilder::with_capacity(objects.len())
                .with_timezone("UTC".to_string());
            for obj in objects {
                match obj
                    .get(col_name)
                    .and_then(|v| v.as_str())
                    .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                {
                    Some(dt) => b.append_value(dt.timestamp_micros()),
                    None => b.append_null(),
                }
            }
            Arc::new(b.finish())
        }
        JsonColKind::Boolean => {
            let mut b = BooleanBuilder::with_capacity(objects.len());
            for obj in objects {
                match obj.get(col_name).and_then(|v| v.as_bool()) {
                    Some(v) => b.append_value(v),
                    None => b.append_null(),
                }
            }
            Arc::new(b.finish())
        }
        JsonColKind::Int64 => {
            let mut b = Int64Builder::with_capacity(objects.len());
            for obj in objects {
                match obj.get(col_name).and_then(|v| v.as_i64()) {
                    Some(v) => b.append_value(v),
                    None => b.append_null(),
                }
            }
            Arc::new(b.finish())
        }
        JsonColKind::Float64 => {
            let mut b = Float64Builder::with_capacity(objects.len());
            for obj in objects {
                match obj.get(col_name).and_then(|v| v.as_f64()) {
                    Some(v) => b.append_value(v),
                    None => b.append_null(),
                }
            }
            Arc::new(b.finish())
        }
        JsonColKind::Utf8 => {
            let mut b = StringBuilder::with_capacity(objects.len(), objects.len() * 16);
            for obj in objects {
                match obj.get(col_name) {
                    Some(Value::String(s)) => b.append_value(s),
                    Some(Value::Null) | None => b.append_null(),
                    Some(other) => b.append_value(other.to_string()),
                }
            }
            Arc::new(b.finish())
        }
    }
}

/// Validate rule execution mode constraints and compile Lakewatch SQL / Pipe Syntax.
pub fn validate_rule_query(
    rule: &DetectionRule,
    compiler: &dyn PipeSqlCompiler,
) -> Result<String, EngineError> {
    if rule.mode == RuleMode::Streaming && contains_aggregation_outside_quotes(&rule.query) {
        return Err(EngineError::PipeSql(format!(
            "streaming rule '{}' cannot use AGGREGATE or GROUP BY",
            rule.name
        )));
    }
    if let Some(window) = &rule.deduplication_time_window {
        let dur = crate::investigation::parse_duration_str(window)?;
        if dur.num_seconds() <= 0 {
            return Err(EngineError::Runtime(format!(
                "rule '{}' deduplication_time_window must be > 0 (got '{window}')",
                rule.name
            )));
        }
    }
    compiler.compile_to_datafusion(&rule.query)
}

type DedupKey = (Option<String>, Option<String>, Option<String>);

fn deduplicate_alerts(mut alerts: Vec<Alert>, window: chrono::Duration) -> Vec<Alert> {
    if alerts.len() <= 1 || window.num_seconds() <= 0 {
        return alerts;
    }
    alerts.sort_by(|a, b| {
        a.event_time
            .cmp(&b.event_time)
            .then_with(|| a.alert_id.cmp(&b.alert_id))
    });
    let mut last_kept: BTreeMap<DedupKey, DateTime<Utc>> = BTreeMap::new();
    let mut kept = Vec::with_capacity(alerts.len());
    for alert in alerts {
        let fallback_trace = if alert.principal.is_none() && alert.source_ip.is_none() {
            alert.trace_id.clone()
        } else {
            None
        };
        if alert.principal.is_none() && alert.source_ip.is_none() && fallback_trace.is_none() {
            kept.push(alert);
            continue;
        }
        let key = (
            alert.principal.clone(),
            alert.source_ip.clone(),
            fallback_trace,
        );
        let emit = match last_kept.get(&key) {
            Some(prev) => alert.event_time - *prev >= window,
            None => true,
        };
        if emit {
            last_kept.insert(key, alert.event_time);
            kept.push(alert);
        }
    }
    kept
}

fn contains_aggregation_outside_quotes(query: &str) -> bool {
    static AGG_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let agg_re = AGG_RE.get_or_init(|| {
        Regex::new(r"(?i)\|>\s*AGGREGATE\b|\bGROUP\s+BY\b").expect("static aggregation regex")
    });
    let mut unquoted = String::with_capacity(query.len());
    let mut in_single_quote = false;
    let mut chars = query.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_single_quote {
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    chars.next();
                } else {
                    in_single_quote = false;
                }
            }
        } else if ch == '\'' {
            in_single_quote = true;
            unquoted.push(' ');
        } else {
            unquoted.push(ch);
        }
    }
    agg_re.is_match(&unquoted)
}

fn arrow_cell_to_json(arr: &ArrayRef, row_idx: usize) -> Value {
    if arr.is_null(row_idx) {
        return Value::Null;
    }
    if let Some(s) = crate::udf::extract_opt_str(arr, row_idx) {
        return Value::String(s);
    }
    if let Some(a) = arr.as_any().downcast_ref::<BooleanArray>() {
        return Value::Bool(a.value(row_idx));
    }
    if let Some(a) = arr.as_any().downcast_ref::<Int32Array>() {
        return Value::Number(i64::from(a.value(row_idx)).into());
    }
    if let Some(a) = arr.as_any().downcast_ref::<Int64Array>() {
        return Value::Number(a.value(row_idx).into());
    }
    if let Some(a) = arr.as_any().downcast_ref::<UInt32Array>() {
        return Value::Number(u64::from(a.value(row_idx)).into());
    }
    if let Some(a) = arr.as_any().downcast_ref::<UInt64Array>() {
        return Value::Number(a.value(row_idx).into());
    }
    if let Some(a) = arr.as_any().downcast_ref::<Float32Array>() {
        return serde_json::Number::from_f64(f64::from(a.value(row_idx)))
            .map(Value::Number)
            .unwrap_or(Value::Null);
    }
    if let Some(a) = arr.as_any().downcast_ref::<Float64Array>() {
        return serde_json::Number::from_f64(a.value(row_idx))
            .map(Value::Number)
            .unwrap_or(Value::Null);
    }
    if let Some(a) = arr.as_any().downcast_ref::<TimestampMicrosecondArray>() {
        if let Some(dt) = DateTime::from_timestamp_micros(a.value(row_idx)) {
            return Value::String(dt.to_rfc3339());
        }
    }
    if let Some(a) = arr.as_any().downcast_ref::<StructArray>() {
        let mut obj = Map::new();
        for (field, col) in a.fields().iter().zip(a.columns().iter()) {
            obj.insert(field.name().clone(), arrow_cell_to_json(col, row_idx));
        }
        return Value::Object(obj);
    }
    if let Some(a) = arr.as_any().downcast_ref::<ListArray>() {
        let sub = a.value(row_idx);
        let items = (0..sub.len())
            .map(|i| arrow_cell_to_json(&sub, i))
            .collect();
        return Value::Array(items);
    }
    if let Some(a) = arr.as_any().downcast_ref::<LargeListArray>() {
        let sub = a.value(row_idx);
        let items = (0..sub.len())
            .map(|i| arrow_cell_to_json(&sub, i))
            .collect();
        return Value::Array(items);
    }
    let s =
        datafusion::arrow::util::display::array_value_to_string(arr, row_idx).unwrap_or_default();
    Value::String(s)
}

fn extract_event_time_from_fields(fields: &BTreeMap<String, Value>) -> Option<DateTime<Utc>> {
    for key in ["time", "event_time", "start_time", "timestamp"] {
        if let Some(Value::String(s)) = fields.get(key) {
            if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
                return Some(dt.with_timezone(&Utc));
            }
        }
    }
    None
}

fn first_non_empty_str(fields: &BTreeMap<String, Value>, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(Value::String(s)) = fields.get(*k) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn compute_alert_id(rule_name: &str, idx: usize, fields: &BTreeMap<String, Value>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(rule_name.as_bytes());
    hasher.update(b"|");
    hasher.update(idx.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(serde_json::to_vec(fields).unwrap_or_default());
    let digest = hex::encode(hasher.finalize());
    digest[..16].to_string()
}
