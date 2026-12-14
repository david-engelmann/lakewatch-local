use crate::observables::extract_observables;
use crate::schema::{FieldSpec, FieldType, MatchCondition, ParserSpec, TimeSourceSpec};
use crate::{LwMeta, ParseReport, ParsedRow, ParserValidationError, UnmatchedRow};
use chrono::{DateTime, NaiveDateTime, Utc};
use regex::Regex;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

/// Ordered multi-parser JSONL classifier following Databricks Lakewatch first-match semantics.
pub struct ParserPipeline {
    parsers: Vec<ParserSpec>,
}

impl ParserPipeline {
    pub fn new(parsers: Vec<ParserSpec>) -> Self {
        Self { parsers }
    }

    pub fn parsers(&self) -> &[ParserSpec] {
        &self.parsers
    }

    /// Classify every non-empty JSONL line in order; invalid or unmatched rows are never coerced.
    pub fn parse_jsonl_str(&self, input: &str, source_file: &str) -> ParseReport {
        let mut matched_rows = Vec::new();
        let mut unmatched_rows = Vec::new();
        let mut per_parser_counts = BTreeMap::new();
        let ingested_at = Utc::now();

        for (idx, raw_line) in input.lines().enumerate() {
            let line_number = idx + 1;
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                continue;
            }

            let parsed_json: Value = match serde_json::from_str(trimmed) {
                Ok(v) => v,
                Err(err) => {
                    unmatched_rows.push(UnmatchedRow {
                        line_number,
                        reason: format!("invalid JSON: {err}"),
                        raw: trimmed.to_string(),
                    });
                    continue;
                }
            };

            let mut last_reason = "no parser matched".to_string();
            let mut matched = false;

            for spec in &self.parsers {
                match try_parse_event(spec, &parsed_json, source_file, line_number, ingested_at) {
                    Ok(row) => {
                        let parser_name = spec.effective_name().to_string();
                        *per_parser_counts.entry(parser_name).or_insert(0) += 1;
                        matched_rows.push(row);
                        matched = true;
                        break;
                    }
                    Err(reason) => {
                        last_reason = reason;
                    }
                }
            }

            if !matched {
                unmatched_rows.push(UnmatchedRow {
                    line_number,
                    reason: last_reason,
                    raw: trimmed.to_string(),
                });
            }
        }

        ParseReport {
            matched_count: matched_rows.len(),
            unmatched_count: unmatched_rows.len(),
            per_parser_counts,
            matched_rows,
            unmatched_rows,
        }
    }

    pub fn parse_jsonl_file(&self, path: &Path) -> Result<ParseReport, ParserValidationError> {
        let raw = std::fs::read_to_string(path)?;
        let source_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("input.jsonl");
        Ok(self.parse_jsonl_str(&raw, source_name))
    }
}

fn try_parse_event(
    spec: &ParserSpec,
    raw_event: &Value,
    source_file: &str,
    line_number: usize,
    ingested_at: DateTime<Utc>,
) -> Result<ParsedRow, String> {
    let (event, cribl_unwrapped) = unwrap_cribl_raw(raw_event, spec.cribl_unwrap_raw);

    for cond in &spec.match_conditions {
        if !evaluate_match_condition(&event, cond) {
            return Err(format!("match condition failed on path '{}'", cond.path));
        }
    }

    let time_spec = spec
        .time
        .as_ref()
        .ok_or_else(|| "missing top-level time block".to_string())?;
    let event_time = extract_event_time(&event, time_spec.all_sources())?;

    let mut extracted = BTreeMap::new();
    for field in &spec.fields {
        if field.copy_event.as_deref() == Some("whole") {
            extracted.insert(field.name.clone(), event.clone());
            continue;
        }
        let lookup_path = field.path.as_deref().unwrap_or(&field.name);
        let raw_val = lookup_json_path(&event, lookup_path);
        let validated_val = extract_and_validate_field(field, raw_val)?;
        extracted.insert(field.name.clone(), validated_val);
    }

    let lw_observables = extract_observables(spec, &extracted);
    let parser_name = spec.effective_name().to_string();
    let lw_id = compute_lw_id(&parser_name, source_file, line_number, &event);

    Ok(ParsedRow {
        time: event_time,
        lw_source_file: source_file.to_string(),
        lw_id,
        lw_meta: LwMeta {
            parser_name,
            ingested_at,
            cribl_unwrapped,
            line_number,
        },
        lw_observables,
        fields: extracted,
    })
}

fn unwrap_cribl_raw(raw_event: &Value, enabled: bool) -> (Value, bool) {
    if !enabled {
        return (raw_event.clone(), false);
    }
    let Some(outer_map) = raw_event.as_object() else {
        return (raw_event.clone(), false);
    };
    let Some(raw_field) = outer_map.get("_raw") else {
        return (raw_event.clone(), false);
    };

    let inner_obj: Option<Map<String, Value>> = match raw_field {
        Value::String(s) => serde_json::from_str::<Value>(s.trim())
            .ok()
            .and_then(|v| match v {
                Value::Object(m) => Some(m),
                _ => None,
            }),
        Value::Object(m) => Some(m.clone()),
        _ => None,
    };

    let Some(inner) = inner_obj else {
        return (raw_event.clone(), false);
    };

    let mut merged = Map::new();
    for (k, v) in outer_map {
        if k != "_raw" {
            merged.insert(k.clone(), v.clone());
        }
    }
    for (k, v) in inner {
        merged.insert(k, v);
    }
    (Value::Object(merged), true)
}

fn evaluate_match_condition(event: &Value, cond: &MatchCondition) -> bool {
    let target = lookup_json_path(event, &cond.path);

    if let Some(expected_exists) = cond.exists {
        let actual_exists = target.is_some_and(|v| !v.is_null());
        if actual_exists != expected_exists {
            return false;
        }
    }

    if let Some(expected_eq) = &cond.equals {
        if target != Some(expected_eq) {
            return false;
        }
    }

    if let Some(needle) = &cond.contains {
        match target.and_then(|v| v.as_str()) {
            Some(s) if s.contains(needle.as_str()) => {}
            _ => return false,
        }
    }

    if let Some(pattern) = &cond.regex {
        let Ok(re) = Regex::new(pattern) else {
            return false;
        };
        match target.and_then(|v| v.as_str()) {
            Some(s) if re.is_match(s) => {}
            _ => return false,
        }
    }

    true
}

pub fn lookup_json_path<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = root;
    for segment in path.split('.') {
        match current {
            Value::Object(map) => {
                current = map.get(segment)?;
            }
            _ => return None,
        }
    }
    Some(current)
}

fn extract_event_time<'a, I>(event: &Value, sources: I) -> Result<DateTime<Utc>, String>
where
    I: Iterator<Item = &'a TimeSourceSpec>,
{
    for src in sources {
        if let Some(val) = lookup_json_path(event, &src.path) {
            if val.is_null() {
                continue;
            }
            let candidate_val: Option<Value> = if let Some(pattern) = &src.regexp {
                if pattern.trim() == "(?!)" {
                    None
                } else {
                    let re = Regex::new(pattern).map_err(|e| e.to_string())?;
                    let text = val
                        .as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| val.to_string());
                    re.captures(&text).and_then(|caps| {
                        let grp = src.match_group_index.unwrap_or(1);
                        caps.get(grp).map(|m| Value::String(m.as_str().to_string()))
                    })
                }
            } else {
                Some(val.clone())
            };

            let Some(extracted_val) = candidate_val else {
                continue;
            };
            for fmt in src.effective_formats() {
                if let Some(dt) = parse_timestamp_value(&extracted_val, fmt) {
                    return Ok(dt);
                }
            }
        }
    }
    Err("failed to parse event timestamp from any declared time source".to_string())
}

fn parse_timestamp_value(val: &Value, format: &str) -> Option<DateTime<Utc>> {
    let fmt_lower = format.trim().to_ascii_lowercase();
    match fmt_lower.as_str() {
        "#rfc3339" | "rfc3339" | "iso8601" | "#extended" => {
            let s = val.as_str()?;
            DateTime::parse_from_rfc3339(s)
                .ok()
                .map(|dt| dt.with_timezone(&Utc))
        }
        "#unix" => parse_unix_auto(val),
        "epoch_s" => parse_epoch_seconds(val),
        "epoch_ms" => value_as_i64(val).and_then(DateTime::from_timestamp_millis),
        "epoch_us" => value_as_i64(val).and_then(DateTime::from_timestamp_micros),
        "epoch_ns" => value_as_i64(val).and_then(|ns| {
            let secs = ns.div_euclid(1_000_000_000);
            let sub_ns = ns.rem_euclid(1_000_000_000) as u32;
            DateTime::from_timestamp(secs, sub_ns)
        }),
        _ => {
            let s = val.as_str()?.trim();
            let chrono_fmt = java_pattern_to_chrono(format);
            if let Ok(dt) = DateTime::parse_from_str(s, &chrono_fmt) {
                return Some(dt.with_timezone(&Utc));
            }
            if let Ok(ndt) = NaiveDateTime::parse_from_str(s, &chrono_fmt) {
                return Some(ndt.and_utc());
            }
            // Fallback for direct chrono patterns
            if let Ok(ndt) = NaiveDateTime::parse_from_str(s, format) {
                return Some(ndt.and_utc());
            }
            None
        }
    }
}

fn parse_unix_auto(val: &Value) -> Option<DateTime<Utc>> {
    let num = value_as_f64(val)?;
    if !num.is_finite() {
        return None;
    }
    let abs = num.abs();
    if abs >= 1e17 {
        let ns = num.round() as i64;
        DateTime::from_timestamp(
            ns.div_euclid(1_000_000_000),
            ns.rem_euclid(1_000_000_000) as u32,
        )
    } else if abs >= 1e14 {
        DateTime::from_timestamp_micros(num.round() as i64)
    } else if abs >= 1e11 {
        DateTime::from_timestamp_millis(num.round() as i64)
    } else {
        parse_epoch_seconds(val)
    }
}

fn parse_epoch_seconds(val: &Value) -> Option<DateTime<Utc>> {
    let secs = value_as_f64(val)?;
    let total_nanos = (secs * 1_000_000_000.0).round();
    if !total_nanos.is_finite() {
        return None;
    }
    let ns_i128 = total_nanos as i128;
    let whole = ns_i128.div_euclid(1_000_000_000) as i64;
    let nanos = ns_i128.rem_euclid(1_000_000_000) as u32;
    DateTime::from_timestamp(whole, nanos)
}

fn java_pattern_to_chrono(pattern: &str) -> String {
    // Tokenize in a single left-to-right pass so earlier `%` format codes are never re-substituted.
    let mut out = String::with_capacity(pattern.len() + 8);
    let mut rest = pattern;
    while !rest.is_empty() {
        let matched = [
            ("'T'", "T"),
            ("'Z'", "Z"),
            (".SSSSSSSSS", "%.f"),
            (".SSSSSS", "%.f"),
            (".SSS", "%.f"),
            ("yyyy", "%Y"),
            ("MMM", "%b"),
            ("MM", "%m"),
            ("M", "%-m"),
            ("dd", "%d"),
            ("d", "%-d"),
            ("HH", "%H"),
            ("hh", "%I"),
            ("h", "%-I"),
            ("mm", "%M"),
            ("ss", "%S"),
            ("EEE", "%a"),
            ("xx", "%z"),
            (" a", " %p"),
            (" z", " %Z"),
        ]
        .into_iter()
        .find_map(|(tok, rep)| rest.strip_prefix(tok).map(|next| (rep, next)));

        if let Some((rep, next)) = matched {
            out.push_str(rep);
            rest = next;
        } else if let Some(ch) = rest.chars().next() {
            out.push(ch);
            rest = &rest[ch.len_utf8()..];
        }
    }
    out
}

fn value_as_i64(val: &Value) -> Option<i64> {
    match val {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn value_as_f64(val: &Value) -> Option<f64> {
    match val {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
}

fn extract_and_validate_field(field: &FieldSpec, raw: Option<&Value>) -> Result<Value, String> {
    let val = match raw {
        Some(v) if !v.is_null() => v,
        _ => {
            if field.required {
                return Err(format!("missing required field '{}'", field.name));
            }
            return Ok(Value::Null);
        }
    };

    let typed = validate_field_type(field, val)?;

    if let Some(rule) = &field.validate {
        if let Some(allowed) = &rule.allowed_values {
            let s = typed.as_str().ok_or_else(|| {
                format!(
                    "field '{}' validation `in` requires string value",
                    field.name
                )
            })?;
            if !allowed.iter().any(|candidate| candidate == s) {
                return Err(format!(
                    "field '{}' value '{}' not in allowed set {:?}",
                    field.name, s, allowed
                ));
            }
        }
        if let Some(needles) = &rule.contains_any {
            let s = typed.as_str().ok_or_else(|| {
                format!(
                    "field '{}' validation `contains_any` requires string value",
                    field.name
                )
            })?;
            if !needles.iter().any(|n| s.contains(n.as_str())) {
                return Err(format!(
                    "field '{}' value '{}' did not contain any of {:?}",
                    field.name, s, needles
                ));
            }
        }
        if let Some(pattern) = &rule.regex {
            let s = typed.as_str().ok_or_else(|| {
                format!(
                    "field '{}' validation `regex` requires string value",
                    field.name
                )
            })?;
            let re = Regex::new(pattern).map_err(|e| e.to_string())?;
            if !re.is_match(s) {
                return Err(format!(
                    "field '{}' value '{}' failed regex '{}'",
                    field.name, s, pattern
                ));
            }
        }
        if rule.min.is_some() || rule.max.is_some() {
            let num = typed.as_f64().ok_or_else(|| {
                format!(
                    "field '{}' numeric range validation requires number",
                    field.name
                )
            })?;
            if let Some(min) = rule.min {
                if num < min {
                    return Err(format!(
                        "field '{}' value {} < min {}",
                        field.name, num, min
                    ));
                }
            }
            if let Some(max) = rule.max {
                if num > max {
                    return Err(format!(
                        "field '{}' value {} > max {}",
                        field.name, num, max
                    ));
                }
            }
        }
    }

    Ok(typed)
}

fn validate_field_type(field: &FieldSpec, val: &Value) -> Result<Value, String> {
    match field.field_type {
        FieldType::String => match val {
            Value::String(_) => Ok(val.clone()),
            _ => Err(format!(
                "field '{}' expected STRING, got {}",
                field.name,
                json_type_name(val)
            )),
        },
        FieldType::Smallint => match val {
            Value::Number(n) if n.as_i64().and_then(|v| i16::try_from(v).ok()).is_some() => {
                Ok(val.clone())
            }
            _ => Err(format!(
                "field '{}' expected SMALLINT, got {}",
                field.name,
                json_type_name(val)
            )),
        },
        FieldType::Int | FieldType::Bigint | FieldType::Long => match val {
            Value::Number(n) if n.as_i64().is_some() => Ok(val.clone()),
            _ => Err(format!(
                "field '{}' expected INT, got {}",
                field.name,
                json_type_name(val)
            )),
        },
        FieldType::Double | FieldType::Float => match val {
            Value::Number(n) if n.as_f64().is_some() => Ok(val.clone()),
            _ => Err(format!(
                "field '{}' expected DOUBLE, got {}",
                field.name,
                json_type_name(val)
            )),
        },
        FieldType::Boolean | FieldType::Bool => match val {
            Value::Bool(_) => Ok(val.clone()),
            _ => Err(format!(
                "field '{}' expected BOOLEAN, got {}",
                field.name,
                json_type_name(val)
            )),
        },
        FieldType::Timestamp => {
            let formats: Vec<&str> = if field.time_formats.is_empty() {
                vec!["#rfc3339", "#unix"]
            } else {
                field.time_formats.iter().map(String::as_str).collect()
            };
            let parsed = formats
                .iter()
                .find_map(|fmt| parse_timestamp_value(val, fmt));
            if let Some(dt) = parsed {
                Ok(Value::String(dt.to_rfc3339()))
            } else {
                Err(format!(
                    "field '{}' expected TIMESTAMP, got {}",
                    field.name,
                    json_type_name(val)
                ))
            }
        }
        FieldType::Struct => {
            let obj = val.as_object().ok_or_else(|| {
                format!(
                    "field '{}' expected STRUCT, got {}",
                    field.name,
                    json_type_name(val)
                )
            })?;
            if field.fields.is_empty() {
                return Ok(val.clone());
            }
            let mut out = Map::new();
            for sub in &field.fields {
                let sub_path = sub.path.as_deref().unwrap_or(&sub.name);
                let sub_raw = if sub_path.contains('.') {
                    lookup_json_path(val, sub_path)
                } else {
                    obj.get(sub_path)
                };
                let validated = extract_and_validate_field(sub, sub_raw)?;
                out.insert(sub.name.clone(), validated);
            }
            Ok(Value::Object(out))
        }
        FieldType::Array => match val {
            Value::Array(_) => Ok(val.clone()),
            _ => Err(format!(
                "field '{}' expected ARRAY, got {}",
                field.name,
                json_type_name(val)
            )),
        },
        FieldType::Variant => {
            if let (Some(obj), false) = (val.as_object(), field.fields.is_empty()) {
                for sub in &field.fields {
                    let sub_path = sub.path.as_deref().unwrap_or(&sub.name);
                    let sub_raw = if sub_path.contains('.') {
                        lookup_json_path(val, sub_path)
                    } else {
                        obj.get(sub_path)
                    };
                    let _ = extract_and_validate_field(sub, sub_raw)?;
                }
            }
            Ok(val.clone())
        }
    }
}

fn json_type_name(val: &Value) -> &'static str {
    match val {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn compute_lw_id(
    parser_name: &str,
    source_file: &str,
    line_number: usize,
    event: &Value,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(parser_name.as_bytes());
    hasher.update(b"|");
    hasher.update(source_file.as_bytes());
    hasher.update(b"|");
    hasher.update(line_number.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(serde_json::to_vec(event).unwrap_or_default());
    hex::encode(hasher.finalize())
}
