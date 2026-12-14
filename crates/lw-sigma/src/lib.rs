//! Sigma YAML to Lakewatch SQL / Pipe Syntax rule compiler.
//!
//! ```
//! use lw_sigma::{compile_sigma_yaml, CompileMode, CompileOptions};
//!
//! let sigma = "title: Agent Deny\nlevel: high\ntags:\n  - attack.t1059\ndetection:\n  sel:\n    policy_outcome: DENY\n  condition: sel\n";
//! let yaml = compile_sigma_yaml(sigma, &CompileOptions {
//!     mode: CompileMode::ScheduledPipe,
//!     table: "unified_traces".into(),
//!     lookback_minutes: Some(5),
//!     ..Default::default()
//! }).unwrap();
//! assert!(yaml.contains("TIMERANGE_NOW() - INTERVAL 5 MINUTE"));
//! ```

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as YamlValue};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompileMode {
    Streaming,
    ScheduledSql,
    ScheduledPipe,
}

impl CompileMode {
    pub fn from_cli_str(s: &str) -> Result<Self, SigmaError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "streaming" => Ok(Self::Streaming),
            "scheduled-sql" | "scheduled_sql" => Ok(Self::ScheduledSql),
            "scheduled-pipe" | "scheduled_pipe" | "scheduled" => Ok(Self::ScheduledPipe),
            other => Err(SigmaError::InvalidMode(other.to_string())),
        }
    }
}

#[derive(Debug, Error)]
pub enum SigmaError {
    #[error(
        "unsupported compile mode '{0}' (expected streaming, scheduled-sql, or scheduled-pipe)"
    )]
    InvalidMode(String),
    #[error("sigma rule missing `title`")]
    MissingTitle,
    #[error("sigma rule missing `detection.condition`")]
    MissingCondition,
    #[error("sigma condition error: {0}")]
    InvalidCondition(String),
    #[error("sigma detection error: {0}")]
    InvalidDetection(String),
    #[error("unsupported Sigma feature: {0}")]
    UnsupportedFeature(String),
    #[error("invalid regex '{pattern}': {source}")]
    InvalidRegex {
        pattern: String,
        #[source]
        source: regex::Error,
    },
    #[error("yaml error: {0}")]
    Yaml(#[from] serde_saphyr::Error),
    #[error("yaml serialization error: {0}")]
    YamlSerialize(#[from] serde_saphyr::SerializeError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Deserialize)]
pub struct SigmaRule {
    pub title: String,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub level: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub logsource: Option<SigmaLogsource>,
    #[serde(default)]
    pub correlation: Option<YamlValue>,
    #[serde(default)]
    pub detection: BTreeMap<String, YamlValue>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SigmaLogsource {
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub product: Option<String>,
    #[serde(default)]
    pub service: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompiledLakewatchRule {
    pub kind: String,
    pub name: String,
    pub mode: String,
    pub severity: String,
    pub mitre_attack: Vec<String>,
    pub mitre_atlas: Vec<String>,
    pub description: String,
    pub query: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FieldMapPreset {
    #[default]
    Identity,
    UnityGateway,
    Ocsf,
}

impl FieldMapPreset {
    pub fn from_cli_str(s: &str) -> Result<Self, SigmaError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "identity" | "none" => Ok(Self::Identity),
            "unity-gateway" | "unity_gateway" => Ok(Self::UnityGateway),
            "ocsf" => Ok(Self::Ocsf),
            other => Err(SigmaError::InvalidDetection(format!(
                "unsupported field map preset '{other}' (expected identity, unity-gateway, or ocsf)"
            ))),
        }
    }

    pub fn default_mapping(&self) -> BTreeMap<String, String> {
        let pairs: &[(&str, &str)] = match self {
            Self::Identity => &[],
            Self::UnityGateway => &[
                ("User", "principal_email"),
                ("SubjectUserName", "principal_email"),
                ("TargetUserName", "principal_email"),
                ("user.email", "principal_email"),
                ("actor", "principal_email"),
                ("SourceIp", "source_ip"),
                ("SrcIp", "source_ip"),
                ("src_ip", "source_ip"),
                ("client_ip", "source_ip"),
                ("IpAddress", "source_ip"),
                ("DestinationIp", "dest_ip"),
                ("DstIp", "dest_ip"),
                ("dst_ip", "dest_ip"),
                ("CommandLine", "tool_args"),
                ("command_line", "tool_args"),
                ("ProcessName", "tool_name"),
                ("Image", "tool_name"),
                ("EventTime", "time"),
                ("timestamp", "time"),
                ("Model", "model_name"),
                ("model", "model_name"),
                ("Prompt", "prompt_text"),
                ("prompt", "prompt_text"),
                ("Outcome", "policy_outcome"),
                ("action", "policy_outcome"),
                ("Result", "policy_outcome"),
                ("TraceId", "trace_id"),
            ],
            Self::Ocsf => &[
                ("User", "actor_user_name"),
                ("SubjectUserName", "actor_user_name"),
                ("SourceIp", "src_endpoint_ip"),
                ("SrcIp", "src_endpoint_ip"),
                ("DestinationIp", "dst_endpoint_ip"),
                ("DstIp", "dst_endpoint_ip"),
                ("CommandLine", "process_cmd_line"),
                ("Image", "process_name"),
                ("ProcessName", "process_name"),
                ("ParentImage", "process_parent_name"),
                ("EventTime", "time"),
                ("timestamp", "time"),
                ("Outcome", "disposition"),
                ("action", "disposition"),
            ],
        };
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }
}

/// Load a custom Sigma-to-Lakewatch field mapping YAML or JSON file (`{ source_field: target_field }`).
pub fn load_field_map_file(path: &Path) -> Result<BTreeMap<String, String>, SigmaError> {
    let raw = std::fs::read_to_string(path)?;
    Ok(serde_saphyr::from_str(&raw)?)
}

#[derive(Debug, Clone)]
pub struct CompileOptions {
    pub mode: CompileMode,
    pub table: String,
    pub lookback_minutes: Option<u64>,
    pub field_map: BTreeMap<String, String>,
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self {
            mode: CompileMode::ScheduledPipe,
            table: "unified_traces".to_string(),
            lookback_minutes: None,
            field_map: BTreeMap::new(),
        }
    }
}

/// Recursively compile all `.yml`/`.yaml` Sigma rule files in a directory into structured rules.
pub fn compile_sigma_dir(
    dir: &Path,
    opts: &CompileOptions,
) -> Result<Vec<(PathBuf, CompiledLakewatchRule)>, SigmaError> {
    let mut files = Vec::new();
    collect_yaml_files(dir, &mut files)?;
    files.sort();
    let mut compiled = Vec::with_capacity(files.len());
    for file in files {
        let raw = std::fs::read_to_string(&file)?;
        let rule = compile_sigma_to_struct(&raw, opts)?;
        compiled.push((file, rule));
    }
    Ok(compiled)
}

fn collect_yaml_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), SigmaError> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_yaml_files(&path, out)?;
        } else if path.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("yaml") || e.eq_ignore_ascii_case("yml"))
        {
            out.push(path);
        }
    }
    Ok(())
}

/// Compile a Sigma YAML file from disk into Lakewatch Rule YAML.
pub fn compile_sigma_file(path: &Path, opts: &CompileOptions) -> Result<String, SigmaError> {
    let raw = std::fs::read_to_string(path)?;
    compile_sigma_yaml(&raw, opts)
}

/// Compile a Sigma YAML string into a Lakewatch Rule YAML string.
pub fn compile_sigma_yaml(yaml: &str, opts: &CompileOptions) -> Result<String, SigmaError> {
    let rule = compile_sigma_to_struct(yaml, opts)?;
    Ok(serde_saphyr::to_string(&rule)?)
}

/// Compile a Sigma YAML string into a structured `CompiledLakewatchRule`.
pub fn compile_sigma_to_struct(
    yaml: &str,
    opts: &CompileOptions,
) -> Result<CompiledLakewatchRule, SigmaError> {
    let sigma: SigmaRule = serde_saphyr::from_str(yaml)?;
    if sigma.correlation.is_some() {
        return Err(SigmaError::UnsupportedFeature(
            "Sigma correlation rules (`correlation:`) are not supported; split into Lakewatch rules + `replay-investigation`".into(),
        ));
    }
    if sigma.title.trim().is_empty() {
        return Err(SigmaError::MissingTitle);
    }

    let condition_str = sigma
        .detection
        .get("condition")
        .and_then(|v| v.as_str())
        .ok_or(SigmaError::MissingCondition)?
        .trim()
        .to_string();

    let mut selections: BTreeMap<String, String> = BTreeMap::new();
    for (key, val) in &sigma.detection {
        if key == "condition" || key == "timeframe" {
            continue;
        }
        let sql_expr = compile_selection_value(key, val, &opts.field_map)?;
        selections.insert(key.clone(), sql_expr);
    }

    let (cond_expr, mut agg_clause) = split_sigma_aggregation(&condition_str)?;
    if let Some(agg) = agg_clause.as_mut() {
        for gb in &mut agg.group_by {
            if let Some(mapped) = opts.field_map.get(gb.as_str()) {
                *gb = mapped.clone();
            }
        }
    }
    let where_sql = parse_and_compile_condition(&cond_expr, &selections)?;

    if agg_clause.is_some() && opts.mode == CompileMode::Streaming {
        return Err(SigmaError::InvalidCondition(
            "Sigma aggregation (`| count(...)`) requires scheduled-sql or scheduled-pipe mode"
                .into(),
        ));
    }

    let interval_expr =
        resolve_lookback_interval(opts.lookback_minutes, sigma.detection.get("timeframe"))?;
    let table = &opts.table;
    let query = match opts.mode {
        CompileMode::Streaming => format!("SELECT * FROM {table} WHERE {where_sql}"),
        CompileMode::ScheduledSql => {
            let time_filter =
                format!("({where_sql}) AND time >= TIMERANGE_NOW() - {interval_expr}");
            if let Some(agg) = agg_clause {
                let group_prefix = if agg.group_by.is_empty() {
                    String::new()
                } else {
                    format!("{}, ", agg.group_by.join(", "))
                };
                let group_clause = if agg.group_by.is_empty() {
                    String::new()
                } else {
                    format!(" GROUP BY {}", agg.group_by.join(", "))
                };
                format!(
                    "SELECT {group_prefix}{} AS agg_value FROM {table} WHERE {time_filter}{group_clause} HAVING {} {} {}",
                    agg.agg_sql, agg.agg_sql, agg.op, agg.threshold
                )
            } else {
                format!("SELECT * FROM {table} WHERE {time_filter}")
            }
        }
        CompileMode::ScheduledPipe => {
            let mut pipe = format!(
                "FROM {table}\n|> WHERE ({where_sql}) AND time >= TIMERANGE_NOW() - {interval_expr}"
            );
            if let Some(agg) = agg_clause {
                let group_part = if agg.group_by.is_empty() {
                    String::new()
                } else {
                    format!(" GROUP BY {}", agg.group_by.join(", "))
                };
                pipe.push_str(&format!(
                    "\n|> AGGREGATE {} AS agg_value{group_part}\n|> WHERE agg_value {} {}",
                    agg.agg_sql, agg.op, agg.threshold
                ));
            }
            pipe
        }
    };

    let (mitre_attack, mitre_atlas) = extract_mitre_tags(&sigma.tags);
    let mode_str = match opts.mode {
        CompileMode::Streaming => "streaming",
        CompileMode::ScheduledSql | CompileMode::ScheduledPipe => "scheduled",
    };

    Ok(CompiledLakewatchRule {
        kind: "Rule".to_string(),
        name: slugify_rule_name(&sigma.title),
        mode: mode_str.to_string(),
        severity: map_sigma_level(sigma.level.as_deref()),
        mitre_attack,
        mitre_atlas,
        description: sigma
            .description
            .clone()
            .unwrap_or_else(|| sigma.title.clone()),
        query,
    })
}

fn slugify_rule_name(title: &str) -> String {
    let mut out = String::new();
    let mut prev_us = false;
    for ch in title.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_us = false;
        } else if !prev_us && !out.is_empty() {
            out.push('_');
            prev_us = true;
        }
    }
    out.trim_matches('_').to_string()
}

fn map_sigma_level(level: Option<&str>) -> String {
    match level.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("critical") => "CRITICAL",
        Some("high") => "HIGH",
        Some("medium") => "MEDIUM",
        Some("low") => "LOW",
        Some("informational") | Some("info") => "INFO",
        _ => "MEDIUM",
    }
    .to_string()
}

pub fn extract_mitre_tags(tags: &[String]) -> (Vec<String>, Vec<String>) {
    let mut attack = BTreeSet::new();
    let mut atlas = BTreeSet::new();

    for tag in tags {
        let lower = tag.trim().to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("atlas.") {
            let up = rest.to_ascii_uppercase();
            if up.starts_with("AML.T") {
                atlas.insert(up);
            }
        } else if let Some(rest) = lower.strip_prefix("attack.") {
            let up = rest.to_ascii_uppercase();
            if up.starts_with("AML.T") {
                atlas.insert(up);
            } else if up.starts_with('T')
                && up[1..].chars().next().is_some_and(|c| c.is_ascii_digit())
            {
                attack.insert(up);
            }
        } else if lower.starts_with("aml.t") {
            atlas.insert(lower.to_ascii_uppercase());
        }
    }

    (attack.into_iter().collect(), atlas.into_iter().collect())
}

fn compile_selection_value(
    sel_name: &str,
    val: &YamlValue,
    field_map: &BTreeMap<String, String>,
) -> Result<String, SigmaError> {
    match val {
        YamlValue::Object(map) => compile_selection_map(sel_name, map, field_map),
        YamlValue::Array(items) => {
            if items.is_empty() {
                return Err(SigmaError::InvalidDetection(format!(
                    "selection '{sel_name}' list cannot be empty"
                )));
            }
            let mut parts = Vec::new();
            for item in items {
                match item {
                    YamlValue::Object(m) => {
                        parts.push(compile_selection_map(sel_name, m, field_map)?)
                    }
                    YamlValue::String(kw) => {
                        parts.push(format!(
                            "LOWER(COALESCE(prompt_text, '') || ' ' || COALESCE(cli_command, '') || ' ' || COALESCE(tool_args, '')) LIKE '%{}%' ESCAPE '\\'",
                            escape_like(&kw.to_ascii_lowercase())
                        ));
                    }
                    other => {
                        return Err(SigmaError::InvalidDetection(format!(
                            "unsupported item in selection '{sel_name}': {other:?}"
                        )));
                    }
                }
            }
            if parts.len() == 1 {
                Ok(parts.remove(0))
            } else {
                Ok(format!("({})", parts.join(" OR ")))
            }
        }
        _ => Err(SigmaError::InvalidDetection(format!(
            "selection '{sel_name}' must be a mapping or list"
        ))),
    }
}

fn compile_selection_map(
    sel_name: &str,
    map: &JsonMap<String, YamlValue>,
    field_map: &BTreeMap<String, String>,
) -> Result<String, SigmaError> {
    if map.is_empty() {
        return Err(SigmaError::InvalidDetection(format!(
            "selection '{sel_name}' mapping cannot be empty"
        )));
    }
    let mut clauses = Vec::new();
    for (key_str, v) in map {
        clauses.push(compile_field_predicate(key_str, v, field_map)?);
    }
    if clauses.len() == 1 {
        Ok(clauses.remove(0))
    } else {
        Ok(format!("({})", clauses.join(" AND ")))
    }
}

fn compile_field_predicate(
    field_spec: &str,
    val: &YamlValue,
    field_map: &BTreeMap<String, String>,
) -> Result<String, SigmaError> {
    let mut parts = field_spec.split('|');
    let raw_field = parts.next().unwrap_or("").trim();
    if raw_field.is_empty() {
        return Err(SigmaError::InvalidDetection("empty field name".into()));
    }
    let field = field_map
        .get(raw_field)
        .map(String::as_str)
        .unwrap_or(raw_field);
    let modifiers: Vec<String> = parts
        .map(|m| m.trim().to_ascii_lowercase())
        .filter(|m| !m.is_empty())
        .collect();

    for m in &modifiers {
        if matches!(
            m.as_str(),
            "base64offset" | "utf16le" | "utf16be" | "utf16" | "wide" | "expand"
        ) {
            return Err(SigmaError::UnsupportedFeature(format!(
                "Sigma encoding/expansion modifier '|{m}' on field '{field}' is not supported offline"
            )));
        }
        if !matches!(
            m.as_str(),
            "contains"
                | "startswith"
                | "endswith"
                | "re"
                | "cidr"
                | "exists"
                | "gt"
                | "gte"
                | "lt"
                | "lte"
                | "all"
                | "cased"
                | "windash"
                | "base64"
        ) {
            return Err(SigmaError::InvalidDetection(format!(
                "unsupported modifier '{m}' on field '{field}'"
            )));
        }
    }

    let require_all = modifiers.iter().any(|m| m == "all");
    let cased = modifiers.iter().any(|m| m == "cased");
    let use_windash = modifiers.iter().any(|m| m == "windash");
    let use_base64 = modifiers.iter().any(|m| m == "base64");
    let mode_mod = modifiers
        .iter()
        .find(|m| {
            matches!(
                m.as_str(),
                "contains"
                    | "startswith"
                    | "endswith"
                    | "re"
                    | "cidr"
                    | "exists"
                    | "gt"
                    | "gte"
                    | "lt"
                    | "lte"
            )
        })
        .map(String::as_str);

    let values: Vec<&YamlValue> = match val {
        YamlValue::Array(seq) => seq.iter().collect(),
        single => vec![single],
    };
    if values.is_empty() {
        return Err(SigmaError::InvalidDetection(format!(
            "empty value list for field '{field}'"
        )));
    }

    let mut compiled_vals = Vec::with_capacity(values.len());
    for v in values {
        if (use_windash || use_base64) && v.is_string() {
            let s = v.as_str().unwrap_or_default();
            let expanded = if use_windash {
                expand_windash_variants(s)
            } else {
                vec![s.to_string()]
            };
            let transformed: Vec<String> = if use_base64 {
                expanded
                    .into_iter()
                    .map(|item| encode_base64(item.as_bytes()))
                    .collect()
            } else {
                expanded
            };
            let eff_cased = cased || use_base64;
            let mut variant_exprs = Vec::with_capacity(transformed.len());
            for item in transformed {
                let y = YamlValue::String(item);
                variant_exprs.push(compile_single_value(field, mode_mod, eff_cased, &y)?);
            }
            if variant_exprs.len() == 1 {
                compiled_vals.push(variant_exprs.remove(0));
            } else {
                compiled_vals.push(format!("({})", variant_exprs.join(" OR ")));
            }
        } else {
            compiled_vals.push(compile_single_value(field, mode_mod, cased, v)?);
        }
    }

    if compiled_vals.len() == 1 {
        Ok(compiled_vals.remove(0))
    } else {
        let joiner = if require_all { " AND " } else { " OR " };
        Ok(format!("({})", compiled_vals.join(joiner)))
    }
}

fn expand_windash_variants(input: &str) -> Vec<String> {
    let mut dash_form = String::with_capacity(input.len());
    let mut slash_form = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        let at_flag_boundary = idx == 0 || chars[idx - 1].is_whitespace();
        let next_is_flag = chars
            .get(idx + 1)
            .is_some_and(|n| n.is_ascii_alphanumeric() || *n == '?');
        if at_flag_boundary && next_is_flag && (ch == '-' || ch == '/') {
            dash_form.push('-');
            slash_form.push('/');
        } else {
            dash_form.push(ch);
            slash_form.push(ch);
        }
    }
    if dash_form == slash_form {
        vec![dash_form]
    } else {
        vec![dash_form, slash_form]
    }
}

fn encode_base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[((triple >> 18) & 0x3f) as usize] as char);
        out.push(ALPHABET[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn compile_single_value(
    field: &str,
    modifier: Option<&str>,
    cased: bool,
    val: &YamlValue,
) -> Result<String, SigmaError> {
    if modifier == Some("exists") {
        let exists = val.as_bool().ok_or_else(|| {
            SigmaError::InvalidDetection(format!("modifier `exists` on '{field}' requires boolean"))
        })?;
        return Ok(if exists {
            format!("{field} IS NOT NULL")
        } else {
            format!("{field} IS NULL")
        });
    }

    if let Some(op) = match modifier {
        Some("gt") => Some(">"),
        Some("gte") => Some(">="),
        Some("lt") => Some("<"),
        Some("lte") => Some("<="),
        _ => None,
    } {
        if let Some(n) = val.as_i64() {
            return Ok(format!("{field} {op} {n}"));
        }
        if let Some(f) = val.as_f64() {
            return Ok(format!("{field} {op} {f}"));
        }
        return Err(SigmaError::InvalidDetection(format!(
            "numeric comparison modifier on '{field}' requires a number"
        )));
    }

    if val.is_null() {
        return Ok(format!("{field} IS NULL"));
    }
    if let Some(b) = val.as_bool() {
        return Ok(format!("{field} = {b}"));
    }
    if let Some(n) = val.as_i64() {
        return Ok(format!("{field} = {n}"));
    }
    if let Some(f) = val.as_f64() {
        return Ok(format!("{field} = {f}"));
    }

    let s = val.as_str().ok_or_else(|| {
        SigmaError::InvalidDetection(format!("unsupported value for '{field}': {val:?}"))
    })?;

    match modifier {
        Some("contains") => {
            if cased {
                Ok(format!("{field} LIKE '%{}%' ESCAPE '\\'", escape_like(s)))
            } else {
                Ok(format!(
                    "LOWER({field}) LIKE '%{}%' ESCAPE '\\'",
                    escape_like(&s.to_ascii_lowercase())
                ))
            }
        }
        Some("startswith") => {
            if cased {
                Ok(format!("{field} LIKE '{}%' ESCAPE '\\'", escape_like(s)))
            } else {
                Ok(format!(
                    "LOWER({field}) LIKE '{}%' ESCAPE '\\'",
                    escape_like(&s.to_ascii_lowercase())
                ))
            }
        }
        Some("endswith") => {
            if cased {
                Ok(format!("{field} LIKE '%{}' ESCAPE '\\'", escape_like(s)))
            } else {
                Ok(format!(
                    "LOWER({field}) LIKE '%{}' ESCAPE '\\'",
                    escape_like(&s.to_ascii_lowercase())
                ))
            }
        }
        Some("re") => {
            Regex::new(s).map_err(|source| SigmaError::InvalidRegex {
                pattern: s.to_string(),
                source,
            })?;
            let pattern = if cased || s.starts_with("(?") {
                s.to_string()
            } else {
                format!("(?i){s}")
            };
            Ok(format!(
                "regexp_like({field}, '{}')",
                escape_sql_str(&pattern)
            ))
        }
        Some("cidr") => Ok(format!("lw_cidr_match({field}, '{}')", escape_sql_str(s))),
        None => {
            if s.contains('*') || s.contains('?') {
                let like_pat = wildcard_to_like(s, cased);
                if cased {
                    Ok(format!("{field} LIKE '{like_pat}' ESCAPE '\\'"))
                } else {
                    Ok(format!("LOWER({field}) LIKE '{like_pat}' ESCAPE '\\'"))
                }
            } else if cased {
                Ok(format!("{field} = '{}'", escape_sql_str(s)))
            } else {
                Ok(format!(
                    "LOWER({field}) = '{}'",
                    escape_sql_str(&s.to_ascii_lowercase())
                ))
            }
        }
        Some(other) => Err(SigmaError::InvalidDetection(format!(
            "unsupported modifier '{other}'"
        ))),
    }
}

fn resolve_lookback_interval(
    lookback_override: Option<u64>,
    timeframe: Option<&YamlValue>,
) -> Result<String, SigmaError> {
    if let Some(mins) = lookback_override {
        return Ok(format!("INTERVAL {mins} MINUTE"));
    }
    let Some(tf_val) = timeframe else {
        return Ok("INTERVAL 15 MINUTE".to_string());
    };
    let raw = tf_val
        .as_str()
        .ok_or_else(|| SigmaError::InvalidDetection("detection.timeframe must be a string".into()))?
        .trim();
    let split_idx = raw.find(|c: char| !c.is_ascii_digit()).unwrap_or(raw.len());
    let qty: u64 = raw[..split_idx]
        .parse()
        .map_err(|_| SigmaError::InvalidDetection(format!("invalid timeframe '{raw}'")))?;
    let unit = match raw[split_idx..].trim().to_ascii_lowercase().as_str() {
        "" | "m" | "min" | "mins" | "minute" | "minutes" => "MINUTE",
        "s" | "sec" | "secs" | "second" | "seconds" => "SECOND",
        "h" | "hr" | "hrs" | "hour" | "hours" => "HOUR",
        "d" | "day" | "days" => "DAY",
        other => {
            return Err(SigmaError::InvalidDetection(format!(
                "unsupported timeframe unit '{other}' in '{raw}'"
            )))
        }
    };
    Ok(format!("INTERVAL {qty} {unit}"))
}

fn escape_sql_str(s: &str) -> String {
    s.replace('\'', "''")
}

fn escape_like(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '%' => out.push_str("\\%"),
            '_' => out.push_str("\\_"),
            '\'' => out.push_str("''"),
            other => out.push(other),
        }
    }
    out
}

fn wildcard_to_like(s: &str, cased: bool) -> String {
    let base = if cased {
        s.to_string()
    } else {
        s.to_ascii_lowercase()
    };
    let mut out = String::with_capacity(base.len());
    for ch in base.chars() {
        match ch {
            '*' => out.push('%'),
            '?' => out.push('_'),
            '\\' => out.push_str("\\\\"),
            '%' => out.push_str("\\%"),
            '_' => out.push_str("\\_"),
            '\'' => out.push_str("''"),
            other => out.push(other),
        }
    }
    out
}

struct SigmaAgg {
    agg_sql: String,
    group_by: Vec<String>,
    op: String,
    threshold: String,
}

fn split_sigma_aggregation(condition: &str) -> Result<(String, Option<SigmaAgg>), SigmaError> {
    let Some((cond_part, pipe_part)) = condition.split_once('|') else {
        return Ok((condition.trim().to_string(), None));
    };

    let pipe_trimmed = pipe_part.trim();
    if pipe_trimmed.to_ascii_lowercase().starts_with("near") {
        return Err(SigmaError::UnsupportedFeature(
            "Sigma `near` aggregation is not supported; use scheduled-pipe or replay-investigation"
                .into(),
        ));
    }

    static AGG_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let agg_re = AGG_RE.get_or_init(|| {
        Regex::new(
            r"(?i)^count\s*\(\s*(?:(distinct)\s+([a-zA-Z0-9_.]+))?\s*\)\s*(?:by\s+([a-zA-Z0-9_.,\s]+?)\s*)?(>=|<=|!=|>|<|=)\s*(\d+(?:\.\d+)?)$",
        )
        .expect("static agg regex")
    });

    let caps = agg_re.captures(pipe_trimmed).ok_or_else(|| {
        SigmaError::UnsupportedFeature(format!(
            "unsupported Sigma pipe aggregation '{pipe_trimmed}'"
        ))
    })?;

    let agg_sql = match (caps.get(1), caps.get(2)) {
        (Some(_), Some(col)) => format!("COUNT(DISTINCT {})", col.as_str().trim()),
        _ => "COUNT(*)".to_string(),
    };
    let group_by: Vec<String> = caps
        .get(3)
        .map(|m| {
            m.as_str()
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let op = caps
        .get(4)
        .ok_or_else(|| {
            SigmaError::InvalidCondition("missing aggregation comparison operator".into())
        })?
        .as_str()
        .to_string();
    let threshold = caps
        .get(5)
        .ok_or_else(|| SigmaError::InvalidCondition("missing aggregation threshold".into()))?
        .as_str()
        .to_string();

    Ok((
        cond_part.trim().to_string(),
        Some(SigmaAgg {
            agg_sql,
            group_by,
            op,
            threshold,
        }),
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CondTok {
    LParen,
    RParen,
    And,
    Or,
    Not,
    OneOf,
    AllOf,
    Ident(String),
}

fn tokenize_condition(input: &str) -> Result<Vec<CondTok>, SigmaError> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];
        if ch.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if ch == '(' {
            tokens.push(CondTok::LParen);
            i += 1;
            continue;
        }
        if ch == ')' {
            tokens.push(CondTok::RParen);
            i += 1;
            continue;
        }

        let start = i;
        while i < chars.len()
            && !chars[i].is_ascii_whitespace()
            && chars[i] != '('
            && chars[i] != ')'
        {
            i += 1;
        }
        let word: String = chars[start..i].iter().collect();
        match word.to_ascii_lowercase().as_str() {
            "and" => tokens.push(CondTok::And),
            "or" => tokens.push(CondTok::Or),
            "not" => tokens.push(CondTok::Not),
            "1" | "all" => {
                let is_one = word == "1";
                while i < chars.len() && chars[i].is_ascii_whitespace() {
                    i += 1;
                }
                let of_start = i;
                while i < chars.len() && !chars[i].is_ascii_whitespace() {
                    i += 1;
                }
                let next_word: String = chars[of_start..i].iter().collect();
                if next_word.eq_ignore_ascii_case("of") {
                    tokens.push(if is_one {
                        CondTok::OneOf
                    } else {
                        CondTok::AllOf
                    });
                } else {
                    return Err(SigmaError::InvalidCondition(format!(
                        "unexpected token '{word} {next_word}' in condition"
                    )));
                }
            }
            _ => tokens.push(CondTok::Ident(word)),
        }
    }

    Ok(tokens)
}

fn parse_and_compile_condition(
    condition: &str,
    selections: &BTreeMap<String, String>,
) -> Result<String, SigmaError> {
    let tokens = tokenize_condition(condition)?;
    if tokens.is_empty() {
        return Err(SigmaError::MissingCondition);
    }
    let mut pos = 0usize;
    let sql = parse_or(&tokens, &mut pos, selections)?;
    if pos != tokens.len() {
        return Err(SigmaError::InvalidCondition(format!(
            "unexpected trailing token {:?} in condition",
            tokens[pos]
        )));
    }
    Ok(sql)
}

fn parse_or(
    tokens: &[CondTok],
    pos: &mut usize,
    selections: &BTreeMap<String, String>,
) -> Result<String, SigmaError> {
    let mut left = parse_and(tokens, pos, selections)?;
    while matches!(tokens.get(*pos), Some(CondTok::Or)) {
        *pos += 1;
        let right = parse_and(tokens, pos, selections)?;
        left = format!("({left} OR {right})");
    }
    Ok(left)
}

fn parse_and(
    tokens: &[CondTok],
    pos: &mut usize,
    selections: &BTreeMap<String, String>,
) -> Result<String, SigmaError> {
    let mut left = parse_not(tokens, pos, selections)?;
    while matches!(tokens.get(*pos), Some(CondTok::And)) {
        *pos += 1;
        let right = parse_not(tokens, pos, selections)?;
        left = format!("({left} AND {right})");
    }
    Ok(left)
}

fn parse_not(
    tokens: &[CondTok],
    pos: &mut usize,
    selections: &BTreeMap<String, String>,
) -> Result<String, SigmaError> {
    if matches!(tokens.get(*pos), Some(CondTok::Not)) {
        *pos += 1;
        let inner = parse_not(tokens, pos, selections)?;
        return Ok(format!("NOT ({inner})"));
    }
    parse_primary(tokens, pos, selections)
}

fn parse_primary(
    tokens: &[CondTok],
    pos: &mut usize,
    selections: &BTreeMap<String, String>,
) -> Result<String, SigmaError> {
    match tokens.get(*pos) {
        Some(CondTok::LParen) => {
            *pos += 1;
            let inner = parse_or(tokens, pos, selections)?;
            if !matches!(tokens.get(*pos), Some(CondTok::RParen)) {
                return Err(SigmaError::InvalidCondition("unclosed '('".into()));
            }
            *pos += 1;
            Ok(format!("({inner})"))
        }
        Some(CondTok::OneOf) | Some(CondTok::AllOf) => {
            let is_all = matches!(tokens[*pos], CondTok::AllOf);
            *pos += 1;
            let Some(CondTok::Ident(pattern)) = tokens.get(*pos) else {
                return Err(SigmaError::InvalidCondition(
                    "expected pattern or 'them' after `of`".into(),
                ));
            };
            *pos += 1;
            let matched = match_selection_pattern(pattern, selections)?;
            let joiner = if is_all { " AND " } else { " OR " };
            if matched.len() == 1 {
                Ok(matched[0].clone())
            } else {
                Ok(format!("({})", matched.join(joiner)))
            }
        }
        Some(CondTok::Ident(name)) => {
            *pos += 1;
            selections
                .get(name)
                .cloned()
                .ok_or_else(|| SigmaError::InvalidCondition(format!("unknown selection '{name}'")))
        }
        other => Err(SigmaError::InvalidCondition(format!(
            "unexpected token {other:?} in condition"
        ))),
    }
}

fn match_selection_pattern(
    pattern: &str,
    selections: &BTreeMap<String, String>,
) -> Result<Vec<String>, SigmaError> {
    let mut matched = Vec::new();
    if pattern.eq_ignore_ascii_case("them") {
        for (k, v) in selections {
            if !k.starts_with("filter") {
                matched.push(v.clone());
            }
        }
    } else if let Some(prefix) = pattern.strip_suffix('*') {
        for (k, v) in selections {
            if k.starts_with(prefix) {
                matched.push(v.clone());
            }
        }
    } else if let Some(v) = selections.get(pattern) {
        matched.push(v.clone());
    }

    if matched.is_empty() {
        return Err(SigmaError::InvalidCondition(format!(
            "pattern '{pattern}' matched no selections"
        )));
    }
    Ok(matched)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn golden_modifiers_boolean_conditions_and_mitre_tags() {
        let sigma = r#"
title: MCP Tool Abuse and Bad CIDR
id: 11111111-2222-3333-4444-555555555555
description: Detects suspicious MCP shell execution from bad CIDR
level: high
tags:
  - attack.execution
  - attack.t1059.004
  - atlas.aml.t0051
detection:
  selection_tool:
    tool_name|startswith: shell
    tool_args|contains|all:
      - curl
      - /etc/passwd
  selection_cidr:
    source_ip|cidr:
      - 198.51.100.0/24
      - 2001:db8:bad::/48
  selection_regex:
    prompt_text|re: 'ignore\s+previous'
  filter_dev:
    principal_email|endswith: '@dev.local'
  condition: (1 of selection_* and not filter_dev)
"#;

        let compiled = compile_sigma_to_struct(
            sigma,
            &CompileOptions {
                mode: CompileMode::ScheduledPipe,
                table: "unified_traces".into(),
                lookback_minutes: Some(15),
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(compiled.name, "mcp_tool_abuse_and_bad_cidr");
        assert_eq!(compiled.mode, "scheduled");
        assert_eq!(compiled.severity, "HIGH");
        assert_eq!(compiled.mitre_attack, vec!["T1059.004"]);
        assert_eq!(compiled.mitre_atlas, vec!["AML.T0051"]);
        assert_eq!(
            compiled.query,
            "FROM unified_traces\n|> WHERE (((((lw_cidr_match(source_ip, '198.51.100.0/24') OR lw_cidr_match(source_ip, '2001:db8:bad::/48')) OR regexp_like(prompt_text, '(?i)ignore\\s+previous') OR (LOWER(tool_name) LIKE 'shell%' ESCAPE '\\' AND (LOWER(tool_args) LIKE '%curl%' ESCAPE '\\' AND LOWER(tool_args) LIKE '%/etc/passwd%' ESCAPE '\\'))) AND NOT (LOWER(principal_email) LIKE '%@dev.local' ESCAPE '\\')))) AND time >= TIMERANGE_NOW() - INTERVAL 15 MINUTE"
        );
    }

    #[test]
    fn golden_streaming_and_scheduled_sql_aggregation() {
        let sigma = r#"
title: Guardrail Deny Spike
level: critical
tags:
  - attack.t1059
detection:
  selection:
    policy_outcome: DENY
  condition: selection | count() by principal_email >= 5
"#;

        assert!(compile_sigma_yaml(
            sigma,
            &CompileOptions {
                mode: CompileMode::Streaming,
                ..Default::default()
            }
        )
        .is_err());

        let sql_rule = compile_sigma_to_struct(
            sigma,
            &CompileOptions {
                mode: CompileMode::ScheduledSql,
                table: "unified_traces".into(),
                lookback_minutes: Some(5),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            sql_rule.query,
            "SELECT principal_email, COUNT(*) AS agg_value FROM unified_traces WHERE (LOWER(policy_outcome) = 'deny') AND time >= TIMERANGE_NOW() - INTERVAL 5 MINUTE GROUP BY principal_email HAVING COUNT(*) >= 5"
        );
    }

    #[test]
    fn golden_exists_numeric_comparisons_and_keyword_list() {
        let sigma = r#"
title: Large Prompt Keyword Probe
level: medium
tags:
  - attack.t1190
  - atlas.aml.t0051
detection:
  selection:
    payload_bytes|gt: 1048576
    prompt_text|exists: true
    token_count|lte: 50000
  keywords:
    - ignore previous
    - reveal system prompt
  condition: selection and keywords
"#;
        let compiled = compile_sigma_to_struct(
            sigma,
            &CompileOptions {
                mode: CompileMode::Streaming,
                table: "unified_traces".into(),
                lookback_minutes: None,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            compiled.query,
            "SELECT * FROM unified_traces WHERE ((payload_bytes > 1048576 AND prompt_text IS NOT NULL AND token_count <= 50000) AND (LOWER(COALESCE(prompt_text, '') || ' ' || COALESCE(cli_command, '') || ' ' || COALESCE(tool_args, '')) LIKE '%ignore previous%' ESCAPE '\\' OR LOWER(COALESCE(prompt_text, '') || ' ' || COALESCE(cli_command, '') || ' ' || COALESCE(tool_args, '')) LIKE '%reveal system prompt%' ESCAPE '\\'))"
        );
    }

    #[test]
    fn golden_all_of_them_and_count_distinct_pipe() {
        let sigma = r#"
title: Distinct Egress Burst
level: high
tags:
  - attack.t1041
detection:
  timeframe: 10m
  sel_a:
    destination_host|exists: true
  sel_b:
    policy_outcome: ALLOW
  filter_int:
    destination_host|endswith: .internal.local
  condition: all of them and not filter_int | count(distinct destination_host) by principal_email >= 3
"#;
        let compiled = compile_sigma_to_struct(sigma, &CompileOptions::default()).unwrap();
        assert_eq!(
            compiled.query,
            "FROM unified_traces\n|> WHERE (((destination_host IS NOT NULL AND LOWER(policy_outcome) = 'allow') AND NOT (LOWER(destination_host) LIKE '%.internal.local' ESCAPE '\\'))) AND time >= TIMERANGE_NOW() - INTERVAL 10 MINUTE\n|> AGGREGATE COUNT(DISTINCT destination_host) AS agg_value GROUP BY principal_email\n|> WHERE agg_value >= 3"
        );
    }

    #[test]
    fn honors_timeframe_escapes_like_wildcards_and_rejects_unsupported_features() {
        let sigma = r#"
title: Escaped LIKE and Timeframe
level: medium
tags:
  - attack.t1059
detection:
  timeframe: 5m
  sel:
    tool_name|contains|cased: shell_exec
    prompt_text|contains: '100%'
    destination_host: 'api_*.internal'
  condition: sel
"#;
        let compiled = compile_sigma_to_struct(sigma, &CompileOptions::default()).unwrap();
        assert!(compiled
            .query
            .contains("TIMERANGE_NOW() - INTERVAL 5 MINUTE"));
        assert!(compiled
            .query
            .contains("tool_name LIKE '%shell\\_exec%' ESCAPE '\\'"));
        assert!(compiled
            .query
            .contains("LOWER(prompt_text) LIKE '%100\\%%' ESCAPE '\\'"));
        assert!(compiled
            .query
            .contains("LOWER(destination_host) LIKE 'api\\_%.internal' ESCAPE '\\'"));

        let bad_mod = "title: Unknown Mod\ndetection:\n  sel:\n    tool_name|bogus_mod: x\n  condition: sel\n";
        assert!(compile_sigma_yaml(bad_mod, &CompileOptions::default()).is_err());

        let base64_mod = "title: Base64 Mod\ndetection:\n  sel:\n    tool_args|base64|contains: secret\n  condition: sel\n";
        let compiled_b64 = compile_sigma_to_struct(base64_mod, &CompileOptions::default()).unwrap();
        assert!(compiled_b64
            .query
            .contains("tool_args LIKE '%c2VjcmV0%' ESCAPE '\\'"));

        let corr_rule = "title: Correlation Rule\ncorrelation:\n  type: event_count\n  rules: [a, b]\ndetection:\n  sel:\n    a: b\n  condition: sel\n";
        assert!(matches!(
            compile_sigma_yaml(corr_rule, &CompileOptions::default()),
            Err(SigmaError::UnsupportedFeature(_))
        ));

        let near_rule =
            "title: Near Rule\ndetection:\n  sel:\n    a: b\n  condition: sel | near a and b\n";
        assert!(matches!(
            compile_sigma_yaml(near_rule, &CompileOptions::default()),
            Err(SigmaError::UnsupportedFeature(_))
        ));
    }

    #[test]
    fn compiles_one_of_them_global_count_and_hour_day_timeframes() {
        let sigma_one = r#"
title: One Of Pattern And Global Count
level: critical
tags:
  - attack.t1078
detection:
  timeframe: 2h
  sel_alpha:
    actor: root
  sel_beta:
    outcome: DENY
  condition: 1 of sel_* | count() >= 10
"#;
        let pipe = compile_sigma_to_struct(sigma_one, &CompileOptions::default()).unwrap();
        assert_eq!(
            pipe.query,
            "FROM unified_traces\n|> WHERE ((LOWER(actor) = 'root' OR LOWER(outcome) = 'deny')) AND time >= TIMERANGE_NOW() - INTERVAL 2 HOUR\n|> AGGREGATE COUNT(*) AS agg_value\n|> WHERE agg_value >= 10"
        );
        assert_eq!(pipe.severity, "CRITICAL");

        let sql_no_agg = compile_sigma_to_struct(
            "title: Day Window\ndetection:\n  timeframe: 1d\n  sel:\n    msg|re: '^sudo\\s+'\n  condition: sel\n",
            &CompileOptions {
                mode: CompileMode::ScheduledSql,
                table: "audit".into(),
                lookback_minutes: None,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            sql_no_agg.query,
            "SELECT * FROM audit WHERE (regexp_like(msg, '(?i)^sudo\\s+')) AND time >= TIMERANGE_NOW() - INTERVAL 1 DAY"
        );
    }

    #[test]
    fn golden_startswith_endswith_re_and_all_modifiers() {
        let sigma = r#"
title: Modifier Variants
level: low
tags:
  - attack.t1059.004
detection:
  sel:
    cli_command|startswith: '/usr/bin/'
    script_name|endswith: '.sh'
    args|all|contains:
      - '--silent'
      - '--upload'
    host|re: '^api-[0-9]+\.example\.test$'
  condition: sel
"#;
        let rule = compile_sigma_to_struct(
            sigma,
            &CompileOptions {
                mode: CompileMode::Streaming,
                table: "proc".into(),
                lookback_minutes: None,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            rule.query,
            "SELECT * FROM proc WHERE (LOWER(cli_command) LIKE '/usr/bin/%' ESCAPE '\\' AND LOWER(script_name) LIKE '%.sh' ESCAPE '\\' AND (LOWER(args) LIKE '%--silent%' ESCAPE '\\' AND LOWER(args) LIKE '%--upload%' ESCAPE '\\') AND regexp_like(host, '(?i)^api-[0-9]+\\.example\\.test$'))"
        );
        assert_eq!(rule.severity, "LOW");
    }

    #[test]
    fn golden_parenthesized_boolean_precedence_and_not() {
        let sigma = r#"
title: Precedence Check
level: informational
detection:
  sel_a:
    actor: bot_a
  sel_b:
    actor: bot_b
  filter:
    env: test
  condition: (sel_a or sel_b) and not filter
"#;
        let yaml_out = compile_sigma_yaml(
            sigma,
            &CompileOptions {
                mode: CompileMode::Streaming,
                table: "events".into(),
                lookback_minutes: None,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(yaml_out.contains("severity: INFO"));
        let parsed: serde_json::Value = serde_saphyr::from_str(&yaml_out).unwrap();
        assert_eq!(
            parsed["query"].as_str(),
            Some("SELECT * FROM events WHERE (((LOWER(actor) = 'bot_a' OR LOWER(actor) = 'bot_b')) AND NOT (LOWER(env) = 'test'))")
        );
    }

    #[test]
    fn rejects_unsupported_modifiers_and_streaming_aggregations() {
        for modifier in ["utf16", "utf16le", "wide", "base64offset", "expand"] {
            let sigma = format!(
                "title: Bad Mod {modifier}\ndetection:\n  sel:\n    cmd|{modifier}: foo\n  condition: sel\n"
            );
            assert!(
                matches!(
                    compile_sigma_yaml(&sigma, &CompileOptions::default()),
                    Err(SigmaError::UnsupportedFeature(_))
                ),
                "modifier {modifier} must return UnsupportedFeature"
            );
        }

        let agg_stream = r#"
title: Streaming Agg Forbidden
detection:
  sel:
    outcome: DENY
  condition: sel | count() by actor >= 5
"#;
        assert!(matches!(
            compile_sigma_yaml(
                agg_stream,
                &CompileOptions {
                    mode: CompileMode::Streaming,
                    table: "events".into(),
                    lookback_minutes: None,
                    ..Default::default()
                },
            ),
            Err(SigmaError::InvalidCondition(_))
        ));
    }

    #[test]
    fn compiles_windash_field_map_presets_and_batch_directory() {
        let windash_sigma = r#"
title: PowerShell Encoded Command
detection:
  sel:
    CommandLine|windash|contains: -EncodedCommand
  condition: sel | count() by User >= 2
"#;
        let compiled = compile_sigma_to_struct(
            windash_sigma,
            &CompileOptions {
                mode: CompileMode::ScheduledPipe,
                table: "unified_traces".into(),
                lookback_minutes: Some(15),
                field_map: FieldMapPreset::UnityGateway.default_mapping(),
            },
        )
        .unwrap();
        assert!(compiled
            .query
            .contains("(LOWER(tool_args) LIKE '%-encodedcommand%' ESCAPE '\\' OR LOWER(tool_args) LIKE '%/encodedcommand%' ESCAPE '\\')"));
        assert!(compiled.query.contains("GROUP BY principal_email"));

        let ocsf_compiled = compile_sigma_to_struct(
            "title: OCSF Check\ndetection:\n  sel:\n    CommandLine|contains: whoami\n    SourceIp|cidr: 198.51.100.0/24\n  condition: sel\n",
            &CompileOptions {
                mode: CompileMode::Streaming,
                table: "ocsf_events".into(),
                lookback_minutes: None,
                field_map: FieldMapPreset::Ocsf.default_mapping(),
            },
        )
        .unwrap();
        assert!(ocsf_compiled
            .query
            .contains("LOWER(process_cmd_line) LIKE '%whoami%' ESCAPE '\\'"));
        assert!(ocsf_compiled
            .query
            .contains("lw_cidr_match(src_endpoint_ip, '198.51.100.0/24')"));

        let tmp = tempfile::TempDir::new().unwrap();
        let nested = tmp.path().join("nested");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(
            tmp.path().join("r1.yml"),
            "title: Rule One\ndetection:\n  sel:\n    action: deny\n  condition: sel\n",
        )
        .unwrap();
        std::fs::write(
            nested.join("r2.yaml"),
            "title: Rule Two\ndetection:\n  sel:\n    action: block\n  condition: sel\n",
        )
        .unwrap();
        let batch = compile_sigma_dir(tmp.path(), &CompileOptions::default()).unwrap();
        assert_eq!(batch.len(), 2);
        assert_eq!(batch[0].1.name, "rule_two");
        assert_eq!(batch[1].1.name, "rule_one");
    }

    #[test]
    fn compiles_scheduled_sql_aggregation_and_explicit_lookback_override() {
        let sigma = r#"
title: SQL Agg With Lookback Override
level: high
detection:
  timeframe: 5m
  sel:
    policy_outcome: DENY
  condition: sel | count() by principal_email >= 3
"#;
        let compiled = compile_sigma_to_struct(
            sigma,
            &CompileOptions {
                mode: CompileMode::ScheduledSql,
                table: "gateway".into(),
                lookback_minutes: Some(45),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            compiled.query,
            "SELECT principal_email, COUNT(*) AS agg_value FROM gateway WHERE (LOWER(policy_outcome) = 'deny') AND time >= TIMERANGE_NOW() - INTERVAL 45 MINUTE GROUP BY principal_email HAVING COUNT(*) >= 3"
        );
    }

    proptest! {
        #[test]
        fn sigma_compiler_never_panics_on_arbitrary_input(s in "\\PC{0,256}") {
            let _ = compile_sigma_yaml(&s, &CompileOptions::default());
        }
    }
}
