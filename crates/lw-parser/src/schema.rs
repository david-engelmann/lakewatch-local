use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Databricks Lakewatch custom YAML parser specification.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParserSpec {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(skip, default = "default_true")]
    pub cribl_unwrap_raw: bool,
    #[serde(default)]
    pub match_conditions: Vec<MatchCondition>,
    #[serde(default)]
    pub time: Option<TimeSpec>,
    #[serde(default)]
    pub fields: Vec<FieldSpec>,
    #[serde(default)]
    pub variant_observables: Vec<VariantObservableRule>,
}

impl ParserSpec {
    pub fn effective_name(&self) -> &str {
        self.name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("unnamed_parser")
    }
}

fn default_true() -> bool {
    true
}

/// Optional condition that must hold for a parser to claim an event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchCondition {
    pub path: String,
    #[serde(default)]
    pub equals: Option<serde_json::Value>,
    #[serde(default)]
    pub contains: Option<String>,
    #[serde(default)]
    pub exists: Option<bool>,
    #[serde(default)]
    pub regex: Option<String>,
}

/// Mandatory top-level timestamp extraction specification (`time.coalesce` or legacy `time.sources`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeSpec {
    #[serde(default)]
    pub coalesce: Vec<TimeSourceSpec>,
    #[serde(default)]
    pub sources: Vec<TimeSourceSpec>,
}

impl TimeSpec {
    pub fn all_sources(&self) -> impl Iterator<Item = &TimeSourceSpec> {
        self.coalesce.iter().chain(self.sources.iter())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeSourceSpec {
    pub path: String,
    #[serde(default)]
    pub time_formats: Vec<String>,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub regexp: Option<String>,
    #[serde(default)]
    pub match_group_index: Option<usize>,
}

impl TimeSourceSpec {
    pub fn effective_formats(&self) -> Vec<&str> {
        let mut out: Vec<&str> = self.time_formats.iter().map(String::as_str).collect();
        if let Some(fmt) = self.format.as_deref() {
            out.push(fmt);
        }
        if out.is_empty() {
            out.push("#rfc3339");
        }
        out
    }
}

/// Declared field definition inside a Lakewatch parser.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FieldSpec {
    pub name: String,
    #[serde(rename = "type")]
    pub field_type: FieldType,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub comment: Option<String>,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub time_formats: Vec<String>,
    #[serde(default)]
    pub copy_event: Option<String>,
    #[serde(default)]
    pub validate: Option<ValidationRule>,
    #[serde(default)]
    pub observables: Vec<ObservableType>,
    /// Inline recursive observable scan rules for `VARIANT` fields (`scan_for_observables`).
    #[serde(default)]
    pub scan_for_observables: BTreeMap<ObservableType, VariantKeyMatchers>,
    /// Nested member definitions when `field_type` is `STRUCT` or `VARIANT`.
    #[serde(default)]
    pub fields: Vec<FieldSpec>,
    /// Nested element definition when `field_type == FieldType::Array` (`element` or `element_type`).
    #[serde(default, alias = "element")]
    pub element_type: Option<Box<ArrayElementSpec>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VariantKeyMatchers {
    #[serde(default)]
    pub equals: Vec<String>,
    #[serde(default)]
    pub ends_with: Vec<String>,
    #[serde(default)]
    pub contains: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArrayElementSpec {
    #[serde(rename = "type")]
    pub field_type: FieldType,
    #[serde(default)]
    pub comment: Option<String>,
    #[serde(default)]
    pub fields: Vec<FieldSpec>,
    #[serde(default)]
    pub observables: Vec<ObservableType>,
    #[serde(default)]
    pub time_formats: Vec<String>,
    #[serde(default, alias = "element_type")]
    pub element: Option<Box<ArrayElementSpec>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum FieldType {
    String,
    Smallint,
    Int,
    Bigint,
    Long,
    Double,
    Float,
    Boolean,
    Bool,
    Timestamp,
    Struct,
    Array,
    Variant,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationRule {
    #[serde(rename = "in", default)]
    pub allowed_values: Option<Vec<String>>,
    #[serde(default)]
    pub contains_any: Option<Vec<String>>,
    #[serde(default)]
    pub regex: Option<String>,
    #[serde(default)]
    pub min: Option<f64>,
    #[serde(default)]
    pub max: Option<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservableType {
    Ip,
    Hostname,
    Domain,
    Email,
    Url,
    #[serde(alias = "hash")]
    FileHash,
    #[serde(alias = "mitre_attack_technique")]
    MitreAttackTechniqueId,
    Username,
    ActorId,
    TraceId,
    NetAddr,
    Mac,
    AwsAccountId,
    AwsArn,
    AwsInstanceId,
    SerialNumber,
    Cve,
    ResourceTag,
}

/// Top-level key-matching rule for extracting observables recursively inside VARIANT columns.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VariantObservableRule {
    #[serde(default)]
    pub field: Option<String>,
    #[serde(default)]
    pub equals: Option<String>,
    #[serde(default)]
    pub ends_with: Option<String>,
    #[serde(default)]
    pub contains: Option<String>,
    pub observable: ObservableType,
}
