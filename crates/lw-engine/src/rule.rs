use crate::EngineError;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RuleMode {
    #[default]
    Streaming,
    Scheduled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Info,
    Low,
    #[default]
    Medium,
    High,
    Critical,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Severity::Info => write!(f, "INFO"),
            Severity::Low => write!(f, "LOW"),
            Severity::Medium => write!(f, "MEDIUM"),
            Severity::High => write!(f, "HIGH"),
            Severity::Critical => write!(f, "CRITICAL"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectionRule {
    #[serde(default = "default_kind")]
    pub kind: String,
    pub name: String,
    pub mode: RuleMode,
    pub severity: Severity,
    #[serde(default)]
    pub mitre_attack: Vec<String>,
    #[serde(default)]
    pub mitre_atlas: Vec<String>,
    #[serde(default)]
    pub mitre_version: Option<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub false_positives: Vec<String>,
    #[serde(default)]
    pub fidelity: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub objective: Option<String>,
    #[serde(default)]
    pub runbook: Option<String>,
    #[serde(default)]
    pub deduplication: Option<bool>,
    #[serde(default)]
    pub deduplication_time_window: Option<String>,
    #[serde(default)]
    pub suppress_until_time: Option<DateTime<Utc>>,
    pub query: String,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

impl Default for DetectionRule {
    fn default() -> Self {
        Self {
            kind: default_kind(),
            name: String::new(),
            mode: RuleMode::Streaming,
            severity: Severity::Medium,
            mitre_attack: Vec::new(),
            mitre_atlas: Vec::new(),
            mitre_version: None,
            description: String::new(),
            false_positives: Vec::new(),
            fidelity: None,
            category: None,
            objective: None,
            runbook: None,
            deduplication: None,
            deduplication_time_window: None,
            suppress_until_time: None,
            query: String::new(),
            enabled: default_enabled(),
        }
    }
}

fn default_kind() -> String {
    "Rule".to_string()
}

fn default_enabled() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    pub alert_id: String,
    pub rule_name: String,
    pub mode: RuleMode,
    pub severity: Severity,
    pub description: String,
    #[serde(default)]
    pub mitre_attack: Vec<String>,
    #[serde(default)]
    pub mitre_atlas: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fidelity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub objective: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runbook: Option<String>,
    pub triggered_at: DateTime<Utc>,
    pub event_time: DateTime<Utc>,
    #[serde(default)]
    pub principal: Option<String>,
    #[serde(default)]
    pub source_ip: Option<String>,
    #[serde(default)]
    pub trace_id: Option<String>,
    #[serde(default)]
    pub fields: BTreeMap<String, Value>,
}

pub fn load_rule_file(path: &Path) -> Result<DetectionRule, EngineError> {
    let raw = std::fs::read_to_string(path).map_err(|e| {
        EngineError::Runtime(format!("failed to read rule file {}: {e}", path.display()))
    })?;
    serde_saphyr::from_str(&raw).map_err(|e| {
        EngineError::Runtime(format!("failed to parse rule YAML {}: {e}", path.display()))
    })
}

pub fn load_rules_from_dir(dir: &Path) -> Result<Vec<DetectionRule>, EngineError> {
    let mut paths = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|e| {
        EngineError::Runtime(format!("failed to read rules dir {}: {e}", dir.display()))
    })? {
        let entry = entry.map_err(|e| EngineError::Runtime(e.to_string()))?;
        let p = entry.path();
        if p.is_file()
            && p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("yaml") || e.eq_ignore_ascii_case("yml"))
        {
            paths.push(p);
        }
    }
    paths.sort();

    let mut rules = Vec::with_capacity(paths.len());
    for p in paths {
        rules.push(load_rule_file(&p)?);
    }
    Ok(rules)
}
