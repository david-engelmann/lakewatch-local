//! MITRE ATT&CK Enterprise and MITRE ATLAS coverage analyzer and Navigator exporter.
//!
//! ```
//! use lw_attack::{analyze_rules, validate_technique_ids, RuleInput};
//!
//! let rules = vec![RuleInput {
//!     name: "agent_rule".into(),
//!     severity: "HIGH".into(),
//!     mode: "streaming".into(),
//!     mitre_attack: vec!["T1059".into()],
//!     mitre_atlas: vec!["AML.T0051".into()],
//!     mitre_version: None,
//!     false_positives: vec![],
//!     enabled: true,
//! }];
//! validate_technique_ids(&rules).unwrap();
//! let report = analyze_rules(&rules);
//! assert_eq!(report.summary.attack_techniques, vec!["T1059"]);
//! assert_eq!(report.summary.atlas_techniques, vec!["AML.T0051"]);
//! ```

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use thiserror::Error;

/// Pinned MITRE ATT&CK Enterprise matrix version validated offline.
pub const PINNED_ATTACK_VERSION: &str = "16.1";
/// Pinned MITRE ATLAS matrix version validated offline.
pub const PINNED_ATLAS_VERSION: &str = "4.6.0";

#[derive(Debug, Error)]
pub enum AttackError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("yaml parse error: {0}")]
    Yaml(#[from] serde_saphyr::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unknown MITRE {framework} technique '{id}' in rule '{rule}'")]
    UnknownTechnique {
        framework: &'static str,
        id: String,
        rule: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverageSummary {
    pub total_rules: usize,
    pub attack_version: String,
    pub atlas_version: String,
    pub attack_techniques: Vec<String>,
    pub atlas_techniques: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleInput {
    pub name: String,
    #[serde(default = "default_severity")]
    pub severity: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub mitre_attack: Vec<String>,
    #[serde(default)]
    pub mitre_atlas: Vec<String>,
    #[serde(default)]
    pub mitre_version: Option<String>,
    #[serde(default)]
    pub false_positives: Vec<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_severity() -> String {
    "MEDIUM".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TechniqueCoverage {
    pub technique_id: String,
    pub name: String,
    pub tactic: String,
    pub rules: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageGap {
    pub technique_id: String,
    pub name: String,
    pub tactic: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverageReport {
    pub summary: CoverageSummary,
    pub attack_coverage: Vec<TechniqueCoverage>,
    pub atlas_coverage: Vec<TechniqueCoverage>,
    #[serde(default)]
    pub attack_gaps: Vec<CoverageGap>,
    #[serde(default)]
    pub atlas_gaps: Vec<CoverageGap>,
    pub rules: Vec<RuleInput>,
}

/// Load Lakewatch rule YAML files from a directory and compute ATT&CK + ATLAS coverage.
pub fn analyze_rule_dir(dir: &Path) -> Result<CoverageReport, AttackError> {
    let mut paths = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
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
        let raw = std::fs::read_to_string(&p)?;
        let rule: RuleInput = serde_saphyr::from_str(&raw)?;
        if rule.enabled {
            rules.push(rule);
        }
    }
    Ok(analyze_rules(&rules))
}

/// Verify every ATT&CK and ATLAS technique ID against the pinned offline MITRE catalogs.
pub fn validate_technique_ids(rules: &[RuleInput]) -> Result<(), AttackError> {
    for rule in rules {
        for raw_id in &rule.mitre_attack {
            let norm = raw_id.trim().to_ascii_uppercase();
            if lookup_attack_metadata_opt(&norm).is_none() {
                return Err(AttackError::UnknownTechnique {
                    framework: "ATT&CK",
                    id: norm,
                    rule: rule.name.clone(),
                });
            }
        }
        for raw_id in &rule.mitre_atlas {
            let norm = raw_id.trim().to_ascii_uppercase();
            if lookup_atlas_metadata_opt(&norm).is_none() {
                return Err(AttackError::UnknownTechnique {
                    framework: "ATLAS",
                    id: norm,
                    rule: rule.name.clone(),
                });
            }
        }
    }
    Ok(())
}

/// Compute MITRE ATT&CK Enterprise + MITRE ATLAS coverage over parsed rules.
pub fn analyze_rules(rules: &[RuleInput]) -> CoverageReport {
    let mut attack_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut atlas_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for rule in rules {
        for tech in &rule.mitre_attack {
            let norm = tech.trim().to_ascii_uppercase();
            if !norm.is_empty() {
                attack_map
                    .entry(norm)
                    .or_default()
                    .insert(rule.name.clone());
            }
        }
        for tech in &rule.mitre_atlas {
            let norm = tech.trim().to_ascii_uppercase();
            if !norm.is_empty() {
                atlas_map.entry(norm).or_default().insert(rule.name.clone());
            }
        }
    }

    let attack_techniques: Vec<String> = attack_map.keys().cloned().collect();
    let atlas_techniques: Vec<String> = atlas_map.keys().cloned().collect();

    let covered_attack_bases: BTreeSet<String> = attack_techniques
        .iter()
        .map(|id| id.split('.').next().unwrap_or(id).to_string())
        .collect();
    let attack_gaps: Vec<CoverageGap> = PINNED_ATTACK_TECHNIQUES
        .iter()
        .filter(|(id, _, _)| !covered_attack_bases.contains(*id))
        .map(|(id, name, tactic)| CoverageGap {
            technique_id: (*id).to_string(),
            name: (*name).to_string(),
            tactic: (*tactic).to_string(),
        })
        .collect();
    let atlas_gaps: Vec<CoverageGap> = PINNED_ATLAS_TECHNIQUES
        .iter()
        .filter(|(id, _, _)| !atlas_map.contains_key(*id))
        .map(|(id, name, tactic)| CoverageGap {
            technique_id: (*id).to_string(),
            name: (*name).to_string(),
            tactic: (*tactic).to_string(),
        })
        .collect();

    let attack_coverage = attack_map
        .into_iter()
        .map(|(id, rule_set)| {
            let (name, tactic) = lookup_attack_metadata(&id);
            TechniqueCoverage {
                technique_id: id,
                name: name.to_string(),
                tactic: tactic.to_string(),
                rules: rule_set.into_iter().collect(),
            }
        })
        .collect();

    let atlas_coverage = atlas_map
        .into_iter()
        .map(|(id, rule_set)| {
            let (name, tactic) = lookup_atlas_metadata(&id);
            TechniqueCoverage {
                technique_id: id,
                name: name.to_string(),
                tactic: tactic.to_string(),
                rules: rule_set.into_iter().collect(),
            }
        })
        .collect();

    CoverageReport {
        summary: CoverageSummary {
            total_rules: rules.len(),
            attack_version: PINNED_ATTACK_VERSION.to_string(),
            atlas_version: PINNED_ATLAS_VERSION.to_string(),
            attack_techniques,
            atlas_techniques,
        },
        attack_coverage,
        atlas_coverage,
        attack_gaps,
        atlas_gaps,
        rules: rules.to_vec(),
    }
}

/// Render a human-readable Markdown coverage report.
pub fn render_markdown(report: &CoverageReport) -> String {
    let mut md = String::new();
    md.push_str("# MITRE ATT&CK & ATLAS Coverage Report\n\n");
    md.push_str(&format!(
        "- **Total Active Rules:** {}\n- **Pinned Catalogs:** MITRE ATT&CK v{}, MITRE ATLAS v{}\n- **MITRE ATT&CK Enterprise Techniques Covered:** {}\n- **MITRE ATLAS Techniques Covered:** {}\n\n",
        report.summary.total_rules,
        report.summary.attack_version,
        report.summary.atlas_version,
        report.attack_coverage.len(),
        report.atlas_coverage.len()
    ));

    md.push_str("## MITRE ATT&CK Enterprise\n\n");
    md.push_str("| Technique ID | Name | Tactic | Rules |\n| --- | --- | --- | --- |\n");
    for cov in &report.attack_coverage {
        md.push_str(&format!(
            "| {} | {} | {} | {} |\n",
            cov.technique_id,
            cov.name,
            cov.tactic,
            cov.rules.join(", ")
        ));
    }

    md.push_str("\n## MITRE ATLAS (AI/Agent Threat Matrix)\n\n");
    md.push_str("| Technique ID | Name | Tactic | Rules |\n| --- | --- | --- | --- |\n");
    for cov in &report.atlas_coverage {
        md.push_str(&format!(
            "| {} | {} | {} | {} |\n",
            cov.technique_id,
            cov.name,
            cov.tactic,
            cov.rules.join(", ")
        ));
    }

    md.push_str("\n## Uncovered Pinned Matrix Gaps\n\n");
    if report.attack_gaps.is_empty() && report.atlas_gaps.is_empty() {
        md.push_str("_None — 100% of pinned ATT&CK and ATLAS catalog covered._\n");
    } else {
        md.push_str("| Framework | Technique ID | Name | Tactic |\n| --- | --- | --- | --- |\n");
        for gap in &report.attack_gaps {
            md.push_str(&format!(
                "| ATT&CK v{} | {} | {} | {} |\n",
                report.summary.attack_version, gap.technique_id, gap.name, gap.tactic
            ));
        }
        for gap in &report.atlas_gaps {
            md.push_str(&format!(
                "| ATLAS v{} | {} | {} | {} |\n",
                report.summary.atlas_version, gap.technique_id, gap.name, gap.tactic
            ));
        }
    }
    md
}

fn render_navigator_layer(
    layer_name: &str,
    domain: &str,
    attack_ver: &str,
    description: String,
    coverage: &[TechniqueCoverage],
    meta_name: &str,
    meta_value: String,
) -> Result<String, AttackError> {
    let techniques: Vec<serde_json::Value> = coverage
        .iter()
        .map(|cov| {
            serde_json::json!({
                "techniqueID": cov.technique_id,
                "score": cov.rules.len(),
                "color": if cov.rules.len() > 1 { "#1b7837" } else { "#5aae61" },
                "comment": format!("Covered by: {}", cov.rules.join(", ")),
                "enabled": true,
                "showSubtechniques": true
            })
        })
        .collect();

    let layer = serde_json::json!({
        "name": layer_name,
        "versions": {
            "attack": attack_ver,
            "navigator": "5.1.0",
            "layer": "4.5"
        },
        "domain": domain,
        "description": description,
        "filters": {
            "platforms": ["Linux", "macOS", "Windows", "Cloud", "SaaS"]
        },
        "sorting": 3,
        "layout": {
            "layout": "side",
            "aggregateFunction": "average",
            "showID": true,
            "showName": true
        },
        "hideDisabled": false,
        "techniques": techniques,
        "gradient": {
            "colors": ["#f7f7f7", "#5aae61", "#1b7837"],
            "minValue": 0,
            "maxValue": 3
        },
        "legendItems": [
            { "label": "Single rule coverage", "color": "#5aae61" },
            { "label": "Multi-rule defense in depth", "color": "#1b7837" }
        ],
        "metadata": [
            {
                "name": meta_name,
                "value": meta_value
            }
        ],
        "showTacticRowBackground": true
    });

    Ok(serde_json::to_string_pretty(&layer)?)
}

/// Export a valid MITRE ATT&CK Navigator v4.5 JSON layer (including ATLAS metadata).
pub fn render_navigator_json(report: &CoverageReport) -> Result<String, AttackError> {
    let atlas_list: Vec<String> = report
        .atlas_coverage
        .iter()
        .map(|c| format!("{} ({})", c.technique_id, c.rules.join(", ")))
        .collect();

    render_navigator_layer(
        "lakewatch-local Agent Security Coverage",
        "enterprise-attack",
        "16",
        format!(
            "Offline Lakewatch rule coverage across {} rules ({} ATT&CK v{}, {} ATLAS v{})",
            report.summary.total_rules,
            report.attack_coverage.len(),
            report.summary.attack_version,
            report.atlas_coverage.len(),
            report.summary.atlas_version
        ),
        &report.attack_coverage,
        "mitre_atlas_coverage",
        atlas_list.join("; "),
    )
}

/// Export a valid MITRE ATLAS Navigator v4.5 JSON layer for AI/Agent techniques.
pub fn render_atlas_navigator_json(report: &CoverageReport) -> Result<String, AttackError> {
    let gap_list: Vec<String> = report
        .atlas_gaps
        .iter()
        .map(|g| format!("{} ({})", g.technique_id, g.name))
        .collect();

    render_navigator_layer(
        "lakewatch-local MITRE ATLAS Coverage",
        "mitre-atlas",
        &report.summary.atlas_version,
        format!(
            "Offline Lakewatch rule coverage across {} rules (MITRE ATLAS v{})",
            report.summary.total_rules, report.summary.atlas_version
        ),
        &report.atlas_coverage,
        "mitre_atlas_gaps",
        gap_list.join("; "),
    )
}

pub fn render_json(report: &CoverageReport) -> Result<String, AttackError> {
    Ok(serde_json::to_string_pretty(report)?)
}

const PINNED_ATTACK_TECHNIQUES: &[(&str, &str, &str)] = &[
    ("T1005", "Data from Local System", "Collection"),
    (
        "T1027",
        "Obfuscated Files or Information",
        "Defense Evasion",
    ),
    ("T1041", "Exfiltration Over C2 Channel", "Exfiltration"),
    (
        "T1048",
        "Exfiltration Over Alternative Protocol",
        "Exfiltration",
    ),
    ("T1059", "Command and Scripting Interpreter", "Execution"),
    ("T1078", "Valid Accounts", "Privilege Escalation"),
    ("T1083", "File and Directory Discovery", "Discovery"),
    ("T1090", "Proxy", "Command and Control"),
    ("T1110", "Brute Force", "Credential Access"),
    (
        "T1190",
        "Exploit Public-Facing Application",
        "Initial Access",
    ),
    (
        "T1548",
        "Abuse Elevation Control Mechanism",
        "Privilege Escalation",
    ),
    ("T1552", "Unsecured Credentials", "Credential Access"),
    ("T1562", "Impair Defenses", "Defense Evasion"),
    (
        "T1621",
        "Multi-Factor Authentication Request Generation",
        "Credential Access",
    ),
];

const PINNED_ATLAS_TECHNIQUES: &[(&str, &str, &str)] = &[
    (
        "AML.T0024",
        "Exfiltration via ML Inference API",
        "Exfiltration",
    ),
    (
        "AML.T0040",
        "ML Model Inference API Access",
        "ML Attack Staging",
    ),
    ("AML.T0043", "Craft Adversarial Data", "Defense Evasion"),
    ("AML.T0051", "LLM Prompt Injection", "Execution"),
    ("AML.T0053", "AI Agent Tool Execution", "Execution"),
    (
        "AML.T0054",
        "LLM Jailbreak / Guardrail Bypass",
        "Defense Evasion",
    ),
    ("AML.T0056", "LLM Meta Prompt Extraction", "Collection"),
    ("AML.T0057", "LLM Data Leakage", "Exfiltration"),
];

fn lookup_attack_metadata_opt(id: &str) -> Option<(&'static str, &'static str)> {
    let base = id.split('.').next().unwrap_or(id);
    PINNED_ATTACK_TECHNIQUES
        .iter()
        .find(|(tid, _, _)| *tid == base)
        .map(|(_, name, tactic)| (*name, *tactic))
}

fn lookup_atlas_metadata_opt(id: &str) -> Option<(&'static str, &'static str)> {
    PINNED_ATLAS_TECHNIQUES
        .iter()
        .find(|(tid, _, _)| *tid == id)
        .map(|(_, name, tactic)| (*name, *tactic))
}

fn lookup_attack_metadata(id: &str) -> (&'static str, &'static str) {
    lookup_attack_metadata_opt(id).unwrap_or(("ATT&CK Technique", "Enterprise"))
}

fn lookup_atlas_metadata(id: &str) -> (&'static str, &'static str) {
    lookup_atlas_metadata_opt(id).unwrap_or(("MITRE ATLAS Technique", "AI/Agent"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analyzes_attack_and_atlas_and_exports_navigator_and_markdown() {
        let rules = vec![
            RuleInput {
                name: "rule_a".into(),
                severity: "HIGH".into(),
                mode: "scheduled".into(),
                mitre_attack: vec!["T1059".into(), "t1090".into()],
                mitre_atlas: vec!["AML.T0051".into()],
                mitre_version: Some("ATT&CK v16.1 / ATLAS v4.6.0".into()),
                false_positives: vec!["Authorized CI test runners".into()],
                enabled: true,
            },
            RuleInput {
                name: "rule_b".into(),
                severity: "CRITICAL".into(),
                mode: "streaming".into(),
                mitre_attack: vec!["T1059".into()],
                mitre_atlas: vec!["aml.t0053".into()],
                mitre_version: Some("ATT&CK v16.1 / ATLAS v4.6.0".into()),
                false_positives: vec!["Admin maintenance scripts".into()],
                enabled: true,
            },
        ];

        assert!(validate_technique_ids(&rules).is_ok());

        let report = analyze_rules(&rules);
        assert_eq!(report.summary.total_rules, 2);
        assert_eq!(report.summary.attack_version, PINNED_ATTACK_VERSION);
        assert_eq!(report.summary.atlas_version, PINNED_ATLAS_VERSION);
        assert_eq!(report.summary.attack_techniques, vec!["T1059", "T1090"]);
        assert_eq!(
            report.summary.atlas_techniques,
            vec!["AML.T0051", "AML.T0053"]
        );

        let md = render_markdown(&report);
        assert!(md.contains(
            "| T1059 | Command and Scripting Interpreter | Execution | rule_a, rule_b |"
        ));
        assert!(md.contains("| AML.T0051 | LLM Prompt Injection | Execution | rule_a |"));

        let nav_json = render_navigator_json(&report).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&nav_json).unwrap();
        assert_eq!(parsed["domain"], "enterprise-attack");
        assert_eq!(parsed["versions"]["layer"], "4.5");
        assert_eq!(parsed["techniques"].as_array().unwrap().len(), 2);
        assert_eq!(parsed["techniques"][0]["techniqueID"], "T1059");
        assert_eq!(parsed["techniques"][0]["score"], 2);

        let bad_rules = vec![RuleInput {
            name: "bad".into(),
            severity: "LOW".into(),
            mode: "streaming".into(),
            mitre_attack: vec!["T9999".into()],
            mitre_atlas: vec![],
            mitre_version: None,
            false_positives: vec![],
            enabled: true,
        }];
        assert!(matches!(
            validate_technique_ids(&bad_rules),
            Err(AttackError::UnknownTechnique {
                framework: "ATT&CK",
                ..
            })
        ));
    }

    #[test]
    fn rejects_unknown_atlas_and_accepts_known_and_filters_disabled_rules() {
        let bad_atlas = vec![RuleInput {
            name: "bad_atlas".into(),
            severity: "HIGH".into(),
            mode: "streaming".into(),
            mitre_attack: vec![],
            mitre_atlas: vec!["AML.T9999".into()],
            mitre_version: None,
            false_positives: vec![],
            enabled: true,
        }];
        assert!(matches!(
            validate_technique_ids(&bad_atlas),
            Err(AttackError::UnknownTechnique {
                framework: "ATLAS",
                ..
            })
        ));

        let tmp = tempfile::TempDir::new().unwrap();
        std::fs::write(
            tmp.path().join("enabled.yaml"),
            "name: enabled_rule\nseverity: HIGH\nmode: streaming\nmitre_attack: [T1059]\nmitre_atlas: [AML.T0051]\nenabled: true\n",
        )
        .unwrap();
        std::fs::write(
            tmp.path().join("disabled.yaml"),
            "name: disabled_rule\nseverity: LOW\nmode: streaming\nmitre_attack: [T1005]\nenabled: false\n",
        )
        .unwrap();

        let report = analyze_rule_dir(tmp.path()).unwrap();
        assert_eq!(report.summary.total_rules, 1);
        assert_eq!(report.rules[0].name, "enabled_rule");

        let json_str = render_json(&report).unwrap();
        let decoded: CoverageReport = serde_json::from_str(&json_str).unwrap();
        assert_eq!(decoded.summary.attack_version, PINNED_ATTACK_VERSION);
        assert_eq!(decoded.summary.atlas_version, PINNED_ATLAS_VERSION);
        assert_eq!(decoded.summary.attack_techniques, vec!["T1059"]);
    }

    #[test]
    fn renders_empty_navigator_layer_cleanly() {
        let report = analyze_rules(&[]);
        assert_eq!(report.summary.total_rules, 0);
        assert_eq!(report.attack_gaps.len(), PINNED_ATTACK_TECHNIQUES.len());
        assert_eq!(report.atlas_gaps.len(), PINNED_ATLAS_TECHNIQUES.len());
        let nav = render_navigator_json(&report).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&nav).unwrap();
        assert_eq!(parsed["techniques"].as_array().unwrap().len(), 0);
        let atlas_nav = render_atlas_navigator_json(&report).unwrap();
        let atlas_parsed: serde_json::Value = serde_json::from_str(&atlas_nav).unwrap();
        assert_eq!(atlas_parsed["domain"], "mitre-atlas");
        assert_eq!(atlas_parsed["techniques"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn reports_gaps_in_markdown_and_exports_atlas_navigator_layer() {
        let rules = vec![RuleInput {
            name: "prompt_rule".into(),
            severity: "HIGH".into(),
            mode: "streaming".into(),
            mitre_attack: vec!["T1059.004".into()],
            mitre_atlas: vec!["AML.T0051".into()],
            mitre_version: None,
            false_positives: vec![],
            enabled: true,
        }];
        let report = analyze_rules(&rules);
        assert!(!report.attack_gaps.iter().any(|g| g.technique_id == "T1059"));
        assert!(report.attack_gaps.iter().any(|g| g.technique_id == "T1005"));
        assert!(!report
            .atlas_gaps
            .iter()
            .any(|g| g.technique_id == "AML.T0051"));
        assert!(report
            .atlas_gaps
            .iter()
            .any(|g| g.technique_id == "AML.T0057"));

        let md = render_markdown(&report);
        assert!(md.contains("## Uncovered Pinned Matrix Gaps"));
        assert!(md.contains("| ATT&CK v16.1 | T1005 | Data from Local System | Collection |"));
        assert!(md.contains("| ATLAS v4.6.0 | AML.T0057 | LLM Data Leakage | Exfiltration |"));

        let atlas_nav = render_atlas_navigator_json(&report).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&atlas_nav).unwrap();
        assert_eq!(parsed["domain"], "mitre-atlas");
        assert_eq!(parsed["versions"]["attack"], PINNED_ATLAS_VERSION);
        assert_eq!(parsed["techniques"][0]["techniqueID"], "AML.T0051");
        assert_eq!(parsed["techniques"][0]["score"], 1);
    }
}
