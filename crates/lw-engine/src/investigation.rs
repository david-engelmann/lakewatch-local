use crate::rule::{Alert, Severity};
use crate::EngineError;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvestigationBundle {
    pub window_seconds: i64,
    pub total_alerts: usize,
    pub total_investigations: usize,
    pub investigations: Vec<Investigation>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Investigation {
    pub investigation_id: String,
    pub start_time: DateTime<Utc>,
    pub end_time: DateTime<Utc>,
    pub max_severity: Severity,
    pub principals: Vec<String>,
    pub source_ips: Vec<String>,
    pub trace_ids: Vec<String>,
    pub rules_triggered: Vec<String>,
    pub mitre_attack: Vec<String>,
    pub mitre_atlas: Vec<String>,
    pub alert_count: usize,
    pub alerts: Vec<Alert>,
}

/// Parse human-friendly duration strings such as `"15m"`, `"1h"`, `"300s"`, `"2d"`.
pub fn parse_duration_str(raw: &str) -> Result<Duration, EngineError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(EngineError::Runtime("empty duration string".into()));
    }
    let split_idx = trimmed
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(trimmed.len());
    let num_part = &trimmed[..split_idx];
    let unit_part = trimmed[split_idx..].trim().to_ascii_lowercase();

    let qty: i64 = num_part
        .parse()
        .map_err(|_| EngineError::Runtime(format!("invalid duration: {raw}")))?;

    match unit_part.as_str() {
        "" | "s" | "sec" | "secs" | "second" | "seconds" => Ok(Duration::seconds(qty)),
        "m" | "min" | "mins" | "minute" | "minutes" => Ok(Duration::minutes(qty)),
        "h" | "hr" | "hrs" | "hour" | "hours" => Ok(Duration::hours(qty)),
        "d" | "day" | "days" => Ok(Duration::days(qty)),
        _ => Err(EngineError::Runtime(format!(
            "unsupported duration unit in '{raw}'"
        ))),
    }
}

/// Correlate alerts sharing a principal, source IP, or trace ID within `window` into investigation bundles.
pub fn replay_investigation(alerts: &[Alert], window: Duration) -> InvestigationBundle {
    let mut sorted = alerts.to_vec();
    sorted.sort_by(|a, b| {
        a.event_time
            .cmp(&b.event_time)
            .then_with(|| a.alert_id.cmp(&b.alert_id))
    });

    let n = sorted.len();
    let mut parent: Vec<usize> = (0..n).collect();

    for i in 0..n {
        for j in (i + 1)..n {
            let dt = sorted[j].event_time - sorted[i].event_time;
            if dt > window {
                break;
            }
            if shares_entity(&sorted[i], &sorted[j]) {
                union(&mut parent, i, j);
            }
        }
    }

    let mut groups: std::collections::BTreeMap<usize, Vec<Alert>> =
        std::collections::BTreeMap::new();
    for (idx, alert) in sorted.into_iter().enumerate() {
        let root = find(&mut parent, idx);
        groups.entry(root).or_default().push(alert);
    }

    let mut investigations: Vec<Investigation> = groups
        .into_values()
        .enumerate()
        .filter_map(|(idx, mut group_alerts)| {
            group_alerts.sort_by_key(|a| a.event_time);
            let first_alert = group_alerts.first()?;
            let start_time = first_alert.event_time;
            let end_time = group_alerts.last().map_or(start_time, |a| a.event_time);
            let max_severity = group_alerts
                .iter()
                .map(|a| a.severity)
                .max()
                .unwrap_or(Severity::Info);

            let mut principals = BTreeSet::new();
            let mut source_ips = BTreeSet::new();
            let mut trace_ids = BTreeSet::new();
            let mut rules_triggered = BTreeSet::new();
            let mut mitre_attack = BTreeSet::new();
            let mut mitre_atlas = BTreeSet::new();

            for a in &group_alerts {
                if let Some(p) = &a.principal {
                    principals.insert(p.clone());
                }
                if let Some(ip) = &a.source_ip {
                    source_ips.insert(ip.clone());
                }
                if let Some(tid) = &a.trace_id {
                    trace_ids.insert(tid.clone());
                }
                rules_triggered.insert(a.rule_name.clone());
                for t in &a.mitre_attack {
                    mitre_attack.insert(t.clone());
                }
                for t in &a.mitre_atlas {
                    mitre_atlas.insert(t.clone());
                }
            }

            Some(Investigation {
                investigation_id: format!("INV-{:04}", idx + 1),
                start_time,
                end_time,
                max_severity,
                principals: principals.into_iter().collect(),
                source_ips: source_ips.into_iter().collect(),
                trace_ids: trace_ids.into_iter().collect(),
                rules_triggered: rules_triggered.into_iter().collect(),
                mitre_attack: mitre_attack.into_iter().collect(),
                mitre_atlas: mitre_atlas.into_iter().collect(),
                alert_count: group_alerts.len(),
                alerts: group_alerts,
            })
        })
        .collect();

    investigations.sort_by(|a, b| {
        b.max_severity
            .cmp(&a.max_severity)
            .then_with(|| a.start_time.cmp(&b.start_time))
    });
    for (idx, inv) in investigations.iter_mut().enumerate() {
        inv.investigation_id = format!("INV-{:04}", idx + 1);
    }

    InvestigationBundle {
        window_seconds: window.num_seconds(),
        total_alerts: alerts.len(),
        total_investigations: investigations.len(),
        investigations,
    }
}

fn shares_entity(a: &Alert, b: &Alert) -> bool {
    let same_principal =
        matches!((&a.principal, &b.principal), (Some(x), Some(y)) if !x.is_empty() && x == y);
    let same_ip =
        matches!((&a.source_ip, &b.source_ip), (Some(x), Some(y)) if !x.is_empty() && x == y);
    let same_trace =
        matches!((&a.trace_id, &b.trace_id), (Some(x), Some(y)) if !x.is_empty() && x == y);
    same_principal || same_ip || same_trace
}

fn find(parent: &mut [usize], mut x: usize) -> usize {
    while parent[x] != x {
        parent[x] = parent[parent[x]];
        x = parent[x];
    }
    x
}

fn union(parent: &mut [usize], a: usize, b: usize) {
    let ra = find(parent, a);
    let rb = find(parent, b);
    if ra != rb {
        parent[rb] = ra;
    }
}
