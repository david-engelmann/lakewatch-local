use crate::schema::{
    ArrayElementSpec, FieldSpec, ObservableType, ParserSpec, VariantObservableRule,
};
use crate::LwObservables;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use url::Url;

#[derive(Default)]
struct ObsCollector {
    ips: BTreeSet<String>,
    hostnames: BTreeSet<String>,
    emails: BTreeSet<String>,
    urls: BTreeSet<String>,
    file_hashes: BTreeSet<String>,
    mitre_ids: BTreeSet<String>,
    other: BTreeMap<String, BTreeSet<String>>,
}

impl ObsCollector {
    fn insert(&mut self, obs_type: ObservableType, raw: &str) {
        let Some(norm) = normalize_observable(obs_type, raw) else {
            return;
        };
        match obs_type {
            ObservableType::Ip | ObservableType::NetAddr => {
                self.ips.insert(norm);
            }
            ObservableType::Hostname | ObservableType::Domain => {
                self.hostnames.insert(norm);
            }
            ObservableType::Email => {
                self.emails.insert(norm);
            }
            ObservableType::Url => {
                self.urls.insert(norm);
            }
            ObservableType::FileHash => {
                self.file_hashes.insert(norm);
            }
            ObservableType::MitreAttackTechniqueId => {
                self.mitre_ids.insert(norm);
            }
            other_kind => {
                let key = observable_type_key(other_kind).to_string();
                self.other.entry(key).or_default().insert(norm);
            }
        }
    }

    fn insert_value(&mut self, obs_type: ObservableType, value: &Value) {
        match value {
            Value::String(s) => self.insert(obs_type, s),
            Value::Array(items) => {
                for item in items {
                    self.insert_value(obs_type, item);
                }
            }
            _ => {}
        }
    }

    fn finish(self) -> LwObservables {
        let other = self
            .other
            .into_iter()
            .filter(|(_, vals)| !vals.is_empty())
            .map(|(k, vals)| (k, vals.into_iter().collect()))
            .collect();

        LwObservables {
            ip_addresses: self.ips.into_iter().collect(),
            hostnames: self.hostnames.into_iter().collect(),
            emails: self.emails.into_iter().collect(),
            urls: self.urls.into_iter().collect(),
            file_hashes: self.file_hashes.into_iter().collect(),
            mitre_attack_technique_ids: self.mitre_ids.into_iter().collect(),
            other,
        }
    }
}

/// Collect, normalize, deduplicate, and sort all observables for a parsed row.
pub fn extract_observables(
    spec: &ParserSpec,
    extracted_fields: &BTreeMap<String, Value>,
) -> LwObservables {
    let mut collector = ObsCollector::default();

    for field in &spec.fields {
        if let Some(val) = extracted_fields.get(&field.name) {
            collect_field_observables(field, val, &mut collector);

            if !spec.variant_observables.is_empty() {
                let matching_rules: Vec<&VariantObservableRule> = spec
                    .variant_observables
                    .iter()
                    .filter(|r| {
                        r.field
                            .as_ref()
                            .is_none_or(|f| f.eq_ignore_ascii_case(&field.name))
                    })
                    .collect();
                if !matching_rules.is_empty() {
                    collect_variant_observables(val, &matching_rules, &mut collector);
                }
            }
        }
    }

    collector.finish()
}

fn collect_field_observables(field: &FieldSpec, value: &Value, collector: &mut ObsCollector) {
    for obs_type in &field.observables {
        collector.insert_value(*obs_type, value);
    }

    if !field.scan_for_observables.is_empty() {
        let inline_rules: Vec<VariantObservableRule> = field
            .scan_for_observables
            .iter()
            .flat_map(|(obs_type, matchers)| {
                let mut list = Vec::new();
                for eq in &matchers.equals {
                    list.push(VariantObservableRule {
                        field: None,
                        equals: Some(eq.clone()),
                        ends_with: None,
                        contains: None,
                        observable: *obs_type,
                    });
                }
                for ew in &matchers.ends_with {
                    list.push(VariantObservableRule {
                        field: None,
                        equals: None,
                        ends_with: Some(ew.clone()),
                        contains: None,
                        observable: *obs_type,
                    });
                }
                for ct in &matchers.contains {
                    list.push(VariantObservableRule {
                        field: None,
                        equals: None,
                        ends_with: None,
                        contains: Some(ct.clone()),
                        observable: *obs_type,
                    });
                }
                list
            })
            .collect();
        let rule_refs: Vec<&VariantObservableRule> = inline_rules.iter().collect();
        collect_variant_observables(value, &rule_refs, collector);
    }

    if let Value::Object(map) = value {
        for sub in &field.fields {
            if let Some(sub_val) = map.get(&sub.name) {
                collect_field_observables(sub, sub_val, collector);
            }
        }
    }

    if let (Value::Array(items), Some(elem)) = (value, field.element_type.as_deref()) {
        for item in items {
            collect_array_element_observables(elem, item, collector);
        }
    }
}

fn collect_array_element_observables(
    elem: &ArrayElementSpec,
    value: &Value,
    collector: &mut ObsCollector,
) {
    for obs_type in &elem.observables {
        collector.insert_value(*obs_type, value);
    }
    if let Value::Object(map) = value {
        for sub in &elem.fields {
            if let Some(sub_val) = map.get(&sub.name) {
                collect_field_observables(sub, sub_val, collector);
            }
        }
    }
    if let (Value::Array(items), Some(nested)) = (value, elem.element.as_deref()) {
        for item in items {
            collect_array_element_observables(nested, item, collector);
        }
    }
}

fn collect_variant_observables(
    value: &Value,
    rules: &[&VariantObservableRule],
    collector: &mut ObsCollector,
) {
    match value {
        Value::Object(map) => {
            for (key, val) in map {
                let key_lower = key.to_ascii_lowercase();
                for rule in rules {
                    let matched_eq = rule
                        .equals
                        .as_ref()
                        .is_some_and(|e| key_lower == e.to_ascii_lowercase());
                    let matched_end = rule
                        .ends_with
                        .as_ref()
                        .is_some_and(|s| key_lower.ends_with(&s.to_ascii_lowercase()));
                    let matched_contains = rule
                        .contains
                        .as_ref()
                        .is_some_and(|c| key_lower.contains(&c.to_ascii_lowercase()));
                    if matched_eq || matched_end || matched_contains {
                        collector.insert_value(rule.observable, val);
                    }
                }
                collect_variant_observables(val, rules, collector);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_variant_observables(item, rules, collector);
            }
        }
        _ => {}
    }
}

/// Normalize an observable string according to Databricks Lakewatch conventions.
pub fn normalize_observable(obs_type: ObservableType, raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    match obs_type {
        ObservableType::Ip | ObservableType::NetAddr => trimmed
            .parse::<IpAddr>()
            .ok()
            .map(|ip| ip.to_string())
            .or_else(|| {
                // Preserve CIDR or host:port-free net addresses if valid IP prefix
                trimmed
                    .split('/')
                    .next()
                    .and_then(|ip_part| ip_part.parse::<IpAddr>().ok())
                    .map(|_| trimmed.to_string())
            }),
        ObservableType::Hostname | ObservableType::Domain => {
            let host = trimmed.trim_end_matches('.').to_ascii_lowercase();
            if host.is_empty() {
                None
            } else {
                Some(host)
            }
        }
        ObservableType::Email => Some(trimmed.to_ascii_lowercase()),
        ObservableType::Url => {
            if let Ok(parsed) = Url::parse(trimmed) {
                Some(parsed.to_string())
            } else {
                Some(trimmed.to_string())
            }
        }
        ObservableType::FileHash => Some(trimmed.to_ascii_lowercase()),
        ObservableType::MitreAttackTechniqueId | ObservableType::Cve => {
            Some(trimmed.to_ascii_uppercase())
        }
        ObservableType::Mac => Some(trimmed.to_ascii_lowercase()),
        ObservableType::Username
        | ObservableType::ActorId
        | ObservableType::TraceId
        | ObservableType::AwsAccountId
        | ObservableType::AwsArn
        | ObservableType::AwsInstanceId
        | ObservableType::SerialNumber
        | ObservableType::ResourceTag => Some(trimmed.to_string()),
    }
}

fn observable_type_key(t: ObservableType) -> &'static str {
    match t {
        ObservableType::Ip => "ip",
        ObservableType::Hostname => "hostname",
        ObservableType::Domain => "domain",
        ObservableType::Email => "email",
        ObservableType::Url => "url",
        ObservableType::FileHash => "file_hash",
        ObservableType::MitreAttackTechniqueId => "mitre_attack_technique_id",
        ObservableType::Username => "username",
        ObservableType::ActorId => "actor_id",
        ObservableType::TraceId => "trace_id",
        ObservableType::NetAddr => "net_addr",
        ObservableType::Mac => "mac",
        ObservableType::AwsAccountId => "aws_account_id",
        ObservableType::AwsArn => "aws_arn",
        ObservableType::AwsInstanceId => "aws_instance_id",
        ObservableType::SerialNumber => "serial_number",
        ObservableType::Cve => "cve",
        ObservableType::ResourceTag => "resource_tag",
    }
}
