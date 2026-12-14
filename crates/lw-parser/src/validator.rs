use crate::schema::{ArrayElementSpec, FieldSpec, FieldType, ParserSpec};
use crate::{MAX_DECLARED_FIELDS, MAX_PARSER_BYTES, RESERVED_COLUMNS};
use regex::Regex;
use std::collections::HashSet;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ParserValidationError {
    #[error("parser YAML exceeds 256 KiB limit ({0} bytes)")]
    DocumentTooLarge(usize),
    #[error("parser missing mandatory top-level `time` block")]
    MissingTimeBlock,
    #[error(
        "parser `time.coalesce` (or `time.sources`) must declare at least one timestamp source"
    )]
    EmptyTimeSources,
    #[error("parser name cannot be empty")]
    EmptyParserName,
    #[error("field name cannot be empty")]
    EmptyFieldName,
    #[error("parser exceeds 512 field limit ({0} fields)")]
    TooManyFields(usize),
    #[error("field '{0}' collides with a reserved Lakewatch column")]
    ReservedColumn(String),
    #[error("duplicate field name (case-insensitive): '{0}'")]
    DuplicateField(String),
    #[error("invalid regex pattern '{pattern}': {source}")]
    InvalidRegex {
        pattern: String,
        #[source]
        source: regex::Error,
    },
    #[error("variant observable rule must specify `equals`, `ends_with`, or `contains`")]
    InvalidVariantRule,
    #[error("yaml parse error: {0}")]
    Yaml(#[from] serde_saphyr::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("arrow/parquet error: {0}")]
    ArrowParquet(String),
}

/// Validate a flat list of top-level field names for count, reserved collisions, and uniqueness.
pub fn validate_field_names(names: &[&str]) -> Result<(), ParserValidationError> {
    if names.len() > MAX_DECLARED_FIELDS {
        return Err(ParserValidationError::TooManyFields(names.len()));
    }
    let mut seen = HashSet::new();
    for name in names {
        if name.trim().is_empty() {
            return Err(ParserValidationError::EmptyFieldName);
        }
        let lower = name.to_ascii_lowercase();
        if RESERVED_COLUMNS.contains(&lower.as_str()) {
            return Err(ParserValidationError::ReservedColumn((*name).to_string()));
        }
        if !seen.insert(lower) {
            return Err(ParserValidationError::DuplicateField((*name).to_string()));
        }
    }
    Ok(())
}

/// Parse and strictly validate a Databricks Lakewatch custom parser YAML document.
pub fn validate_parser_yaml(yaml: &str) -> Result<ParserSpec, ParserValidationError> {
    if yaml.len() > MAX_PARSER_BYTES {
        return Err(ParserValidationError::DocumentTooLarge(yaml.len()));
    }

    let spec: ParserSpec = serde_saphyr::from_str(yaml)?;

    if let Some(name) = &spec.name {
        if name.trim().is_empty() {
            return Err(ParserValidationError::EmptyParserName);
        }
    }

    let time = spec
        .time
        .as_ref()
        .ok_or(ParserValidationError::MissingTimeBlock)?;
    let mut time_count = 0usize;
    for src in time.all_sources() {
        time_count += 1;
        if let Some(pattern) = &src.regexp {
            if pattern.trim() != "(?!)" {
                Regex::new(pattern).map_err(|source| ParserValidationError::InvalidRegex {
                    pattern: pattern.clone(),
                    source,
                })?;
            }
        }
    }
    if time_count == 0 {
        return Err(ParserValidationError::EmptyTimeSources);
    }

    for cond in &spec.match_conditions {
        if let Some(pattern) = &cond.regex {
            Regex::new(pattern).map_err(|source| ParserValidationError::InvalidRegex {
                pattern: pattern.clone(),
                source,
            })?;
        }
    }

    for rule in &spec.variant_observables {
        if rule.equals.is_none() && rule.ends_with.is_none() && rule.contains.is_none() {
            return Err(ParserValidationError::InvalidVariantRule);
        }
    }

    let total_fields = validate_fields_recursive(&spec.fields, true)?;
    if total_fields > MAX_DECLARED_FIELDS {
        return Err(ParserValidationError::TooManyFields(total_fields));
    }

    Ok(spec)
}

/// Load and validate a Lakewatch YAML parser file from disk.
pub fn load_parser_file(path: &Path) -> Result<ParserSpec, ParserValidationError> {
    let raw = std::fs::read_to_string(path)?;
    let mut spec = validate_parser_yaml(&raw)?;
    if spec.name.is_none() {
        if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
            if !stem.trim().is_empty() {
                spec.name = Some(stem.to_string());
            }
        }
    }
    Ok(spec)
}

fn validate_fields_recursive(
    fields: &[FieldSpec],
    check_reserved: bool,
) -> Result<usize, ParserValidationError> {
    let mut seen = HashSet::new();
    let mut count = 0usize;

    for field in fields {
        if field.name.trim().is_empty() {
            return Err(ParserValidationError::EmptyFieldName);
        }
        let lower = field.name.to_ascii_lowercase();
        if check_reserved && RESERVED_COLUMNS.contains(&lower.as_str()) {
            return Err(ParserValidationError::ReservedColumn(field.name.clone()));
        }
        if !seen.insert(lower) {
            return Err(ParserValidationError::DuplicateField(field.name.clone()));
        }

        if let Some(rule) = &field.validate {
            if let Some(pattern) = &rule.regex {
                Regex::new(pattern).map_err(|source| ParserValidationError::InvalidRegex {
                    pattern: pattern.clone(),
                    source,
                })?;
            }
        }

        for matchers in field.scan_for_observables.values() {
            if matchers.equals.is_empty()
                && matchers.ends_with.is_empty()
                && matchers.contains.is_empty()
            {
                return Err(ParserValidationError::InvalidVariantRule);
            }
        }

        count += 1;

        if (field.field_type == FieldType::Struct || field.field_type == FieldType::Variant)
            && !field.fields.is_empty()
        {
            count += validate_fields_recursive(&field.fields, false)?;
        }

        if field.field_type == FieldType::Array {
            if let Some(elem) = &field.element_type {
                count += validate_array_element_recursive(elem)?;
            }
        }
    }

    Ok(count)
}

fn validate_array_element_recursive(
    elem: &ArrayElementSpec,
) -> Result<usize, ParserValidationError> {
    let mut count = 1usize;
    if (elem.field_type == FieldType::Struct || elem.field_type == FieldType::Variant)
        && !elem.fields.is_empty()
    {
        count += validate_fields_recursive(&elem.fields, false)?;
    }
    if elem.field_type == FieldType::Array {
        if let Some(nested) = &elem.element {
            count += validate_array_element_recursive(nested)?;
        }
    }
    Ok(count)
}
