use crate::EngineError;
use regex::Regex;

/// Trait abstracting SQL Pipe Syntax (`|>`) compilation to standard DataFusion SQL.
///
/// Sibling `pipesql-rs` (`pipesql-core`) can implement this trait as a drop-in swap.
pub trait PipeSqlCompiler: Send + Sync {
    fn compile_to_datafusion(&self, query: &str) -> Result<String, EngineError>;
}

/// Built-in SQL + Pipe Syntax (`|>`) lowering adapter with Databricks Lakewatch dialect support.
#[derive(Debug, Default, Clone)]
pub struct BuiltinPipeSqlCompiler;

impl PipeSqlCompiler for BuiltinPipeSqlCompiler {
    fn compile_to_datafusion(&self, query: &str) -> Result<String, EngineError> {
        let normalized = normalize_lakewatch_dialect(query.trim());
        let stages = split_pipe_stages(&normalized);
        if stages.is_empty() {
            return Err(EngineError::PipeSql("empty query".to_string()));
        }

        if stages.len() == 1
            && !starts_with_keyword(&stages[0], "FROM")
            && !starts_with_keyword(&stages[0], "TABLE")
        {
            return Ok(stages[0].clone());
        }

        let mut sql = compile_initial_stage(&stages[0])?;
        for (idx, stage) in stages.iter().enumerate().skip(1) {
            let alias = format!("_lw_p{idx}");
            sql = compile_pipe_stage(&sql, stage, &alias)?;
        }
        Ok(sql)
    }
}

/// Optional `pipesql-core` compiler adapter enabled with `--features pipesql`.
#[cfg(feature = "pipesql")]
#[derive(Debug, Default, Clone)]
pub struct PipesqlCoreCompiler;

#[cfg(feature = "pipesql")]
impl PipeSqlCompiler for PipesqlCoreCompiler {
    fn compile_to_datafusion(&self, query: &str) -> Result<String, EngineError> {
        let normalized = normalize_lakewatch_dialect(query.trim());
        if normalized.is_empty() {
            return Err(EngineError::PipeSql("empty query".to_string()));
        }
        let stages = split_pipe_stages(&normalized);
        if stages.len() == 1
            && !starts_with_keyword(&stages[0], "FROM")
            && !starts_with_keyword(&stages[0], "TABLE")
        {
            return Ok(stages[0].clone());
        }
        let opts = pipesql_core::CompileOptions {
            dialect: pipesql_core::Dialect::DataFusion,
            source_dialect: pipesql_core::PipeDialect::Databricks,
            pretty: false,
        };
        pipesql_core::compile(&normalized, &opts)
            .map_err(|e| EngineError::PipeSql(format!("pipesql-core compilation error: {e}")))
    }
}

fn compile_initial_stage(stage: &str) -> Result<String, EngineError> {
    let trimmed = stage.trim();
    if let Some(rest) = strip_keyword_prefix(trimmed, "FROM") {
        Ok(format!("SELECT * FROM {rest}"))
    } else if let Some(rest) = strip_keyword_prefix(trimmed, "TABLE") {
        Ok(format!("SELECT * FROM {rest}"))
    } else if starts_with_keyword(trimmed, "SELECT") || starts_with_keyword(trimmed, "WITH") {
        Ok(trimmed.to_string())
    } else {
        Err(EngineError::PipeSql(format!(
            "initial pipe stage must start with FROM, TABLE, SELECT, or WITH: {trimmed}"
        )))
    }
}

fn compile_pipe_stage(prev_sql: &str, stage: &str, alias: &str) -> Result<String, EngineError> {
    let trimmed = stage.trim();
    if let Some(rest) = strip_keyword_prefix(trimmed, "WHERE") {
        return Ok(format!(
            "SELECT * FROM ({prev_sql}) AS {alias} WHERE {rest}"
        ));
    }
    if let Some(rest) = strip_keyword_prefix(trimmed, "SELECT") {
        return Ok(format!("SELECT {rest} FROM ({prev_sql}) AS {alias}"));
    }
    if let Some(rest) = strip_keyword_prefix(trimmed, "EXTEND") {
        return Ok(format!("SELECT *, {rest} FROM ({prev_sql}) AS {alias}"));
    }
    if let Some(rest) = strip_keyword_prefix(trimmed, "DROP") {
        return Ok(format!(
            "SELECT * EXCLUDE ({rest}) FROM ({prev_sql}) AS {alias}"
        ));
    }
    if let Some(rest) = strip_keyword_prefix(trimmed, "AGGREGATE") {
        return compile_aggregate_stage(prev_sql, rest, alias);
    }
    if let Some(rest) = strip_keyword_prefix(trimmed, "ORDER BY") {
        return Ok(format!(
            "SELECT * FROM ({prev_sql}) AS {alias} ORDER BY {rest}"
        ));
    }
    if let Some(rest) = strip_keyword_prefix(trimmed, "LIMIT") {
        return Ok(format!(
            "SELECT * FROM ({prev_sql}) AS {alias} LIMIT {rest}"
        ));
    }
    if trimmed.eq_ignore_ascii_case("DISTINCT") {
        return Ok(format!("SELECT DISTINCT * FROM ({prev_sql}) AS {alias}"));
    }
    if starts_with_keyword(trimmed, "JOIN")
        || starts_with_keyword(trimmed, "LEFT")
        || starts_with_keyword(trimmed, "INNER")
        || starts_with_keyword(trimmed, "RIGHT")
        || starts_with_keyword(trimmed, "CROSS")
    {
        return Ok(format!("SELECT * FROM ({prev_sql}) AS {alias} {trimmed}"));
    }
    if let Some(rest) = strip_keyword_prefix(trimmed, "RENAME") {
        let items = split_top_level_commas(rest);
        let mut excludes = Vec::new();
        let mut renames = Vec::new();
        for item in items {
            if let Some((old_col, new_col)) = split_as_clause(&item) {
                excludes.push(old_col.clone());
                renames.push(format!("{old_col} AS {new_col}"));
            } else {
                return Err(EngineError::PipeSql(format!(
                    "RENAME item must use `<old> AS <new>`: {item}"
                )));
            }
        }
        return Ok(format!(
            "SELECT * EXCLUDE ({}), {} FROM ({prev_sql}) AS {alias}",
            excludes.join(", "),
            renames.join(", ")
        ));
    }
    if let Some(rest) = strip_keyword_prefix(trimmed, "SET") {
        let items = split_top_level_commas(rest);
        let mut replacements = Vec::new();
        for item in items {
            if let Some((col, expr)) = item.split_once('=') {
                replacements.push(format!("({}) AS {}", expr.trim(), col.trim()));
            } else {
                return Err(EngineError::PipeSql(format!(
                    "SET item must use `<col> = <expr>`: {item}"
                )));
            }
        }
        return Ok(format!(
            "SELECT * REPLACE ({}) FROM ({prev_sql}) AS {alias}",
            replacements.join(", ")
        ));
    }
    if let Some(rest) = strip_keyword_prefix(trimmed, "QUALIFY") {
        let upper = rest.to_ascii_uppercase();
        if upper.contains("OVER(") || upper.contains("OVER (") {
            return Ok(format!(
                "SELECT * FROM ({prev_sql}) AS {alias} QUALIFY {rest}"
            ));
        }
        return Ok(format!(
            "SELECT * FROM ({prev_sql}) AS {alias} WHERE {rest}"
        ));
    }
    if let Some(rest) = strip_keyword_prefix(trimmed, "UNION ALL") {
        return compile_set_op_stage(prev_sql, "UNION ALL", rest);
    }
    if let Some(rest) = strip_keyword_prefix(trimmed, "UNION") {
        let rhs = strip_keyword_prefix(rest.trim(), "DISTINCT").unwrap_or(rest);
        return compile_set_op_stage(prev_sql, "UNION", rhs);
    }
    if let Some(rest) = strip_keyword_prefix(trimmed, "INTERSECT ALL") {
        return compile_set_op_stage(prev_sql, "INTERSECT ALL", rest);
    }
    if let Some(rest) = strip_keyword_prefix(trimmed, "INTERSECT") {
        let rhs = strip_keyword_prefix(rest.trim(), "DISTINCT").unwrap_or(rest);
        return compile_set_op_stage(prev_sql, "INTERSECT", rhs);
    }
    if let Some(rest) = strip_keyword_prefix(trimmed, "EXCEPT ALL") {
        return compile_set_op_stage(prev_sql, "EXCEPT ALL", rest);
    }
    if let Some(rest) = strip_keyword_prefix(trimmed, "EXCEPT") {
        let rhs = strip_keyword_prefix(rest.trim(), "DISTINCT").unwrap_or(rest);
        return compile_set_op_stage(prev_sql, "EXCEPT", rhs);
    }

    Err(EngineError::PipeSql(format!(
        "unsupported pipe operator stage: {trimmed}"
    )))
}

fn compile_set_op_stage(prev_sql: &str, op: &str, rhs_raw: &str) -> Result<String, EngineError> {
    let trimmed = rhs_raw.trim();
    if trimmed.is_empty() {
        return Err(EngineError::PipeSql(format!(
            "{op} stage requires a right-hand query"
        )));
    }
    let inner = if trimmed.starts_with('(') && trimmed.ends_with(')') {
        trimmed[1..trimmed.len() - 1].trim()
    } else {
        trimmed
    };
    let rhs_sql = BuiltinPipeSqlCompiler.compile_to_datafusion(inner)?;
    Ok(format!("({prev_sql}) {op} ({rhs_sql})"))
}

fn compile_aggregate_stage(prev_sql: &str, body: &str, alias: &str) -> Result<String, EngineError> {
    if let Some((aggs_raw, group_raw)) = split_top_level_keyword(body, "GROUP BY") {
        let aggs_trimmed = aggs_raw.trim();
        let group_trimmed = group_raw.trim();
        let group_exprs = split_top_level_commas(group_trimmed);
        let agg_exprs = split_top_level_commas(aggs_trimmed);

        let mut select_items = Vec::new();
        for g in &group_exprs {
            let g_norm = g.trim().to_ascii_lowercase();
            let already_present = agg_exprs.iter().any(|a| {
                let a_norm = a.trim().to_ascii_lowercase();
                a_norm == g_norm || a_norm.ends_with(&format!(" as {g_norm}"))
            });
            if !already_present {
                select_items.push(g.trim().to_string());
            }
        }
        if !aggs_trimmed.is_empty() {
            select_items.push(aggs_trimmed.to_string());
        }

        Ok(format!(
            "SELECT {} FROM ({prev_sql}) AS {alias} GROUP BY {group_trimmed}",
            select_items.join(", ")
        ))
    } else {
        Ok(format!(
            "SELECT {} FROM ({prev_sql}) AS {alias}",
            body.trim()
        ))
    }
}

/// Normalize Lakewatch SQL extensions outside single/double-quoted string literals.
pub fn normalize_lakewatch_dialect(input: &str) -> String {
    static LOOKUP_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    static NOW_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    static INTERVAL_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();

    let segments = split_preserving_quotes(input);
    let lookup_re = LOOKUP_RE.get_or_init(|| {
        Regex::new(r"(?i)\bsystem\.lakewatch\.lookup\s*\(").expect("static lookup regex")
    });
    let now_re = NOW_RE
        .get_or_init(|| Regex::new(r"(?i)\bTIMERANGE_NOW\s*\(\s*\)").expect("static now regex"));
    let interval_re = INTERVAL_RE.get_or_init(|| {
        Regex::new(
            r"(?i)\bINTERVAL\s+(\d+)\s+(SECOND|SECONDS|MINUTE|MINUTES|HOUR|HOURS|DAY|DAYS|WEEK|WEEKS)\b",
        )
        .expect("static interval regex")
    });

    let mut out = String::with_capacity(input.len() + 16);
    for (is_quoted, seg) in segments {
        if is_quoted {
            out.push_str(&seg);
        } else {
            let s1 = lookup_re.replace_all(&seg, "lakewatch_lookup(");
            let s2 = now_re.replace_all(&s1, "timerange_now()");
            let s3 = interval_re.replace_all(&s2, "INTERVAL '$1' $2");
            out.push_str(&s3);
        }
    }
    out
}

fn split_preserving_quotes(input: &str) -> Vec<(bool, String)> {
    let mut result = Vec::new();
    let mut current = String::new();
    let mut quote_char: Option<char> = None;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match quote_char {
            Some(q) => {
                current.push(ch);
                if ch == q {
                    // Handle escaped doubled quote '' or ""
                    if let Some(escaped) = chars.next_if_eq(&q) {
                        current.push(escaped);
                    } else {
                        result.push((true, std::mem::take(&mut current)));
                        quote_char = None;
                    }
                }
            }
            None => {
                if ch == '\'' || ch == '"' {
                    if !current.is_empty() {
                        result.push((false, std::mem::take(&mut current)));
                    }
                    current.push(ch);
                    quote_char = Some(ch);
                } else {
                    current.push(ch);
                }
            }
        }
    }
    if !current.is_empty() {
        result.push((quote_char.is_some(), current));
    }
    result
}

fn split_pipe_stages(input: &str) -> Vec<String> {
    let mut stages = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut depth = 0usize;
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];
        match quote {
            Some(q) => {
                current.push(ch);
                if ch == q {
                    if i + 1 < chars.len() && chars[i + 1] == q {
                        current.push(chars[i + 1]);
                        i += 1;
                    } else {
                        quote = None;
                    }
                }
            }
            None => {
                if ch == '\'' || ch == '"' || ch == '`' {
                    quote = Some(ch);
                    current.push(ch);
                } else if ch == '(' {
                    depth += 1;
                    current.push(ch);
                } else if ch == ')' {
                    depth = depth.saturating_sub(1);
                    current.push(ch);
                } else if depth == 0 && ch == '|' && i + 1 < chars.len() && chars[i + 1] == '>' {
                    let trimmed = current.trim().to_string();
                    if !trimmed.is_empty() {
                        stages.push(trimmed);
                    }
                    current.clear();
                    i += 1;
                } else {
                    current.push(ch);
                }
            }
        }
        i += 1;
    }

    let trimmed = current.trim().to_string();
    if !trimmed.is_empty() {
        stages.push(trimmed);
    }
    stages
}

fn split_top_level_commas(input: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut depth = 0usize;
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];
        match quote {
            Some(q) => {
                current.push(ch);
                if ch == q {
                    if i + 1 < chars.len() && chars[i + 1] == q {
                        current.push(chars[i + 1]);
                        i += 1;
                    } else {
                        quote = None;
                    }
                }
            }
            None => {
                if ch == '\'' || ch == '"' || ch == '`' {
                    quote = Some(ch);
                    current.push(ch);
                } else if ch == '(' {
                    depth += 1;
                    current.push(ch);
                } else if ch == ')' {
                    depth = depth.saturating_sub(1);
                    current.push(ch);
                } else if depth == 0 && ch == ',' {
                    let trimmed = current.trim().to_string();
                    if !trimmed.is_empty() {
                        parts.push(trimmed);
                    }
                    current.clear();
                } else {
                    current.push(ch);
                }
            }
        }
        i += 1;
    }

    let trimmed = current.trim().to_string();
    if !trimmed.is_empty() {
        parts.push(trimmed);
    }
    parts
}

fn split_top_level_keyword<'a>(input: &'a str, kw: &str) -> Option<(&'a str, &'a str)> {
    let kw_len = kw.len();
    let bytes = input.as_bytes();
    let mut quote: Option<u8> = None;
    let mut depth = 0usize;
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) => {
                if b == q {
                    if i + 1 < bytes.len() && bytes[i + 1] == q {
                        i += 1;
                    } else {
                        quote = None;
                    }
                }
            }
            None => {
                if b == b'\'' || b == b'"' || b == b'`' {
                    quote = Some(b);
                } else if b == b'(' {
                    depth += 1;
                } else if b == b')' {
                    depth = depth.saturating_sub(1);
                } else if depth == 0 && i + kw_len <= bytes.len() {
                    let prev_ok =
                        i == 0 || bytes[i - 1].is_ascii_whitespace() || bytes[i - 1] == b')';
                    let next_ok =
                        i + kw_len == bytes.len() || bytes[i + kw_len].is_ascii_whitespace();
                    if prev_ok
                        && next_ok
                        && input.is_char_boundary(i)
                        && input.is_char_boundary(i + kw_len)
                        && bytes[i..i + kw_len].eq_ignore_ascii_case(kw.as_bytes())
                    {
                        return Some((&input[..i], &input[i + kw_len..]));
                    }
                }
            }
        }
        i += 1;
    }
    None
}

fn split_as_clause(item: &str) -> Option<(String, String)> {
    let (lhs, rhs) = split_top_level_keyword(item, "AS")?;
    Some((lhs.trim().to_string(), rhs.trim().to_string()))
}

fn starts_with_keyword(s: &str, kw: &str) -> bool {
    strip_keyword_prefix(s, kw).is_some()
}

fn strip_keyword_prefix<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
    let trimmed = s.trim_start();
    let bytes = trimmed.as_bytes();
    if bytes.len() < kw.len() {
        return None;
    }
    if !bytes[..kw.len()].eq_ignore_ascii_case(kw.as_bytes()) {
        return None;
    }
    let rest = &trimmed[kw.len()..];
    if rest.is_empty() {
        Some("")
    } else if rest.chars().next().is_some_and(|c| c.is_ascii_whitespace()) {
        Some(rest.trim_start())
    } else {
        None
    }
}
