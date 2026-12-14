use crate::{ip_matches_cidr, EngineError};
use chrono::{DateTime, Utc};
use datafusion::arrow::array::{
    Array, ArrayRef, BooleanBuilder, LargeStringArray, StringArray, StringBuilder, StringViewArray,
    TimestampMicrosecondArray,
};
use datafusion::arrow::datatypes::{DataType, TimeUnit};
use datafusion::common::{DataFusionError, Result as DfResult, ScalarValue};
use datafusion::logical_expr::{
    ColumnarValue, ScalarFunctionArgs, ScalarUDFImpl, Signature, Volatility,
};
use datafusion::parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use ipnet::IpNet;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::fs::File;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, RwLock};

/// Deterministic `TIMERANGE_NOW()` UDF returning the injected UTC timestamp.
#[derive(Debug, PartialEq, Eq, Hash)]
pub struct TimerangeNowUdf {
    now_micros: i64,
    signature: Signature,
}

impl TimerangeNowUdf {
    pub fn new(now: DateTime<Utc>) -> Self {
        Self {
            now_micros: now.timestamp_micros(),
            signature: Signature::nullary(Volatility::Immutable),
        }
    }
}

impl ScalarUDFImpl for TimerangeNowUdf {
    fn name(&self) -> &str {
        "timerange_now"
    }

    fn signature(&self) -> &Signature {
        &self.signature
    }

    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Timestamp(
            TimeUnit::Microsecond,
            Some(Arc::from("UTC")),
        ))
    }

    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let scalar =
            ScalarValue::TimestampMicrosecond(Some(self.now_micros), Some(Arc::from("UTC")));
        if args.number_rows <= 1 {
            Ok(ColumnarValue::Scalar(scalar))
        } else {
            let arr = TimestampMicrosecondArray::from(vec![self.now_micros; args.number_rows])
                .with_timezone("UTC");
            Ok(ColumnarValue::Array(Arc::new(arr)))
        }
    }
}

#[derive(Debug, Clone)]
struct ColumnIndex {
    exact: HashMap<String, usize>,
    /// Pre-parsed IPv4/IPv6 CIDR networks sorted descending by prefix length for O(1) longest-prefix hit.
    cidrs: Vec<(IpNet, usize)>,
}

#[derive(Debug, Clone)]
pub struct LookupTable {
    pub headers: Vec<String>,
    pub rows: Vec<Vec<String>>,
    indexes: Vec<ColumnIndex>,
}

impl LookupTable {
    fn build(headers: Vec<String>, rows: Vec<Vec<String>>) -> Self {
        let num_cols = headers.len();
        let mut indexes = Vec::with_capacity(num_cols);

        for col_idx in 0..num_cols {
            let mut exact = HashMap::new();
            let mut cidrs = Vec::new();
            for (row_idx, row) in rows.iter().enumerate() {
                if let Some(cell) = row.get(col_idx) {
                    exact.entry(cell.clone()).or_insert(row_idx);
                    if let Ok(net) = cell.trim().parse::<IpNet>() {
                        cidrs.push((net, row_idx));
                    }
                }
            }
            // Sort longest prefix first; stable sort preserves original row order on ties.
            cidrs.sort_by_key(|a| std::cmp::Reverse(a.0.prefix_len()));
            indexes.push(ColumnIndex { exact, cidrs });
        }

        Self {
            headers,
            rows,
            indexes,
        }
    }

    pub fn from_csv_path(path: &Path) -> Result<Self, EngineError> {
        let mut reader = csv::Reader::from_path(path).map_err(|e| {
            EngineError::Runtime(format!("failed to read lookup CSV {}: {e}", path.display()))
        })?;
        let headers: Vec<String> = reader
            .headers()
            .map_err(|e| {
                EngineError::Runtime(format!("invalid CSV headers in {}: {e}", path.display()))
            })?
            .iter()
            .map(|s| s.to_string())
            .collect();
        let mut rows = Vec::new();
        for rec in reader.records() {
            let rec = rec.map_err(|e| {
                EngineError::Runtime(format!("invalid CSV record in {}: {e}", path.display()))
            })?;
            rows.push(rec.iter().map(|s| s.to_string()).collect());
        }
        Ok(Self::build(headers, rows))
    }

    pub fn from_parquet_path(path: &Path) -> Result<Self, EngineError> {
        let file = File::open(path).map_err(|e| {
            EngineError::Runtime(format!(
                "failed to open lookup Parquet {}: {e}",
                path.display()
            ))
        })?;
        let builder = ParquetRecordBatchReaderBuilder::try_new(file).map_err(|e| {
            EngineError::Runtime(format!("invalid lookup Parquet {}: {e}", path.display()))
        })?;
        let reader = builder
            .build()
            .map_err(|e| EngineError::Runtime(format!("parquet reader error: {e}")))?;

        let mut headers = Vec::new();
        let mut rows = Vec::new();

        for batch_res in reader {
            let batch = batch_res.map_err(|e| EngineError::Runtime(e.to_string()))?;
            if headers.is_empty() {
                headers = batch
                    .schema()
                    .fields()
                    .iter()
                    .map(|f| f.name().clone())
                    .collect();
            }
            for row_idx in 0..batch.num_rows() {
                let mut row = Vec::with_capacity(batch.num_columns());
                for col_idx in 0..batch.num_columns() {
                    row.push(array_cell_to_string(batch.column(col_idx), row_idx));
                }
                rows.push(row);
            }
        }

        Ok(Self::build(headers, rows))
    }

    pub fn lookup(
        &self,
        key_col_name: Option<&str>,
        value: &str,
        return_col: Option<&str>,
    ) -> Option<String> {
        let key_idx = match key_col_name {
            Some(col) => self
                .headers
                .iter()
                .position(|h| h.eq_ignore_ascii_case(col))?,
            None => 0,
        };
        let ret_idx = match return_col {
            Some(col) => Some(
                self.headers
                    .iter()
                    .position(|h| h.eq_ignore_ascii_case(col))?,
            ),
            None => None,
        };

        let index = self.indexes.get(key_idx)?;

        // 1. O(1) exact string match
        if let Some(&row_idx) = index.exact.get(value) {
            return Some(format_matched_row(
                &self.headers,
                &self.rows[row_idx],
                ret_idx,
            ));
        }

        // 2. Longest-prefix pre-sorted IPv4/IPv6 CIDR match
        if !index.cidrs.is_empty() {
            if let Ok(ip) = value.trim().parse::<IpAddr>() {
                for (net, row_idx) in &index.cidrs {
                    if net.contains(&ip) {
                        return Some(format_matched_row(
                            &self.headers,
                            &self.rows[*row_idx],
                            ret_idx,
                        ));
                    }
                }
            }
        }

        None
    }
}

fn format_matched_row(headers: &[String], row: &[String], ret_idx: Option<usize>) -> String {
    if let Some(idx) = ret_idx {
        return row.get(idx).cloned().unwrap_or_default();
    }
    let mut map = Map::new();
    for (h, v) in headers.iter().zip(row.iter()) {
        map.insert(h.clone(), Value::String(v.clone()));
    }
    Value::Object(map).to_string()
}

/// Thread-safe registry of CSV/Parquet enrichment lookup tables.
#[derive(Debug, Default)]
pub struct LookupRegistry {
    tables: RwLock<HashMap<String, LookupTable>>,
}

impl LookupRegistry {
    pub fn insert(&self, name: &str, table: LookupTable) {
        if let Ok(mut guard) = self.tables.write() {
            guard.insert(name.to_ascii_lowercase(), table);
        }
    }

    pub fn lookup(
        &self,
        table_name: &str,
        key_col: Option<&str>,
        value: &str,
        return_col: Option<&str>,
    ) -> Option<String> {
        let guard = self.tables.read().ok()?;
        let table = guard.get(&table_name.to_ascii_lowercase())?;
        table.lookup(key_col, value, return_col)
    }
}

/// `system.lakewatch.lookup(table, value[, return_col])` / 4-arg `(table, key_col, value, return_col)`.
#[derive(Debug)]
pub struct LakewatchLookupUdf {
    registry: Arc<LookupRegistry>,
    signature: Signature,
}

impl PartialEq for LakewatchLookupUdf {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.registry, &other.registry)
    }
}

impl Eq for LakewatchLookupUdf {}

impl std::hash::Hash for LakewatchLookupUdf {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        Arc::as_ptr(&self.registry).hash(state);
    }
}

impl LakewatchLookupUdf {
    pub fn new(registry: Arc<LookupRegistry>) -> Self {
        Self {
            registry,
            signature: Signature::variadic_any(Volatility::Stable),
        }
    }
}

impl ScalarUDFImpl for LakewatchLookupUdf {
    fn name(&self) -> &str {
        "lakewatch_lookup"
    }

    fn signature(&self) -> &Signature {
        &self.signature
    }

    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Utf8)
    }

    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        if args.args.len() < 2 || args.args.len() > 4 {
            return Err(DataFusionError::Plan(format!(
                "lakewatch_lookup expects 2 to 4 arguments, got {}",
                args.args.len()
            )));
        }

        let num_rows = args.number_rows;
        let arrays: Vec<ArrayRef> = args
            .args
            .iter()
            .map(|arg| arg.to_array(num_rows))
            .collect::<DfResult<Vec<_>>>()?;

        let mut builder = StringBuilder::with_capacity(num_rows, num_rows * 16);

        for row_idx in 0..num_rows {
            let table_opt = extract_opt_str(&arrays[0], row_idx);
            let result = match arrays.len() {
                2 => {
                    let val_opt = extract_opt_str(&arrays[1], row_idx);
                    match (table_opt, val_opt) {
                        (Some(t), Some(v)) => self.registry.lookup(&t, None, &v, None),
                        _ => None,
                    }
                }
                3 => {
                    let val_opt = extract_opt_str(&arrays[1], row_idx);
                    let ret_opt = extract_opt_str(&arrays[2], row_idx);
                    match (table_opt, val_opt, ret_opt) {
                        (Some(t), Some(v), Some(r)) => self.registry.lookup(&t, None, &v, Some(&r)),
                        _ => None,
                    }
                }
                4 => {
                    let key_opt = extract_opt_str(&arrays[1], row_idx);
                    let val_opt = extract_opt_str(&arrays[2], row_idx);
                    let ret_opt = extract_opt_str(&arrays[3], row_idx);
                    match (table_opt, key_opt, val_opt, ret_opt) {
                        (Some(t), Some(k), Some(v), Some(r)) => {
                            self.registry.lookup(&t, Some(&k), &v, Some(&r))
                        }
                        _ => None,
                    }
                }
                _ => None,
            };

            match result {
                Some(s) => builder.append_value(s),
                None => builder.append_null(),
            }
        }

        Ok(ColumnarValue::Array(Arc::new(builder.finish())))
    }
}

/// `lw_cidr_match(ip, cidr)` boolean UDF used by Sigma-compiled CIDR rules and queries.
#[derive(Debug, PartialEq, Eq, Hash)]
pub struct CidrMatchUdf {
    signature: Signature,
}

impl CidrMatchUdf {
    pub fn new() -> Self {
        Self {
            signature: Signature::variadic_any(Volatility::Immutable),
        }
    }
}

impl Default for CidrMatchUdf {
    fn default() -> Self {
        Self::new()
    }
}

impl ScalarUDFImpl for CidrMatchUdf {
    fn name(&self) -> &str {
        "lw_cidr_match"
    }

    fn signature(&self) -> &Signature {
        &self.signature
    }

    fn return_type(&self, _arg_types: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Boolean)
    }

    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        if args.args.len() != 2 {
            return Err(DataFusionError::Plan(format!(
                "lw_cidr_match expects 2 arguments, got {}",
                args.args.len()
            )));
        }
        let num_rows = args.number_rows;
        let arrays: Vec<ArrayRef> = args
            .args
            .iter()
            .map(|arg| arg.to_array(num_rows))
            .collect::<DfResult<Vec<_>>>()?;

        let mut builder = BooleanBuilder::with_capacity(num_rows);

        for row_idx in 0..num_rows {
            match (
                extract_opt_str(&arrays[0], row_idx),
                extract_opt_str(&arrays[1], row_idx),
            ) {
                (Some(ip), Some(cidr)) => builder.append_value(ip_matches_cidr(&ip, &cidr)),
                _ => builder.append_value(false),
            }
        }
        Ok(ColumnarValue::Array(Arc::new(builder.finish())))
    }
}

/// Extract a string from Utf8, LargeUtf8, or Utf8View Arrow arrays (DataFusion 55 may emit Utf8View).
pub fn extract_opt_str(arr: &ArrayRef, row_idx: usize) -> Option<String> {
    if arr.is_null(row_idx) {
        return None;
    }
    if let Some(a) = arr.as_any().downcast_ref::<StringArray>() {
        return Some(a.value(row_idx).to_string());
    }
    if let Some(a) = arr.as_any().downcast_ref::<LargeStringArray>() {
        return Some(a.value(row_idx).to_string());
    }
    if let Some(a) = arr.as_any().downcast_ref::<StringViewArray>() {
        return Some(a.value(row_idx).to_string());
    }
    None
}

fn array_cell_to_string(arr: &ArrayRef, row_idx: usize) -> String {
    if arr.is_null(row_idx) {
        return String::new();
    }
    if let Some(s) = extract_opt_str(arr, row_idx) {
        return s;
    }
    datafusion::arrow::util::display::array_value_to_string(arr, row_idx).unwrap_or_default()
}
