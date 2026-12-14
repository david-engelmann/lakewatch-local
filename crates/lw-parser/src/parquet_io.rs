use crate::schema::{FieldSpec, FieldType, ParserSpec};
use crate::{ParsedRow, ParserValidationError};
use arrow::array::{
    ArrayBuilder, ArrayRef, BooleanBuilder, Float64Builder, Int64Builder, ListBuilder,
    StringBuilder, StructBuilder, TimestampMicrosecondBuilder,
};
use arrow::datatypes::{DataType, Field, Fields, Schema, SchemaRef, TimeUnit};
use arrow::record_batch::RecordBatch;
use parquet::arrow::ArrowWriter;
use serde_json::Value;
use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;

fn utc_timestamp_type() -> DataType {
    DataType::Timestamp(TimeUnit::Microsecond, Some(Arc::from("UTC")))
}

fn lw_meta_fields() -> Fields {
    Fields::from(vec![
        Field::new("parser_name", DataType::Utf8, false),
        Field::new("ingested_at", utc_timestamp_type(), false),
        Field::new("cribl_unwrapped", DataType::Boolean, false),
        Field::new("line_number", DataType::Int64, false),
    ])
}

fn lw_observables_fields() -> Fields {
    let str_list = DataType::List(Arc::new(Field::new("item", DataType::Utf8, true)));
    Fields::from(vec![
        Field::new("ip_addresses", str_list.clone(), false),
        Field::new("hostnames", str_list.clone(), false),
        Field::new("emails", str_list.clone(), false),
        Field::new("urls", str_list.clone(), false),
        Field::new("file_hashes", str_list.clone(), false),
        Field::new("mitre_attack_technique_ids", str_list, false),
    ])
}

pub fn field_spec_to_arrow_type(spec: &FieldSpec) -> DataType {
    match spec.field_type {
        FieldType::String | FieldType::Variant => DataType::Utf8,
        FieldType::Smallint | FieldType::Int | FieldType::Bigint | FieldType::Long => {
            DataType::Int64
        }
        FieldType::Double | FieldType::Float => DataType::Float64,
        FieldType::Boolean | FieldType::Bool => DataType::Boolean,
        FieldType::Timestamp => utc_timestamp_type(),
        FieldType::Struct => {
            if spec.fields.is_empty() {
                DataType::Utf8
            } else {
                let subfields: Vec<Field> = spec
                    .fields
                    .iter()
                    .map(|f| Field::new(&f.name, field_spec_to_arrow_type(f), !f.required))
                    .collect();
                DataType::Struct(Fields::from(subfields))
            }
        }
        FieldType::Array => DataType::Utf8,
    }
}

/// Build the Arrow schema matching Databricks Lakewatch's managed + declared columns.
pub fn parser_arrow_schema(spec: &ParserSpec) -> SchemaRef {
    let mut fields = vec![
        Field::new("time", utc_timestamp_type(), false),
        Field::new("_lw_source_file", DataType::Utf8, false),
        Field::new("lw_id", DataType::Utf8, false),
        Field::new("lw_meta", DataType::Struct(lw_meta_fields()), false),
        Field::new(
            "lw_observables",
            DataType::Struct(lw_observables_fields()),
            false,
        ),
    ];

    for f in &spec.fields {
        fields.push(Field::new(
            &f.name,
            field_spec_to_arrow_type(f),
            !f.required,
        ));
    }

    Arc::new(Schema::new(fields))
}

/// Convert parsed rows into an Arrow `RecordBatch` ready for DataFusion or Parquet output.
pub fn rows_to_record_batch(
    spec: &ParserSpec,
    rows: &[ParsedRow],
) -> Result<RecordBatch, ParserValidationError> {
    let schema = parser_arrow_schema(spec);
    let capacity = rows.len();

    let mut time_builder =
        TimestampMicrosecondBuilder::with_capacity(capacity).with_timezone("UTC".to_string());
    let mut source_file_builder = StringBuilder::with_capacity(capacity, capacity * 24);
    let mut lw_id_builder = StringBuilder::with_capacity(capacity, capacity * 64);

    let mut meta_builder = StructBuilder::from_fields(lw_meta_fields(), capacity);
    let mut obs_builder = StructBuilder::from_fields(lw_observables_fields(), capacity);

    let mut field_builders: Vec<(&FieldSpec, Box<dyn ArrayBuilder>)> = spec
        .fields
        .iter()
        .map(|f| (f, make_field_builder(f, capacity)))
        .collect();

    for row in rows {
        time_builder.append_value(row.time.timestamp_micros());
        source_file_builder.append_value(&row.lw_source_file);
        lw_id_builder.append_value(&row.lw_id);

        append_meta(&mut meta_builder, &row.lw_meta)?;
        append_observables(&mut obs_builder, &row.lw_observables)?;

        for (field_spec, builder) in &mut field_builders {
            let val = row.fields.get(&field_spec.name).unwrap_or(&Value::Null);
            append_dynamic_field(field_spec, builder.as_mut(), val)?;
        }
    }

    let mut columns: Vec<ArrayRef> = vec![
        Arc::new(time_builder.finish()),
        Arc::new(source_file_builder.finish()),
        Arc::new(lw_id_builder.finish()),
        Arc::new(meta_builder.finish()),
        Arc::new(obs_builder.finish()),
    ];

    for (_, mut builder) in field_builders {
        columns.push(builder.finish());
    }

    RecordBatch::try_new(schema, columns)
        .map_err(|e| ParserValidationError::ArrowParquet(e.to_string()))
}

fn make_field_builder(spec: &FieldSpec, capacity: usize) -> Box<dyn ArrayBuilder> {
    match field_spec_to_arrow_type(spec) {
        DataType::Utf8 => Box::new(StringBuilder::with_capacity(capacity, capacity * 32)),
        DataType::Int64 => Box::new(Int64Builder::with_capacity(capacity)),
        DataType::Float64 => Box::new(Float64Builder::with_capacity(capacity)),
        DataType::Boolean => Box::new(BooleanBuilder::with_capacity(capacity)),
        DataType::Timestamp(_, _) => Box::new(
            TimestampMicrosecondBuilder::with_capacity(capacity).with_timezone("UTC".to_string()),
        ),
        DataType::Struct(fields) => Box::new(StructBuilder::from_fields(fields, capacity)),
        _ => Box::new(StringBuilder::with_capacity(capacity, capacity * 32)),
    }
}

fn append_meta(
    builder: &mut StructBuilder,
    meta: &crate::LwMeta,
) -> Result<(), ParserValidationError> {
    builder
        .field_builder::<StringBuilder>(0)
        .ok_or_else(|| ParserValidationError::ArrowParquet("parser_name builder".into()))?
        .append_value(&meta.parser_name);
    builder
        .field_builder::<TimestampMicrosecondBuilder>(1)
        .ok_or_else(|| ParserValidationError::ArrowParquet("ingested_at builder".into()))?
        .append_value(meta.ingested_at.timestamp_micros());
    builder
        .field_builder::<BooleanBuilder>(2)
        .ok_or_else(|| ParserValidationError::ArrowParquet("cribl_unwrapped builder".into()))?
        .append_value(meta.cribl_unwrapped);
    builder
        .field_builder::<Int64Builder>(3)
        .ok_or_else(|| ParserValidationError::ArrowParquet("line_number builder".into()))?
        .append_value(meta.line_number as i64);
    builder.append(true);
    Ok(())
}

fn append_observables(
    builder: &mut StructBuilder,
    obs: &crate::LwObservables,
) -> Result<(), ParserValidationError> {
    let lists = [
        &obs.ip_addresses,
        &obs.hostnames,
        &obs.emails,
        &obs.urls,
        &obs.file_hashes,
        &obs.mitre_attack_technique_ids,
    ];
    for (idx, items) in lists.iter().enumerate() {
        let lb = builder
            .field_builder::<ListBuilder<Box<dyn ArrayBuilder>>>(idx)
            .ok_or_else(|| ParserValidationError::ArrowParquet("observable list builder".into()))?;
        let str_builder = lb
            .values()
            .as_any_mut()
            .downcast_mut::<StringBuilder>()
            .ok_or_else(|| ParserValidationError::ArrowParquet("list item StringBuilder".into()))?;
        for item in *items {
            str_builder.append_value(item);
        }
        lb.append(true);
    }
    builder.append(true);
    Ok(())
}

fn append_dynamic_field(
    spec: &FieldSpec,
    builder: &mut dyn ArrayBuilder,
    val: &Value,
) -> Result<(), ParserValidationError> {
    match spec.field_type {
        FieldType::String => {
            let b = builder
                .as_any_mut()
                .downcast_mut::<StringBuilder>()
                .ok_or_else(|| {
                    ParserValidationError::ArrowParquet("expected StringBuilder".into())
                })?;
            match val {
                Value::Null => b.append_null(),
                Value::String(s) => b.append_value(s),
                other => b.append_value(other.to_string()),
            }
        }
        FieldType::Variant | FieldType::Array => {
            let b = builder
                .as_any_mut()
                .downcast_mut::<StringBuilder>()
                .ok_or_else(|| {
                    ParserValidationError::ArrowParquet("expected StringBuilder".into())
                })?;
            match val {
                Value::Null => b.append_null(),
                Value::String(s) if spec.field_type == FieldType::Variant => b.append_value(s),
                other => b.append_value(serde_json::to_string(other)?),
            }
        }
        FieldType::Smallint | FieldType::Int | FieldType::Bigint | FieldType::Long => {
            let b = builder
                .as_any_mut()
                .downcast_mut::<Int64Builder>()
                .ok_or_else(|| {
                    ParserValidationError::ArrowParquet("expected Int64Builder".into())
                })?;
            match val.as_i64() {
                Some(n) => b.append_value(n),
                None => b.append_null(),
            }
        }
        FieldType::Double | FieldType::Float => {
            let b = builder
                .as_any_mut()
                .downcast_mut::<Float64Builder>()
                .ok_or_else(|| {
                    ParserValidationError::ArrowParquet("expected Float64Builder".into())
                })?;
            match val.as_f64() {
                Some(n) => b.append_value(n),
                None => b.append_null(),
            }
        }
        FieldType::Boolean | FieldType::Bool => {
            let b = builder
                .as_any_mut()
                .downcast_mut::<BooleanBuilder>()
                .ok_or_else(|| {
                    ParserValidationError::ArrowParquet("expected BooleanBuilder".into())
                })?;
            match val.as_bool() {
                Some(v) => b.append_value(v),
                None => b.append_null(),
            }
        }
        FieldType::Timestamp => {
            let b = builder
                .as_any_mut()
                .downcast_mut::<TimestampMicrosecondBuilder>()
                .ok_or_else(|| {
                    ParserValidationError::ArrowParquet(
                        "expected TimestampMicrosecondBuilder".into(),
                    )
                })?;
            match val
                .as_str()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            {
                Some(dt) => b.append_value(dt.timestamp_micros()),
                None => b.append_null(),
            }
        }
        FieldType::Struct => {
            if spec.fields.is_empty() {
                let b = builder
                    .as_any_mut()
                    .downcast_mut::<StringBuilder>()
                    .ok_or_else(|| {
                        ParserValidationError::ArrowParquet("expected StringBuilder".into())
                    })?;
                match val {
                    Value::Null => b.append_null(),
                    other => b.append_value(serde_json::to_string(other)?),
                }
            } else {
                let sb = builder
                    .as_any_mut()
                    .downcast_mut::<StructBuilder>()
                    .ok_or_else(|| {
                        ParserValidationError::ArrowParquet("expected StructBuilder".into())
                    })?;
                match val {
                    Value::Object(map) => {
                        for (idx, sub) in spec.fields.iter().enumerate() {
                            let sub_val = map.get(&sub.name).unwrap_or(&Value::Null);
                            let child_builder = struct_child_builder(sb, idx, sub)?;
                            append_dynamic_field(sub, child_builder, sub_val)?;
                        }
                        sb.append(true);
                    }
                    _ => {
                        for (idx, sub) in spec.fields.iter().enumerate() {
                            let child_builder = struct_child_builder(sb, idx, sub)?;
                            append_dynamic_field(sub, child_builder, &Value::Null)?;
                        }
                        sb.append(false);
                    }
                }
            }
        }
    }
    Ok(())
}

fn struct_child_builder<'a>(
    sb: &'a mut StructBuilder,
    idx: usize,
    sub: &FieldSpec,
) -> Result<&'a mut dyn ArrayBuilder, ParserValidationError> {
    match sub.field_type {
        FieldType::String | FieldType::Variant | FieldType::Array => sb
            .field_builder::<StringBuilder>(idx)
            .map(|b| b as &mut dyn ArrayBuilder),
        FieldType::Smallint | FieldType::Int | FieldType::Bigint | FieldType::Long => sb
            .field_builder::<Int64Builder>(idx)
            .map(|b| b as &mut dyn ArrayBuilder),
        FieldType::Double | FieldType::Float => sb
            .field_builder::<Float64Builder>(idx)
            .map(|b| b as &mut dyn ArrayBuilder),
        FieldType::Boolean | FieldType::Bool => sb
            .field_builder::<BooleanBuilder>(idx)
            .map(|b| b as &mut dyn ArrayBuilder),
        FieldType::Timestamp => sb
            .field_builder::<TimestampMicrosecondBuilder>(idx)
            .map(|b| b as &mut dyn ArrayBuilder),
        FieldType::Struct => {
            if sub.fields.is_empty() {
                sb.field_builder::<StringBuilder>(idx)
                    .map(|b| b as &mut dyn ArrayBuilder)
            } else {
                sb.field_builder::<StructBuilder>(idx)
                    .map(|b| b as &mut dyn ArrayBuilder)
            }
        }
    }
    .ok_or_else(|| ParserValidationError::ArrowParquet("mismatched struct child builder".into()))
}

/// Write parsed rows as a Parquet file using the parser's Lakewatch Arrow schema.
pub fn write_parsed_parquet(
    spec: &ParserSpec,
    rows: &[ParsedRow],
    out_path: &Path,
) -> Result<(), ParserValidationError> {
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let batch = rows_to_record_batch(spec, rows)?;
    let file = File::create(out_path)?;
    let mut writer = ArrowWriter::try_new(file, batch.schema(), None)
        .map_err(|e| ParserValidationError::ArrowParquet(e.to_string()))?;
    writer
        .write(&batch)
        .map_err(|e| ParserValidationError::ArrowParquet(e.to_string()))?;
    writer
        .close()
        .map_err(|e| ParserValidationError::ArrowParquet(e.to_string()))?;
    Ok(())
}

/// Write parsed rows as JSONL records (preserving `time`, `_lw_source_file`, `lw_id`, `lw_meta`, `lw_observables`, and declared fields).
pub fn write_parsed_jsonl(
    rows: &[ParsedRow],
    out_path: &Path,
) -> Result<(), ParserValidationError> {
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let mut file = File::create(out_path)?;
    for row in rows {
        let line = serde_json::to_string(row)?;
        writeln!(file, "{line}")?;
    }
    Ok(())
}
