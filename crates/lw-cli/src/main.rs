use chrono::{DateTime, Utc};
use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::Shell;
use lw_attack::{
    analyze_rule_dir, analyze_rules, render_atlas_navigator_json, render_json, render_markdown,
    render_navigator_json, validate_technique_ids, RuleInput,
};
#[cfg(feature = "pipesql")]
use lw_engine::PipesqlCoreCompiler;
use lw_engine::{
    load_rule_file, load_rules_from_dir, parse_duration_str, render_sarif, replay_investigation,
    validate_rule_query, Alert, BuiltinPipeSqlCompiler, DetectionEngine, DetectionRule,
    PipeSqlCompiler,
};
use lw_parser::{
    load_parser_file, write_parsed_jsonl, write_parsed_parquet, ParserPipeline, ParserSpec,
};
use lw_sigma::{
    compile_sigma_dir, compile_sigma_file, load_field_map_file, CompileMode, CompileOptions,
    FieldMapPreset,
};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Instant;

#[derive(Parser)]
#[command(
    name = "lakewatch-local",
    version,
    about = "Offline Detection-as-Code runtime for Databricks Lakewatch",
    after_help = "Exit codes:\n  0  Success\n  1  Validation, rule test, or runtime error\n  2  Invalid CLI arguments"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Validate Lakewatch YAML parser(s) and classify JSONL logs into Parquet or JSONL.
    Parse {
        /// Path to one or more Lakewatch YAML parser files (evaluated in order; first match wins).
        #[arg(long, required = true, value_name = "PATH")]
        parser: Vec<PathBuf>,
        /// Input JSONL log file to classify.
        #[arg(long, value_name = "PATH")]
        input: PathBuf,
        /// Optional output path (.parquet or .jsonl).
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
        /// Exit with a non-zero status if any input row fails parser classification.
        #[arg(long)]
        fail_on_unmatched: bool,
    },
    /// Execute Lakewatch streaming and scheduled detection rules over local tables.
    Run {
        /// Path to a detection rule YAML file or directory of rule files.
        #[arg(long, value_name = "PATH")]
        rules: PathBuf,
        /// Register a local Parquet, Delta directory, or JSONL file as a SQL table (NAME=PATH).
        #[arg(long = "table", value_name = "NAME=PATH")]
        tables: Vec<String>,
        /// Register a CSV or Parquet enrichment lookup table for system.lakewatch.lookup (NAME=PATH).
        #[arg(long = "lookup", value_name = "NAME=PATH")]
        lookups: Vec<String>,
        /// Deterministic UTC timestamp override for TIMERANGE_NOW() in RFC3339 format.
        #[arg(long, value_name = "RFC3339")]
        now: Option<String>,
        /// Output format: jsonl, json, or sarif (defaults from --out extension, else jsonl).
        #[arg(long, value_name = "FORMAT")]
        format: Option<String>,
        /// Pipe SQL compiler backend: builtin or pipesql (requires `--features pipesql`).
        #[arg(long, default_value = "builtin", value_name = "COMPILER")]
        pipe_compiler: String,
        /// Optional output path for emitted alerts (.jsonl, .json, or .sarif); defaults to stdout.
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
    /// Validate Lakewatch YAML parser(s), rule schemas/SQL/Pipe syntax, and MITRE IDs offline.
    Validate {
        /// Parser YAML file(s) or directory(ies) to validate.
        #[arg(long, value_name = "PATH")]
        parser: Vec<PathBuf>,
        /// Detection rule YAML file or directory to validate.
        #[arg(long, value_name = "PATH")]
        rules: Option<PathBuf>,
        /// Pipe SQL compiler backend: builtin or pipesql (requires `--features pipesql`).
        #[arg(long, default_value = "builtin", value_name = "COMPILER")]
        pipe_compiler: String,
        /// Emit machine-readable JSON validation summary.
        #[arg(long)]
        json: bool,
    },
    /// Validate a detection pack and run positive/negative fixture tests for every rule.
    Test {
        /// Path to a detection pack directory containing parsers/, rules/, and fixtures/.
        #[arg(long, value_name = "PATH")]
        pack: PathBuf,
        /// Optional RFC3339 timestamp override for TIMERANGE_NOW().
        #[arg(long, value_name = "RFC3339")]
        now: Option<String>,
        /// Pipe SQL compiler backend: builtin or pipesql (requires `--features pipesql`).
        #[arg(long, default_value = "builtin", value_name = "COMPILER")]
        pipe_compiler: String,
        /// Emit machine-readable JSON test report.
        #[arg(long)]
        json: bool,
    },
    /// Compile Sigma YAML rule(s) into Lakewatch SQL or Pipe Syntax YAML.
    CompileSigma {
        /// Path to an input Sigma YAML rule file or directory of Sigma rule files.
        #[arg(long, value_name = "PATH")]
        input: PathBuf,
        /// Target Lakewatch rule mode: streaming, scheduled-sql, or scheduled-pipe.
        #[arg(long, default_value = "scheduled-pipe", value_name = "MODE")]
        mode: String,
        /// Target SQL table name referenced in the compiled query.
        #[arg(long, default_value = "unified_traces", value_name = "NAME")]
        table: String,
        /// Optional lookback window in minutes (defaults to Sigma detection.timeframe or 15m).
        #[arg(long, value_name = "MINUTES")]
        lookback: Option<u64>,
        /// Built-in Sigma field-mapping preset: identity, unity-gateway, or ocsf.
        #[arg(long, default_value = "identity", value_name = "PROFILE")]
        profile: String,
        /// Optional YAML/JSON custom field-mapping file merged on top of `--profile`.
        #[arg(long, value_name = "PATH")]
        field_map: Option<PathBuf>,
        /// Optional output YAML file (or directory when `--input` is a directory); defaults to stdout.
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
    /// Analyze MITRE ATT&CK Enterprise and MITRE ATLAS coverage across a rule directory.
    Coverage {
        /// Path to a directory of Lakewatch detection rule YAML files.
        #[arg(long, value_name = "PATH")]
        rules: PathBuf,
        /// Output format: markdown, navigator-json, atlas-navigator-json, or json.
        #[arg(long, default_value = "markdown", value_name = "FORMAT")]
        format: String,
        /// Optional output file path; prints to stdout when omitted.
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
    /// Correlate alerts into time-windowed investigation bundles.
    ReplayInvestigation {
        /// Input alerts file (.jsonl or JSON array .json).
        #[arg(long, value_name = "PATH")]
        alerts: PathBuf,
        /// Correlation time window (e.g., 15m, 1h, 300s, 2d).
        #[arg(long, default_value = "15m", value_name = "DURATION")]
        window: String,
        /// Optional output JSON file path; prints to stdout when omitted.
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
    /// Scaffold a starter Detection-as-Code pack (parser, rule, and positive/negative fixtures).
    Init {
        /// Target directory to initialize.
        #[arg(long, default_value = ".", value_name = "PATH")]
        dir: PathBuf,
        /// Optional pack name (defaults to directory basename or `starter-pack`).
        #[arg(long, value_name = "NAME")]
        name: Option<String>,
    },
    /// Export a Lakewatch parser or rule YAML into Databricks CLI (`databricks lakewatch`) JSON payload.
    ExportCli {
        /// Path to a Lakewatch parser YAML file to export.
        #[arg(long, value_name = "PATH")]
        parser: Option<PathBuf>,
        /// Path to a Lakewatch rule YAML file to export.
        #[arg(long, value_name = "PATH")]
        rule: Option<PathBuf>,
        /// Optional output JSON file path; prints to stdout when omitted.
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
    /// Generate shell completion scripts (bash, zsh, fish, powershell, elvish).
    Completions {
        /// Target shell.
        #[arg(value_enum)]
        shell: Shell,
    },
}

#[derive(Debug, Deserialize)]
struct PackManifest {
    name: String,
    #[serde(default)]
    default_now: Option<String>,
    #[serde(default = "default_table_name")]
    table: String,
    #[serde(default)]
    parsers: Vec<PathBuf>,
    #[serde(default)]
    lookups: BTreeMap<String, PathBuf>,
}

struct LoadedPack {
    manifest: PackManifest,
    parsers: Vec<ParserSpec>,
    lookups: Vec<(String, PathBuf)>,
    rules: Vec<DetectionRule>,
}

fn default_table_name() -> String {
    "unified_traces".to_string()
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run_cli(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run_cli(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Parse {
            parser,
            input,
            out,
            fail_on_unmatched,
        } => cmd_parse(&parser, &input, out.as_deref(), fail_on_unmatched),
        Commands::Run {
            rules,
            tables,
            lookups,
            now,
            format,
            pipe_compiler,
            out,
        } => {
            cmd_run(
                &rules,
                &tables,
                &lookups,
                now.as_deref(),
                format.as_deref(),
                &pipe_compiler,
                out.as_deref(),
            )
            .await
        }
        Commands::Validate {
            parser,
            rules,
            pipe_compiler,
            json,
        } => cmd_validate(&parser, rules.as_deref(), &pipe_compiler, json),
        Commands::Test {
            pack,
            now,
            pipe_compiler,
            json,
        } => cmd_test(&pack, now.as_deref(), &pipe_compiler, json).await,
        Commands::CompileSigma {
            input,
            mode,
            table,
            lookback,
            profile,
            field_map,
            out,
        } => cmd_compile_sigma(
            &input,
            &mode,
            &table,
            lookback,
            &profile,
            field_map.as_deref(),
            out.as_deref(),
        ),
        Commands::Coverage { rules, format, out } => cmd_coverage(&rules, &format, out.as_deref()),
        Commands::ReplayInvestigation {
            alerts,
            window,
            out,
        } => cmd_replay_investigation(&alerts, &window, out.as_deref()),
        Commands::Init { dir, name } => cmd_init(&dir, name.as_deref()),
        Commands::ExportCli { parser, rule, out } => {
            cmd_export_cli(parser.as_deref(), rule.as_deref(), out.as_deref())
        }
        Commands::Completions { shell } => {
            let mut cmd = Cli::command();
            clap_complete::generate(shell, &mut cmd, "lakewatch-local", &mut std::io::stdout());
            Ok(())
        }
    }
}

fn cmd_parse(
    parser_paths: &[PathBuf],
    input: &Path,
    out: Option<&Path>,
    fail_on_unmatched: bool,
) -> Result<(), String> {
    let mut specs: Vec<ParserSpec> = Vec::with_capacity(parser_paths.len());
    for p in parser_paths {
        specs.push(load_parser_file(p).map_err(|e| format!("{}: {e}", p.display()))?);
    }

    let pipeline = ParserPipeline::new(specs.clone());
    let report = pipeline
        .parse_jsonl_file(input)
        .map_err(|e| format!("failed to parse {}: {e}", input.display()))?;

    if fail_on_unmatched && report.unmatched_count > 0 {
        let first_reason = report
            .unmatched_rows
            .first()
            .map(|r| r.reason.as_str())
            .unwrap_or("unknown");
        return Err(format!(
            "{} unmatched row(s) in {} (first: {})",
            report.unmatched_count,
            input.display(),
            first_reason
        ));
    }

    if let Some(out_path) = out {
        let ext = out_path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ext == "jsonl" || ext == "ndjson" {
            write_parsed_jsonl(&report.matched_rows, out_path).map_err(|e| e.to_string())?;
        } else {
            let primary_spec = specs
                .first()
                .ok_or_else(|| "no parser specification loaded".to_string())?;
            write_parsed_parquet(primary_spec, &report.matched_rows, out_path)
                .map_err(|e| e.to_string())?;
        }
    }

    println!(
        "parsed {} matched, {} unmatched (parsers: {:?})",
        report.matched_count, report.unmatched_count, report.per_parser_counts
    );
    Ok(())
}

fn resolve_pipe_compiler(choice: &str) -> Result<Arc<dyn PipeSqlCompiler>, String> {
    match choice.trim().to_ascii_lowercase().as_str() {
        "builtin" => Ok(Arc::new(BuiltinPipeSqlCompiler)),
        "pipesql" => {
            #[cfg(feature = "pipesql")]
            {
                Ok(Arc::new(PipesqlCoreCompiler))
            }
            #[cfg(not(feature = "pipesql"))]
            {
                Err(
                    "pipe compiler 'pipesql' requires building with `--features pipesql`"
                        .to_string(),
                )
            }
        }
        other => Err(format!(
            "unsupported --pipe-compiler '{other}' (expected builtin or pipesql)"
        )),
    }
}

async fn cmd_run(
    rules_path: &Path,
    tables: &[String],
    lookups: &[String],
    now: Option<&str>,
    format: Option<&str>,
    pipe_compiler: &str,
    out: Option<&Path>,
) -> Result<(), String> {
    let now_dt = parse_now(now)?;
    let compiler = resolve_pipe_compiler(pipe_compiler)?;
    let alert_format = resolve_alerts_format(format, out)?;
    let engine = DetectionEngine::with_compiler(now_dt, compiler);

    for spec in tables {
        let (name, path) = split_kv(spec, "--table")?;
        engine
            .register_table_path(&name, Path::new(&path))
            .await
            .map_err(|e| e.to_string())?;
    }

    for spec in lookups {
        let (name, path) = split_kv(spec, "--lookup")?;
        engine
            .register_lookup_path(&name, Path::new(&path))
            .map_err(|e| e.to_string())?;
    }

    let rules = load_rules_any(rules_path)?;
    let alerts = engine
        .execute_rules(&rules)
        .await
        .map_err(|e| e.to_string())?;

    let rendered = format_alerts(&alerts, alert_format)?;
    if let Some(out_path) = out {
        write_text_file(out_path, &rendered)?;
        eprintln!(
            "executed {} rules -> {} alert(s) written to {}",
            rules.len(),
            alerts.len(),
            out_path.display()
        );
    } else {
        print!("{rendered}");
        eprintln!(
            "executed {} rules -> {} alert(s)",
            rules.len(),
            alerts.len()
        );
    }

    Ok(())
}

fn cmd_validate(
    parser_paths: &[PathBuf],
    rules_path: Option<&Path>,
    pipe_compiler: &str,
    json: bool,
) -> Result<(), String> {
    if parser_paths.is_empty() && rules_path.is_none() {
        return Err("provide at least one `--parser PATH` or `--rules PATH`".to_string());
    }
    let compiler = resolve_pipe_compiler(pipe_compiler)?;

    let mut validated_parsers = Vec::new();
    for path in parser_paths {
        let files = if path.is_dir() {
            collect_yaml_files(path)?
        } else {
            vec![path.clone()]
        };
        for file in files {
            let spec = load_parser_file(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            let name = spec.effective_name().to_string();
            validated_parsers.push(serde_json::json!({
                "name": name,
                "path": file.display().to_string(),
                "fields": spec.fields.len(),
            }));
        }
    }

    let mut validated_rules = Vec::new();
    if let Some(r_path) = rules_path {
        let rules = load_rules_any(r_path)?;
        let mut rule_inputs = Vec::with_capacity(rules.len());
        for rule in &rules {
            validate_rule_query(rule, compiler.as_ref())
                .map_err(|e| format!("rule '{}': {e}", rule.name))?;
            rule_inputs.push(rule_to_input(rule));
            validated_rules.push(serde_json::json!({
                "name": rule.name,
                "mode": format!("{:?}", rule.mode).to_ascii_lowercase(),
                "severity": rule.severity.to_string(),
                "mitre_attack": rule.mitre_attack,
                "mitre_atlas": rule.mitre_atlas,
            }));
        }
        validate_technique_ids(&rule_inputs).map_err(|e| e.to_string())?;
    }

    if json {
        let report = serde_json::json!({
            "status": "ok",
            "parser_count": validated_parsers.len(),
            "rule_count": validated_rules.len(),
            "parsers": validated_parsers,
            "rules": validated_rules,
        });
        let rendered = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        println!("{rendered}");
    } else {
        println!(
            "validated {} parser(s) and {} rule(s) successfully",
            validated_parsers.len(),
            validated_rules.len()
        );
    }
    Ok(())
}

fn rule_to_input(r: &DetectionRule) -> RuleInput {
    RuleInput {
        name: r.name.clone(),
        severity: r.severity.to_string(),
        mode: format!("{:?}", r.mode).to_ascii_lowercase(),
        mitre_attack: r.mitre_attack.clone(),
        mitre_atlas: r.mitre_atlas.clone(),
        mitre_version: r.mitre_version.clone(),
        false_positives: r.false_positives.clone(),
        enabled: r.enabled,
    }
}

async fn cmd_test(
    pack_dir: &Path,
    now_override: Option<&str>,
    pipe_compiler: &str,
    json: bool,
) -> Result<(), String> {
    let suite_start = Instant::now();
    let compiler = resolve_pipe_compiler(pipe_compiler)?;
    let LoadedPack {
        manifest,
        parsers,
        lookups,
        rules,
    } = load_pack(pack_dir)?;
    let now_str = now_override.or(manifest.default_now.as_deref());
    let now_dt = parse_now(now_str)?;

    let pipeline = ParserPipeline::new(parsers.clone());
    let primary_parser = parsers
        .first()
        .ok_or_else(|| "pack must declare at least one parser".to_string())?;

    let fixtures_dir = pack_dir.join("fixtures");
    if !fixtures_dir.is_dir() {
        return Err(format!(
            "missing fixtures directory: {}",
            fixtures_dir.display()
        ));
    }

    let sample_traces = fixtures_dir.join("sample_traces.jsonl");
    if sample_traces.is_file() {
        let sample_report = pipeline
            .parse_jsonl_file(&sample_traces)
            .map_err(|e| format!("failed to parse {}: {e}", sample_traces.display()))?;
        if sample_report.unmatched_count > 0 {
            return Err(format!(
                "{} had {} unmatched rows",
                sample_traces.display(),
                sample_report.unmatched_count
            ));
        }
    }

    let mut rule_files = collect_yaml_files(&pack_dir.join("rules"))?;
    rule_files.sort();
    if rule_files.is_empty() {
        return Err("no rule YAML files found in pack".to_string());
    }

    let mut failures = Vec::new();
    let mut rule_results = Vec::new();
    if !json {
        println!(
            "Testing pack '{}' ({} rules, now={})",
            manifest.name,
            rules.len(),
            now_dt.to_rfc3339()
        );
    }

    let fixture_ctx = FixtureRunCtx {
        pipeline: &pipeline,
        primary_parser,
        table_name: &manifest.table,
        lookups: &lookups,
        now_dt,
        compiler: &compiler,
    };

    for (rule_path, rule) in rule_files.iter().zip(rules.iter()) {
        let rule_start = Instant::now();
        let stem = rule_path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| "invalid rule filename".to_string())?;

        let pos_path = fixtures_dir.join(format!("{stem}_positive.jsonl"));
        let neg_path = fixtures_dir.join(format!("{stem}_negative.jsonl"));

        if !pos_path.is_file() {
            failures.push(format!(
                "{}: missing positive fixture {}",
                rule.name,
                pos_path.display()
            ));
            continue;
        }
        if !neg_path.is_file() {
            failures.push(format!(
                "{}: missing negative fixture {}",
                rule.name,
                neg_path.display()
            ));
            continue;
        }

        let pos_alerts = run_fixture_for_rule(&fixture_ctx, rule, &pos_path).await?;
        let neg_alerts = run_fixture_for_rule(&fixture_ctx, rule, &neg_path).await?;

        let elapsed_ms = rule_start.elapsed().as_secs_f64() * 1000.0;
        let pos_ok = !pos_alerts.is_empty();
        let neg_ok = neg_alerts.is_empty();
        let status = if pos_ok && neg_ok { "PASS" } else { "FAIL" };
        if !json {
            println!(
                "  [{status}] {} (pos={} alerts, neg={} alerts, {:.1}ms)",
                rule.name,
                pos_alerts.len(),
                neg_alerts.len(),
                elapsed_ms
            );
        }
        rule_results.push(serde_json::json!({
            "name": rule.name,
            "status": status,
            "positive_alerts": pos_alerts.len(),
            "negative_alerts": neg_alerts.len(),
            "elapsed_ms": (elapsed_ms * 10.0).round() / 10.0,
        }));

        if !pos_ok {
            failures.push(format!(
                "{}: positive fixture {} produced 0 alerts (expected >= 1)",
                rule.name,
                pos_path.display()
            ));
        }
        if !neg_ok {
            failures.push(format!(
                "{}: negative fixture {} produced {} alerts (expected 0)",
                rule.name,
                neg_path.display(),
                neg_alerts.len()
            ));
        }
    }

    if !failures.is_empty() {
        return Err(format!(
            "pack test failures:\n  - {}",
            failures.join("\n  - ")
        ));
    }

    let total_ms = suite_start.elapsed().as_secs_f64() * 1000.0;
    let rule_inputs: Vec<RuleInput> = rules.iter().map(rule_to_input).collect();
    validate_technique_ids(&rule_inputs).map_err(|e| e.to_string())?;
    let cov = analyze_rules(&rule_inputs);
    if json {
        let report = serde_json::json!({
            "pack": manifest.name,
            "now": now_dt.to_rfc3339(),
            "total_rules": rules.len(),
            "passed": rules.len(),
            "elapsed_ms": (total_ms * 10.0).round() / 10.0,
            "results": rule_results,
            "mitre_coverage": cov.summary,
        });
        let rendered = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        println!("{rendered}");
    } else {
        println!(
            "All {} rules passed positive and negative fixture tests in {:.1}ms.",
            rules.len(),
            total_ms
        );
        println!(
            "MITRE Coverage: {} ATT&CK (v{}) [{}], {} ATLAS (v{}) [{}]",
            cov.summary.attack_techniques.len(),
            cov.summary.attack_version,
            cov.summary.attack_techniques.join(", "),
            cov.summary.atlas_techniques.len(),
            cov.summary.atlas_version,
            cov.summary.atlas_techniques.join(", ")
        );
    }
    Ok(())
}

struct FixtureRunCtx<'a> {
    pipeline: &'a ParserPipeline,
    primary_parser: &'a ParserSpec,
    table_name: &'a str,
    lookups: &'a [(String, PathBuf)],
    now_dt: DateTime<Utc>,
    compiler: &'a Arc<dyn PipeSqlCompiler>,
}

async fn run_fixture_for_rule(
    ctx: &FixtureRunCtx<'_>,
    rule: &DetectionRule,
    fixture_path: &Path,
) -> Result<Vec<Alert>, String> {
    let report = ctx.pipeline.parse_jsonl_str(
        &std::fs::read_to_string(fixture_path)
            .map_err(|e| format!("failed to read {}: {e}", fixture_path.display()))?,
        &fixture_path.display().to_string(),
    );

    if report.unmatched_count > 0 {
        return Err(format!(
            "fixture {} had {} unmatched rows (first: {})",
            fixture_path.display(),
            report.unmatched_count,
            report
                .unmatched_rows
                .first()
                .map(|r| r.reason.as_str())
                .unwrap_or("unknown")
        ));
    }

    let engine = DetectionEngine::with_compiler(ctx.now_dt, Arc::clone(ctx.compiler));
    engine
        .register_parsed_rows(ctx.table_name, ctx.primary_parser, &report.matched_rows)
        .map_err(|e| e.to_string())?;
    for (name, path) in ctx.lookups {
        engine
            .register_lookup_path(name, path)
            .map_err(|e| e.to_string())?;
    }

    engine.execute_rule(rule).await.map_err(|e| e.to_string())
}

fn load_pack(pack_dir: &Path) -> Result<LoadedPack, String> {
    let manifest_path = pack_dir.join("pack.yaml");
    let manifest: PackManifest = if manifest_path.is_file() {
        let raw = std::fs::read_to_string(&manifest_path).map_err(|e| e.to_string())?;
        serde_saphyr::from_str(&raw).map_err(|e| e.to_string())?
    } else {
        PackManifest {
            name: pack_dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("pack")
                .to_string(),
            default_now: None,
            table: default_table_name(),
            parsers: collect_yaml_files(&pack_dir.join("parsers"))?,
            lookups: BTreeMap::new(),
        }
    };

    let mut parsers = Vec::new();
    let parser_paths: Vec<PathBuf> = if manifest.parsers.is_empty() {
        collect_yaml_files(&pack_dir.join("parsers"))?
    } else {
        manifest
            .parsers
            .iter()
            .map(|p| {
                if p.is_absolute() {
                    p.clone()
                } else {
                    pack_dir.join(p)
                }
            })
            .collect()
    };
    for p in parser_paths {
        parsers.push(load_parser_file(&p).map_err(|e| format!("{}: {e}", p.display()))?);
    }

    let mut lookups = Vec::new();
    for (name, rel) in &manifest.lookups {
        let full = if rel.is_absolute() {
            rel.clone()
        } else {
            pack_dir.join(rel)
        };
        lookups.push((name.clone(), full));
    }

    let rules = load_rules_from_dir(&pack_dir.join("rules")).map_err(|e| e.to_string())?;
    Ok(LoadedPack {
        manifest,
        parsers,
        lookups,
        rules,
    })
}

fn cmd_compile_sigma(
    input: &Path,
    mode: &str,
    table: &str,
    lookback: Option<u64>,
    profile: &str,
    field_map_path: Option<&Path>,
    out: Option<&Path>,
) -> Result<(), String> {
    let compile_mode = CompileMode::from_cli_str(mode).map_err(|e| e.to_string())?;
    let preset = FieldMapPreset::from_cli_str(profile).map_err(|e| e.to_string())?;
    let mut field_map = preset.default_mapping();
    if let Some(map_path) = field_map_path {
        let custom = load_field_map_file(map_path).map_err(|e| e.to_string())?;
        field_map.extend(custom);
    }

    let opts = CompileOptions {
        mode: compile_mode,
        table: table.to_string(),
        lookback_minutes: lookback,
        field_map,
    };

    if input.is_dir() {
        let compiled = compile_sigma_dir(input, &opts).map_err(|e| e.to_string())?;
        if let Some(out_dir) = out {
            std::fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
            for (_, rule) in &compiled {
                let target = out_dir.join(format!("{}.yaml", rule.name));
                let yaml = serde_saphyr::to_string(rule).map_err(|e| e.to_string())?;
                std::fs::write(&target, &yaml).map_err(|e| e.to_string())?;
            }
            println!(
                "compiled {} Sigma rule(s) -> {}",
                compiled.len(),
                out_dir.display()
            );
        } else {
            for (idx, (_, rule)) in compiled.iter().enumerate() {
                if idx > 0 {
                    println!("---");
                }
                let yaml = serde_saphyr::to_string(rule).map_err(|e| e.to_string())?;
                print!("{yaml}");
            }
        }
        return Ok(());
    }

    let yaml = compile_sigma_file(input, &opts).map_err(|e| e.to_string())?;
    if let Some(out_path) = out {
        write_text_file(out_path, &yaml)?;
        println!("compiled Sigma rule -> {}", out_path.display());
    } else {
        print!("{yaml}");
    }
    Ok(())
}

fn cmd_coverage(rules_dir: &Path, format: &str, out: Option<&Path>) -> Result<(), String> {
    let report = analyze_rule_dir(rules_dir).map_err(|e| e.to_string())?;
    let rendered = match format.trim().to_ascii_lowercase().as_str() {
        "markdown" | "md" => render_markdown(&report),
        "navigator-json" | "navigator" => {
            render_navigator_json(&report).map_err(|e| e.to_string())?
        }
        "atlas-navigator-json" | "atlas-navigator" => {
            render_atlas_navigator_json(&report).map_err(|e| e.to_string())?
        }
        "json" => render_json(&report).map_err(|e| e.to_string())?,
        other => {
            return Err(format!(
                "unsupported coverage format '{other}' (expected markdown, navigator-json, atlas-navigator-json, or json)"
            ));
        }
    };

    if let Some(out_path) = out {
        write_text_file(out_path, &rendered)?;
        println!("wrote coverage report -> {}", out_path.display());
    } else {
        println!("{rendered}");
    }
    Ok(())
}

fn cmd_replay_investigation(
    alerts_path: &Path,
    window: &str,
    out: Option<&Path>,
) -> Result<(), String> {
    let duration = parse_duration_str(window).map_err(|e| e.to_string())?;
    let raw = std::fs::read_to_string(alerts_path).map_err(|e| e.to_string())?;
    let trimmed = raw.trim();
    let alerts: Vec<Alert> = if trimmed.is_empty() {
        Vec::new()
    } else if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).map_err(|e| format!("invalid alerts JSON array: {e}"))?
    } else {
        let mut list = Vec::new();
        for (idx, line) in raw.lines().enumerate() {
            let l = line.trim();
            if l.is_empty() {
                continue;
            }
            let a: Alert = serde_json::from_str(l)
                .map_err(|e| format!("invalid alert JSON on line {}: {e}", idx + 1))?;
            list.push(a);
        }
        list
    };

    let bundle = replay_investigation(&alerts, duration);
    let json = serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())?;

    if let Some(out_path) = out {
        write_text_file(out_path, &json)?;
        println!(
            "correlated {} alert(s) into {} investigation(s) -> {}",
            bundle.total_alerts,
            bundle.total_investigations,
            out_path.display()
        );
    } else {
        println!("{json}");
    }
    Ok(())
}

fn cmd_init(dir: &Path, name: Option<&str>) -> Result<(), String> {
    if dir.join("pack.yaml").exists() {
        return Err(format!(
            "refusing to overwrite existing pack manifest at {}",
            dir.join("pack.yaml").display()
        ));
    }

    let raw_name = name
        .map(str::to_string)
        .or_else(|| {
            dir.file_name()
                .and_then(|s| s.to_str())
                .map(str::to_string)
                .filter(|s| !s.is_empty() && s != "." && s != "..")
        })
        .unwrap_or_else(|| "starter-pack".to_string());
    let parser_name = raw_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect::<String>();
    let parser_name = if parser_name.is_empty() {
        "gateway_events".to_string()
    } else {
        format!("{}_events", parser_name.trim_matches('_'))
    };

    std::fs::create_dir_all(dir.join("parsers")).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(dir.join("rules")).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(dir.join("fixtures")).map_err(|e| e.to_string())?;

    let pack_yaml = format!(
        "name: {raw_name}\ndefault_now: \"2026-12-10T12:00:00Z\"\ntable: unified_traces\nparsers:\n  - parsers/{parser_name}.yaml\n"
    );
    let parser_yaml = format!(
        "name: {parser_name}\ndescription: Starter Lakewatch parser scaffolded by `lakewatch-local init`\ntime:\n  coalesce:\n    - path: start_time\n      time_formats: [\"#rfc3339\"]\nfields:\n  - name: trace_id\n    type: STRING\n    required: true\n  - name: principal_email\n    type: STRING\n    path: principal_email\n    observables: [email]\n  - name: source_ip\n    type: STRING\n    path: source_ip\n    observables: [ip]\n  - name: policy_outcome\n    type: STRING\n    path: policy_outcome\n"
    );
    let rule_yaml = r#"kind: Rule
name: sample_deny_spike
mode: scheduled
severity: HIGH
fidelity: HIGH
category: AI_AGENT_ABUSE
objective: Execution
mitre_attack:
  - T1059
mitre_atlas:
  - AML.T0051
mitre_version: "ATT&CK v16.1 / ATLAS v4.6.0"
description: Detects repeated policy denials from the same actor within 5 minutes.
false_positives:
  - Authorised integration tests triggering expected policy denials
query: |
  FROM unified_traces
  |> WHERE policy_outcome = 'DENY' AND time >= TIMERANGE_NOW() - INTERVAL 5 MINUTE
  |> AGGREGATE COUNT(*) AS deny_count GROUP BY principal_email, source_ip
  |> WHERE deny_count >= 3
enabled: true
"#;
    let positive_jsonl = concat!(
        r#"{"start_time":"2026-12-10T11:58:00Z","trace_id":"t-1","principal_email":"agent-bot@example.test","source_ip":"198.51.100.42","policy_outcome":"DENY"}"#,
        "\n",
        r#"{"start_time":"2026-12-10T11:58:30Z","trace_id":"t-2","principal_email":"agent-bot@example.test","source_ip":"198.51.100.42","policy_outcome":"DENY"}"#,
        "\n",
        r#"{"start_time":"2026-12-10T11:59:00Z","trace_id":"t-3","principal_email":"agent-bot@example.test","source_ip":"198.51.100.42","policy_outcome":"DENY"}"#,
        "\n",
    );
    let negative_jsonl = concat!(
        r#"{"start_time":"2026-12-10T11:59:00Z","trace_id":"t-ok","principal_email":"user@example.test","source_ip":"198.51.100.10","policy_outcome":"ALLOW"}"#,
        "\n",
    );

    std::fs::write(dir.join("pack.yaml"), pack_yaml).map_err(|e| e.to_string())?;
    std::fs::write(
        dir.join("parsers").join(format!("{parser_name}.yaml")),
        parser_yaml,
    )
    .map_err(|e| e.to_string())?;
    std::fs::write(dir.join("rules").join("sample_deny_spike.yaml"), rule_yaml)
        .map_err(|e| e.to_string())?;
    std::fs::write(
        dir.join("fixtures")
            .join("sample_deny_spike_positive.jsonl"),
        positive_jsonl,
    )
    .map_err(|e| e.to_string())?;
    std::fs::write(
        dir.join("fixtures")
            .join("sample_deny_spike_negative.jsonl"),
        negative_jsonl,
    )
    .map_err(|e| e.to_string())?;

    println!(
        "initialized Lakewatch detection pack '{}' at {}",
        raw_name,
        dir.display()
    );
    println!("next step: lakewatch-local test --pack {}", dir.display());
    Ok(())
}

fn cmd_export_cli(
    parser: Option<&Path>,
    rule: Option<&Path>,
    out: Option<&Path>,
) -> Result<(), String> {
    let payload = match (parser, rule) {
        (Some(p_path), None) => {
            let spec = load_parser_file(p_path).map_err(|e| e.to_string())?;
            let raw_spec = std::fs::read_to_string(p_path).map_err(|e| e.to_string())?;
            serde_json::json!({
                "parser_name": spec.effective_name(),
                "description": spec.description,
                "spec": raw_spec,
            })
        }
        (None, Some(r_path)) => {
            let r = load_rule_file(r_path).map_err(|e| e.to_string())?;
            validate_rule_query(&r, &BuiltinPipeSqlCompiler).map_err(|e| e.to_string())?;
            serde_json::json!({
                "name": r.name,
                "mode": format!("{:?}", r.mode).to_ascii_lowercase(),
                "severity": r.severity.to_string(),
                "description": r.description,
                "query": r.query,
                "enabled": r.enabled,
                "mitre_attack": r.mitre_attack,
                "mitre_atlas": r.mitre_atlas,
                "mitre_version": r.mitre_version,
                "false_positives": r.false_positives,
                "fidelity": r.fidelity,
                "category": r.category,
                "objective": r.objective,
                "runbook": r.runbook,
                "deduplication": r.deduplication,
                "deduplication_time_window": r.deduplication_time_window,
                "suppress_until_time": r.suppress_until_time,
            })
        }
        _ => {
            return Err("provide exactly one of `--parser PATH` or `--rule PATH`".to_string());
        }
    };

    let json = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
    if let Some(out_path) = out {
        write_text_file(out_path, &json)?;
        println!("exported CLI JSON payload -> {}", out_path.display());
    } else {
        println!("{json}");
    }
    Ok(())
}

fn parse_now(now: Option<&str>) -> Result<DateTime<Utc>, String> {
    match now {
        Some(s) => DateTime::parse_from_rfc3339(s)
            .map(|dt| dt.with_timezone(&Utc))
            .map_err(|e| format!("invalid RFC3339 --now timestamp '{s}': {e}")),
        None => Ok(Utc::now()),
    }
}

fn split_kv(spec: &str, flag: &str) -> Result<(String, String), String> {
    let (k, v) = spec
        .split_once('=')
        .ok_or_else(|| format!("{flag} expects NAME=PATH, got '{spec}'"))?;
    if k.trim().is_empty() || v.trim().is_empty() {
        return Err(format!("{flag} expects NAME=PATH, got '{spec}'"));
    }
    Ok((k.trim().to_string(), v.trim().to_string()))
}

fn load_rules_any(path: &Path) -> Result<Vec<DetectionRule>, String> {
    if path.is_dir() {
        load_rules_from_dir(path).map_err(|e| e.to_string())
    } else {
        Ok(vec![load_rule_file(path).map_err(|e| e.to_string())?])
    }
}

fn collect_yaml_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    for entry in
        std::fs::read_dir(dir).map_err(|e| format!("failed to read {}: {e}", dir.display()))?
    {
        let p = entry.map_err(|e| e.to_string())?.path();
        if p.is_file()
            && p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("yaml") || e.eq_ignore_ascii_case("yml"))
        {
            files.push(p);
        }
    }
    files.sort();
    Ok(files)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AlertsOutputFormat {
    Jsonl,
    Json,
    Sarif,
}

fn resolve_alerts_format(
    format: Option<&str>,
    out: Option<&Path>,
) -> Result<AlertsOutputFormat, String> {
    if let Some(fmt) = format {
        return match fmt.trim().to_ascii_lowercase().as_str() {
            "jsonl" | "ndjson" => Ok(AlertsOutputFormat::Jsonl),
            "json" => Ok(AlertsOutputFormat::Json),
            "sarif" => Ok(AlertsOutputFormat::Sarif),
            other => Err(format!(
                "unsupported --format '{other}' (expected jsonl, json, or sarif)"
            )),
        };
    }
    if let Some(out_path) = out {
        let name = out_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if name.ends_with(".sarif") || name.ends_with(".sarif.json") {
            return Ok(AlertsOutputFormat::Sarif);
        }
        if name.ends_with(".json") {
            return Ok(AlertsOutputFormat::Json);
        }
    }
    Ok(AlertsOutputFormat::Jsonl)
}

fn format_alerts(alerts: &[Alert], format: AlertsOutputFormat) -> Result<String, String> {
    match format {
        AlertsOutputFormat::Jsonl => {
            let mut lines = String::new();
            for a in alerts {
                lines.push_str(&serde_json::to_string(a).map_err(|e| e.to_string())?);
                lines.push('\n');
            }
            Ok(lines)
        }
        AlertsOutputFormat::Json => {
            let mut s = serde_json::to_string_pretty(alerts).map_err(|e| e.to_string())?;
            s.push('\n');
            Ok(s)
        }
        AlertsOutputFormat::Sarif => {
            let mut s = render_sarif(alerts).map_err(|e| e.to_string())?;
            s.push('\n');
            Ok(s)
        }
    }
}

fn write_text_file(out_path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    std::fs::write(out_path, content).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn pack_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("packs")
            .join("agent-security")
    }

    #[tokio::test]
    async fn test_agent_security_pack_end_to_end() {
        let pack = pack_dir();
        cmd_test(&pack, Some("2026-12-10T12:00:00Z"), "builtin", false)
            .await
            .expect("agent-security pack must pass all 12 rules");
    }

    #[tokio::test]
    async fn test_parse_run_coverage_sigma_and_replay_pipeline() {
        let pack = pack_dir();
        let tmp = TempDir::new().unwrap();
        let parsed_parquet = tmp.path().join("parsed.parquet");
        let alerts_jsonl = tmp.path().join("alerts.jsonl");
        let bundle_json = tmp.path().join("bundle.json");
        let nav_json = tmp.path().join("navigator.json");
        let compiled_yaml = tmp.path().join("compiled_rule.yaml");
        let bad_jsonl = tmp.path().join("bad.jsonl");

        // 0. Verify --fail-on-unmatched rejects invalid JSONL
        std::fs::write(&bad_jsonl, "{\"missing_time\":true}\n").unwrap();
        assert!(cmd_parse(
            &[pack.join("parsers/unity_gateway_traces.yaml")],
            &bad_jsonl,
            None,
            true,
        )
        .is_err());

        // 1. Parse positive fixture to Parquet
        cmd_parse(
            &[pack.join("parsers/unity_gateway_traces.yaml")],
            &pack.join("fixtures/agent_guardrail_bypass_positive.jsonl"),
            Some(&parsed_parquet),
            true,
        )
        .unwrap();
        assert!(parsed_parquet.is_file());

        // 2. Run all rules against parsed.parquet + known_bad_cidrs.csv
        cmd_run(
            &pack.join("rules"),
            &[format!("unified_traces={}", parsed_parquet.display())],
            &[format!(
                "bad_cidrs={}",
                pack.join("lookups/known_bad_cidrs.csv").display()
            )],
            Some("2026-12-10T12:00:00Z"),
            None,
            "builtin",
            Some(&alerts_jsonl),
        )
        .await
        .unwrap();
        assert!(alerts_jsonl.is_file());

        // 3. Replay investigation and verify real event timestamp bounds (11:56:00Z..11:59:00Z)
        cmd_replay_investigation(&alerts_jsonl, "15m", Some(&bundle_json)).unwrap();
        let bundle: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&bundle_json).unwrap()).unwrap();
        assert!(bundle["total_alerts"].as_u64().unwrap() >= 2);
        assert_eq!(bundle["total_investigations"].as_u64().unwrap(), 1);
        let inv = &bundle["investigations"][0];
        assert_eq!(inv["start_time"], "2026-12-10T11:56:00Z");
        assert_eq!(inv["end_time"], "2026-12-10T11:59:00Z");

        // 4. Coverage Navigator JSON
        cmd_coverage(&pack.join("rules"), "navigator-json", Some(&nav_json)).unwrap();
        let nav: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&nav_json).unwrap()).unwrap();
        assert_eq!(nav["domain"], "enterprise-attack");
        assert!(nav["techniques"].as_array().unwrap().len() >= 12);

        // 5. Compile shipped example Sigma rule and execute it live in DataFusion
        cmd_compile_sigma(
            &pack.join("examples/sigma_agent_exfil.yaml"),
            "scheduled-pipe",
            "unified_traces",
            None,
            "identity",
            None,
            Some(&compiled_yaml),
        )
        .unwrap();
        let compiled_rule = load_rule_file(&compiled_yaml).unwrap();
        assert_eq!(
            compiled_rule.name,
            "coding_agent_guardrail_denial_from_bad_cidr"
        );
        assert_eq!(compiled_rule.mitre_attack, vec!["T1059"]);
        assert_eq!(compiled_rule.mitre_atlas, vec!["AML.T0051"]);

        let engine = DetectionEngine::new(parse_now(Some("2026-12-10T12:00:00Z")).unwrap());
        engine
            .register_table_path("unified_traces", &parsed_parquet)
            .await
            .unwrap();
        let sigma_alerts = engine.execute_rule(&compiled_rule).await.unwrap();
        assert_eq!(sigma_alerts.len(), 5);
    }
}
