use chrono::{DateTime, Utc};
use lw_engine::{DetectionEngine, DetectionRule, RuleMode, Severity};
use lw_parser::{validate_parser_yaml, ParserPipeline};
use std::time::Instant;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let parser_yaml =
        include_str!("../../../packs/agent-security/parsers/unity_gateway_traces.yaml");
    let mut parser = validate_parser_yaml(parser_yaml)?;
    if parser.name.is_none() {
        parser.name = Some("unity_gateway_traces".to_string());
    }
    let pipeline = ParserPipeline::new(vec![parser.clone()]);

    const NUM_EVENTS: usize = 10_000;
    let mut raw_jsonl = String::with_capacity(NUM_EVENTS * 280);
    for i in 0..NUM_EVENTS {
        let outcome = if i % 20 == 0 { "DENY" } else { "ALLOW" };
        let ip_last = (i % 200) + 1;
        raw_jsonl.push_str(&format!(
            "{{\"start_time\":\"2026-12-10T11:59:{:02}Z\",\"trace_id\":\"trace-{i}\",\"span_id\":\"span-{i}\",\"resource\":{{\"principal_email\":\"agent-{}@example.test\"}},\"attributes\":{{\"client_ip\":\"198.51.100.{ip_last}\",\"mcp_tool_name\":\"shell\",\"databricks_policy_evaluation_outcome\":\"{outcome}\",\"gen_ai_prompt\":\"status check\"}}}}\n",
            i % 60,
            i % 50,
        ));
    }

    let parse_start = Instant::now();
    let report = pipeline.parse_jsonl_str(&raw_jsonl, "bench.jsonl");
    if report.matched_count != NUM_EVENTS {
        return Err(format!(
            "expected {NUM_EVENTS} matched events, got {} (unmatched: {})",
            report.matched_count, report.unmatched_count
        )
        .into());
    }
    let parse_secs = parse_start.elapsed().as_secs_f64();
    let parse_eps = (NUM_EVENTS as f64 / parse_secs).round() as u64;

    let now = DateTime::parse_from_rfc3339("2026-12-10T12:00:00Z")?.with_timezone(&Utc);
    let engine = DetectionEngine::new(now);
    engine.register_parsed_rows("unified_traces", &parser, &report.matched_rows)?;

    let streaming_rule = DetectionRule {
        name: "bench_streaming".into(),
        mode: RuleMode::Streaming,
        severity: Severity::Medium,
        query: "SELECT trace_id, principal_email, source_ip FROM unified_traces WHERE policy_outcome = 'DENY'".into(),
        ..Default::default()
    };

    let scheduled_rule = DetectionRule {
        name: "bench_scheduled_pipe".into(),
        mode: RuleMode::Scheduled,
        severity: Severity::High,
        query: r#"
            FROM unified_traces
            |> WHERE policy_outcome = 'DENY' AND time >= TIMERANGE_NOW() - INTERVAL 5 MINUTE
            |> AGGREGATE COUNT(*) AS deny_count GROUP BY principal_email
            |> WHERE deny_count >= 5
            |> ORDER BY deny_count DESC
        "#
        .into(),
        ..Default::default()
    };

    const ITERS: usize = 5;
    let mut stream_ms = Vec::with_capacity(ITERS);
    let mut sched_ms = Vec::with_capacity(ITERS);
    let mut stream_alerts = 0;
    let mut sched_alerts = 0;

    for _ in 0..ITERS {
        let t0 = Instant::now();
        stream_alerts = engine.execute_rule(&streaming_rule).await?.len();
        stream_ms.push(t0.elapsed().as_secs_f64() * 1000.0);

        let t1 = Instant::now();
        sched_alerts = engine.execute_rule(&scheduled_rule).await?.len();
        sched_ms.push(t1.elapsed().as_secs_f64() * 1000.0);
    }

    stream_ms.sort_by(|a, b| a.total_cmp(b));
    sched_ms.sort_by(|a, b| a.total_cmp(b));
    let mid = ITERS / 2;

    println!("lakewatch-local offline benchmark ({NUM_EVENTS} events, {ITERS} query runs):");
    println!(
        "  ParserPipeline : {NUM_EVENTS} events in {:.1}ms ({parse_eps} events/s)",
        parse_secs * 1000.0
    );
    println!(
        "  Streaming SQL  : p50={:.2}ms p99={:.2}ms (alerts={stream_alerts})",
        stream_ms[mid],
        stream_ms[ITERS - 1]
    );
    println!(
        "  Scheduled Pipe : p50={:.2}ms p99={:.2}ms (alerts={sched_alerts})",
        sched_ms[mid],
        sched_ms[ITERS - 1]
    );

    Ok(())
}
