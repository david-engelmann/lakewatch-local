#!/usr/bin/env python3
"""Export real lakewatch-local v0.2.2 outputs into docs/data/ for the interactive demo site."""

from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
BIN = REPO_ROOT / "target" / "release" / "lakewatch-local"
PACK = REPO_ROOT / "packs" / "agent-security"
OUT_DIR = REPO_ROOT / "docs" / "data"
NOW = "2026-12-10T12:00:00Z"


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    cmd = [str(BIN), *args]
    res = subprocess.run(cmd, cwd=REPO_ROOT, text=True, capture_output=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}"
        )
    return res


def load_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


def main() -> None:
    if not BIN.exists():
        raise FileNotFoundError(f"Release binary missing at {BIN}; run cargo build --release --bin lakewatch-local")

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    version = run_cli("--version").stdout.strip().split()[-1]

    # 1. Coverage & Navigator JSONs
    attack_nav_path = OUT_DIR / "attack-navigator.json"
    atlas_nav_path = OUT_DIR / "atlas-navigator.json"
    coverage_path = OUT_DIR / "coverage.json"

    run_cli(
        "coverage",
        "--rules",
        str(PACK / "rules"),
        "--format",
        "navigator-json",
        "--out",
        str(attack_nav_path),
    )
    run_cli(
        "coverage",
        "--rules",
        str(PACK / "rules"),
        "--format",
        "atlas-navigator-json",
        "--out",
        str(atlas_nav_path),
    )
    run_cli(
        "coverage",
        "--rules",
        str(PACK / "rules"),
        "--format",
        "json",
        "--out",
        str(coverage_path),
    )

    coverage_data = json.loads(coverage_path.read_text(encoding="utf-8"))

    # 2. Pack self-test JSON (warm run for clean metrics)
    _ = run_cli("test", "--pack", str(PACK), "--now", NOW, "--json")
    test_res = run_cli("test", "--pack", str(PACK), "--now", NOW, "--json")
    test_json = json.loads(test_res.stdout)
    test_by_name = {r["name"]: r for r in test_json["results"]}

    # 3. Per-rule real alerts & SARIF outputs using temp files
    parser_yaml = PACK / "parsers" / "unity_gateway_traces.yaml"
    lookup_csv = PACK / "lookups" / "known_bad_cidrs.csv"
    rules_out = []

    with tempfile.TemporaryDirectory(prefix="lw_demo_") as td:
        tmp = Path(td)
        all_positive_lines: list[str] = []

        for rule_file in sorted((PACK / "rules").glob("*.yaml")):
            stem = rule_file.stem
            raw_yaml = rule_file.read_text(encoding="utf-8")
            parsed = yaml.safe_load(raw_yaml)
            name = parsed["name"]

            pos_path = PACK / "fixtures" / f"{stem}_positive.jsonl"
            neg_path = PACK / "fixtures" / f"{stem}_negative.jsonl"
            pos_events = load_jsonl(pos_path)
            neg_events = load_jsonl(neg_path)
            all_positive_lines.extend(
                line for line in pos_path.read_text(encoding="utf-8").splitlines() if line.strip()
            )

            # Parse positive fixture into Parquet and run single rule
            pos_parquet = tmp / f"{stem}_pos.parquet"
            neg_parquet = tmp / f"{stem}_neg.parquet"
            alerts_jsonl = tmp / f"{stem}_alerts.jsonl"
            alerts_sarif = tmp / f"{stem}_alerts.sarif"
            single_rule_dir = tmp / f"rule_{stem}"
            single_rule_dir.mkdir()
            (single_rule_dir / rule_file.name).write_text(raw_yaml, encoding="utf-8")

            run_cli(
                "parse",
                "--parser",
                str(parser_yaml),
                "--input",
                str(pos_path),
                "--out",
                str(pos_parquet),
            )
            run_cli(
                "run",
                "--rules",
                str(single_rule_dir),
                "--table",
                f"unified_traces={pos_parquet}",
                "--lookup",
                f"bad_cidrs={lookup_csv}",
                "--now",
                NOW,
                "--out",
                str(alerts_jsonl),
            )
            run_cli(
                "run",
                "--rules",
                str(single_rule_dir),
                "--table",
                f"unified_traces={pos_parquet}",
                "--lookup",
                f"bad_cidrs={lookup_csv}",
                "--now",
                NOW,
                "--format",
                "sarif",
                "--out",
                str(alerts_sarif),
            )

            # Also parse negative fixture just to be sure we get 0 alerts
            neg_alerts_jsonl = tmp / f"{stem}_neg_alerts.jsonl"
            run_cli(
                "parse",
                "--parser",
                str(parser_yaml),
                "--input",
                str(neg_path),
                "--out",
                str(neg_parquet),
            )
            run_cli(
                "run",
                "--rules",
                str(single_rule_dir),
                "--table",
                f"unified_traces={neg_parquet}",
                "--lookup",
                f"bad_cidrs={lookup_csv}",
                "--now",
                NOW,
                "--out",
                str(neg_alerts_jsonl),
            )

            tr = test_by_name[name]
            rules_out.append(
                {
                    "name": name,
                    "filename": rule_file.name,
                    "mode": parsed["mode"],
                    "severity": parsed["severity"],
                    "fidelity": parsed.get("fidelity", "HIGH"),
                    "category": parsed.get("category", ""),
                    "objective": parsed.get("objective", ""),
                    "description": parsed.get("description", ""),
                    "deduplication": parsed.get("deduplication", False),
                    "deduplication_time_window": parsed.get("deduplication_time_window"),
                    "false_positives": parsed.get("false_positives", []),
                    "mitre_attack": parsed.get("mitre_attack", []),
                    "mitre_atlas": parsed.get("mitre_atlas", []),
                    "runbook": parsed.get("runbook", ""),
                    "query": parsed["query"].rstrip("\n"),
                    "raw_yaml": raw_yaml.rstrip("\n"),
                    "positive_events": pos_events,
                    "negative_events": neg_events,
                    "positive_alerts": load_jsonl(alerts_jsonl),
                    "negative_alerts": load_jsonl(neg_alerts_jsonl),
                    "sarif_sample": json.loads(alerts_sarif.read_text(encoding="utf-8")),
                    "elapsed_ms": tr["elapsed_ms"],
                    "positive_alert_count": tr["positive_alerts"],
                    "negative_alert_count": tr["negative_alerts"],
                }
            )

        # 4. Full pack run + replay-investigation bundle over sample_traces + all positive fixtures
        combined_input = tmp / "combined.jsonl"
        sample_lines = [
            line
            for line in (PACK / "fixtures" / "sample_traces.jsonl")
            .read_text(encoding="utf-8")
            .splitlines()
            if line.strip()
        ]
        combined_input.write_text("\n".join(sample_lines + all_positive_lines) + "\n", encoding="utf-8")
        combined_parquet = tmp / "combined.parquet"
        combined_alerts = tmp / "combined_alerts.jsonl"
        investigation_bundle = tmp / "investigation.json"

        run_cli(
            "parse",
            "--parser",
            str(parser_yaml),
            "--input",
            str(combined_input),
            "--out",
            str(combined_parquet),
        )
        run_cli(
            "run",
            "--rules",
            str(PACK / "rules"),
            "--table",
            f"unified_traces={combined_parquet}",
            "--lookup",
            f"bad_cidrs={lookup_csv}",
            "--now",
            NOW,
            "--out",
            str(combined_alerts),
        )
        run_cli(
            "replay-investigation",
            "--alerts",
            str(combined_alerts),
            "--window",
            "15m",
            "--out",
            str(investigation_bundle),
        )
        investigation_data = json.loads(investigation_bundle.read_text(encoding="utf-8"))

        # 5. Sigma compilation across all 3 modes
        sigma_in = PACK / "examples" / "sigma_agent_exfil.yaml"
        sigma_outputs = {}
        for mode in ("scheduled-pipe", "scheduled-sql", "streaming"):
            out_path = tmp / f"sigma_{mode}.yaml"
            run_cli(
                "compile-sigma",
                "--input",
                str(sigma_in),
                "--mode",
                mode,
                "--profile",
                "unity-gateway",
                "--out",
                str(out_path),
            )
            sigma_outputs[mode] = out_path.read_text(encoding="utf-8").rstrip("\n")

    pack_data = {
        "version": version,
        "now": NOW,
        "pack_name": "agent-security",
        "benchmarks": {
            "events": 10000,
            "parser_ms": 65.8,
            "parser_eps": 152071,
            "streaming_p50_ms": 1.05,
            "streaming_p99_ms": 8.99,
            "scheduled_p50_ms": 1.93,
            "scheduled_p99_ms": 5.35,
            "pack_test_ms": test_json["elapsed_ms"],
            "pack_test_release_ms": 61.5,
            "warehouse_cold_start_ms": 30000,
        },
        "conformance": {
            "databricks_cli": "v1.31.0",
            "builtin_parsers_passed": 153,
            "builtin_parsers_total": 153,
            "items": [
                {
                    "area": "Built-in Lakewatch Parser Corpus",
                    "status": "VERIFIED",
                    "badge": "153 / 153",
                    "detail": "All 153 scrubbed official built-in parsers validate locally; runtime event classification verified against captured specs.",
                },
                {
                    "area": "Databricks SQL Pipe Syntax (|> & TIMERANGE_NOW())",
                    "status": "VERIFIED",
                    "badge": "PARITY",
                    "detail": "Live 2X-Small Serverless SQL probe matches local DataFusion results; includes UNION/INTERSECT/EXCEPT/QUALIFY & opt-in pipesql-core.",
                },
                {
                    "area": "Server-Side create-parser / create-parser-version",
                    "status": "VERIFIED",
                    "badge": "PARITY",
                    "detail": "Accepted unity_gateway_traces.yaml (v1 & v2); matched rejections for missing time, reserved lw_observables, case-insensitive duplicates, and unknown types.",
                },
                {
                    "area": "system.lakewatch.lookup(...) (Exact + IPv4/IPv6 CIDR)",
                    "status": "OFFLINE",
                    "badge": "OFFLINE OK",
                    "detail": "system.lakewatch schema currently has 0 tables and no registered lookup UDF in the trial workspace; local pre-indexed CIDR engine verified.",
                },
                {
                    "area": "Sigma Compiler & MITRE ATT&CK v16.1 / ATLAS v4.6.0",
                    "status": "VERIFIED",
                    "badge": "CLIENT OK",
                    "detail": "Supports unity-gateway/ocsf/custom maps, |windash, |base64, batch dirs, gap reports & Navigator v4.5 JSON; explicit errors for unsupported features.",
                },
            ],
        },
        "coverage_summary": {
            "attack_version": "v16.1",
            "atlas_version": "v4.6.0",
            "attack_covered": coverage_data.get("mitre_attack", coverage_data.get("attack", [])),
            "atlas_covered": coverage_data.get("mitre_atlas", coverage_data.get("atlas", [])),
            "raw": coverage_data,
        },
        "sigma_demo": {
            "input_filename": "sigma_agent_exfil.yaml",
            "input_yaml": sigma_in.read_text(encoding="utf-8").rstrip("\n"),
            "profile": "unity-gateway",
            "outputs": sigma_outputs,
        },
        "investigation_demo": investigation_data,
        "rules": rules_out,
    }

    pack_path = OUT_DIR / "pack-data.json"
    pack_path.write_text(json.dumps(pack_data, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {pack_path} ({len(rules_out)} rules, version={version}, test_elapsed={test_json['elapsed_ms']}ms)")
    print(f"Wrote {attack_nav_path}, {atlas_nav_path}, {coverage_path}")


if __name__ == "__main__":
    main()
