#!/usr/bin/env python3
"""Generate flagship visual assets for lakewatch-local from real v0.2.2 telemetry."""

from __future__ import annotations

import html
import json
import math
import subprocess
import tempfile
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter, ImageFont, ImageSequence

REPO_ROOT = Path(__file__).resolve().parent.parent
BIN = REPO_ROOT / "target" / "release" / "lakewatch-local"
ASSETS_DIR = REPO_ROOT / "assets"
PACK_DATA_PATH = REPO_ROOT / "docs" / "data" / "pack-data.json"
PACK_DIR = REPO_ROOT / "packs" / "agent-security"

# Brand Palette
BG_DEEP = (7, 11, 20)        # #070B14
BG = (11, 16, 27)            # #0B101B
SURFACE = (17, 24, 39)       # #111827
ELEVATED = (23, 32, 51)      # #172033
BORDER = (31, 45, 69)        # #1F2D45
BORDER_HI = (46, 67, 102)    # #2E4366
ORANGE = (249, 115, 22)      # #F97316
CYAN = (56, 189, 248)        # #38BDF8
GREEN = (34, 197, 94)        # #22C55E
RED = (239, 68, 68)          # #EF4444
AMBER = (245, 158, 11)       # #F59E0B
TEXT = (248, 250, 252)       # #F8FAFC
MUTED = (148, 163, 184)      # #94A3B8
DIM = (100, 116, 139)        # #64748B

# Fonts (macOS system + Berkeley Mono fallback)
SANS_FONT = "/System/Library/Fonts/SFNS.ttf"
MONO_BOLD_CANDIDATES = [
    "/Library/Fonts/BerkeleyMono-Bold.ttf",
    "/System/Library/Fonts/SFNSMono.ttf",
    "/System/Library/Fonts/Menlo.ttc",
]
MONO_REG_CANDIDATES = [
    "/Library/Fonts/BerkeleyMonoVariable-Regular.ttf",
    "/System/Library/Fonts/SFNSMono.ttf",
    "/System/Library/Fonts/Menlo.ttc",
]


def load_font(path: str, size: int) -> ImageFont.FreeTypeFont:
    return ImageFont.truetype(path, size)


def load_mono(size: int, bold: bool = False) -> ImageFont.FreeTypeFont:
    for p in MONO_BOLD_CANDIDATES if bold else MONO_REG_CANDIDATES:
        if Path(p).exists():
            return ImageFont.truetype(p, size)
    return ImageFont.load_default()


def load_sans(size: int, weight: str = "Regular") -> ImageFont.FreeTypeFont:
    font = ImageFont.truetype(SANS_FONT, size)
    try:
        axes = font.get_variation_axes()
        # SFNS exposes weight axis (wght): 400 regular, 600 semibold, 700 bold, 800 heavy
        target = {"Regular": 400, "Medium": 500, "Semibold": 600, "Bold": 700, "Heavy": 800}.get(weight, 400)
        vals = []
        for ax in axes:
            name = ax.get("name", b"")
            if isinstance(name, bytes):
                name = name.decode("utf-8", errors="ignore")
            if name.lower() in ("weight", "wght"):
                vals.append(max(ax["minimum"], min(ax["maximum"], target)))
            else:
                vals.append(ax["default"])
        if vals:
            font.set_variation_by_axes(vals)
    except Exception:
        pass
    return font


def make_radial_glow(size: tuple[int, int], center: tuple[int, int], radius: int, color: tuple[int, int, int], alpha: int) -> Image.Image:
    layer = Image.new("RGBA", size, (0, 0, 0, 0))
    draw = ImageDraw.Draw(layer)
    cx, cy = center
    draw.ellipse((cx - radius, cy - radius, cx + radius, cy + radius), fill=(*color, alpha))
    return layer.filter(ImageFilter.GaussianBlur(radius=radius // 2))


def draw_emblem(base: Image.Image, cx: int, cy: int, scale: float) -> None:
    """Crisp geometric shield containing Databricks-style pipe operator |>."""
    s = scale
    # Subtle glow behind emblem
    glow = make_radial_glow(base.size, (cx, cy), int(86 * s), ORANGE, 55)
    base.alpha_composite(glow)

    draw = ImageDraw.Draw(base)
    # Outer shield polygon
    pts = [
        (cx, cy - 68 * s),
        (cx + 58 * s, cy - 42 * s),
        (cx + 52 * s, cy + 20 * s),
        (cx, cy + 72 * s),
        (cx - 52 * s, cy + 20 * s),
        (cx - 58 * s, cy - 42 * s),
    ]
    inner_pts = [
        (cx, cy - 58 * s),
        (cx + 49 * s, cy - 35 * s),
        (cx + 44 * s, cy + 16 * s),
        (cx, cy + 61 * s),
        (cx - 44 * s, cy + 16 * s),
        (cx - 49 * s, cy - 35 * s),
    ]
    draw.polygon(pts, fill=(*ORANGE, 255))
    draw.polygon(inner_pts, fill=(13, 21, 36, 255))

    # Inner pipe operator `|>`
    bar_x = cx - 22 * s
    draw.rounded_rectangle(
        (bar_x, cy - 26 * s, bar_x + 11 * s, cy + 26 * s),
        radius=int(4 * s),
        fill=(*ORANGE, 255),
    )
    tri_pts = [
        (cx + 2 * s, cy - 24 * s),
        (cx + 30 * s, cy),
        (cx + 2 * s, cy + 24 * s),
    ]
    draw.polygon(tri_pts, fill=(*CYAN, 255))

    # Tiny corner accent diamond at bottom of shield
    draw.polygon(
        [(cx, cy + 36 * s), (cx + 6 * s, cy + 43 * s), (cx, cy + 50 * s), (cx - 6 * s, cy + 43 * s)],
        fill=(*GREEN, 255),
    )


def generate_hero_banner(pack_data: dict) -> None:
    """Generate 1600x520 hero banner (rendered at 2x = 3200x1040 then downsampled)."""
    S = 2
    W, H = 1600 * S, 520 * S
    img = Image.new("RGBA", (W, H), (*BG_DEEP, 255))

    # Main rounded obsidian canvas
    card = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    cdraw = ImageDraw.Draw(card)
    margin = 16 * S
    cdraw.rounded_rectangle(
        (margin, margin, W - margin, H - margin),
        radius=28 * S,
        fill=(*BG, 255),
        outline=(*BORDER_HI, 255),
        width=2 * S,
    )

    # Ambient glows inside clipped mask
    glow_layer = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    glow_layer.alpha_composite(make_radial_glow((W, H), (290 * S, 130 * S), 420 * S, ORANGE, 48))
    glow_layer.alpha_composite(make_radial_glow((W, H), (1340 * S, 410 * S), 430 * S, CYAN, 44))
    glow_layer.alpha_composite(make_radial_glow((W, H), (900 * S, 120 * S), 300 * S, (99, 102, 241), 22))

    # Subtle dot grid
    dots = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    ddraw = ImageDraw.Draw(dots)
    step = 34 * S
    for y in range(margin + step, H - margin, step):
        for x in range(margin + step, W - margin, step):
            ddraw.ellipse((x - 1.5 * S, y - 1.5 * S, x + 1.5 * S, y + 1.5 * S), fill=(148, 163, 184, 24))

    mask = Image.new("L", (W, H), 0)
    mdraw = ImageDraw.Draw(mask)
    mdraw.rounded_rectangle((margin, margin, W - margin, H - margin), radius=28 * S, fill=255)

    img.alpha_composite(card)
    comp = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    comp.alpha_composite(glow_layer)
    comp.alpha_composite(dots)
    img = Image.composite(Image.alpha_composite(img, comp), img, mask)

    draw = ImageDraw.Draw(img)
    # Re-stroke crisp outer border over glows
    draw.rounded_rectangle(
        (margin, margin, W - margin, H - margin),
        radius=28 * S,
        outline=(*BORDER_HI, 255),
        width=2 * S,
    )

    # Top accent hairline bar
    bar_w = 180 * S
    draw.rounded_rectangle(
        (88 * S, margin - 1 * S, 88 * S + bar_w, margin + 4 * S),
        radius=2 * S,
        fill=(*ORANGE, 255),
    )

    # Emblem (left)
    draw_emblem(img, 148 * S, 182 * S, scale=1.08 * S)

    # Right decorative mini code preview card
    pc_x1, pc_y1, pc_x2, pc_y2 = 1018 * S, 76 * S, 1512 * S, 300 * S
    draw.rounded_rectangle((pc_x1, pc_y1, pc_x2, pc_y2), radius=16 * S, fill=(13, 19, 33, 235), outline=(*BORDER_HI, 255), width=2 * S)
    # Title dots
    for i, col in enumerate([(239, 68, 68), (245, 158, 11), (34, 197, 94)]):
        dx = pc_x1 + (22 + i * 18) * S
        dy = pc_y1 + 20 * S
        draw.ellipse((dx - 5 * S, dy - 5 * S, dx + 5 * S, dy + 5 * S), fill=(*col, 255))
    f_mini_hdr = load_mono(12 * S)
    draw.text((pc_x1 + 88 * S, pc_y1 + 12 * S), "agent_guardrail_bypass.yaml", font=f_mini_hdr, fill=(*DIM, 255))
    draw.line((pc_x1, pc_y1 + 38 * S, pc_x2, pc_y1 + 38 * S), fill=(*BORDER, 255), width=1 * S)

    f_code = load_mono(14 * S)
    f_code_b = load_mono(14 * S, bold=True)
    lines = [
        [("FROM ", CYAN, True), ("unified_traces", TEXT, False)],
        [("|> ", ORANGE, True), ("WHERE ", CYAN, True), ("policy_outcome = ", TEXT, False), ("'DENY'", GREEN, False)],
        [("   AND ", CYAN, True), ("time >= ", TEXT, False), ("TIMERANGE_NOW()", AMBER, True), (" - INTERVAL 5m", MUTED, False)],
        [("|> ", ORANGE, True), ("AGGREGATE ", CYAN, True), ("COUNT(*) ", TEXT, False), ("AS ", CYAN, True), ("deny_count", TEXT, False)],
        [("   GROUP BY ", CYAN, True), ("principal_email, source_ip", MUTED, False)],
        [("|> ", ORANGE, True), ("WHERE ", CYAN, True), ("deny_count >= 5", TEXT, False)],
    ]
    ly = pc_y1 + 54 * S
    for segs in lines:
        lx = pc_x1 + 22 * S
        for txt, col, is_b in segs:
            fn = f_code_b if is_b else f_code
            draw.text((lx, ly), txt, font=fn, fill=(*col, 255))
            lx += draw.textlength(txt, font=fn)
        ly += 25 * S

    # Status pill in bottom-right of preview card
    pill_w, pill_h = 152 * S, 26 * S
    px1, py1 = pc_x2 - pill_w - 18 * S, pc_y2 - pill_h - 14 * S
    draw.rounded_rectangle((px1, py1, px1 + pill_w, py1 + pill_h), radius=13 * S, fill=(20, 48, 36, 255), outline=(*GREEN, 200), width=1 * S)
    draw.text((px1 + 14 * S, py1 + 5 * S), "● PASS  4.5ms", font=load_mono(12 * S, bold=True), fill=(*GREEN, 255))

    # Version pill above title
    vp_x, vp_y = 248 * S, 92 * S
    vp_text = f"v{pack_data['version']}  ·  RUST + APACHE DATAFUSION 55"
    f_pill = load_mono(13 * S, bold=True)
    vp_w = int(draw.textlength(vp_text, font=f_pill)) + 34 * S
    draw.rounded_rectangle((vp_x, vp_y, vp_x + vp_w, vp_y + 30 * S), radius=15 * S, fill=(24, 34, 54, 255), outline=(*ORANGE, 180), width=1 * S)
    draw.text((vp_x + 17 * S, vp_y + 7 * S), vp_text, font=f_pill, fill=(*ORANGE, 255))

    # Title & Subtitle
    f_title = load_sans(68 * S, "Bold")
    draw.text((246 * S, 134 * S), "lakewatch-local", font=f_title, fill=(*TEXT, 255))

    f_sub = load_sans(24 * S, "Medium")
    draw.text((248 * S, 224 * S), "Millisecond Offline Detection-as-Code", font=f_sub, fill=(*CYAN, 255))
    f_sub2 = load_sans(19 * S, "Regular")
    draw.text((248 * S, 258 * S), "Validate parsers, run SQL / Pipe Syntax rules, compile Sigma & map MITRE — zero cloud spend.", font=f_sub2, fill=(*MUTED, 255))

    # 4 Metric Cards along bottom
    b = pack_data["benchmarks"]
    metrics = [
        (f"{b['parser_eps'] // 1000}k events/s", "ParserPipeline", f"JSONL → Parquet ({b['parser_ms']}ms / 10k)", ORANGE),
        (f"{b['streaming_p50_ms']:.2f} ms", "Streaming SQL p50", f"DataFusion 55 · p99 {b['streaming_p99_ms']:.2f}ms", CYAN),
        (f"{pack_data['conformance']['builtin_parsers_passed']} / {pack_data['conformance']['builtin_parsers_total']}", "Built-in Parsers", "Official Lakewatch corpus parity", GREEN),
        ("12 Rules · $0", "AI-Agent Security Pack", "ATT&CK v16.1 + ATLAS v4.6.0", AMBER),
    ]
    gap = 20 * S
    left_x, right_x = 88 * S, W - 88 * S
    card_w = (right_x - left_x - gap * 3) // 4
    cy1, cy2 = 342 * S, 464 * S

    f_mval = load_sans(34 * S, "Bold")
    f_mlbl = load_sans(16 * S, "Semibold")
    f_mdesc = load_mono(12 * S)

    for idx, (val, lbl, desc, accent) in enumerate(metrics):
        cx1 = left_x + idx * (card_w + gap)
        cx2 = cx1 + card_w
        draw.rounded_rectangle((cx1, cy1, cx2, cy2), radius=16 * S, fill=(*SURFACE, 235), outline=(*BORDER, 255), width=2 * S)
        # Left vertical accent pill
        draw.rounded_rectangle((cx1 + 18 * S, cy1 + 22 * S, cx1 + 24 * S, cy2 - 22 * S), radius=3 * S, fill=(*accent, 255))
        tx = cx1 + 40 * S
        draw.text((tx, cy1 + 18 * S), val, font=f_mval, fill=(*TEXT, 255))
        draw.text((tx, cy1 + 62 * S), lbl, font=f_mlbl, fill=(*accent, 255))
        draw.text((tx, cy1 + 88 * S), desc, font=f_mdesc, fill=(*MUTED, 255))

    out = img.resize((1600, 520), Image.Resampling.LANCZOS).convert("RGB")
    out_path = ASSETS_DIR / "hero-banner.png"
    out.save(out_path, optimize=True)
    print(f"Wrote {out_path} ({out.size}, {out_path.stat().st_size // 1024} KiB)")


def generate_demo_gif(pack_data: dict) -> None:
    """Capture REAL v0.2.2 CLI output into an asciicast, render with agg, wrap in macOS terminal chrome."""
    now = "2026-12-10T12:00:00Z"
    parser_yaml = PACK_DIR / "parsers" / "unity_gateway_traces.yaml"
    sample_jsonl = PACK_DIR / "fixtures" / "sample_traces.jsonl"
    lookup_csv = PACK_DIR / "lookups" / "known_bad_cidrs.csv"
    sigma_yaml = PACK_DIR / "examples" / "sigma_agent_exfil.yaml"

    with tempfile.TemporaryDirectory(prefix="lw_gif_") as td:
        tmp = Path(td)
        parsed_parquet = tmp / "parsed.parquet"
        compiled_rule = tmp / "rule.yaml"
        alerts_sarif = tmp / "alerts.sarif"

        # 1. Warm + capture real test output
        _ = subprocess.run(
            [str(BIN), "test", "--pack", str(PACK_DIR), "--now", now],
            cwd=REPO_ROOT, text=True, capture_output=True, check=True,
        )
        test_out = subprocess.run(
            [str(BIN), "test", "--pack", str(PACK_DIR), "--now", now],
            cwd=REPO_ROOT, text=True, capture_output=True, check=True,
        ).stdout.strip()

        # 2. Capture real sigma compilation
        _ = subprocess.run(
            [str(BIN), "compile-sigma", "--input", str(sigma_yaml), "--mode", "scheduled-pipe", "--profile", "unity-gateway", "--out", str(compiled_rule)],
            cwd=REPO_ROOT, text=True, capture_output=True, check=True,
        )
        sigma_out = compiled_rule.read_text(encoding="utf-8").strip()

        # 3. Capture real parse + run --format sarif
        parse_out = subprocess.run(
            [str(BIN), "parse", "--parser", str(parser_yaml), "--input", str(sample_jsonl), "--out", str(parsed_parquet), "--fail-on-unmatched"],
            cwd=REPO_ROOT, text=True, capture_output=True, check=True,
        ).stdout.strip()
        run_res = subprocess.run(
            [str(BIN), "run", "--rules", str(PACK_DIR / "rules"), "--table", f"unified_traces={parsed_parquet}", "--lookup", f"bad_cidrs={lookup_csv}", "--now", now, "--format", "sarif", "--out", str(alerts_sarif)],
            cwd=REPO_ROOT, text=True, capture_output=True, check=True,
        )
        run_out = (run_res.stdout or run_res.stderr).strip()

        # Build styled ANSI asciicast v2
        cols, rows = 98, 26
        events: list[list] = []
        t = 0.0

        def emit(s: str, dt: float = 0.0) -> None:
            nonlocal t
            t += dt
            events.append([round(t, 4), "o", s])

        def type_cmd(cmd: str) -> None:
            emit("\x1b[38;2;249;115;22m❯\x1b[0m ", 0.15)
            for ch in cmd:
                emit(f"\x1b[38;2;248;250;252m{ch}\x1b[0m", 0.022 if ch != " " else 0.015)
            emit("\r\n", 0.25)

        def clear() -> None:
            emit("\x1b[2J\x1b[H", 0.05)

        # Scene 1: Test all 12 rules
        clear()
        emit("\x1b[38;2;100;116;139m# 1/3  Offline Detection-as-Code CI: test 12 rules + validate MITRE mappings\x1b[0m\r\n", 0.1)
        type_cmd("lakewatch-local test --pack packs/agent-security/ --now 2026-12-10T12:00:00Z")
        for line in test_out.splitlines():
            if line.startswith("  [PASS]"):
                rest = line[len("  [PASS]"):]
                # Colorize timing at end
                if ", " in rest and rest.endswith(")"):
                    pre, tm = rest.rsplit(", ", 1)
                    colored = f"  \x1b[1;38;2;34;197;94m[PASS]\x1b[0m\x1b[38;2;226;232;240m{pre}, \x1b[38;2;56;189;248m{tm[:-1]}\x1b[38;2;226;232;240m)\x1b[0m"
                else:
                    colored = f"  \x1b[1;38;2;34;197;94m[PASS]\x1b[0m{rest}"
                emit(colored + "\r\n", 0.06)
            elif line.startswith("All "):
                emit(f"\r\n\x1b[1;38;2;34;197;94m✓ {line}\x1b[0m\r\n", 0.14)
            elif line.startswith("MITRE Coverage:"):
                if "], " in line:
                    att_part, atl_part = line.split("], ", 1)
                    emit(f"\x1b[38;2;56;189;248m{att_part}]\x1b[0m\r\n", 0.06)
                    if " [AML." in atl_part and len(atl_part) > 84:
                        head, rest = atl_part.split(" [", 1)
                        emit(f"\x1b[38;2;148;163;184m  {head}\x1b[0m\r\n", 0.05)
                        emit(f"\x1b[38;2;148;163;184m  [{rest}\x1b[0m\r\n", 0.05)
                    else:
                        emit(f"\x1b[38;2;148;163;184m  {atl_part}\x1b[0m\r\n", 0.06)
                else:
                    emit(f"\x1b[38;2;56;189;248m{line}\x1b[0m\r\n", 0.06)
            else:
                emit(f"\x1b[1;38;2;248;250;252m{line}\x1b[0m\r\n", 0.06)
        emit("\r\n", 0.1)
        emit("\x1b[38;2;100;116;139m\x1b[0m", 2.5)

        # Scene 2: Sigma -> Databricks Pipe Syntax
        clear()
        emit("\x1b[38;2;100;116;139m# 2/3  Compile Sigma YAML -> Databricks Lakewatch Pipe Syntax (|>)\x1b[0m\r\n", 0.1)
        type_cmd("lakewatch-local compile-sigma --input sigma_agent_exfil.yaml --mode scheduled-pipe")
        emit("\x1b[38;2;34;197;94m✓ compiled Sigma rule -> /tmp/rule.yaml\x1b[0m\r\n\r\n", 0.18)
        for line in sigma_out.splitlines():
            if line.startswith(("kind:", "name:", "mode:", "severity:", "mitre_attack:", "mitre_atlas:", "description:", "query:")):
                k, _, v = line.partition(":")
                emit(f"\x1b[38;2;56;189;248m{k}:\x1b[0m\x1b[38;2;248;250;252m{v}\x1b[0m\r\n", 0.07)
            elif line.strip().startswith("|>"):
                emit(f"  \x1b[1;38;2;249;115;22m|>\x1b[0m\x1b[38;2;248;250;252m{line.strip()[2:]}\x1b[0m\r\n", 0.10)
            elif line.strip().startswith("FROM "):
                emit(f"  \x1b[1;38;2;56;189;248mFROM\x1b[0m\x1b[38;2;248;250;252m{line.strip()[4:]}\x1b[0m\r\n", 0.09)
            elif line.startswith("- "):
                emit(f"\x1b[38;2;245;158;11m{line}\x1b[0m\r\n", 0.05)
            else:
                emit(f"\x1b[38;2;203;213;225m{line}\x1b[0m\r\n", 0.05)
        emit("\r\n", 0.1)
        emit("\x1b[38;2;100;116;139m\x1b[0m", 2.6)

        # Scene 3: Parse JSONL -> Parquet & Run rules -> SARIF 2.1.0
        clear()
        emit("\x1b[38;2;100;116;139m# 3/3  Parse Unity Gateway JSONL -> Parquet, then emit SARIF 2.1.0 alerts\x1b[0m\r\n", 0.1)
        type_cmd("lakewatch-local parse --parser unity_gateway_traces.yaml --input sample_traces.jsonl")
        emit(f"\x1b[38;2;34;197;94m✓ {parse_out}\x1b[0m\r\n\r\n", 0.25)
        type_cmd("lakewatch-local run --rules packs/agent-security/rules/ --format sarif --out alerts.sarif")
        # Shorten temp path in displayed line for readability while keeping exact counts
        display_run = run_out.replace(str(alerts_sarif), "alerts.sarif")
        emit(f"\x1b[38;2;34;197;94m✓ {display_run}\x1b[0m\r\n\r\n", 0.25)

        sarif_obj = json.loads(alerts_sarif.read_text(encoding="utf-8"))
        # Print crisp excerpt of the REAL generated SARIF
        sarif_result = sarif_obj["runs"][0]["results"][0]
        excerpt = {
            "version": sarif_obj["version"],
            "tool": sarif_obj["runs"][0]["tool"]["driver"]["name"],
            "ruleId": sarif_result["ruleId"],
            "level": sarif_result["level"],
            "message": sarif_result["message"]["text"][:64] + ("..." if len(sarif_result["message"]["text"]) > 64 else ""),
        }
        emit("\x1b[38;2;100;116;139m# Real SARIF 2.1.0 excerpt written by lakewatch-local:\x1b[0m\r\n", 0.08)
        for line in json.dumps(excerpt, indent=2).splitlines():
            emit(f"\x1b[38;2;148;163;184m{line}\x1b[0m\r\n", 0.06)
        emit("\r\n\x1b[1;38;2;249;115;22mZero Spark clusters. Zero cloud spend. Ready for CI.\x1b[0m\r\n", 0.15)
        emit("\x1b[38;2;100;116;139m\x1b[0m", 2.8)

        header = {
            "version": 2,
            "width": cols,
            "height": rows,
            "timestamp": 1766340000,
            "env": {"TERM": "xterm-256color"},
        }
        cast_path = tmp / "demo.cast"
        with cast_path.open("w", encoding="utf-8") as f:
            f.write(json.dumps(header) + "\n")
            for ev in events:
                f.write(json.dumps(ev) + "\n")

        raw_gif = tmp / "raw.gif"
        agg_cmd = [
            "agg",
            "--cols", str(cols),
            "--rows", str(rows),
            "--font-size", "15",
            "--line-height", "1.35",
            "--fps-cap", "16",
            "--last-frame-duration", "3",
            "--theme", "github-dark",
            "--font-dir", "/Library/Fonts",
            "--text-font-family", "Berkeley Mono,SF Mono,Menlo",
            str(cast_path),
            str(raw_gif),
        ]
        subprocess.run(agg_cmd, check=True)

        # Wrap every frame in sleek macOS dark terminal chrome via Pillow
        raw = Image.open(raw_gif)
        tw, th = raw.size
        pad_x, pad_top, pad_bot = 28, 24, 28
        title_h = 40
        outer_w = tw + pad_x * 2 + 24
        outer_h = th + title_h + pad_top + pad_bot + 16
        wx1, wy1 = pad_x, pad_top
        wx2, wy2 = wx1 + tw + 24, wy1 + title_h + th + 16

        # Build reusable static backdrop + chrome
        chrome = Image.new("RGBA", (outer_w, outer_h), (*BG_DEEP, 255))
        chrome.alpha_composite(make_radial_glow((outer_w, outer_h), (outer_w // 4, 30), 260, ORANGE, 38))
        chrome.alpha_composite(make_radial_glow((outer_w, outer_h), (outer_w * 3 // 4, outer_h - 20), 260, CYAN, 34))

        # Drop shadow
        shadow = Image.new("RGBA", (outer_w, outer_h), (0, 0, 0, 0))
        ImageDraw.Draw(shadow).rounded_rectangle((wx1, wy1 + 8, wx2, wy2 + 12), radius=14, fill=(0, 0, 0, 140))
        chrome.alpha_composite(shadow.filter(ImageFilter.GaussianBlur(14)))

        cdraw = ImageDraw.Draw(chrome)
        # Terminal body matches github-dark #0d1117
        cdraw.rounded_rectangle((wx1, wy1, wx2, wy2), radius=14, fill=(13, 17, 23, 255), outline=(*BORDER_HI, 255), width=2)
        # Titlebar
        cdraw.rounded_rectangle((wx1 + 1, wy1 + 1, wx2 - 1, wy1 + title_h), radius=13, fill=(19, 27, 46, 255))
        cdraw.rectangle((wx1 + 1, wy1 + title_h - 12, wx2 - 1, wy1 + title_h), fill=(19, 27, 46, 255))
        cdraw.line((wx1 + 1, wy1 + title_h, wx2 - 1, wy1 + title_h), fill=(*BORDER, 255), width=1)
        # Traffic lights
        for i, col in enumerate([(239, 68, 68), (245, 158, 11), (34, 197, 94)]):
            lx, ly = wx1 + 20 + i * 20, wy1 + title_h // 2
            cdraw.ellipse((lx - 6, ly - 6, lx + 6, ly + 6), fill=(*col, 255))
        # Centered title
        f_wt = load_mono(13, bold=True)
        title_txt = f"lakewatch-local v{pack_data['version']}  —  zsh  —  {cols}×{rows}"
        tw_txt = cdraw.textlength(title_txt, font=f_wt)
        cdraw.text((wx1 + (wx2 - wx1 - tw_txt) / 2, wy1 + 12), title_txt, font=f_wt, fill=(*MUTED, 255))

        frames: list[Image.Image] = []
        durations: list[int] = []
        for idx, frame in enumerate(ImageSequence.Iterator(raw)):
            rgba = frame.convert("RGBA")
            composed = chrome.copy()
            composed.paste(rgba, (wx1 + 12, wy1 + title_h + 8))
            # Convert to high-fidelity 256-color palette with crisp traffic lights & text
            frames.append(composed.convert("RGB").quantize(colors=256, method=Image.Quantize.FASTOCTREE, dither=Image.Dither.NONE))
            durations.append(int(frame.info.get("duration", 60)))

        # Pick the actual hold frame (longest duration) of each scene for inspection
        hold_indices = [i for i, d in enumerate(durations) if d >= 1800]
        if len(hold_indices) < 3:
            hold_indices = [len(frames) // 3, (len(frames) * 2) // 3, len(frames) - 1]
        for n, fi in enumerate(hold_indices[:3], 1):
            frames[fi].convert("RGB").save(Path("/tmp") / f"demo_frame_{n}.png")

        out_path = ASSETS_DIR / "demo.gif"
        frames[0].save(
            out_path,
            save_all=True,
            append_images=frames[1:],
            duration=durations,
            loop=0,
            optimize=True,
        )
        print(f"Wrote {out_path} ({len(frames)} frames, {out_path.stat().st_size // 1024} KiB, {outer_w}x{outer_h}, holds={hold_indices[:3]})")


def generate_architecture_svg() -> None:
    svg = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 440" width="1200" height="440" role="img" aria-label="lakewatch-local architecture diagram">
  <defs>
    <linearGradient id="bgGrad" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0B101B"/>
      <stop offset="100%" stop-color="#0F172A"/>
    </linearGradient>
    <linearGradient id="orangeLine" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#F97316"/>
      <stop offset="100%" stop-color="#38BDF8"/>
    </linearGradient>
    <marker id="arrowCyan" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#38BDF8"/>
    </marker>
    <marker id="arrowOrange" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#F97316"/>
    </marker>
    <style>
      .sans { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Helvetica, Arial, sans-serif; }
      .mono { font-family: "Berkeley Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-variant-ligatures: none; }
    </style>
  </defs>

  <rect x="0" y="0" width="1200" height="440" rx="18" fill="url(#bgGrad)" stroke="#1F2D45" stroke-width="2"/>
  <rect x="36" y="0" width="160" height="3" rx="1.5" fill="#F97316"/>

  <!-- Header -->
  <text x="36" y="38" class="sans" font-size="20" font-weight="700" fill="#F8FAFC">Architecture &amp; Offline Detection Pipeline</text>
  <text x="36" y="59" class="sans" font-size="13" fill="#94A3B8">Pure Rust + Apache DataFusion 55 — zero Spark clusters, zero cloud spend, CI-ready in milliseconds</text>
  <rect x="974" y="22" width="190" height="28" rx="14" fill="#172033" stroke="#2E4366" stroke-width="1"/>
  <text x="1069" y="40" text-anchor="middle" class="mono" font-size="11" font-weight="700" fill="#38BDF8">MSRV 1.94 · MIT LICENSE</text>

  <!-- Column headers -->
  <text x="165" y="94" text-anchor="middle" class="mono" font-size="11" font-weight="700" fill="#94A3B8" letter-spacing="1.4">INPUTS</text>
  <text x="600" y="94" text-anchor="middle" class="mono" font-size="11" font-weight="700" fill="#F97316" letter-spacing="1.4">RUST WORKSPACE (4 CORE CRATES + CLI)</text>
  <text x="1035" y="94" text-anchor="middle" class="mono" font-size="11" font-weight="700" fill="#22C55E" letter-spacing="1.4">OUTPUTS</text>

  <!-- Left column cards: Inputs -->
  <g transform="translate(36, 110)">
    <rect width="258" height="54" rx="10" fill="#111827" stroke="#1F2D45" stroke-width="1.5"/>
    <rect x="12" y="14" width="4" height="26" rx="2" fill="#F97316"/>
    <text x="26" y="28" class="sans" font-size="13" font-weight="600" fill="#F8FAFC">Lakewatch YAML Parsers</text>
    <text x="26" y="44" class="mono" font-size="10.5" fill="#94A3B8">time.coalesce[] · lw_observables</text>

    <rect y="66" width="258" height="54" rx="10" fill="#111827" stroke="#1F2D45" stroke-width="1.5"/>
    <rect x="12" y="80" width="4" height="26" rx="2" fill="#F97316"/>
    <text x="26" y="94" class="sans" font-size="13" font-weight="600" fill="#F8FAFC">JSONL / Parquet / Delta Traces</text>
    <text x="26" y="110" class="mono" font-size="10.5" fill="#94A3B8">Unity Gateway · MCP · Cribl _raw</text>

    <rect y="132" width="258" height="54" rx="10" fill="#111827" stroke="#1F2D45" stroke-width="1.5"/>
    <rect x="12" y="146" width="4" height="26" rx="2" fill="#38BDF8"/>
    <text x="26" y="160" class="sans" font-size="13" font-weight="600" fill="#F8FAFC">Detection Rules (SQL &amp; |&gt;)</text>
    <text x="26" y="176" class="mono" font-size="10.5" fill="#94A3B8">streaming &amp; scheduled modes</text>

    <rect y="198" width="258" height="54" rx="10" fill="#111827" stroke="#1F2D45" stroke-width="1.5"/>
    <rect x="12" y="212" width="4" height="26" rx="2" fill="#F59E0B"/>
    <text x="26" y="226" class="sans" font-size="13" font-weight="600" fill="#F8FAFC">Sigma YAML Rules</text>
    <text x="26" y="242" class="mono" font-size="10.5" fill="#94A3B8">unity-gateway / ocsf / custom</text>

    <rect y="264" width="258" height="50" rx="10" fill="#111827" stroke="#1F2D45" stroke-width="1.5"/>
    <rect x="12" y="276" width="4" height="26" rx="2" fill="#A855F7"/>
    <text x="26" y="291" class="sans" font-size="13" font-weight="600" fill="#F8FAFC">Threat Lookups (CSV / Parquet)</text>
    <text x="26" y="306" class="mono" font-size="10.5" fill="#94A3B8">exact + IPv4 / IPv6 CIDR lists</text>
  </g>

  <!-- Center box: Core Workspace -->
  <rect x="356" y="110" width="488" height="314" rx="14" fill="#111827" stroke="#2E4366" stroke-width="2"/>

  <!-- lw-parser -->
  <g transform="translate(376, 128)">
    <rect width="448" height="60" rx="10" fill="#172033" stroke="#1F2D45" stroke-width="1.5"/>
    <text x="16" y="25" class="mono" font-size="14" font-weight="700" fill="#F97316">lw-parser</text>
    <rect x="330" y="11" width="104" height="20" rx="10" fill="#132A20" stroke="#22C55E" stroke-width="1"/>
    <text x="382" y="25" text-anchor="middle" class="mono" font-size="10" font-weight="700" fill="#22C55E">153 / 153 PARITY</text>
    <text x="16" y="45" class="sans" font-size="12" fill="#CBD5E1">Schema validator · first-match classifier · Cribl _raw · Arrow/Parquet</text>
  </g>

  <!-- lw-engine -->
  <g transform="translate(376, 198)">
    <rect width="448" height="66" rx="10" fill="#172033" stroke="#38BDF8" stroke-width="1.5"/>
    <text x="16" y="25" class="mono" font-size="14" font-weight="700" fill="#38BDF8">lw-engine</text>
    <rect x="292" y="11" width="142" height="20" rx="10" fill="#10253A" stroke="#38BDF8" stroke-width="1"/>
    <text x="363" y="25" text-anchor="middle" class="mono" font-size="10" font-weight="700" fill="#38BDF8">DATAFUSION 55 + |&gt;</text>
    <text x="16" y="45" class="sans" font-size="12" fill="#CBD5E1">PipeSqlCompiler trait (builtin + opt-in pipesql-core) · TIMERANGE_NOW()</text>
    <text x="16" y="59" class="mono" font-size="10" fill="#94A3B8">system.lakewatch.lookup() · dedup/suppress · replay-investigation</text>
  </g>

  <!-- lw-sigma & lw-attack side by side -->
  <g transform="translate(376, 274)">
    <rect width="216" height="68" rx="10" fill="#172033" stroke="#1F2D45" stroke-width="1.5"/>
    <text x="14" y="24" class="mono" font-size="14" font-weight="700" fill="#F59E0B">lw-sigma</text>
    <text x="14" y="42" class="sans" font-size="11.5" fill="#CBD5E1">Sigma → SQL / Pipe YAML</text>
    <text x="14" y="57" class="mono" font-size="10" fill="#94A3B8">|windash · |base64 · batch</text>
  </g>
  <g transform="translate(608, 274)">
    <rect width="216" height="68" rx="10" fill="#172033" stroke="#1F2D45" stroke-width="1.5"/>
    <text x="14" y="24" class="mono" font-size="14" font-weight="700" fill="#22C55E">lw-attack</text>
    <text x="14" y="42" class="sans" font-size="11.5" fill="#CBD5E1">ATT&amp;CK v16.1 + ATLAS v4.6</text>
    <text x="14" y="57" class="mono" font-size="10" fill="#94A3B8">Gap audit · Navigator v4.5</text>
  </g>

  <!-- lw-cli footer bar -->
  <g transform="translate(376, 354)">
    <rect width="448" height="52" rx="10" fill="#0B1220" stroke="#F97316" stroke-width="1.2"/>
    <text x="16" y="22" class="mono" font-size="12.5" font-weight="700" fill="#F97316">lw-cli</text>
    <text x="76" y="22" class="sans" font-size="12" fill="#F8FAFC">lakewatch-local binary (10 subcommands)</text>
    <text x="16" y="40" class="mono" font-size="9" fill="#94A3B8">parse · validate · run · test · sigma · coverage · replay · init · export</text>
  </g>

  <!-- Right column cards: Outputs -->
  <g transform="translate(906, 110)">
    <rect width="258" height="54" rx="10" fill="#111827" stroke="#1F2D45" stroke-width="1.5"/>
    <rect x="12" y="14" width="4" height="26" rx="2" fill="#22C55E"/>
    <text x="26" y="28" class="sans" font-size="13" font-weight="600" fill="#F8FAFC">Arrow / Parquet Tables</text>
    <text x="26" y="44" class="mono" font-size="10.5" fill="#94A3B8">typed schemas + lw_observables</text>

    <rect y="66" width="258" height="54" rx="10" fill="#111827" stroke="#1F2D45" stroke-width="1.5"/>
    <rect x="12" y="80" width="4" height="26" rx="2" fill="#38BDF8"/>
    <text x="26" y="94" class="sans" font-size="13" font-weight="600" fill="#F8FAFC">Alerts JSONL &amp; SARIF 2.1.0</text>
    <text x="26" y="110" class="mono" font-size="10.5" fill="#94A3B8">CI pass/fail &amp; GitHub Security</text>

    <rect y="132" width="258" height="54" rx="10" fill="#111827" stroke="#1F2D45" stroke-width="1.5"/>
    <rect x="12" y="146" width="4" height="26" rx="2" fill="#F97316"/>
    <text x="26" y="160" class="sans" font-size="13" font-weight="600" fill="#F8FAFC">Investigation Bundles</text>
    <text x="26" y="176" class="mono" font-size="10.5" fill="#94A3B8">principal / IP / trace replay</text>

    <rect y="198" width="258" height="54" rx="10" fill="#111827" stroke="#1F2D45" stroke-width="1.5"/>
    <rect x="12" y="212" width="4" height="26" rx="2" fill="#22C55E"/>
    <text x="26" y="226" class="sans" font-size="13" font-weight="600" fill="#F8FAFC">Navigator v4.5 Layers</text>
    <text x="26" y="242" class="mono" font-size="10.5" fill="#94A3B8">ATT&amp;CK + ATLAS JSON exports</text>

    <rect y="264" width="258" height="50" rx="10" fill="#111827" stroke="#1F2D45" stroke-width="1.5"/>
    <rect x="12" y="276" width="4" height="26" rx="2" fill="#F59E0B"/>
    <text x="26" y="291" class="sans" font-size="13" font-weight="600" fill="#F8FAFC">Databricks CLI v1.31 JSON</text>
    <text x="26" y="306" class="mono" font-size="10.5" fill="#94A3B8">export-cli → create-rule/parser</text>
  </g>

  <!-- Connectors Left -> Center -->
  <path d="M 294 137 L 350 137" stroke="#F97316" stroke-width="2" fill="none" marker-end="url(#arrowOrange)"/>
  <path d="M 294 203 L 350 203" stroke="#F97316" stroke-width="2" fill="none" marker-end="url(#arrowOrange)"/>
  <path d="M 294 269 L 350 269" stroke="#38BDF8" stroke-width="2" fill="none" marker-end="url(#arrowCyan)"/>
  <path d="M 294 335 L 350 335" stroke="#38BDF8" stroke-width="2" fill="none" marker-end="url(#arrowCyan)"/>
  <path d="M 294 399 L 330 399 L 330 240 L 350 240" stroke="#38BDF8" stroke-width="1.6" stroke-dasharray="4 3" fill="none" marker-end="url(#arrowCyan)"/>

  <!-- Connectors Center -> Right -->
  <path d="M 844 137 L 900 137" stroke="#38BDF8" stroke-width="2" fill="none" marker-end="url(#arrowCyan)"/>
  <path d="M 844 203 L 900 203" stroke="#38BDF8" stroke-width="2" fill="none" marker-end="url(#arrowCyan)"/>
  <path d="M 844 269 L 900 269" stroke="#F97316" stroke-width="2" fill="none" marker-end="url(#arrowOrange)"/>
  <path d="M 844 335 L 900 335" stroke="#38BDF8" stroke-width="2" fill="none" marker-end="url(#arrowCyan)"/>
  <path d="M 844 399 L 900 399" stroke="#F97316" stroke-width="2" fill="none" marker-end="url(#arrowOrange)"/>
</svg>
"""
    out = ASSETS_DIR / "architecture.svg"
    out.write_text(svg, encoding="utf-8")
    print(f"Wrote {out} ({out.stat().st_size // 1024} KiB)")


def generate_benchmarks_svg(pack_data: dict) -> None:
    b = pack_data["benchmarks"]
    rows = [
        ("Streaming SQL Rule (p50)", f"{b['streaming_p50_ms']:.2f} ms", "#38BDF8", b["streaming_p50_ms"]),
        ("Scheduled Pipe Rule (p50)", f"{b['scheduled_p50_ms']:.2f} ms", "#22C55E", b["scheduled_p50_ms"]),
        ("Full 12-Rule Pack Test", f"{b['pack_test_release_ms']:.1f} ms", "#F97316", b["pack_test_release_ms"]),
        ("Parse 10,000 Traces → Parquet", f"{b['parser_ms']:.1f} ms", "#A855F7", b["parser_ms"]),
        ("Cloud SQL Warehouse Cold Start*", "~30,000 ms", "#475569", 30000.0),
    ]
    max_log = math.log10(35000.0)
    bar_x = 310
    max_w = 720

    bar_svg = []
    for i, (label, val_txt, color, ms) in enumerate(rows):
        y = 104 + i * 36
        # Log10 scale anchored at 0.5ms so 1ms is cleanly visible
        ratio = max(0.06, (math.log10(max(ms, 0.5)) - math.log10(0.5)) / (max_log - math.log10(0.5)))
        w = int(ratio * max_w)
        bar_svg.append(
            f'<text x="294" y="{y + 17}" text-anchor="end" class="sans" font-size="13" font-weight="500" fill="#E2E8F0">{html.escape(label)}</text>'
            f'<rect x="{bar_x}" y="{y + 3}" width="{max_w}" height="18" rx="9" fill="#172033"/>'
            f'<rect x="{bar_x}" y="{y + 3}" width="{w}" height="18" rx="9" fill="{color}"/>'
            f'<text x="{bar_x + max_w + 18}" y="{y + 17}" class="mono" font-size="13" font-weight="700" fill="{color if color != "#475569" else "#94A3B8"}">{html.escape(val_txt)}</text>'
        )

    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 390" width="1200" height="390" role="img" aria-label="lakewatch-local offline benchmark dashboard">
  <defs>
    <linearGradient id="bgB" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0B101B"/>
      <stop offset="100%" stop-color="#0F172A"/>
    </linearGradient>
    <style>
      .sans {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Helvetica, Arial, sans-serif; }}
      .mono {{ font-family: "Berkeley Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }}
    </style>
  </defs>

  <rect width="1200" height="390" rx="18" fill="url(#bgB)" stroke="#1F2D45" stroke-width="2"/>
  <rect x="36" y="0" width="160" height="3" rx="1.5" fill="#38BDF8"/>

  <text x="36" y="40" class="sans" font-size="20" font-weight="700" fill="#F8FAFC">Offline Performance Benchmarks (Release Build)</text>
  <text x="36" y="61" class="sans" font-size="13" fill="#94A3B8">10,000 synthetic Unity Gateway events · 5 query runs · log10 latency scale</text>

  <rect x="920" y="22" width="244" height="30" rx="15" fill="#132A20" stroke="#22C55E" stroke-width="1"/>
  <text x="1042" y="41" text-anchor="middle" class="mono" font-size="11.5" font-weight="700" fill="#22C55E">~500x–1,000x FASTER INNER LOOP</text>

  <!-- Subtle vertical gridlines -->
  <line x1="{bar_x}" y1="92" x2="{bar_x}" y2="282" stroke="#1F2D45" stroke-width="1"/>
  <line x1="{bar_x + 180}" y1="92" x2="{bar_x + 180}" y2="282" stroke="#1F2D45" stroke-width="1" stroke-dasharray="3 4"/>
  <line x1="{bar_x + 360}" y1="92" x2="{bar_x + 360}" y2="282" stroke="#1F2D45" stroke-width="1" stroke-dasharray="3 4"/>
  <line x1="{bar_x + 540}" y1="92" x2="{bar_x + 540}" y2="282" stroke="#1F2D45" stroke-width="1" stroke-dasharray="3 4"/>
  <line x1="{bar_x + max_w}" y1="92" x2="{bar_x + max_w}" y2="282" stroke="#1F2D45" stroke-width="1" stroke-dasharray="3 4"/>

  {"".join(bar_svg)}

  <text x="36" y="294" class="mono" font-size="10.5" fill="#64748B">*Illustrative serverless warehouse cold-start latency vs local in-process DataFusion execution. Reproduce: cargo run --release --offline --example bench</text>

  <!-- 4 Summary Tiles -->
  <g transform="translate(36, 310)">
    <rect width="268" height="58" rx="10" fill="#111827" stroke="#1F2D45" stroke-width="1.5"/>
    <text x="18" y="26" class="sans" font-size="19" font-weight="700" fill="#A855F7">{b['parser_eps']:,} ev/s</text>
    <text x="18" y="45" class="mono" font-size="10.5" fill="#94A3B8">ParserPipeline throughput</text>

    <rect x="286" width="268" height="58" rx="10" fill="#111827" stroke="#1F2D45" stroke-width="1.5"/>
    <text x="304" y="26" class="sans" font-size="19" font-weight="700" fill="#38BDF8">{b['streaming_p50_ms']:.2f} ms p50</text>
    <text x="304" y="45" class="mono" font-size="10.5" fill="#94A3B8">Streaming SQL (p99 {b['streaming_p99_ms']:.2f}ms)</text>

    <rect x="572" width="268" height="58" rx="10" fill="#111827" stroke="#1F2D45" stroke-width="1.5"/>
    <text x="590" y="26" class="sans" font-size="19" font-weight="700" fill="#22C55E">{b['scheduled_p50_ms']:.2f} ms p50</text>
    <text x="590" y="45" class="mono" font-size="10.5" fill="#94A3B8">Scheduled Pipe (p99 {b['scheduled_p99_ms']:.2f}ms)</text>

    <rect x="858" width="270" height="58" rx="10" fill="#111827" stroke="#1F2D45" stroke-width="1.5"/>
    <text x="876" y="26" class="sans" font-size="19" font-weight="700" fill="#F97316">$0.00 / run</text>
    <text x="876" y="45" class="mono" font-size="10.5" fill="#94A3B8">Offline CI · 0 Databricks DBUs</text>
  </g>
</svg>
"""
    out = ASSETS_DIR / "benchmarks.svg"
    out.write_text(svg, encoding="utf-8")
    print(f"Wrote {out} ({out.stat().st_size // 1024} KiB)")


def generate_mitre_heatmap_svg(pack_data: dict) -> None:
    """Two-panel SVG heatmap of covered ATT&CK v16.1 (12) and ATLAS v4.6.0 (8) techniques."""
    cov = pack_data["coverage_summary"]["raw"]
    rules_by_tech: dict[str, list[dict]] = {}
    for r in pack_data["rules"]:
        for t in r["mitre_attack"] + r["mitre_atlas"]:
            rules_by_tech.setdefault(t, []).append(r)

    sev_color = {"CRITICAL": "#EF4444", "HIGH": "#F97316", "MEDIUM": "#F59E0B", "LOW": "#38BDF8"}

    def max_sev(tech_id: str) -> str:
        order = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1, "LOW": 0}
        rs = rules_by_tech.get(tech_id, [])
        if not rs:
            return "HIGH"
        return max(rs, key=lambda x: order.get(x["severity"], 0))["severity"]

    # Extract technique lists safely from coverage.json
    attack_list = cov.get("attack_coverage", cov.get("attack_techniques", []))
    atlas_list = cov.get("atlas_coverage", cov.get("atlas_techniques", []))

    def norm_techs(raw_list: list) -> list[tuple[str, str, str]]:
        out = []
        for item in raw_list:
            if isinstance(item, dict):
                tid = item.get("id") or item.get("technique_id") or ""
                name = item.get("name") or tid
                tactic = item.get("tactic") or ""
                out.append((tid, name, tactic))
        return out

    att = norm_techs(attack_list)
    atl = norm_techs(atlas_list)

    def render_tiles(items: list[tuple[str, str, str]], x0: int, y0: int, cols: int, tile_w: int, tile_h: int, gap_x: int, gap_y: int) -> str:
        parts = []
        for idx, (tid, name, tactic) in enumerate(items):
            r, c = divmod(idx, cols)
            x = x0 + c * (tile_w + gap_x)
            y = y0 + r * (tile_h + gap_y)
            sev = max_sev(tid)
            col = sev_color.get(sev, "#F97316")
            short_name = name if len(name) <= 22 else name[:20].rstrip() + "…"
            short_tactic = tactic if len(tactic) <= 18 else tactic[:16].rstrip() + "…"
            parts.append(
                f'<g transform="translate({x}, {y})">'
                f'<rect width="{tile_w}" height="{tile_h}" rx="10" fill="#172033" stroke="#263554" stroke-width="1.2"/>'
                f'<rect x="0" y="0" width="4" height="{tile_h}" rx="2" fill="{col}"/>'
                f'<text x="12" y="21" class="mono" font-size="11.5" font-weight="700" fill="{col}">{html.escape(tid)}</text>'
                f'<circle cx="{tile_w - 14}" cy="16" r="4.5" fill="{col}"/>'
                f'<text x="12" y="38" class="sans" font-size="11.2" font-weight="600" fill="#F8FAFC">{html.escape(short_name)}</text>'
                f'<text x="12" y="54" class="mono" font-size="9.5" fill="#94A3B8">{html.escape(short_tactic)}</text>'
                f'</g>'
            )
        return "".join(parts)

    att_tiles = render_tiles(att, 36, 128, 3, 184, 64, 12, 12)
    atl_tiles = render_tiles(atl, 648, 128, 2, 252, 64, 12, 12)

    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 456" width="1200" height="456" role="img" aria-label="MITRE ATT&amp;CK v16.1 and ATLAS v4.6.0 coverage heatmap">
  <defs>
    <linearGradient id="bgM" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0B101B"/>
      <stop offset="100%" stop-color="#0F172A"/>
    </linearGradient>
    <style>
      .sans {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Helvetica, Arial, sans-serif; }}
      .mono {{ font-family: "Berkeley Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }}
    </style>
  </defs>

  <rect width="1200" height="456" rx="18" fill="url(#bgM)" stroke="#1F2D45" stroke-width="2"/>
  <rect x="36" y="0" width="160" height="3" rx="1.5" fill="#22C55E"/>

  <text x="36" y="40" class="sans" font-size="20" font-weight="700" fill="#F8FAFC">AI-Agent Security Pack — MITRE Coverage Matrix</text>
  <text x="36" y="61" class="sans" font-size="13" fill="#94A3B8">12 shipped detections mapped &amp; validated against pinned Enterprise &amp; AI/Agent threat catalogs</text>

  <!-- Severity Legend -->
  <g transform="translate(886, 28)">
    <circle cx="0" cy="0" r="5" fill="#EF4444"/><text x="11" y="4" class="mono" font-size="10.5" fill="#CBD5E1">CRITICAL</text>
    <circle cx="88" cy="0" r="5" fill="#F97316"/><text x="99" y="4" class="mono" font-size="10.5" fill="#CBD5E1">HIGH</text>
    <circle cx="158" cy="0" r="5" fill="#F59E0B"/><text x="169" y="4" class="mono" font-size="10.5" fill="#CBD5E1">MEDIUM</text>
    <rect x="234" y="-11" width="44" height="22" rx="11" fill="#172033" stroke="#2E4366"/>
    <text x="256" y="4" text-anchor="middle" class="mono" font-size="10" fill="#38BDF8">v4.5</text>
  </g>

  <!-- Panel headers -->
  <rect x="36" y="84" width="576" height="32" rx="8" fill="#111827" stroke="#1F2D45"/>
  <text x="50" y="105" class="mono" font-size="12" font-weight="700" fill="#38BDF8">MITRE ATT&amp;CK ENTERPRISE v16.1</text>
  <text x="598" y="105" text-anchor="end" class="mono" font-size="11.5" font-weight="700" fill="#22C55E">{len(att)} TECHNIQUES</text>

  <rect x="648" y="84" width="516" height="32" rx="8" fill="#111827" stroke="#1F2D45"/>
  <text x="662" y="105" class="mono" font-size="12" font-weight="700" fill="#F97316">MITRE ATLAS v4.6.0 (AI / AGENT)</text>
  <text x="1150" y="105" text-anchor="end" class="mono" font-size="11.5" font-weight="700" fill="#22C55E">{len(atl)} TECHNIQUES</text>

  <!-- Divider -->
  <line x1="630" y1="84" x2="630" y2="424" stroke="#1F2D45" stroke-width="1.5"/>

  {att_tiles}
  {atl_tiles}

  <text x="36" y="438" class="mono" font-size="10.5" fill="#64748B">Navigator layers exported via: lakewatch-local coverage --format navigator-json | atlas-navigator-json</text>
</svg>
"""
    out = ASSETS_DIR / "mitre-heatmap.svg"
    out.write_text(svg, encoding="utf-8")
    print(f"Wrote {out} ({out.stat().st_size // 1024} KiB, attack={len(att)}, atlas={len(atl)})")


def main() -> None:
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    pack_data = json.loads(PACK_DATA_PATH.read_text(encoding="utf-8"))
    generate_hero_banner(pack_data)
    generate_demo_gif(pack_data)
    generate_architecture_svg()
    generate_benchmarks_svg(pack_data)
    generate_mitre_heatmap_svg(pack_data)


if __name__ == "__main__":
    main()
