#!/usr/bin/env python3
"""Render static measured SVG benchmark plates strictly from hashed JSON artifacts.

Follows Bone (#EDEBE6), Iron-Gall (#1B1B22), Cyanotype (#1F3FA8), and Vermilion (#D8432A)
instrument conventions. Zero synthetic points; plots medians, p25..p75 IQR whiskers,
OLS log-log slopes, and analytical-budget skip annotations directly from measured JSON.
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import math
from pathlib import Path
from typing import Any

BONE = "#EDEBE6"
PANEL_BG = "#F6F4EF"
INK = "#1B1B22"
MUTED = "#5A5D68"
GRID = "#D4D0C7"
CYAN = "#1F3FA8"
CYAN_LIGHT = "#3B62D9"
VERMILION = "#D8432A"
SLATE = "#3E4A59"


def sha256_hex(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def esc(text: str) -> str:
    return html.escape(text, quote=True)


def log_pos(val: float, lo: float, hi: float, px_lo: float, px_hi: float) -> float:
    t = (math.log10(val) - math.log10(lo)) / (math.log10(hi) - math.log10(lo))
    return px_lo + t * (px_hi - px_lo)


def find_cell(
    cells: list[dict[str, Any]],
    sweep: str,
    workload: str,
    mode: str,
    n: int,
    c: int,
) -> dict[str, Any] | None:
    for cell in cells:
        if (
            cell["sweep"] == sweep
            and cell["workload"] == workload
            and cell["mode"] == mode
            and cell["input_stream_bytes"] == n
            and cell["chunk_size_bytes"] == c
        ):
            return cell
    return None


def find_slope(slopes: list[dict[str, Any]], workload: str, mode: str) -> float:
    for s in slopes:
        if s["workload"] == workload and s["mode"] == mode:
            return float(s["ols_log_log_slope"])
    raise KeyError(f"missing slope for {workload} {mode}")


def style_block() -> list[str]:
    return [
        "  <style>",
        f"    .bg {{ fill: {BONE}; }}",
        f"    .panel {{ fill: {PANEL_BG}; stroke: {INK}; stroke-width: 1; }}",
        f"    .grid {{ stroke: {GRID}; stroke-width: 0.8; stroke-dasharray: 2,3; }}",
        f"    .axis {{ stroke: {INK}; stroke-width: 1.2; }}",
        f"    .title {{ font-family: 'Instrument Serif', Georgia, serif; font-size: 23px; fill: {INK}; }}",
        f"    .subtitle {{ font-family: 'Inter Tight', system-ui, sans-serif; font-size: 12.5px; fill: {MUTED}; }}",
        f"    .ptitle {{ font-family: 'Inter Tight', system-ui, sans-serif; font-size: 13.5px; font-weight: 700; fill: {INK}; }}",
        f"    .mono {{ font-family: 'IBM Plex Mono', ui-monospace, monospace; font-size: 10.5px; fill: {INK}; font-variant-numeric: tabular-nums; }}",
        f"    .mono-muted {{ font-family: 'IBM Plex Mono', ui-monospace, monospace; font-size: 10px; fill: {MUTED}; font-variant-numeric: tabular-nums; }}",
        f"    .mono-verm {{ font-family: 'IBM Plex Mono', ui-monospace, monospace; font-size: 10px; fill: {VERMILION}; font-weight: 600; font-variant-numeric: tabular-nums; }}",
        f"    .mono-cyan {{ font-family: 'IBM Plex Mono', ui-monospace, monospace; font-size: 10px; fill: {CYAN}; font-weight: 600; font-variant-numeric: tabular-nums; }}",
        "  </style>",
    ]


def render_sweeps_svg(
    rust_data: dict[str, Any],
    rust_sha: str,
    ts_data: dict[str, Any],
    ts_sha: str,
    hardware_label: str,
) -> str:
    w, h = 1160, 668
    lines: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" aria-labelledby="pjp-bench-title pjp-bench-desc">',
        '  <title id="pjp-bench-title">partial-json-patch Measured Streaming Linearity and Chunk-Size Throughput</title>',
        f'  <desc id="pjp-bench-desc">Measured single-thread CPU benchmarks on {esc(hardware_label)} derived from SHA-256 {rust_sha[:12]} (Rust) and {ts_sha[:12]} (TypeScript).</desc>',
        *style_block(),
        f'  <rect class="bg" x="0" y="0" width="{w}" height="{h}" rx="4" />',
        f'  <line x1="28" y1="74" x2="{w - 28}" y2="74" stroke="{INK}" stroke-width="1" />',
        '  <text class="title" x="28" y="40">Incremental Streaming Parser &amp; RFC 6902 Diff Emission — Measured Scaling</text>',
        f'  <text class="subtitle" x="28" y="61">Single-thread CPU wall time (median with p25–p75 IQR whiskers; N=9 runs/cell, N=5 at c=1 B) · {esc(hardware_label)}</text>',
        f'  <text class="mono-muted" x="{w - 28}" y="38" text-anchor="end">RUST SHA256 {rust_sha[:12]} · TS SHA256 {ts_sha[:12]}</text>',
        f'  <text class="mono-muted" x="{w - 28}" y="57" text-anchor="end">PREFLIGHT CELL CAP 256 MiB · SEED 0x504A503632</text>',
    ]

    # PANEL A: Sweep A Input-Size Linearity (64 KiB -> 4 MiB, c = 512 B, W1)
    ax0, ay0, aw, ah = 48, 108, 505, 430
    px_l, px_r = ax0 + 66, ax0 + aw - 26
    py_t, py_b = ay0 + 52, ay0 + ah - 48
    lines.append(f'  <rect class="panel" x="{ax0}" y="{ay0}" width="{aw}" height="{ah}" />')
    lines.append(
        f'  <text class="ptitle" x="{ax0 + 16}" y="{ay0 + 24}">A. Input-Size Linearity (Sweep A · W1 Structured Records · c = 512 B)</text>'
    )

    r_slope_g = find_slope(rust_data["linearity_slopes"], "W1_structured_records", "mode_g")
    r_slope_p = find_slope(rust_data["linearity_slopes"], "W1_structured_records", "mode_p")
    t_slope_g = find_slope(ts_data["linearity_slopes"], "W1_structured_records", "mode_g")
    lines.append(
        f'  <text class="mono-cyan" x="{ax0 + 16}" y="{ay0 + 41}">OLS log-log slope α̂: Rust Mode P={r_slope_p:.3f}, Mode G={r_slope_g:.3f} · TS Mode G={t_slope_g:.3f} (target ≤ 1.10)</text>'
    )

    n_vals = [65_536, 262_144, 1_048_576, 4_194_304]
    n_labels = ["64 KiB", "256 KiB", "1 MiB", "4 MiB"]
    a_series_cells: list[dict[str, Any]] = []
    for ds in (rust_data["cells"], ts_data["cells"]):
        for c_rec in ds:
            if (
                c_rec["sweep"] == "sweep_a_linearity"
                and c_rec["workload"] == "W1_structured_records"
                and c_rec["status"] == "ok"
            ):
                a_series_cells.append(c_rec)

    min_ms = max(0.02, min(c["p25_wall_ns"] / 1e6 for c in a_series_cells) * 0.65)
    max_ms = max(c["p75_wall_ns"] / 1e6 for c in a_series_cells) * 1.65

    p_lo = math.floor(math.log10(min_ms))
    p_hi = math.ceil(math.log10(max_ms))
    for exp in range(p_lo, p_hi + 1):
        v = 10.0**exp
        if min_ms <= v <= max_ms:
            yy = log_pos(v, min_ms, max_ms, py_b, py_t)
            lines.append(f'  <line class="grid" x1="{px_l}" y1="{yy:.1f}" x2="{px_r}" y2="{yy:.1f}" />')
            lbl = f"{v:.2f} ms" if v < 1.0 else f"{v:.0f} ms"
            lines.append(f'  <text class="mono-muted" x="{px_l - 8}" y="{yy + 3.5:.1f}" text-anchor="end">{lbl}</text>')

    for nv, nlbl in zip(n_vals, n_labels):
        xx = log_pos(nv, n_vals[0], n_vals[-1], px_l, px_r)
        lines.append(f'  <line class="grid" x1="{xx:.1f}" y1="{py_t}" x2="{xx:.1f}" y2="{py_b}" />')
        lines.append(f'  <text class="mono" x="{xx:.1f}" y="{py_b + 18}" text-anchor="middle">{nlbl}</text>')

    lines.append(f'  <line class="axis" x1="{px_l}" y1="{py_b}" x2="{px_r}" y2="{py_b}" />')
    lines.append(f'  <line class="axis" x1="{px_l}" y1="{py_t}" x2="{px_l}" y2="{py_b}" />')
    lines.append(
        f'  <text class="mono-muted" x="{(px_l + px_r) / 2:.1f}" y="{py_b + 36}" text-anchor="middle">Input Stream Size n (log10 scale)</text>'
    )

    def draw_panel_a_curve(
        cells: list[dict[str, Any]],
        mode: str,
        color: str,
        dash: str,
        marker: str,
    ) -> list[tuple[float, float, dict[str, Any]]]:
        pts: list[tuple[float, float, dict[str, Any]]] = []
        for nv in n_vals:
            rec = find_cell(cells, "sweep_a_linearity", "W1_structured_records", mode, nv, 512)
            if rec and rec["status"] == "ok":
                x = log_pos(nv, n_vals[0], n_vals[-1], px_l, px_r)
                y = log_pos(rec["median_wall_ns"] / 1e6, min_ms, max_ms, py_b, py_t)
                y25 = log_pos(max(min_ms, rec["p25_wall_ns"] / 1e6), min_ms, max_ms, py_b, py_t)
                y75 = log_pos(min(max_ms, rec["p75_wall_ns"] / 1e6), min_ms, max_ms, py_b, py_t)
                lines.append(f'  <line x1="{x:.1f}" y1="{y25:.1f}" x2="{x:.1f}" y2="{y75:.1f}" stroke="{color}" stroke-width="1.3" />')
                lines.append(f'  <line x1="{x - 3.5:.1f}" y1="{y25:.1f}" x2="{x + 3.5:.1f}" y2="{y25:.1f}" stroke="{color}" stroke-width="1.1" />')
                lines.append(f'  <line x1="{x - 3.5:.1f}" y1="{y75:.1f}" x2="{x + 3.5:.1f}" y2="{y75:.1f}" stroke="{color}" stroke-width="1.1" />')
                pts.append((x, y, rec))
        if len(pts) >= 2:
            d_attr = " ".join(
                f"{'M' if i == 0 else 'L'}{p[0]:.1f},{p[1]:.1f}" for i, p in enumerate(pts)
            )
            dash_attr = f' stroke-dasharray="{dash}"' if dash else ""
            lines.append(f'  <path d="{d_attr}" fill="none" stroke="{color}" stroke-width="2.2"{dash_attr} />')
        for x, y, _ in pts:
            if marker == "circle":
                lines.append(f'  <circle cx="{x:.1f}" cy="{y:.1f}" r="3.8" fill="{color}" />')
            elif marker == "hollow":
                lines.append(f'  <circle cx="{x:.1f}" cy="{y:.1f}" r="3.8" fill="{PANEL_BG}" stroke="{color}" stroke-width="2" />')
            else:
                lines.append(f'  <rect x="{x - 3.5:.1f}" y="{y - 3.5:.1f}" width="7" height="7" fill="{color}" />')
        return pts

    pts_rg = draw_panel_a_curve(rust_data["cells"], "mode_g", CYAN, "", "circle")
    draw_panel_a_curve(rust_data["cells"], "mode_p", SLATE, "5,3", "hollow")
    pts_tg = draw_panel_a_curve(ts_data["cells"], "mode_g", CYAN_LIGHT, "", "square")
    pts_rb = draw_panel_a_curve(rust_data["cells"], "full_prefix_baseline", VERMILION, "3,2", "circle")
    draw_panel_a_curve(ts_data["cells"], "full_prefix_baseline", VERMILION, "6,3", "hollow")

    if pts_rb:
        bx, by, _ = pts_rb[-1]
        lines.append(
            f'  <text class="mono-verm" x="{bx + 8:.1f}" y="{by - 6:.1f}">Full-Prefix O(n²/c) → &gt;256 MiB cap at ≥1 MiB</text>'
        )
    if pts_rg:
        rx, ry, rrec = pts_rg[-1]
        lines.append(
            f'  <text class="mono-cyan" x="{rx - 8:.1f}" y="{ry + 15:.1f}" text-anchor="end">Rust Mode G: {rrec["median_wall_ns"]/1e6:.2f} ms</text>'
        )
    if pts_tg:
        tx, ty, trec = pts_tg[-1]
        lines.append(
            f'  <text class="mono" x="{tx - 8:.1f}" y="{ty - 8:.1f}" text-anchor="end">TS Mode G: {trec["median_wall_ns"]/1e6:.2f} ms</text>'
        )

    # PANEL B: Sweep B Chunk-Size Sensitivity at n = 1 MiB (W2 Single String)
    bx0, by0, bw, bh = 582, 108, 530, 430
    bpx_l, bpx_r = bx0 + 66, bx0 + bw - 26
    bpy_t, bpy_b = by0 + 52, by0 + bh - 48
    lines.append(f'  <rect class="panel" x="{bx0}" y="{by0}" width="{bw}" height="{bh}" />')
    lines.append(
        f'  <text class="ptitle" x="{bx0 + 16}" y="{by0 + 24}">B. Chunk-Size Sweep at 1 MiB (Sweep B · W2 Single String · c = 1 B..64 KiB)</text>'
    )
    lines.append(
        f'  <text class="mono-muted" x="{bx0 + 16}" y="{by0 + 41}">GeometricCoalesced(64) bounds value output ≤ 4S at c=1 B; EveryChunk hits O(S²/c)</text>'
    )

    c_vals = [1, 8, 64, 512, 4_096, 65_536]
    c_labels = ["1 B", "8 B", "64 B", "512 B", "4 KiB", "64 KiB"]

    b_cells: list[dict[str, Any]] = []
    for ds in (rust_data["cells"], ts_data["cells"]):
        for rec in ds:
            if (
                rec["sweep"] == "sweep_b_chunks"
                and rec["workload"] == "W2_single_string"
                and rec["status"] == "ok"
                and rec["chunk_size_bytes"] in c_vals
            ):
                b_cells.append(rec)

    b_min_ms = max(0.05, min(c["p25_wall_ns"] / 1e6 for c in b_cells) * 0.65)
    b_max_ms = max(c["p75_wall_ns"] / 1e6 for c in b_cells) * 1.65

    bp_lo = math.floor(math.log10(b_min_ms))
    bp_hi = math.ceil(math.log10(b_max_ms))
    for exp in range(bp_lo, bp_hi + 1):
        v = 10.0**exp
        if b_min_ms <= v <= b_max_ms:
            yy = log_pos(v, b_min_ms, b_max_ms, bpy_b, bpy_t)
            lines.append(f'  <line class="grid" x1="{bpx_l}" y1="{yy:.1f}" x2="{bpx_r}" y2="{yy:.1f}" />')
            lbl = f"{v:.1f} ms" if v < 1.0 else f"{v:.0f} ms"
            lines.append(f'  <text class="mono-muted" x="{bpx_l - 8}" y="{yy + 3.5:.1f}" text-anchor="end">{lbl}</text>')

    for cv, clbl in zip(c_vals, c_labels):
        xx = log_pos(cv, c_vals[0], c_vals[-1], bpx_l, bpx_r)
        lines.append(f'  <line class="grid" x1="{xx:.1f}" y1="{bpy_t}" x2="{xx:.1f}" y2="{bpy_b}" />')
        lines.append(f'  <text class="mono" x="{xx:.1f}" y="{bpy_b + 18}" text-anchor="middle">{clbl}</text>')

    lines.append(f'  <line class="axis" x1="{bpx_l}" y1="{bpy_b}" x2="{bpx_r}" y2="{bpy_b}" />')
    lines.append(f'  <line class="axis" x1="{bpx_l}" y1="{bpy_t}" x2="{bpx_l}" y2="{bpy_b}" />')
    lines.append(
        f'  <text class="mono-muted" x="{(bpx_l + bpx_r) / 2:.1f}" y="{bpy_b + 36}" text-anchor="middle">Transport Chunk Size c at n = 1 MiB (log10 scale)</text>'
    )

    def draw_panel_b_curve(
        cells: list[dict[str, Any]],
        mode: str,
        color: str,
        dash: str,
        marker: str,
    ) -> list[tuple[float, float, dict[str, Any]]]:
        pts: list[tuple[float, float, dict[str, Any]]] = []
        for cv in c_vals:
            rec = find_cell(cells, "sweep_b_chunks", "W2_single_string", mode, 1_048_576, cv)
            if rec and rec["status"] == "ok":
                x = log_pos(cv, c_vals[0], c_vals[-1], bpx_l, bpx_r)
                y = log_pos(rec["median_wall_ns"] / 1e6, b_min_ms, b_max_ms, bpy_b, bpy_t)
                y25 = log_pos(max(b_min_ms, rec["p25_wall_ns"] / 1e6), b_min_ms, b_max_ms, bpy_b, bpy_t)
                y75 = log_pos(min(b_max_ms, rec["p75_wall_ns"] / 1e6), b_min_ms, b_max_ms, bpy_b, bpy_t)
                lines.append(f'  <line x1="{x:.1f}" y1="{y25:.1f}" x2="{x:.1f}" y2="{y75:.1f}" stroke="{color}" stroke-width="1.3" />')
                pts.append((x, y, rec))
        if len(pts) >= 2:
            d_attr = " ".join(
                f"{'M' if i == 0 else 'L'}{p[0]:.1f},{p[1]:.1f}" for i, p in enumerate(pts)
            )
            dash_attr = f' stroke-dasharray="{dash}"' if dash else ""
            lines.append(f'  <path d="{d_attr}" fill="none" stroke="{color}" stroke-width="2.2"{dash_attr} />')
        for x, y, _ in pts:
            if marker == "circle":
                lines.append(f'  <circle cx="{x:.1f}" cy="{y:.1f}" r="3.8" fill="{color}" />')
            elif marker == "hollow":
                lines.append(f'  <circle cx="{x:.1f}" cy="{y:.1f}" r="3.8" fill="{PANEL_BG}" stroke="{color}" stroke-width="2" />')
            else:
                lines.append(f'  <rect x="{x - 3.5:.1f}" y="{y - 3.5:.1f}" width="7" height="7" fill="{color}" />')
        return pts

    draw_panel_b_curve(rust_data["cells"], "mode_g", CYAN, "", "circle")
    draw_panel_b_curve(rust_data["cells"], "mode_p", SLATE, "5,3", "hollow")
    draw_panel_b_curve(ts_data["cells"], "mode_g", CYAN_LIGHT, "", "square")
    pts_re = draw_panel_b_curve(rust_data["cells"], "mode_e", VERMILION, "3,2", "circle")

    skip_c1 = find_cell(rust_data["cells"], "sweep_b_chunks", "W2_single_string", "mode_e", 1_048_576, 1)
    if skip_c1 and pts_re:
        ex, ey, _ = pts_re[0]
        gb_est = skip_c1["analytical_emitted_bytes"] / 1e9
        lines.append(
            f'  <text class="mono-verm" x="{bpx_l + 8:.1f}" y="{bpy_t + 20:.1f}">Mode E (EveryChunk) skipped for c ≤ 512 B (&gt;256 MiB cap; c=1 B emits {gb_est:.1f} GB)</text>'
        )
        lines.append(
            f'  <line x1="{ex - 4:.1f}" y1="{ey - 8:.1f}" x2="{bpx_l + 70:.1f}" y2="{bpy_t + 26:.1f}" stroke="{VERMILION}" stroke-width="0.9" stroke-dasharray="2,2" />'
        )

    ly = 564
    lines.append(f'  <rect class="panel" x="48" y="{ly}" width="{w - 96}" height="78" />')
    items = [
        (68, CYAN, "", "circle", "Rust Mode G (GeometricCoalesced 64 + NDJSON)"),
        (368, SLATE, "5,3", "hollow", "Rust Mode P (EventsOnly sink)"),
        (595, CYAN_LIGHT, "", "square", "TS Mode G (GeometricCoalesced 64 + UTF-8)"),
        (875, VERMILION, "3,2", "circle", "Quadratic O(n²/c) Baseline / EveryChunk"),
    ]
    for lx, col, dsh, mk, txt in items:
        da = f' stroke-dasharray="{dsh}"' if dsh else ""
        lines.append(f'  <line x1="{lx}" y1="{ly + 20}" x2="{lx + 22}" y2="{ly + 20}" stroke="{col}" stroke-width="2.2"{da} />')
        cx = lx + 11
        cy = ly + 20
        if mk == "circle":
            lines.append(f'  <circle cx="{cx}" cy="{cy}" r="3.5" fill="{col}" />')
        elif mk == "hollow":
            lines.append(f'  <circle cx="{cx}" cy="{cy}" r="3.5" fill="{PANEL_BG}" stroke="{col}" stroke-width="2" />')
        else:
            lines.append(f'  <rect x="{cx - 3.5}" y="{cy - 3.5}" width="7" height="7" fill="{col}" />')
        lines.append(f'  <text class="mono" x="{lx + 29}" y="{ly + 23.5}">{esc(txt)}</text>')

    lines.append(
        f'  <text class="mono-muted" x="68" y="{ly + 45}">Reproduce (Rust + SVGs): cargo run --release --offline --locked -p pjp-cli -- bench --suite full --json-out benchmarks/bench-results-rust.json &amp;&amp; python3 -I -B scripts/render_bench_svg.py</text>'
    )
    lines.append(
        f'  <text class="mono-muted" x="68" y="{ly + 62}">Reproduce (TypeScript): npm --prefix packages/partial-json-patch run bench:full -- --json-out ../../benchmarks/bench-results-ts.json</text>'
    )
    lines.append("</svg>\n")
    return "\n".join(lines)


def render_v02_engines_svg(
    rust_data: dict[str, Any],
    rust_sha: str,
    ts_data: dict[str, Any],
    ts_sha: str,
    hardware_label: str,
) -> str:
    w, h = 1160, 640
    lines: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" aria-labelledby="pjp-v02-title pjp-v02-desc">',
        '  <title id="pjp-v02-title">partial-json-patch v0.2.0 Schema Streaming and RFC 6902/7396 Engine Scaling</title>',
        f'  <desc id="pjp-v02-desc">Measured single-thread CPU benchmarks for W5 schema tool-call streaming and W6 RFC 6902 diff/apply + RFC 7396 merge-patch engines on {esc(hardware_label)}, SHA-256 {rust_sha[:12]} (Rust) and {ts_sha[:12]} (TypeScript).</desc>',
        *style_block(),
        f'  <rect class="bg" x="0" y="0" width="{w}" height="{h}" rx="4" />',
        f'  <line x1="28" y1="74" x2="{w - 28}" y2="74" stroke="{INK}" stroke-width="1" />',
        '  <text class="title" x="28" y="40">v0.2.0 Engines: Schema-Guided Tool-Call Streaming &amp; RFC 6902/7396 Diff/Apply/Merge</text>',
        f'  <text class="subtitle" x="28" y="61">Single-thread CPU wall time across 16 KiB–1 MiB (median + p25–p75 IQR whiskers; N=9 runs/cell) · {esc(hardware_label)}</text>',
        f'  <text class="mono-muted" x="{w - 28}" y="38" text-anchor="end">RUST SHA256 {rust_sha[:12]} · TS SHA256 {ts_sha[:12]}</text>',
        f'  <text class="mono-muted" x="{w - 28}" y="57" text-anchor="end">SWEEP_V02_ENGINES · SEED 0x504A503632</text>',
    ]

    n_vals = [16_384, 65_536, 262_144, 1_048_576]
    n_labels = ["16 KiB", "64 KiB", "256 KiB", "1 MiB"]

    def draw_v02_panel(
        x0: int,
        y0: int,
        pw: int,
        ph: int,
        title: str,
        workload: str,
        mode: str,
        chunk_fn: Any,
        x_label: str,
    ) -> None:
        px_l, px_r = x0 + 68, x0 + pw - 26
        py_t, py_b = y0 + 52, y0 + ph - 48
        lines.append(f'  <rect class="panel" x="{x0}" y="{y0}" width="{pw}" height="{ph}" />')
        lines.append(f'  <text class="ptitle" x="{x0 + 16}" y="{y0 + 24}">{esc(title)}</text>')

        r_slope = find_slope(rust_data["linearity_slopes"], workload, mode)
        t_slope = find_slope(ts_data["linearity_slopes"], workload, mode)
        lines.append(
            f'  <text class="mono-cyan" x="{x0 + 16}" y="{y0 + 41}">OLS log-log slope α̂: Rust={r_slope:.3f} · TypeScript={t_slope:.3f} (linear scaling)</text>'
        )

        series_cells: list[dict[str, Any]] = []
        for ds in (rust_data["cells"], ts_data["cells"]):
            for nv in n_vals:
                rec = find_cell(ds, "sweep_v02_engines", workload, mode, nv, chunk_fn(nv))
                if rec and rec["status"] == "ok":
                    series_cells.append(rec)

        min_ms = max(0.02, min(c["p25_wall_ns"] / 1e6 for c in series_cells) * 0.65)
        max_ms = max(c["p75_wall_ns"] / 1e6 for c in series_cells) * 1.75

        p_lo = math.floor(math.log10(min_ms))
        p_hi = math.ceil(math.log10(max_ms))
        for exp in range(p_lo, p_hi + 1):
            v = 10.0**exp
            if min_ms <= v <= max_ms:
                yy = log_pos(v, min_ms, max_ms, py_b, py_t)
                lines.append(f'  <line class="grid" x1="{px_l}" y1="{yy:.1f}" x2="{px_r}" y2="{yy:.1f}" />')
                lbl = f"{v:.2f} ms" if v < 1.0 else f"{v:.0f} ms"
                lines.append(f'  <text class="mono-muted" x="{px_l - 8}" y="{yy + 3.5:.1f}" text-anchor="end">{lbl}</text>')

        for nv, nlbl in zip(n_vals, n_labels):
            xx = log_pos(nv, n_vals[0], n_vals[-1], px_l, px_r)
            lines.append(f'  <line class="grid" x1="{xx:.1f}" y1="{py_t}" x2="{xx:.1f}" y2="{py_b}" />')
            lines.append(f'  <text class="mono" x="{xx:.1f}" y="{py_b + 18}" text-anchor="middle">{nlbl}</text>')

        lines.append(f'  <line class="axis" x1="{px_l}" y1="{py_b}" x2="{px_r}" y2="{py_b}" />')
        lines.append(f'  <line class="axis" x1="{px_l}" y1="{py_t}" x2="{px_l}" y2="{py_b}" />')
        lines.append(
            f'  <text class="mono-muted" x="{(px_l + px_r) / 2:.1f}" y="{py_b + 36}" text-anchor="middle">{esc(x_label)}</text>'
        )

        for label, cells, color, marker, y_off in [
            ("Rust", rust_data["cells"], CYAN, "circle", 15.0),
            ("TS", ts_data["cells"], VERMILION, "square", -8.0),
        ]:
            pts: list[tuple[float, float, dict[str, Any]]] = []
            for nv in n_vals:
                rec = find_cell(cells, "sweep_v02_engines", workload, mode, nv, chunk_fn(nv))
                if rec and rec["status"] == "ok":
                    x = log_pos(nv, n_vals[0], n_vals[-1], px_l, px_r)
                    y = log_pos(rec["median_wall_ns"] / 1e6, min_ms, max_ms, py_b, py_t)
                    y25 = log_pos(max(min_ms, rec["p25_wall_ns"] / 1e6), min_ms, max_ms, py_b, py_t)
                    y75 = log_pos(min(max_ms, rec["p75_wall_ns"] / 1e6), min_ms, max_ms, py_b, py_t)
                    lines.append(f'  <line x1="{x:.1f}" y1="{y25:.1f}" x2="{x:.1f}" y2="{y75:.1f}" stroke="{color}" stroke-width="1.3" />')
                    lines.append(f'  <line x1="{x - 3.5:.1f}" y1="{y25:.1f}" x2="{x + 3.5:.1f}" y2="{y25:.1f}" stroke="{color}" stroke-width="1.1" />')
                    lines.append(f'  <line x1="{x - 3.5:.1f}" y1="{y75:.1f}" x2="{x + 3.5:.1f}" y2="{y75:.1f}" stroke="{color}" stroke-width="1.1" />')
                    pts.append((x, y, rec))
            if len(pts) >= 2:
                d_attr = " ".join(
                    f"{'M' if i == 0 else 'L'}{p[0]:.1f},{p[1]:.1f}" for i, p in enumerate(pts)
                )
                lines.append(f'  <path d="{d_attr}" fill="none" stroke="{color}" stroke-width="2.2" />')
            for x, y, _ in pts:
                if marker == "circle":
                    lines.append(f'  <circle cx="{x:.1f}" cy="{y:.1f}" r="3.8" fill="{color}" />')
                else:
                    lines.append(f'  <rect x="{x - 3.5:.1f}" y="{y - 3.5:.1f}" width="7" height="7" fill="{color}" />')
            if pts:
                lx, ly_pt, lrec = pts[-1]
                ms_val = lrec["median_wall_ns"] / 1e6
                mib_s = lrec["input_throughput_mib_s"]
                cls = "mono-cyan" if label == "Rust" else "mono-verm"
                lines.append(
                    f'  <text class="{cls}" x="{lx - 6:.1f}" y="{ly_pt + y_off:.1f}" text-anchor="end">{label} 1 MiB: {ms_val:.2f} ms ({mib_s:.1f} MiB/s)</text>'
                )

    draw_v02_panel(
        48,
        108,
        512,
        420,
        "A. W5 Schema Tool-Call Streaming (c = 512 B · Validate + NDJSON Events)",
        "W5_schema_toolcall_stream",
        "schema_stream",
        lambda _n: 512,
        "Tool-Call JSON Stream Size n (log10 scale)",
    )
    draw_v02_panel(
        584,
        108,
        528,
        420,
        "B. W6 RFC 6902 Diff/Apply + RFC 7396 Merge-Patch Round-Trip",
        "W6_rfc6902_diff_apply_merge",
        "diff_apply_merge",
        lambda n: n,
        "Document Size n (log10 scale)",
    )

    ly = 548
    lines.append(f'  <rect class="panel" x="48" y="{ly}" width="{w - 96}" height="68" />')
    lines.append(f'  <line x1="68" y1="{ly + 20}" x2="90" y2="{ly + 20}" stroke="{CYAN}" stroke-width="2.2" />')
    lines.append(f'  <circle cx="79" cy="{ly + 20}" r="3.5" fill="{CYAN}" />')
    lines.append(f'  <text class="mono" x="98" y="{ly + 23.5}">Rust (release, zero unsafe, keyed 128-bit digest + pair memoization)</text>')
    lines.append(f'  <line x1="600" y1="{ly + 20}" x2="622" y2="{ly + 20}" stroke="{VERMILION}" stroke-width="2.2" />')
    lines.append(f'  <rect x="607.5" y="{ly + 16.5}" width="7" height="7" fill="{VERMILION}" />')
    lines.append(f'  <text class="mono" x="630" y="{ly + 23.5}">TypeScript (Node.js v24.8.0, strict own-data-property parity)</text>')
    lines.append(
        f'  <text class="mono-muted" x="68" y="{ly + 48}">Reproduce both plates: python3 -I -B scripts/render_bench_svg.py --rust-json benchmarks/bench-results-rust.json --ts-json benchmarks/bench-results-ts.json</text>'
    )
    lines.append("</svg>\n")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Render static SVG plates from measured benchmark JSONs.")
    ap.add_argument(
        "--rust-json",
        default="benchmarks/bench-results-rust.json",
        help="Measured Rust bench JSON path",
    )
    ap.add_argument(
        "--ts-json",
        default="benchmarks/bench-results-ts.json",
        help="Measured TypeScript bench JSON path",
    )
    ap.add_argument(
        "--out",
        default="assets/bench-sweeps.svg",
        help="Output SVG path for W1..W4 streaming sweeps",
    )
    ap.add_argument(
        "--v02-out",
        default="assets/bench-v02-engines.svg",
        help="Output SVG path for W5/W6 v0.2 engine scaling",
    )
    ap.add_argument(
        "--hardware",
        default="AMD Ryzen 7 9700X (Linux x86_64, rustc 1.100.1, Node v24.8.0)",
        help="Neutral measured CPU/toolchain label",
    )
    args = ap.parse_args()

    r_path = Path(args.rust_json)
    t_path = Path(args.ts_json)
    out_path = Path(args.out)
    v02_out_path = Path(args.v02_out)

    rust_sha = sha256_hex(r_path)
    ts_sha = sha256_hex(t_path)
    rust_data = json.loads(r_path.read_text(encoding="utf-8"))
    ts_data = json.loads(t_path.read_text(encoding="utf-8"))

    svg_sweeps = render_sweeps_svg(rust_data, rust_sha, ts_data, ts_sha, args.hardware)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(svg_sweeps, encoding="utf-8")

    svg_v02 = render_v02_engines_svg(rust_data, rust_sha, ts_data, ts_sha, args.hardware)
    v02_out_path.parent.mkdir(parents=True, exist_ok=True)
    v02_out_path.write_text(svg_v02, encoding="utf-8")

    print(
        json.dumps(
            {
                "rust_json_sha256": rust_sha,
                "ts_json_sha256": ts_sha,
                "svg_path": str(out_path),
                "svg_sha256": sha256_hex(out_path),
                "v02_svg_path": str(v02_out_path),
                "v02_svg_sha256": sha256_hex(v02_out_path),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
