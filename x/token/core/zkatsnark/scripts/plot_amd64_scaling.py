#!/usr/bin/env python3
# Copyright IBM Corp. All Rights Reserved.
#
# SPDX-License-Identifier: Apache-2.0

"""Generate W-scaling plots under docs/drivers/images/ from raw Sapphire Rapids benchmark logs.

Usage:
    uv run --with matplotlib python3 x/token/core/zkatsnark/scripts/plot_amd64_scaling.py \
        --data-dir /path/to/baseline-results \
        --out-dir docs/drivers/images

Each milestone directory inside --data-dir is expected to contain:
    - prover_sha256-compact_johnson_rate1.txt
    - prover_sha256-compact_johnson_rate2.txt
    - verifier_sha256-compact_johnson_rate2.txt

produced by TestParallelBenchmarkTransferServiceTransfer and
TestParallelBenchmarkValidatorTransfer (see docs/drivers/zkatsnark-performance-evaluation.md).
"""

import argparse
import os
import re
import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.ticker as ticker
from matplotlib.lines import Line2D

WORKERS = [1, 2, 4, 8, 16, 24, 32]

# Ordered milestone definitions:
#   (folder, label, color, marker, linestyle, linewidth, show_lat_curves)
PROVER_MILESTONES = [
    ("0a1c9fa-sapphire-rapids", "Baseline (0a1c9fa)", "#7f7f7f", "o", "--", 1.6, False),
    ("amd64-asm-sapphire-rapids", "r1: SHA-NI + ADX", "#1f77b4", "s", "-.", 1.6, False),
    ("amd64-ifma52-r3-sapphire-rapids", "r3: 4x IFMA52", "#ff7f0e", "^", "-.", 1.6, False),
    ("amd64-ifma52-r4-sapphire-rapids", "r4: 16x IFMA52 + fair par", "#9467bd", "D", "-", 1.6, False),
    ("amd64-ifma52-r5-sapphire-rapids", "r5: 31x IFMA52 + SOA + COBRA", "#2ca02c", "v", "-", 1.6, False),
    ("amd64-ifma52-r6-sapphire-rapids", "r6: VBMI2 + L2 SOA + CV fix", "#17becf", "P", "-", 1.8, True),
    ("amd64-ifma52-r11-sapphire-rapids", "r11: AVX512 SHA256 + 2x IFMA", "#e67e22", "s", "-", 1.8, True),
    ("amd64-ifma52-r12-sapphire-rapids", "r12: O(m log m) cbip + AVX512 SHA256 batch + 2x frvec", "#8c564b", "d", "-", 1.8, True),
    ("amd64-ifma52-r13-sapphire-rapids", "r13: PAUSE par + fast solver + L1D wipe", "#e377c2", "^", "-", 2.0, True),
    ("amd64-ifma52-r14-sapphire-rapids", "r14: WHIR L1D/L2 fusion + Eq52 + AVX512 subVec4", "#1b9e77", "v", "-", 2.0, True),
    ("amd64-ifma52-r15-sapphire-rapids", "r15: Gruen deferred + LogUp λ-elim + Fold+Eval + 2D eq", "#d62728", "o", "-", 1.9, True),
    ("amd64-ifma52-r16-sapphire-rapids", "r16: Sub-domain LogUp-GKR (k_Q=14, k_T=13) + limb SHA-256", "#1f78b4", "P", "-", 2.0, True),
    ("amd64-ifma52-r17-sapphire-rapids", "r17: M2+M3 paired-row packer (μ=16→15) + IFMA52 eval12", "#6a3d9a", "D", "-", 1.9, True),
    ("amd64-ifma52-r18-sapphire-rapids", "r18: Security hardening (IFMA52 stack wipes + packer/v11 guards)", "#b15928", "h", "-", 2.0, True),
    ("amd64-ifma52-r19-sapphire-rapids", "r19: Zero-realloc ProofDecoder arena + security hardening", "#33a02c", "X", "-", 2.0, True),
    ("amd64-ifma52-r20-sapphire-rapids", "r20: 8-aligned par.Range + pure-SSE SHA-NI transcript", "#333333", "*", "--", 2.0, False),
    ("amd64-ifma52-r22-sapphire-rapids", "r22: 16x AVX512 Octopus + v12 batched statement", "#1f78b4", "o", "-.", 2.1, True),
    ("amd64-ifma52-r23-sapphire-rapids", "r23: v13 Local VK + early-reject (idemixnym)", "#d62728", "D", "-", 2.3, True),
    ("amd64-ifma52-r24-pqidemix-sapphire-rapids", "r24: pqidemix native owners (v12+Octopus)", "#00a86b", "P", "-", 2.4, True),
    ("amd64-ifma52-r26-arity-opt-sapphire-rapids", "r26: fused RNG/SynthOps + pruned solver (PQ)", "#ff1493", "*", "-", 2.8, True),
]

VERIFIER_MILESTONES = [
    ("0a1c9fa-sapphire-rapids", "Baseline (0a1c9fa)", "#7f7f7f", "o", "--", 1.7),
    ("amd64-asm-sapphire-rapids", "r1: SHA-NI + ADX", "#1f77b4", "s", "-.", 1.7),
    ("amd64-ifma52-r6-sapphire-rapids", "r6: VBMI2 + polyC", "#17becf", "P", "-", 1.8),
    ("amd64-ifma52-r11-sapphire-rapids", "r11: AVX512 SHA256 + RawLeaves", "#e67e22", "s", "-", 1.8),
    ("amd64-ifma52-r12-sapphire-rapids", "r12: Control (unchanged verifier)", "#8c564b", "d", "-", 1.8),
    ("amd64-ifma52-r13-sapphire-rapids", "r13: Control (unchanged verifier)", "#e377c2", "^", "-", 1.9),
    ("amd64-ifma52-r14-sapphire-rapids", "r14: Control (unchanged verifier)", "#1b9e77", "v", "-", 1.9),
    ("amd64-ifma52-r15-sapphire-rapids", "r15: Control (unchanged verifier)", "#d62728", "o", "-", 1.9),
    ("amd64-ifma52-r16-sapphire-rapids", "r16: Sub-domain LogUp-GKR (k_Q=14, k_T=13)", "#1f78b4", "P", "-", 2.0),
    ("amd64-ifma52-r17-sapphire-rapids", "r17: μ=16→15 + zero-copy Deserialize + step Sig||ZK", "#6a3d9a", "D", "-", 2.0),
    ("amd64-ifma52-r18-sapphire-rapids", "r18: Intra-tx Nym dedup + X.509 cache + unimodal Sig||ZK (W<=8)", "#b15928", "h", "-", 2.0),
    ("amd64-ifma52-r19-sapphire-rapids", "r19: Zero-realloc ProofDecoder arena + Sig||ZK (W<=8)", "#33a02c", "X", "-", 2.0),
    ("amd64-ifma52-r20-sapphire-rapids", "r20: Zero-alloc 2x SHA-NI Nym + 16x AVX512 Merkle + flat scaling", "#333333", "*", "--", 2.0),
    ("amd64-ifma52-r22-sapphire-rapids", "r22: 16x AVX512 Octopus + v12 batched statement", "#1f78b4", "o", "-.", 2.1),
    ("amd64-ifma52-r23-sapphire-rapids", "r23: v13 Local VK + early-reject (idemixnym)", "#d62728", "D", "-", 2.3),
    ("amd64-ifma52-r24-pqidemix-sapphire-rapids", "r24: pqidemix native owners + v13 Local VK (PQ)", "#00a86b", "P", "-", 2.4),
    ("amd64-ifma52-r25-pqidemix-opt-sapphire-rapids", "r25: pqidemix SHA-256 prehash + VZEROUPPER + pool drain (PQ)", "#ff1493", "*", "-", 2.6),
    ("amd64-ifma52-r26-arity-opt-sapphire-rapids", "r26: opt-in -tags stdlib_mldsa + PIOP pool drain (PQ)", "#0055cc", "s", "-", 2.8),
]


def parse_duration_ms(s: str) -> float:
    s = s.strip()
    if s.endswith("ms"):
        return float(s[:-2])
    if s.endswith("µs") or s.endswith("us"):
        return float(s[:-2]) / 1000.0
    if s.endswith("ns"):
        return float(s[:-2]) / 1e6
    if s.endswith("s"):
        return float(s[:-1]) * 1000.0
    raise ValueError(f"unknown duration: {s}")


def parse_log(path: str) -> dict[int, dict[str, float]]:
    """Parse TestParallelBenchmark* output into {W: {tput, p50, p95, cv}}."""
    data: dict[int, dict[str, float]] = {}
    cur_w = None
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            m = re.search(r"with_(\d+)_workers", line)
            if m and line.startswith("=== RUN"):
                cur_w = int(m.group(1))
                data[cur_w] = {}
                continue
            if cur_w is None:
                continue
            m = re.search(r"Real Throughput\s+([0-9.]+)/s", line)
            if m:
                data[cur_w]["tput"] = float(m.group(1))
                continue
            m = re.search(r"P50 \(Median\)\s+([0-9.]+[a-zµ]+)", line)
            if m:
                data[cur_w]["p50"] = parse_duration_ms(m.group(1))
                continue
            m = re.search(r"\bP95\s+([0-9.]+[a-zµ]+)", line)
            if m:
                data[cur_w]["p95"] = parse_duration_ms(m.group(1))
                continue
            m = re.search(r"\bP99\s+([0-9.]+[a-zµ]+)", line)
            if m:
                data[cur_w]["p99"] = parse_duration_ms(m.group(1))
                continue
            m = re.search(r"\bCV\s+([0-9.]+)%", line)
            if m:
                data[cur_w]["cv"] = float(m.group(1))
                continue
    return data


def plot_prover(data_dir: str, out_dir: str, rate: int, filename: str) -> None:
    present = []
    parsed: dict[str, dict[int, dict[str, float]]] = {}
    for entry in PROVER_MILESTONES:
        folder = entry[0]
        p = os.path.join(data_dir, folder, f"prover_sha256-compact_johnson_rate{rate}.txt")
        if os.path.isfile(p):
            present.append(entry)
            parsed[folder] = parse_log(p)

    if not present:
        raise FileNotFoundError(f"no prover rate={rate} logs found under {data_dir}")

    latest_folder = present[-1][0]

    fig, axes = plt.subplots(2, 2, figsize=(15.5, 11.4), dpi=180)
    fig.suptitle(
        f"ZKAT-SNARK HyperPlonk+WHIR Prover Scaling vs. Workers W (whir_log_inv_rate={rate})\n"
        "Intel Xeon Sapphire Rapids (32 vCPUs / 16 cores, linux/amd64) | 2-in / 2-out Transfer, 64-bit, BN254 (r0–r23 idemixnym, r24 pqidemix)\n"
        "proof_system=hyperplonk-johnson, commitment_scheme=sha256-compact, native_lookups=true, duration=30s/step (unprofiled)",
        fontsize=11.5,
        fontweight="bold",
        y=0.985,
    )

    ax_tput, ax_lat = axes[0]
    ax_eff, ax_cv = axes[1]

    for folder, label, color, marker, ls, lw, show_lat in present:
        d = parsed[folder]
        ws = [w for w in WORKERS if w in d and "tput" in d[w]]
        tputs = [d[w]["tput"] for w in ws]
        p50s = [d[w]["p50"] for w in ws]
        p95s = [d[w]["p95"] for w in ws]
        cvs = [d[w]["cv"] for w in ws]
        effs = [1000.0 / t for t in tputs]

        is_latest = folder == latest_folder
        ms = 6.2 if is_latest else 5.0
        z = 5 if is_latest else 3

        ax_tput.plot(ws, tputs, label=label, color=color, marker=marker, linestyle=ls, linewidth=lw, markersize=ms, zorder=z)
        ax_eff.plot(ws, effs, label=label, color=color, marker=marker, linestyle=ls, linewidth=lw, markersize=ms, zorder=z)
        ax_cv.plot(ws, cvs, label=label, color=color, marker=marker, linestyle=ls, linewidth=lw, markersize=ms, zorder=z)

        if folder == "0a1c9fa-sapphire-rapids":
            ax_lat.plot(ws, p50s, label="Baseline (0a1c9fa) P50", color=color, marker=marker, linestyle=":", linewidth=1.6, markersize=4.5)
        elif show_lat:
            short = label.split(":")[0]
            ax_lat.plot(ws, p50s, label=f"{short} P50", color=color, marker=marker, linestyle="-", linewidth=lw, markersize=ms, zorder=z)
            ax_lat.plot(
                ws,
                p95s,
                label=f"{short} P95",
                color=color,
                marker=marker,
                linestyle="--",
                linewidth=max(1.2, lw - 0.6),
                markersize=4.0,
                alpha=0.85,
                zorder=z,
            )

    # Annotate latest W=1 P50 and peak W=32 throughput across milestones
    d_latest = parsed[latest_folder]
    if 1 in d_latest and "p50" in d_latest[1]:
        p50_1 = d_latest[1]["p50"]
        short_latest = present[-1][1].split(":")[0]
        ax_lat.annotate(
            f"{short_latest} W=1: {p50_1:.1f} ms",
            xy=(1, p50_1),
            xytext=(5.0, p50_1 * 0.78),
            arrowprops={"arrowstyle": "->", "color": "#b01c1c", "lw": 1.1},
            color="#b01c1c",
            fontweight="bold",
            fontsize=9.5,
        )

    peak_t32 = max(parsed[e[0]][32]["tput"] for e in present if 32 in parsed[e[0]] and "tput" in parsed[e[0]][32])
    peak_e32 = 1000.0 / peak_t32
    ax_tput.annotate(
        f"{peak_t32:.1f} ops/s",
        xy=(32, peak_t32),
        xytext=(24.5, peak_t32 * 0.91),
        color="#b01c1c",
        fontweight="bold",
        fontsize=10.5,
    )
    ax_eff.annotate(
        f"{peak_e32:.1f} ms/op",
        xy=(32, peak_e32),
        xytext=(22.5, peak_e32 * 1.38),
        color="#b01c1c",
        fontweight="bold",
        fontsize=10.5,
    )

    ax_tput.set_title("Real Throughput (ops/s) vs. W (higher is better)", fontweight="bold", fontsize=11)
    ax_tput.set_xlabel("Concurrent Workers (W)")
    ax_tput.set_ylabel("Throughput (ops/s)")
    ax_tput.set_xticks(WORKERS)
    ax_tput.yaxis.set_major_locator(ticker.MultipleLocator(10))
    ax_tput.yaxis.set_minor_locator(ticker.MultipleLocator(5))
    ax_tput.grid(True, which="major", linestyle="--", alpha=0.4)
    ax_tput.grid(True, which="minor", linestyle=":", alpha=0.22)

    log_ticks_lat = [20, 30, 40, 50, 60, 75, 100, 150, 200, 300, 400, 500, 750, 1000, 1500, 2000, 3000]
    ax_lat.set_title("P50 & P95 Latency (ms) vs. W (lower is better)", fontweight="bold", fontsize=11)
    ax_lat.set_xlabel("Concurrent Workers (W)")
    ax_lat.set_ylabel("Latency (ms, log scale)")
    ax_lat.set_yscale("log")
    lo_lat, hi_lat = ax_lat.get_ylim()
    ax_lat.set_ylim(lo_lat * 0.72, hi_lat * 1.08)
    lo_lat, hi_lat = ax_lat.get_ylim()
    ax_lat.yaxis.set_major_locator(ticker.FixedLocator([v for v in log_ticks_lat if lo_lat * 0.95 <= v <= hi_lat * 1.05]))
    ax_lat.yaxis.set_minor_locator(ticker.LogLocator(base=10.0, subs="auto", numticks=30))
    ax_lat.yaxis.set_major_formatter(ticker.FuncFormatter(lambda y, _: f"{int(y)}" if y >= 1 else f"{y:g}"))
    ax_lat.yaxis.set_minor_formatter(ticker.NullFormatter())
    ax_lat.set_xticks(WORKERS)
    ax_lat.grid(True, which="major", linestyle="--", alpha=0.4)
    ax_lat.grid(True, which="minor", linestyle=":", alpha=0.2)
    style_handles = [
        Line2D([0], [0], color="#222222", linestyle="-", linewidth=2.0, label="Solid: P50 (Median)"),
        Line2D([0], [0], color="#222222", linestyle="--", linewidth=1.4, label="Dashed: P95"),
        Line2D([0], [0], color="#7f7f7f", linestyle=":", linewidth=1.6, label="Dotted: Baseline P50"),
    ]
    ax_lat.legend(handles=style_handles, loc="lower right", fontsize=8.5, framealpha=0.92)

    log_ticks_eff = [5, 7.5, 10, 12.5, 15, 20, 25, 30, 40, 50, 60, 75, 100, 150, 200, 300, 500]
    ax_eff.set_title("Effective Amortized Time / Transfer (ms) vs. W (lower is better)", fontweight="bold", fontsize=11)
    ax_eff.set_xlabel("Concurrent Workers (W)")
    ax_eff.set_ylabel("Effective Time (ms/op, log scale)")
    ax_eff.set_yscale("log")
    lo_eff, hi_eff = ax_eff.get_ylim()
    ax_eff.yaxis.set_major_locator(ticker.FixedLocator([v for v in log_ticks_eff if lo_eff * 0.95 <= v <= hi_eff * 1.05]))
    ax_eff.yaxis.set_minor_locator(ticker.LogLocator(base=10.0, subs="auto", numticks=30))
    ax_eff.yaxis.set_major_formatter(ticker.FuncFormatter(lambda y, _: f"{int(y)}" if y == int(y) else f"{y:g}"))
    ax_eff.yaxis.set_minor_formatter(ticker.NullFormatter())
    target50 = ax_eff.axhline(50.0, color="#333333", linestyle=":", linewidth=1.3, label="50 ms target")
    ax_eff.set_xticks(WORKERS)
    ax_eff.grid(True, which="major", linestyle="--", alpha=0.4)
    ax_eff.grid(True, which="minor", linestyle=":", alpha=0.2)
    ax_eff.legend(handles=[target50], loc="upper right", fontsize=8.5, framealpha=0.92)

    ax_cv.set_title("Latency Coefficient of Variation CV (%) vs. W (lower is better)", fontweight="bold", fontsize=11)
    ax_cv.set_xlabel("Concurrent Workers (W)")
    ax_cv.set_ylabel("CV (%)")
    target10 = ax_cv.axhline(10.0, color="#a02020", linestyle="--", linewidth=1.3, label="10% target ceiling")
    ax_cv.axhspan(0, 10.0, color="#2ca02c", alpha=0.07)
    ax_cv.set_ylim(bottom=0)
    ax_cv.yaxis.set_major_locator(ticker.MaxNLocator(nbins=10, steps=[1, 2, 2.5, 5, 10]))
    ax_cv.yaxis.set_minor_locator(ticker.AutoMinorLocator(2))
    ax_cv.set_xticks(WORKERS)
    ax_cv.grid(True, which="major", linestyle="--", alpha=0.4)
    ax_cv.grid(True, which="minor", linestyle=":", alpha=0.22)
    ax_cv.legend(handles=[target10], loc="upper right", fontsize=8.5, framealpha=0.92)

    handles, labels = ax_tput.get_legend_handles_labels()
    fig.legend(
        handles,
        labels,
        loc="lower center",
        bbox_to_anchor=(0.5, 0.008),
        ncol=3,
        fontsize=8.3,
        frameon=True,
        framealpha=0.96,
        columnspacing=1.2,
        handlelength=2.2,
    )
    fig.tight_layout(rect=[0, 0.145, 1, 0.915])
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, filename)
    fig.savefig(out_path, dpi=180)
    plt.close(fig)
    print(f"Wrote {out_path}")


def plot_verifier(data_dir: str, out_dir: str, filename: str) -> None:
    present = []
    parsed: dict[str, dict[int, dict[str, float]]] = {}
    for entry in VERIFIER_MILESTONES:
        folder = entry[0]
        p = os.path.join(data_dir, folder, "verifier_sha256-compact_johnson_rate2.txt")
        if os.path.isfile(p):
            present.append(entry)
            parsed[folder] = parse_log(p)

    if not present:
        raise FileNotFoundError(f"no verifier rate=2 logs found under {data_dir}")

    latest_folder = present[-1][0]

    fig, axes = plt.subplots(1, 3, figsize=(16.5, 7.0), dpi=180)
    fig.suptitle(
        "ZKAT-SNARK HyperPlonk+WHIR Verifier Scaling vs. Workers W (whir_log_inv_rate=2)\n"
        "Intel Xeon Sapphire Rapids (32 vCPUs / 16 cores, linux/amd64) | 2-in / 2-out Transfer, 64-bit, BN254 (r0–r23 idemixnym, r24–r25 pqidemix)\n"
        "proof_system=hyperplonk-johnson, commitment_scheme=sha256-compact, native_lookups=true, duration=30s/step (unprofiled)",
        fontsize=11.5,
        fontweight="bold",
        y=0.98,
    )

    ax_tput, ax_lat, ax_cv = axes
    for folder, label, color, marker, ls, lw in present:
        d = parsed[folder]
        ws = [w for w in WORKERS if w in d and "tput" in d[w]]
        tputs = [d[w]["tput"] for w in ws]
        p50s = [d[w]["p50"] for w in ws]
        p95s = [d[w]["p95"] for w in ws]
        cvs = [d[w]["cv"] for w in ws]

        is_latest = folder == latest_folder
        ms = 6.0 if is_latest else 5.0
        z = 5 if is_latest else 3
        ax_tput.plot(ws, tputs, label=label, color=color, marker=marker, linestyle=ls, linewidth=lw, markersize=ms, zorder=z)
        ax_cv.plot(ws, cvs, label=label, color=color, marker=marker, linestyle=ls, linewidth=lw, markersize=ms, zorder=z)

        short = label.split(":")[0]
        ax_lat.plot(ws, p50s, label=f"{short} P50", color=color, marker=marker, linestyle="-", linewidth=lw, markersize=ms, zorder=z)
        ax_lat.plot(
            ws,
            p95s,
            label=f"{short} P95",
            color=color,
            marker=marker,
            linestyle="--",
            linewidth=max(1.2, lw - 0.6),
            markersize=4.0,
            alpha=0.85,
            zorder=z,
        )

    ax_tput.set_title("Verifier Throughput (ops/s) vs. W", fontweight="bold", fontsize=11)
    ax_tput.set_xlabel("Concurrent Workers (W)")
    ax_tput.set_ylabel("Throughput (ops/s)")
    ax_tput.set_xticks(WORKERS)
    ax_tput.yaxis.set_major_locator(ticker.MultipleLocator(250))
    ax_tput.yaxis.set_minor_locator(ticker.MultipleLocator(125))
    ax_tput.grid(True, which="major", linestyle="--", alpha=0.4)
    ax_tput.grid(True, which="minor", linestyle=":", alpha=0.22)

    ax_lat.set_title("Verifier P50 & P95 Latency (ms) vs. W", fontweight="bold", fontsize=11)
    ax_lat.set_xlabel("Concurrent Workers (W)")
    ax_lat.set_ylabel("Latency (ms)")
    ax_lat.set_xticks(WORKERS)
    ax_lat.yaxis.set_major_locator(ticker.MaxNLocator(nbins=12, steps=[1, 2, 2.5, 5, 10]))
    ax_lat.yaxis.set_minor_locator(ticker.AutoMinorLocator(2))
    ax_lat.grid(True, which="major", linestyle="--", alpha=0.4)
    ax_lat.grid(True, which="minor", linestyle=":", alpha=0.22)
    lat_style_handles = [
        Line2D([0], [0], color="#222222", linestyle="-", linewidth=2.0, label="Solid: P50 (Median)"),
        Line2D([0], [0], color="#222222", linestyle="--", linewidth=1.4, label="Dashed: P95"),
    ]
    ax_lat.legend(handles=lat_style_handles, loc="lower right", fontsize=8.5, framealpha=0.92)

    ax_cv.set_title("Verifier Latency CV (%) vs. W", fontweight="bold", fontsize=11)
    ax_cv.set_xlabel("Concurrent Workers (W)")
    ax_cv.set_ylabel("CV (%)")
    v_target10 = ax_cv.axhline(10.0, color="#a02020", linestyle="--", linewidth=1.3, label="10% target ceiling")
    ax_cv.axhspan(0, 10.0, color="#2ca02c", alpha=0.07)
    ax_cv.set_ylim(bottom=0)
    ax_cv.yaxis.set_major_locator(ticker.MaxNLocator(nbins=10, steps=[1, 2, 2.5, 5, 10]))
    ax_cv.yaxis.set_minor_locator(ticker.AutoMinorLocator(2))
    ax_cv.set_xticks(WORKERS)
    ax_cv.grid(True, which="major", linestyle="--", alpha=0.4)
    ax_cv.grid(True, which="minor", linestyle=":", alpha=0.22)
    ax_cv.legend(handles=[v_target10], loc="upper left", fontsize=8.5, framealpha=0.92)

    handles, labels = ax_tput.get_legend_handles_labels()
    fig.legend(
        handles,
        labels,
        loc="lower center",
        bbox_to_anchor=(0.5, 0.01),
        ncol=3,
        fontsize=8.3,
        frameon=True,
        framealpha=0.96,
        columnspacing=1.2,
        handlelength=2.2,
    )
    fig.tight_layout(rect=[0, 0.22, 1, 0.87])
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, filename)
    fig.savefig(out_path, dpi=180)
    plt.close(fig)
    print(f"Wrote {out_path}")


SHA256_FULL_FOLDER = "sha256-full-f5fdbb9-sapphire-rapids"
SHA256_FULL_R21_FOLDER = "sha256-full-r21-sapphire-rapids"
SHA256_FULL_R22_FOLDER = "sha256-full-r22-sapphire-rapids"
SHA256_FULL_R23_FOLDER = "sha256-full-r23-sapphire-rapids"
SHA256_FULL_R24_FOLDER = "sha256-full-r24-pqidemix-sapphire-rapids"
SHA256_FULL_R25_FOLDER = "sha256-full-r25-pqidemix-opt-sapphire-rapids"
SHA256_FULL_R26_FOLDER = "sha256-full-r26-arity-opt-sapphire-rapids"
SHA256_COMPACT_REF_FOLDER = "amd64-ifma52-r20-sapphire-rapids"
SHA256_COMPACT_R22_FOLDER = "amd64-ifma52-r22-sapphire-rapids"
SHA256_COMPACT_R23_FOLDER = "amd64-ifma52-r23-sapphire-rapids"
SHA256_COMPACT_R24_FOLDER = "amd64-ifma52-r24-pqidemix-sapphire-rapids"
SHA256_COMPACT_R25_FOLDER = "amd64-ifma52-r25-pqidemix-opt-sapphire-rapids"
SHA256_COMPACT_R26_FOLDER = "amd64-ifma52-r26-arity-opt-sapphire-rapids"
ARITY_BASE_FOLDER = "arity-3-4-5-sapphire-rapids"
ARITY_OPT_FOLDER = "arity-3-4-5-opt-sapphire-rapids"


def plot_sha256_full_prover(data_dir: str, out_dir: str, rate: int, filename: str) -> None:
    full_log = os.path.join(data_dir, SHA256_FULL_FOLDER, f"prover_sha256_johnson_rate{rate}.txt")
    r21_log = os.path.join(data_dir, SHA256_FULL_R21_FOLDER, f"prover_sha256_johnson_rate{rate}.txt")
    r22_log = os.path.join(data_dir, SHA256_FULL_R22_FOLDER, f"prover_sha256_johnson_rate{rate}.txt")
    r23_log = os.path.join(data_dir, SHA256_FULL_R23_FOLDER, f"prover_sha256_johnson_rate{rate}.txt")
    r24_log = os.path.join(data_dir, SHA256_FULL_R24_FOLDER, f"prover_sha256_johnson_rate{rate}.txt")
    r26_log = os.path.join(data_dir, SHA256_FULL_R26_FOLDER, f"prover_sha256_johnson_rate{rate}.txt")
    compact_r26 = os.path.join(data_dir, SHA256_COMPACT_R26_FOLDER, f"prover_sha256-compact_johnson_rate{rate}.txt")
    compact_log = compact_r26 if os.path.isfile(compact_r26) else os.path.join(data_dir, SHA256_COMPACT_REF_FOLDER, f"prover_sha256-compact_johnson_rate{rate}.txt")
    if not (os.path.isfile(full_log) and os.path.isfile(compact_log)):
        return

    d_full = parse_log(full_log)
    d_r21 = parse_log(r21_log) if os.path.isfile(r21_log) else None
    d_r22 = parse_log(r22_log) if os.path.isfile(r22_log) else None
    d_r23 = parse_log(r23_log) if os.path.isfile(r23_log) else None
    d_r24 = parse_log(r24_log) if os.path.isfile(r24_log) else None
    d_r26 = parse_log(r26_log) if os.path.isfile(r26_log) else None
    d_comp = parse_log(compact_log)
    comp_lbl = "sha256-compact (r26, μ=15 + pqidemix)" if compact_log == compact_r26 else "sha256-compact (r20 ref, μ=15)"
    series = [
        (d_full, "Full sha256 (f5fdbb9, μ=17 unpacked)", "#7f7f7f", "^", ":", 1.8),
    ]
    if d_r21 is not None:
        series.append((d_r21, "Full sha256 (r21, μ=16 PairedGate)", "#e67e22", "D", "-.", 1.9))
    if d_r22 is not None:
        series.append((d_r22, "Full sha256 (r22, μ=16 + v12 Octopus)", "#6a3d9a", "o", "-.", 2.1))
    if d_r23 is not None:
        series.append((d_r23, "Full sha256 (r23, μ=16 + v13 Local VK, idemixnym)", "#d62728", "D", "-", 2.3))
    if d_r24 is not None:
        series.append((d_r24, "Full sha256 (r24, μ=16 + pqidemix)", "#00a86b", "P", "-", 2.4))
    if d_r26 is not None:
        series.append((d_r26, "Full sha256 (r26, μ=16 + witness/solver opt, pqidemix)", "#ff1493", "*", "-", 2.8))
    series.append((d_comp, comp_lbl, "#1f77b4", "s", "--", 2.0))

    fig, axes = plt.subplots(2, 2, figsize=(14.5, 10.2), dpi=180)
    fig.suptitle(
        f"ZKAT-SNARK HyperPlonk+WHIR Prover: Full sha256 vs. sha256-compact (whir_log_inv_rate={rate})\n"
        "Intel Xeon Sapphire Rapids (32 vCPUs / 16 cores, linux/amd64) | 2-in / 2-out Transfer, 64-bit, BN254 (r0–r23 idemixnym, r24–r25 pqidemix)\n"
        "proof_system=hyperplonk-johnson, native_lookups=true, duration=30s/step (unprofiled)",
        fontsize=11.5,
        fontweight="bold",
        y=0.985,
    )

    ax_tput, ax_lat = axes[0]
    ax_eff, ax_cv = axes[1]

    for d, label, color, marker, ls, lw in series:
        ws = [w for w in WORKERS if w in d and "tput" in d[w]]
        tputs = [d[w]["tput"] for w in ws]
        p50s = [d[w]["p50"] for w in ws]
        p95s = [d[w]["p95"] for w in ws]
        cvs = [d[w]["cv"] for w in ws]
        effs = [1000.0 / t for t in tputs]

        ax_tput.plot(ws, tputs, label=label, color=color, marker=marker, linestyle=ls, linewidth=lw, markersize=6.0)
        ax_eff.plot(ws, effs, label=label, color=color, marker=marker, linestyle=ls, linewidth=lw, markersize=6.0)
        ax_cv.plot(ws, cvs, label=label, color=color, marker=marker, linestyle=ls, linewidth=lw, markersize=6.0)

        ax_lat.plot(ws, p50s, label=f"{label} P50", color=color, marker=marker, linestyle="-", linewidth=lw, markersize=6.0)
        ax_lat.plot(
            ws,
            p95s,
            label=f"{label} P95",
            color=color,
            marker=marker,
            linestyle="--",
            linewidth=max(1.3, lw - 0.7),
            markersize=4.5,
            alpha=0.8,
        )

    d_latest_full = d_r26 if d_r26 is not None else (d_r24 if d_r24 is not None else (d_r23 if d_r23 is not None else (d_r22 if d_r22 is not None else (d_r21 if d_r21 is not None else d_full))))
    latest_tag = "r26 (pqidemix opt)" if d_r26 is not None else ("r24 (pqidemix)" if d_r24 is not None else ("r23" if d_r23 is not None else ("r22" if d_r22 is not None else "r21")))
    t32_full, t32_comp = d_latest_full[32]["tput"], d_comp[32]["tput"]
    ax_tput.annotate(
        f"Full sha256 {latest_tag} W=32: {t32_full:.1f} ops/s",
        xy=(32, t32_full),
        xytext=(15.5, t32_full + (t32_comp - t32_full) * 0.22),
        arrowprops={"arrowstyle": "->", "color": "#d62728", "lw": 1.1},
        color="#d62728",
        fontweight="bold",
        fontsize=9.5,
    )
    ax_tput.annotate(
        f"Compact W=32: {t32_comp:.1f} ops/s",
        xy=(32, t32_comp),
        xytext=(12.5, t32_comp * 0.95),
        arrowprops={"arrowstyle": "->", "color": "#1f77b4", "lw": 1.1},
        color="#1f77b4",
        fontweight="bold",
        fontsize=9.5,
    )

    p50_1_full = d_latest_full[1]["p50"]
    ax_lat.annotate(
        f"Full sha256 {latest_tag} W=1: {p50_1_full:.1f} ms",
        xy=(1, p50_1_full),
        xytext=(1.8, p50_1_full * 6.8),
        arrowprops={"arrowstyle": "->", "color": "#d62728", "lw": 1.1},
        color="#d62728",
        fontweight="bold",
        fontsize=9.5,
    )

    eff32_full, eff32_comp = 1000.0 / t32_full, 1000.0 / t32_comp
    ax_eff.annotate(
        f"Full sha256 {latest_tag}: {eff32_full:.1f} ms/op",
        xy=(32, eff32_full),
        xytext=(16.5, eff32_full * 1.50),
        arrowprops={"arrowstyle": "->", "color": "#d62728", "lw": 1.1},
        color="#d62728",
        fontweight="bold",
        fontsize=9.5,
    )
    ax_eff.annotate(
        f"Compact: {eff32_comp:.1f} ms/op",
        xy=(32, eff32_comp),
        xytext=(20.0, eff32_comp * 1.45),
        arrowprops={"arrowstyle": "->", "color": "#1f77b4", "lw": 1.1},
        color="#1f77b4",
        fontweight="bold",
        fontsize=9.5,
    )

    ax_tput.set_title("Real Throughput (ops/s) vs. W (higher is better)", fontweight="bold", fontsize=11)
    ax_tput.set_xlabel("Concurrent Workers (W)")
    ax_tput.set_ylabel("Throughput (ops/s)")
    ax_tput.set_xticks(WORKERS)
    ax_tput.set_ylim(bottom=0)
    ax_tput.grid(True, which="major", linestyle="--", alpha=0.4)

    log_ticks_lat = [30, 40, 50, 75, 100, 150, 200, 300, 500, 750, 1000, 1500]
    ax_lat.set_title("P50 & P95 Latency (ms) vs. W (lower is better)", fontweight="bold", fontsize=11)
    ax_lat.set_xlabel("Concurrent Workers (W)")
    ax_lat.set_ylabel("Latency (ms, log scale)")
    ax_lat.set_yscale("log")
    lo, hi = ax_lat.get_ylim()
    ax_lat.set_ylim(lo * 0.78, hi * 1.12)
    lo, hi = ax_lat.get_ylim()
    ax_lat.yaxis.set_major_locator(ticker.FixedLocator([v for v in log_ticks_lat if lo * 0.95 <= v <= hi * 1.05]))
    ax_lat.yaxis.set_major_formatter(ticker.FuncFormatter(lambda y, _: f"{int(y)}"))
    ax_lat.yaxis.set_minor_formatter(ticker.NullFormatter())
    ax_lat.set_xticks(WORKERS)
    ax_lat.grid(True, which="major", linestyle="--", alpha=0.4)
    ax_lat.legend(
        handles=[
            Line2D([0], [0], color="#222222", linestyle="-", linewidth=2.0, label="Solid: P50 (Median)"),
            Line2D([0], [0], color="#222222", linestyle="--", linewidth=1.4, label="Dashed: P95"),
        ],
        loc="lower right",
        fontsize=8.5,
        framealpha=0.92,
    )

    log_ticks_eff = [5, 7.5, 10, 15, 20, 30, 50, 75, 100]
    ax_eff.set_title("Effective Amortized Time / Transfer (ms) vs. W (lower is better)", fontweight="bold", fontsize=11)
    ax_eff.set_xlabel("Concurrent Workers (W)")
    ax_eff.set_ylabel("Effective Time (ms/op, log scale)")
    ax_eff.set_yscale("log")
    lo, hi = ax_eff.get_ylim()
    ax_eff.set_ylim(lo * 0.85, hi * 1.15)
    lo, hi = ax_eff.get_ylim()
    ax_eff.yaxis.set_major_locator(ticker.FixedLocator([v for v in log_ticks_eff if lo * 0.95 <= v <= hi * 1.05]))
    ax_eff.yaxis.set_major_formatter(ticker.FuncFormatter(lambda y, _: f"{int(y)}" if y == int(y) else f"{y:g}"))
    ax_eff.yaxis.set_minor_formatter(ticker.NullFormatter())
    target50 = ax_eff.axhline(50.0, color="#333333", linestyle=":", linewidth=1.3, label="50 ms target")
    ax_eff.set_xticks(WORKERS)
    ax_eff.grid(True, which="major", linestyle="--", alpha=0.4)
    ax_eff.legend(handles=[target50], loc="upper right", fontsize=8.5, framealpha=0.92)

    ax_cv.set_title("Latency Coefficient of Variation CV (%) vs. W (lower is better)", fontweight="bold", fontsize=11)
    ax_cv.set_xlabel("Concurrent Workers (W)")
    ax_cv.set_ylabel("CV (%)")
    target10 = ax_cv.axhline(10.0, color="#a02020", linestyle="--", linewidth=1.3, label="10% target ceiling")
    ax_cv.axhspan(0, 10.0, color="#2ca02c", alpha=0.07)
    ax_cv.set_ylim(bottom=0, top=max(14.0, max(d_full[w]["cv"] for w in WORKERS) * 1.25))
    ax_cv.set_xticks(WORKERS)
    ax_cv.grid(True, which="major", linestyle="--", alpha=0.4)
    ax_cv.legend(handles=[target10], loc="upper right", fontsize=8.5, framealpha=0.92)

    handles, labels = ax_tput.get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", bbox_to_anchor=(0.5, 0.012), ncol=2, fontsize=9.0, frameon=True)
    fig.tight_layout(rect=[0, 0.085, 1, 0.905])
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, filename)
    fig.savefig(out_path, dpi=180)
    plt.close(fig)
    print(f"Wrote {out_path}")


def plot_sha256_full_verifier(data_dir: str, out_dir: str, filename: str) -> None:
    full_log = os.path.join(data_dir, SHA256_FULL_FOLDER, "verifier_sha256_johnson_rate2.txt")
    r21_log = os.path.join(data_dir, SHA256_FULL_R21_FOLDER, "verifier_sha256_johnson_rate2.txt")
    r22_log = os.path.join(data_dir, SHA256_FULL_R22_FOLDER, "verifier_sha256_johnson_rate2.txt")
    r23_log = os.path.join(data_dir, SHA256_COMPACT_R23_FOLDER, "verifier_sha256_johnson_rate2_v13.txt")
    r24_log = os.path.join(data_dir, SHA256_FULL_R24_FOLDER, "verifier_sha256_johnson_rate2.txt")
    r25_log = os.path.join(data_dir, SHA256_FULL_R25_FOLDER, "verifier_sha256_johnson_rate2_v13.txt")
    r26_log = os.path.join(data_dir, SHA256_FULL_R26_FOLDER, "verifier_sha256_johnson_rate2_v13.txt")
    compact_r26 = os.path.join(data_dir, SHA256_COMPACT_R26_FOLDER, "verifier_sha256-compact_johnson_rate2.txt")
    compact_r25 = os.path.join(data_dir, SHA256_COMPACT_R25_FOLDER, "verifier_sha256-compact_johnson_rate2.txt")
    compact_r24 = os.path.join(data_dir, SHA256_COMPACT_R24_FOLDER, "verifier_sha256-compact_johnson_rate2.txt")
    compact_r23 = os.path.join(data_dir, SHA256_COMPACT_R23_FOLDER, "verifier_sha256-compact_johnson_rate2.txt")
    compact_r22 = os.path.join(data_dir, SHA256_COMPACT_R22_FOLDER, "verifier_sha256-compact_johnson_rate2.txt")
    compact_log = (
        compact_r23
        if os.path.isfile(compact_r23)
        else (compact_r22 if os.path.isfile(compact_r22) else os.path.join(data_dir, SHA256_COMPACT_REF_FOLDER, "verifier_sha256-compact_johnson_rate2.txt"))
    )
    if not (os.path.isfile(full_log) and os.path.isfile(compact_log)):
        return

    d_full = parse_log(full_log)
    d_r21 = parse_log(r21_log) if os.path.isfile(r21_log) else None
    d_r22 = parse_log(r22_log) if os.path.isfile(r22_log) else None
    d_r23 = parse_log(r23_log) if os.path.isfile(r23_log) else None
    d_r24 = parse_log(r24_log) if os.path.isfile(r24_log) else None
    d_r25 = parse_log(r25_log) if os.path.isfile(r25_log) else None
    d_r26 = parse_log(r26_log) if os.path.isfile(r26_log) else None
    d_comp_r24 = parse_log(compact_r24) if os.path.isfile(compact_r24) else None
    d_comp_r25 = parse_log(compact_r25) if os.path.isfile(compact_r25) else None
    d_comp_r26 = parse_log(compact_r26) if os.path.isfile(compact_r26) else None
    d_comp = parse_log(compact_log)
    comp_label = (
        "sha256-compact (r23 ref, μ=15 + v13 Local VK, idemixnym)"
        if compact_log == compact_r23
        else ("sha256-compact (r22 ref, μ=15 + v12 Octopus)" if compact_log == compact_r22 else "sha256-compact (r20 ref, μ=15)")
    )
    series = [
        (d_full, "Full sha256 (f5fdbb9, μ=17)", "#7f7f7f", "^", ":", 1.8),
    ]
    if d_r21 is not None:
        series.append((d_r21, "Full sha256 (r21, μ=16 PairedGate)", "#e67e22", "D", "-.", 1.9))
    if d_r22 is not None:
        series.append((d_r22, "Full sha256 (r22, μ=16 + v12 Octopus)", "#6a3d9a", "o", "-.", 2.1))
    if d_r23 is not None:
        series.append((d_r23, "Full sha256 (r23, μ=16 + v13 Local VK, idemixnym)", "#d62728", "D", "-", 2.3))
    if d_r24 is not None:
        series.append((d_r24, "Full sha256 (r24, μ=16 + v13 Local VK, pqidemix)", "#00a86b", "P", "-", 2.3))
    if d_r25 is not None:
        series.append((d_r25, "Full sha256 (r25, μ=16 + v13 + prehash/drain, pqidemix)", "#ff1493", "*", "-", 2.5))
    if d_r26 is not None:
        series.append((d_r26, "Full sha256 (r26, μ=16 + v13 + opt-in stdlib_mldsa/drain, pqidemix)", "#0055cc", "s", "-", 2.8))
    if d_comp_r24 is not None:
        series.append((d_comp_r24, "sha256-compact (r24, μ=15 + v13 Local VK, pqidemix)", "#17becf", "X", "--", 2.0))
    if d_comp_r25 is not None:
        series.append((d_comp_r25, "sha256-compact (r25, μ=15 + v13 + prehash/drain, pqidemix)", "#9467bd", "D", "--", 2.2))
    if d_comp_r26 is not None:
        series.append((d_comp_r26, "sha256-compact (r26, μ=15 + v13 + opt-in stdlib_mldsa/drain, pqidemix)", "#118ab2", "P", "--", 2.5))
    series.append((d_comp, comp_label, "#1f77b4", "s", "--", 2.0))

    fig, axes = plt.subplots(1, 3, figsize=(16.0, 6.2), dpi=180)
    fig.suptitle(
        "ZKAT-SNARK HyperPlonk+WHIR Verifier: Full sha256 vs. sha256-compact (whir_log_inv_rate=2)\n"
        "Intel Xeon Sapphire Rapids (32 vCPUs / 16 cores, linux/amd64) | 2-in / 2-out Transfer, 64-bit, BN254 (r0–r23 idemixnym, r24–r25 pqidemix)\n"
        "proof_system=hyperplonk-johnson, native_lookups=true, duration=30s/step (unprofiled)",
        fontsize=11.5,
        fontweight="bold",
        y=0.98,
    )

    ax_tput, ax_lat, ax_cv = axes
    for d, label, color, marker, ls, lw in series:
        ws = [w for w in WORKERS if w in d and "tput" in d[w]]
        tputs = [d[w]["tput"] for w in ws]
        p50s = [d[w]["p50"] for w in ws]
        p95s = [d[w]["p95"] for w in ws]
        cvs = [d[w]["cv"] for w in ws]

        ax_tput.plot(ws, tputs, label=label, color=color, marker=marker, linestyle=ls, linewidth=lw, markersize=6.0)
        ax_cv.plot(ws, cvs, label=label, color=color, marker=marker, linestyle=ls, linewidth=lw, markersize=6.0)
        ax_lat.plot(ws, p50s, label=f"{label} P50", color=color, marker=marker, linestyle="-", linewidth=lw, markersize=6.0)
        ax_lat.plot(
            ws,
            p95s,
            label=f"{label} P95",
            color=color,
            marker=marker,
            linestyle="--",
            linewidth=max(1.3, lw - 0.7),
            markersize=4.5,
            alpha=0.8,
        )

    d_latest_full = d_r25 if d_r25 is not None else (d_r24 if d_r24 is not None else (d_r23 if d_r23 is not None else (d_r22 if d_r22 is not None else (d_r21 if d_r21 is not None else d_full))))
    latest_tag = "r25 (pqidemix opt)" if d_r25 is not None else ("r24 (pqidemix)" if d_r24 is not None else ("r23" if d_r23 is not None else ("r22" if d_r22 is not None else "r21")))
    ax_tput.annotate(
        f"Full sha256 {latest_tag}: {d_latest_full[32]['tput']:.0f} ops/s",
        xy=(32, d_latest_full[32]["tput"]),
        xytext=(16.5, d_latest_full[32]["tput"] * 0.34),
        arrowprops={"arrowstyle": "->", "color": "#d62728", "lw": 1.1},
        color="#d62728",
        fontweight="bold",
        fontsize=9.5,
    )
    ax_tput.annotate(
        f"Compact: {d_comp[32]['tput']:.0f} ops/s",
        xy=(32, d_comp[32]["tput"]),
        xytext=(13.5, d_comp[32]["tput"] * 0.96),
        arrowprops={"arrowstyle": "->", "color": "#1f77b4", "lw": 1.1},
        color="#1f77b4",
        fontweight="bold",
        fontsize=9.5,
    )

    ax_tput.set_title("Verifier Throughput (ops/s) vs. W", fontweight="bold", fontsize=11)
    ax_tput.set_xlabel("Concurrent Workers (W)")
    ax_tput.set_ylabel("Throughput (ops/s)")
    ax_tput.set_xticks(WORKERS)
    ax_tput.set_ylim(bottom=0)
    ax_tput.grid(True, which="major", linestyle="--", alpha=0.4)

    ax_lat.set_title("Verifier P50 & P95 Latency (ms) vs. W", fontweight="bold", fontsize=11)
    ax_lat.set_xlabel("Concurrent Workers (W)")
    ax_lat.set_ylabel("Latency (ms)")
    ax_lat.set_xticks(WORKERS)
    ax_lat.set_ylim(bottom=5.0, top=10.5)
    ax_lat.grid(True, which="major", linestyle="--", alpha=0.4)
    ax_lat.legend(
        handles=[
            Line2D([0], [0], color="#222222", linestyle="-", linewidth=2.0, label="Solid: P50 (Median)"),
            Line2D([0], [0], color="#222222", linestyle="--", linewidth=1.4, label="Dashed: P95"),
        ],
        loc="upper left",
        fontsize=8.5,
        framealpha=0.92,
    )

    ax_cv.set_title("Verifier Latency CV (%) vs. W", fontweight="bold", fontsize=11)
    ax_cv.set_xlabel("Concurrent Workers (W)")
    ax_cv.set_ylabel("CV (%)")
    v_target10 = ax_cv.axhline(10.0, color="#a02020", linestyle="--", linewidth=1.3, label="10% target ceiling")
    ax_cv.axhspan(0, 10.0, color="#2ca02c", alpha=0.07)
    ax_cv.set_ylim(bottom=0)
    ax_cv.set_xticks(WORKERS)
    ax_cv.grid(True, which="major", linestyle="--", alpha=0.4)
    ax_cv.legend(handles=[v_target10], loc="upper left", fontsize=8.5, framealpha=0.92)

    handles, labels = ax_tput.get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", bbox_to_anchor=(0.5, 0.012), ncol=2, fontsize=9.0, frameon=True)
    fig.tight_layout(rect=[0, 0.125, 1, 0.84])
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, filename)
    fig.savefig(out_path, dpi=180)
    plt.close(fig)
    print(f"Wrote {out_path}")


GOLDILOCKS_R1_FOLDER = "goldilocks-r1-sapphire-rapids"
GOLDILOCKS_R2_FOLDER = "goldilocks-r2-sapphire-rapids"


def _find_first(data_dir: str, folder: str, candidates: list[str]) -> str | None:
    for name in candidates:
        p = os.path.join(data_dir, folder, name)
        if os.path.isfile(p):
            return p
    return None


def plot_goldilocks_prover(data_dir: str, out_dir: str, rate: int, filename: str) -> None:
    r2_comp = _find_first(
        data_dir,
        GOLDILOCKS_R2_FOLDER,
        [f"prover_sha256-compact_johnson_rate{rate}.txt", f"prover-sha256-compact-r{rate}.log"],
    )
    r2_full = _find_first(
        data_dir,
        GOLDILOCKS_R2_FOLDER,
        [f"prover_sha256_johnson_rate{rate}.txt", f"prover-sha256-r{rate}.log"],
    )
    r1_comp = _find_first(
        data_dir,
        GOLDILOCKS_R1_FOLDER,
        [f"prover_sha256-compact_johnson_rate{rate}.txt", f"prover-sha256-compact-r{rate}.log"],
    )
    r1_full = _find_first(
        data_dir,
        GOLDILOCKS_R1_FOLDER,
        [f"prover_sha256_johnson_rate{rate}.txt", f"prover-sha256-r{rate}.log"],
    )
    if not (r2_comp and r2_full):
        return

    series = []
    bn_comp = os.path.join(data_dir, SHA256_COMPACT_REF_FOLDER, f"prover_sha256-compact_johnson_rate{rate}.txt")
    bn_full = os.path.join(data_dir, SHA256_FULL_FOLDER, f"prover_sha256_johnson_rate{rate}.txt")
    if os.path.isfile(bn_comp):
        series.append((parse_log(bn_comp), "BN254 r20 sha256-compact (μ=15, ref)", "#1f77b4", "s", "--", 1.9, False))
    if os.path.isfile(bn_full):
        series.append((parse_log(bn_full), "BN254 f5fdbb9 full sha256 (μ=17, ref)", "#9467bd", "^", "--", 1.9, False))
    if r1_comp:
        series.append((parse_log(r1_comp), "Goldilocks r1 sha256-compact (μ=17)", "#7f7f7f", "o", ":", 1.6, False))
    if r1_full:
        series.append((parse_log(r1_full), "Goldilocks r1 full sha256 (μ=18)", "#bcbd22", "v", ":", 1.6, False))
    d_r2_comp = parse_log(r2_comp)
    d_r2_full = parse_log(r2_full)
    series.append((d_r2_comp, "Goldilocks r2 sha256-compact (μ=16, PairedGate+AVX-512)", "#d62728", "o", "-", 2.6, True))
    series.append((d_r2_full, "Goldilocks r2 full sha256 (μ=17, PairedGate+AVX-512)", "#e67e22", "D", "-", 2.4, True))

    fig, axes = plt.subplots(2, 2, figsize=(15.5, 11.2), dpi=180)
    fig.suptitle(
        f"Goldilocks F_p^4 HyperPlonk+WHIR Prover Scaling vs. BN254 Reference (whir_log_inv_rate={rate})\n"
        "Intel Xeon Sapphire Rapids (32 vCPUs / 16 cores, linux/amd64) | 2-in / 2-out Transfer, 64-bit, idemixnym\n"
        "proof_system=hyperplonk-goldilocks-johnson vs. hyperplonk-johnson, native_lookups=true, duration=30s/step",
        fontsize=11.5,
        fontweight="bold",
        y=0.985,
    )
    ax_tput, ax_lat = axes[0]
    ax_eff, ax_cv = axes[1]

    for d, label, color, marker, ls, lw, show_p95 in series:
        ws = [w for w in WORKERS if w in d and "tput" in d[w]]
        tputs = [d[w]["tput"] for w in ws]
        p50s = [d[w]["p50"] for w in ws]
        p95s = [d[w]["p95"] for w in ws]
        cvs = [d[w]["cv"] for w in ws]
        effs = [1000.0 / t for t in tputs]

        ax_tput.plot(ws, tputs, label=label, color=color, marker=marker, linestyle=ls, linewidth=lw, markersize=5.8)
        ax_eff.plot(ws, effs, label=label, color=color, marker=marker, linestyle=ls, linewidth=lw, markersize=5.8)
        ax_cv.plot(ws, cvs, label=label, color=color, marker=marker, linestyle=ls, linewidth=lw, markersize=5.8)
        ax_lat.plot(ws, p50s, label=f"{label} P50", color=color, marker=marker, linestyle=ls, linewidth=lw, markersize=5.8)
        if show_p95:
            ax_lat.plot(
                ws,
                p95s,
                label=f"{label} P95",
                color=color,
                marker=marker,
                linestyle="--",
                linewidth=max(1.2, lw - 0.8),
                markersize=4.0,
                alpha=0.8,
            )

    t32_c = d_r2_comp[32]["tput"]
    t32_f = d_r2_full[32]["tput"]
    ax_tput.annotate(
        f"GL r2 compact: {t32_c:.1f} ops/s",
        xy=(32, t32_c),
        xytext=(19.5, t32_c * 1.45),
        arrowprops={"arrowstyle": "->", "color": "#d62728", "lw": 1.1},
        color="#d62728",
        fontweight="bold",
        fontsize=9.5,
    )
    ax_tput.annotate(
        f"GL r2 full: {t32_f:.1f} ops/s",
        xy=(32, t32_f),
        xytext=(21.0, max(t32_f * 0.45, 2.0)),
        arrowprops={"arrowstyle": "->", "color": "#e67e22", "lw": 1.1},
        color="#e67e22",
        fontweight="bold",
        fontsize=9.5,
    )

    ax_lat.annotate(
        f"GL r2 compact W=1: {d_r2_comp[1]['p50']:.0f} ms",
        xy=(1, d_r2_comp[1]["p50"]),
        xytext=(4.5, d_r2_comp[1]["p50"] * 0.58),
        arrowprops={"arrowstyle": "->", "color": "#d62728", "lw": 1.1},
        color="#d62728",
        fontweight="bold",
        fontsize=9.2,
    )

    ax_tput.set_title("Real Throughput (ops/s) vs. W (higher is better, log scale)", fontweight="bold", fontsize=11)
    ax_tput.set_xlabel("Concurrent Workers (W)")
    ax_tput.set_ylabel("Throughput (ops/s, log scale)")
    ax_tput.set_yscale("log")
    ax_tput.yaxis.set_major_formatter(ticker.FuncFormatter(lambda y, _: f"{int(y)}" if y >= 1 and y == int(y) else f"{y:g}"))
    ax_tput.set_xticks(WORKERS)
    ax_tput.grid(True, which="major", linestyle="--", alpha=0.4)
    ax_tput.grid(True, which="minor", linestyle=":", alpha=0.2)

    ax_lat.set_title("P50 & P95 Latency (ms) vs. W (lower is better)", fontweight="bold", fontsize=11)
    ax_lat.set_xlabel("Concurrent Workers (W)")
    ax_lat.set_ylabel("Latency (ms, log scale)")
    ax_lat.set_yscale("log")
    ax_lat.yaxis.set_major_formatter(ticker.FuncFormatter(lambda y, _: f"{int(y)}" if y >= 1 else f"{y:g}"))
    ax_lat.set_xticks(WORKERS)
    ax_lat.grid(True, which="major", linestyle="--", alpha=0.4)
    ax_lat.grid(True, which="minor", linestyle=":", alpha=0.2)
    ax_lat.legend(
        handles=[
            Line2D([0], [0], color="#222222", linestyle="-", linewidth=2.0, label="Solid: GL r2 P50"),
            Line2D([0], [0], color="#222222", linestyle="--", linewidth=1.4, label="Dashed: GL r2 P95 / BN254 P50"),
            Line2D([0], [0], color="#7f7f7f", linestyle=":", linewidth=1.6, label="Dotted: GL r1 P50"),
        ],
        loc="lower right",
        fontsize=8.3,
        framealpha=0.92,
    )

    ax_eff.set_title("Effective Amortized Time / Transfer (ms) vs. W (lower is better)", fontweight="bold", fontsize=11)
    ax_eff.set_xlabel("Concurrent Workers (W)")
    ax_eff.set_ylabel("Effective Time (ms/op, log scale)")
    ax_eff.set_yscale("log")
    ax_eff.yaxis.set_major_formatter(ticker.FuncFormatter(lambda y, _: f"{int(y)}" if y >= 1 and y == int(y) else f"{y:g}"))
    target50 = ax_eff.axhline(50.0, color="#333333", linestyle=":", linewidth=1.3, label="50 ms target")
    ax_eff.set_xticks(WORKERS)
    ax_eff.grid(True, which="major", linestyle="--", alpha=0.4)
    ax_eff.grid(True, which="minor", linestyle=":", alpha=0.2)
    ax_eff.legend(handles=[target50], loc="upper right", fontsize=8.5, framealpha=0.92)

    ax_cv.set_title("Latency Coefficient of Variation CV (%) vs. W (lower is better)", fontweight="bold", fontsize=11)
    ax_cv.set_xlabel("Concurrent Workers (W)")
    ax_cv.set_ylabel("CV (%)")
    target10 = ax_cv.axhline(10.0, color="#a02020", linestyle="--", linewidth=1.3, label="10% target ceiling")
    ax_cv.axhspan(0, 10.0, color="#2ca02c", alpha=0.07)
    ax_cv.set_ylim(bottom=0, top=14.0)
    ax_cv.set_xticks(WORKERS)
    ax_cv.grid(True, which="major", linestyle="--", alpha=0.4)
    ax_cv.legend(handles=[target10], loc="upper right", fontsize=8.5, framealpha=0.92)

    handles, labels = ax_tput.get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", bbox_to_anchor=(0.5, 0.01), ncol=2, fontsize=9.2, frameon=True)
    fig.tight_layout(rect=[0, 0.085, 1, 0.905])
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, filename)
    fig.savefig(out_path, dpi=180)
    plt.close(fig)
    print(f"Wrote {out_path}")


def plot_goldilocks_verifier(data_dir: str, out_dir: str, filename: str) -> None:
    r2_comp = _find_first(
        data_dir,
        GOLDILOCKS_R2_FOLDER,
        ["verifier_sha256-compact_johnson_rate2.txt", "verifier-sha256-compact-r2.log"],
    )
    r2_full = _find_first(
        data_dir,
        GOLDILOCKS_R2_FOLDER,
        ["verifier_sha256_johnson_rate2.txt", "verifier-sha256-r2.log"],
    )
    r1_comp = _find_first(
        data_dir,
        GOLDILOCKS_R1_FOLDER,
        ["verifier_sha256-compact_johnson_rate2.txt", "verifier-sha256-compact-r2.log"],
    )
    r1_full = _find_first(
        data_dir,
        GOLDILOCKS_R1_FOLDER,
        ["verifier_sha256_johnson_rate2.txt", "verifier-sha256-r2.log"],
    )
    if not (r2_comp and r2_full):
        return

    series = []
    bn_comp = os.path.join(data_dir, SHA256_COMPACT_REF_FOLDER, "verifier_sha256-compact_johnson_rate2.txt")
    bn_full = os.path.join(data_dir, SHA256_FULL_FOLDER, "verifier_sha256_johnson_rate2.txt")
    if os.path.isfile(bn_comp):
        series.append((parse_log(bn_comp), "BN254 r20 sha256-compact (ref)", "#1f77b4", "s", "--", 1.9, False))
    if os.path.isfile(bn_full):
        series.append((parse_log(bn_full), "BN254 f5fdbb9 full sha256 (ref)", "#9467bd", "^", "--", 1.9, False))
    if r1_comp:
        series.append((parse_log(r1_comp), "Goldilocks r1 sha256-compact", "#7f7f7f", "o", ":", 1.6, False))
    if r1_full:
        series.append((parse_log(r1_full), "Goldilocks r1 full sha256", "#bcbd22", "v", ":", 1.6, False))
    d_r2_comp = parse_log(r2_comp)
    d_r2_full = parse_log(r2_full)
    series.append((d_r2_comp, "Goldilocks r2 sha256-compact (PairedGate+AVX-512)", "#d62728", "o", "-", 2.6, True))
    series.append((d_r2_full, "Goldilocks r2 full sha256 (PairedGate+AVX-512)", "#e67e22", "D", "-", 2.4, True))

    fig, axes = plt.subplots(1, 3, figsize=(16.0, 6.6), dpi=180)
    fig.suptitle(
        "Goldilocks F_p^4 HyperPlonk+WHIR Verifier Scaling vs. BN254 Reference (whir_log_inv_rate=2)\n"
        "Intel Xeon Sapphire Rapids (32 vCPUs / 16 cores, linux/amd64) | 2-in / 2-out Transfer, 64-bit, idemixnym\n"
        "proof_system=hyperplonk-goldilocks-johnson vs. hyperplonk-johnson, native_lookups=true, duration=30s/step",
        fontsize=11.5,
        fontweight="bold",
        y=0.98,
    )
    ax_tput, ax_lat, ax_cv = axes
    for d, label, color, marker, ls, lw, show_p95 in series:
        ws = [w for w in WORKERS if w in d and "tput" in d[w]]
        tputs = [d[w]["tput"] for w in ws]
        p50s = [d[w]["p50"] for w in ws]
        p95s = [d[w]["p95"] for w in ws]
        cvs = [d[w]["cv"] for w in ws]

        ax_tput.plot(ws, tputs, label=label, color=color, marker=marker, linestyle=ls, linewidth=lw, markersize=5.8)
        ax_cv.plot(ws, cvs, label=label, color=color, marker=marker, linestyle=ls, linewidth=lw, markersize=5.8)
        ax_lat.plot(ws, p50s, label=f"{label} P50", color=color, marker=marker, linestyle=ls, linewidth=lw, markersize=5.8)
        if show_p95:
            ax_lat.plot(
                ws,
                p95s,
                label=f"{label} P95",
                color=color,
                marker=marker,
                linestyle="--",
                linewidth=max(1.2, lw - 0.8),
                markersize=4.0,
                alpha=0.8,
            )

    ax_tput.annotate(
        f"GL r2 compact: {d_r2_comp[32]['tput']:.0f} ops/s",
        xy=(32, d_r2_comp[32]["tput"]),
        xytext=(15.5, d_r2_comp[32]["tput"] * 1.18),
        arrowprops={"arrowstyle": "->", "color": "#d62728", "lw": 1.1},
        color="#d62728",
        fontweight="bold",
        fontsize=9.3,
    )
    ax_tput.annotate(
        f"GL r2 full: {d_r2_full[32]['tput']:.0f} ops/s",
        xy=(32, d_r2_full[32]["tput"]),
        xytext=(18.5, d_r2_full[32]["tput"] * 0.48),
        arrowprops={"arrowstyle": "->", "color": "#e67e22", "lw": 1.1},
        color="#e67e22",
        fontweight="bold",
        fontsize=9.3,
    )

    ax_tput.set_title("Verifier Throughput (ops/s) vs. W", fontweight="bold", fontsize=11)
    ax_tput.set_xlabel("Concurrent Workers (W)")
    ax_tput.set_ylabel("Throughput (ops/s)")
    ax_tput.set_xticks(WORKERS)
    ax_tput.set_ylim(bottom=0)
    ax_tput.grid(True, which="major", linestyle="--", alpha=0.4)

    ax_lat.set_title("Verifier P50 & P95 Latency (ms) vs. W", fontweight="bold", fontsize=11)
    ax_lat.set_xlabel("Concurrent Workers (W)")
    ax_lat.set_ylabel("Latency (ms, log scale)")
    ax_lat.set_yscale("log")
    ax_lat.yaxis.set_major_formatter(ticker.FuncFormatter(lambda y, _: f"{int(y)}" if y >= 1 else f"{y:g}"))
    ax_lat.set_xticks(WORKERS)
    ax_lat.grid(True, which="major", linestyle="--", alpha=0.4)
    ax_lat.legend(
        handles=[
            Line2D([0], [0], color="#222222", linestyle="-", linewidth=2.0, label="Solid: GL r2 P50"),
            Line2D([0], [0], color="#222222", linestyle="--", linewidth=1.4, label="Dashed: GL r2 P95 / BN254 P50"),
            Line2D([0], [0], color="#7f7f7f", linestyle=":", linewidth=1.6, label="Dotted: GL r1 P50"),
        ],
        loc="center left",
        fontsize=8.2,
        framealpha=0.92,
    )

    ax_cv.set_title("Verifier Latency CV (%) vs. W", fontweight="bold", fontsize=11)
    ax_cv.set_xlabel("Concurrent Workers (W)")
    ax_cv.set_ylabel("CV (%)")
    v_target10 = ax_cv.axhline(10.0, color="#a02020", linestyle="--", linewidth=1.3, label="10% target ceiling")
    ax_cv.axhspan(0, 10.0, color="#2ca02c", alpha=0.07)
    ax_cv.set_ylim(bottom=0)
    ax_cv.set_xticks(WORKERS)
    ax_cv.grid(True, which="major", linestyle="--", alpha=0.4)
    ax_cv.legend(handles=[v_target10], loc="upper left", fontsize=8.5, framealpha=0.92)

    handles, labels = ax_tput.get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", bbox_to_anchor=(0.5, 0.01), ncol=3, fontsize=8.8, frameon=True)
    fig.tight_layout(rect=[0, 0.12, 1, 0.85])
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, filename)
    fig.savefig(out_path, dpi=180)
    plt.close(fig)
    print(f"Wrote {out_path}")


def _load_arity_logs(data_dir: str, role: str, scheme: str, phase: str) -> dict[int, dict[int, dict[str, float]]]:
    """Load {num_inputs: parsed_log} for N in (2, 3, 4, 5) with 2 outputs at rate=2."""
    out: dict[int, dict[int, dict[str, float]]] = {}
    if phase == "r26":
        if role == "prover":
            p2 = (
                os.path.join(data_dir, SHA256_COMPACT_R26_FOLDER, "prover_sha256-compact_johnson_rate2.txt")
                if scheme == "sha256-compact"
                else os.path.join(data_dir, SHA256_FULL_R26_FOLDER, "prover_sha256_johnson_rate2.txt")
            )
        else:
            p2 = (
                os.path.join(data_dir, SHA256_COMPACT_R26_FOLDER, "verifier_sha256-compact_johnson_rate2.txt")
                if scheme == "sha256-compact"
                else os.path.join(data_dir, SHA256_FULL_R26_FOLDER, "verifier_sha256_johnson_rate2_v13.txt")
            )
        if os.path.isfile(p2):
            out[2] = parse_log(p2)
        folder = os.path.join(data_dir, ARITY_OPT_FOLDER)
    else:
        if role == "prover":
            p2 = (
                os.path.join(data_dir, SHA256_COMPACT_R24_FOLDER, "prover_sha256-compact_johnson_rate2.txt")
                if scheme == "sha256-compact"
                else os.path.join(data_dir, SHA256_FULL_R24_FOLDER, "prover_sha256_johnson_rate2.txt")
            )
        else:
            p2 = (
                os.path.join(data_dir, SHA256_COMPACT_R25_FOLDER, "verifier_sha256-compact_johnson_rate2.txt")
                if scheme == "sha256-compact"
                else os.path.join(data_dir, SHA256_FULL_R25_FOLDER, "verifier_sha256_johnson_rate2_v13.txt")
            )
        if os.path.isfile(p2):
            out[2] = parse_log(p2)
        folder = os.path.join(data_dir, ARITY_BASE_FOLDER)

    for n_in in (3, 4, 5):
        if role == "prover":
            p = os.path.join(folder, f"prover_{scheme}_rate2_{n_in}x2.txt")
        else:
            ver = "v13" if n_in == 3 else "v12"
            p = os.path.join(folder, f"verifier_{scheme}_rate2_{n_in}x2_{ver}.txt")
        if os.path.isfile(p):
            out[n_in] = parse_log(p)
    return out


def plot_arity_prover_w_scaling(data_dir: str, out_dir: str, filename: str) -> None:
    comp = _load_arity_logs(data_dir, "prover", "sha256-compact", "r26")
    full = _load_arity_logs(data_dir, "prover", "sha256", "r26")
    if len(comp) < 3 or len(full) < 3:
        return

    arity_workers = [1, 4, 8, 16, 32]
    styles = {
        ("sha256-compact", 2): ("sha256-compact 2×2 (μ=15)", "#1f77b4", "o", "-", 2.6),
        ("sha256-compact", 3): ("sha256-compact 3×2 (μ=16)", "#17becf", "s", "-", 2.3),
        ("sha256-compact", 4): ("sha256-compact 4×2 (μ=16)", "#2ca02c", "^", "--", 2.0),
        ("sha256-compact", 5): ("sha256-compact 5×2 (μ=16)", "#00a86b", "D", "-.", 2.3),
        ("sha256", 2): ("Full sha256 2×2 (μ=16)", "#d62728", "o", "-", 2.6),
        ("sha256", 3): ("Full sha256 3×2 (μ=17)", "#ff7f0e", "s", "-", 2.3),
        ("sha256", 4): ("Full sha256 4×2 (μ=17)", "#9467bd", "^", "--", 2.0),
        ("sha256", 5): ("Full sha256 5×2 (μ=17)", "#8c564b", "D", "-.", 2.3),
    }

    fig, axes = plt.subplots(2, 2, figsize=(15.0, 10.6), dpi=180)
    fig.suptitle(
        "ZKAT-SNARK HyperPlonk+WHIR Prover Multi-Arity Scaling (2×2, 3×2, 4×2, 5×2 | whir_log_inv_rate=2, r26)\n"
        "Intel Xeon Sapphire Rapids (32 vCPUs / 16 cores, linux/amd64) | 64-bit, BN254, pqidemix, hyperplonk-johnson, native_lookups",
        fontsize=11.5,
        fontweight="bold",
        y=0.985,
    )
    ax_tput, ax_lat = axes[0]
    ax_eff, ax_cv = axes[1]

    for scheme, logs in (("sha256-compact", comp), ("sha256", full)):
        for n_in in (2, 3, 4, 5):
            if n_in not in logs:
                continue
            d = logs[n_in]
            label, color, marker, ls, lw = styles[(scheme, n_in)]
            ws = [w for w in arity_workers if w in d and "tput" in d[w]]
            tputs = [d[w]["tput"] for w in ws]
            p50s = [d[w]["p50"] for w in ws]
            effs = [1000.0 / t for t in tputs]
            cvs = [d[w]["cv"] for w in ws]

            ax_tput.plot(ws, tputs, label=label, color=color, marker=marker, linestyle=ls, linewidth=lw, markersize=6.0)
            ax_lat.plot(ws, p50s, label=label, color=color, marker=marker, linestyle=ls, linewidth=lw, markersize=6.0)
            ax_eff.plot(ws, effs, label=label, color=color, marker=marker, linestyle=ls, linewidth=lw, markersize=6.0)
            ax_cv.plot(ws, cvs, label=label, color=color, marker=marker, linestyle=ls, linewidth=lw, markersize=6.0)

    ax_tput.annotate(
        "μ=15→16 cliff\n(158→77 ops/s)",
        xy=(32, comp[3][32]["tput"]),
        xytext=(19.5, 118),
        arrowprops={"arrowstyle": "->", "color": "#1f77b4", "lw": 1.2},
        color="#1f77b4",
        fontweight="bold",
        fontsize=9.0,
    )
    ax_tput.annotate(
        "3×2..5×2 flat plateau\n(35.5–36.9 ops/s, μ=17)",
        xy=(32, full[5][32]["tput"]),
        xytext=(15.5, 12),
        arrowprops={"arrowstyle": "->", "color": "#8c564b", "lw": 1.2},
        color="#8c564b",
        fontweight="bold",
        fontsize=9.0,
    )

    ax_tput.set_title("Real Throughput (ops/s) vs. W (higher is better)", fontweight="bold", fontsize=11)
    ax_tput.set_xlabel("Concurrent Workers (W)")
    ax_tput.set_ylabel("Throughput (ops/s)")
    ax_tput.set_xticks(arity_workers)
    ax_tput.set_ylim(bottom=0)
    ax_tput.grid(True, which="major", linestyle="--", alpha=0.4)

    ax_lat.set_title("P50 Median Latency (ms) vs. W (lower is better)", fontweight="bold", fontsize=11)
    ax_lat.set_xlabel("Concurrent Workers (W)")
    ax_lat.set_ylabel("Latency (ms, log scale)")
    ax_lat.set_yscale("log")
    ax_lat.yaxis.set_major_formatter(ticker.FuncFormatter(lambda y, _: f"{int(y)}" if y >= 1 else f"{y:g}"))
    ax_lat.set_xticks(arity_workers)
    ax_lat.grid(True, which="major", linestyle="--", alpha=0.4)

    ax_eff.set_title("Effective Amortized Time / Transfer (ms) vs. W (lower is better)", fontweight="bold", fontsize=11)
    ax_eff.set_xlabel("Concurrent Workers (W)")
    ax_eff.set_ylabel("Effective Time (ms/op, log scale)")
    ax_eff.set_yscale("log")
    ax_eff.yaxis.set_major_formatter(ticker.FuncFormatter(lambda y, _: f"{int(y)}" if y >= 1 else f"{y:g}"))
    ax_eff.set_xticks(arity_workers)
    ax_eff.grid(True, which="major", linestyle="--", alpha=0.4)

    ax_cv.set_title("Latency Coefficient of Variation CV (%) vs. W (lower is better)", fontweight="bold", fontsize=11)
    ax_cv.set_xlabel("Concurrent Workers (W)")
    ax_cv.set_ylabel("CV (%)")
    target10 = ax_cv.axhline(10.0, color="#a02020", linestyle="--", linewidth=1.3, label="10% target ceiling")
    ax_cv.axhspan(0, 10.0, color="#2ca02c", alpha=0.07)
    ax_cv.set_ylim(bottom=0, top=14.0)
    ax_cv.set_xticks(arity_workers)
    ax_cv.grid(True, which="major", linestyle="--", alpha=0.4)
    ax_cv.legend(handles=[target10], loc="upper right", fontsize=8.5, framealpha=0.92)

    handles, labels = ax_tput.get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", bbox_to_anchor=(0.5, 0.012), ncol=4, fontsize=8.8, frameon=True)
    fig.tight_layout(rect=[0, 0.085, 1, 0.915])
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, filename)
    fig.savefig(out_path, dpi=180)
    plt.close(fig)
    print(f"Wrote {out_path}")


def plot_arity_verifier_w_scaling(data_dir: str, out_dir: str, filename: str) -> None:
    comp = _load_arity_logs(data_dir, "verifier", "sha256-compact", "r26")
    full = _load_arity_logs(data_dir, "verifier", "sha256", "r26")
    if len(comp) < 3 or len(full) < 3:
        return

    arity_workers = [1, 4, 8, 16, 32]
    styles = {
        ("sha256-compact", 2): ("sha256-compact 2×2 (v13)", "#1f77b4", "o", "-", 2.6),
        ("sha256-compact", 3): ("sha256-compact 3×2 (v13)", "#17becf", "s", "-", 2.3),
        ("sha256-compact", 4): ("sha256-compact 4×2 (v12)", "#2ca02c", "^", "-", 2.2),
        ("sha256-compact", 5): ("sha256-compact 5×2 (v12)", "#00a86b", "D", "-", 2.3),
        ("sha256", 2): ("Full sha256 2×2 (v13)", "#d62728", "o", "--", 2.4),
        ("sha256", 3): ("Full sha256 3×2 (v13)", "#ff7f0e", "s", "--", 2.2),
        ("sha256", 4): ("Full sha256 4×2 (v12)", "#9467bd", "^", "--", 2.1),
        ("sha256", 5): ("Full sha256 5×2 (v12)", "#8c564b", "D", "--", 2.2),
    }

    fig, axes = plt.subplots(1, 3, figsize=(16.0, 6.0), dpi=180)
    fig.suptitle(
        "ZKAT-SNARK HyperPlonk+WHIR Verifier Multi-Arity Scaling (2×2, 3×2, 4×2, 5×2 | whir_log_inv_rate=2, r26)\n"
        "Intel Xeon Sapphire Rapids (32 vCPUs / 16 cores, linux/amd64) | 64-bit, BN254, pqidemix (opt-in -tags stdlib_mldsa + PIOP pool drain)",
        fontsize=11.5,
        fontweight="bold",
        y=0.98,
    )
    ax_tput, ax_lat, ax_cv = axes

    for scheme, logs in (("sha256-compact", comp), ("sha256", full)):
        for n_in in (2, 3, 4, 5):
            if n_in not in logs:
                continue
            d = logs[n_in]
            label, color, marker, ls, lw = styles[(scheme, n_in)]
            ws = [w for w in arity_workers if w in d and "tput" in d[w]]
            tputs = [d[w]["tput"] for w in ws]
            p50s = [d[w]["p50"] for w in ws]
            cvs = [d[w]["cv"] for w in ws]

            ax_tput.plot(ws, tputs, label=label, color=color, marker=marker, linestyle=ls, linewidth=lw, markersize=6.0)
            ax_lat.plot(ws, p50s, label=label, color=color, marker=marker, linestyle=ls, linewidth=lw, markersize=6.0)
            ax_cv.plot(ws, cvs, label=label, color=color, marker=marker, linestyle=ls, linewidth=lw, markersize=6.0)

    ax_tput.annotate(
        "2×2 v13: ~3,936/s",
        xy=(32, comp[2][32]["tput"]),
        xytext=(15.5, comp[2][32]["tput"] * 0.96),
        arrowprops={"arrowstyle": "->", "color": "#1f77b4", "lw": 1.1},
        color="#1f77b4",
        fontweight="bold",
        fontsize=9.0,
    )
    ax_tput.annotate(
        "5×2 v12: ~1,882/s\n(5× pqidemix + v12)",
        xy=(32, comp[5][32]["tput"]),
        xytext=(17.0, 380),
        arrowprops={"arrowstyle": "->", "color": "#00a86b", "lw": 1.1},
        color="#00a86b",
        fontweight="bold",
        fontsize=9.0,
    )

    ax_tput.set_title("Verifier Throughput (ops/s) vs. W", fontweight="bold", fontsize=11)
    ax_tput.set_xlabel("Concurrent Workers (W)")
    ax_tput.set_ylabel("Throughput (ops/s)")
    ax_tput.set_xticks(arity_workers)
    ax_tput.set_ylim(bottom=0)
    ax_tput.grid(True, which="major", linestyle="--", alpha=0.4)

    ax_lat.set_title("Verifier P50 Latency (ms) vs. W", fontweight="bold", fontsize=11)
    ax_lat.set_xlabel("Concurrent Workers (W)")
    ax_lat.set_ylabel("P50 Latency (ms)")
    ax_lat.set_xticks(arity_workers)
    ax_lat.set_ylim(bottom=0)
    ax_lat.grid(True, which="major", linestyle="--", alpha=0.4)

    ax_cv.set_title("Verifier Latency CV (%) vs. W", fontweight="bold", fontsize=11)
    ax_cv.set_xlabel("Concurrent Workers (W)")
    ax_cv.set_ylabel("CV (%)")
    target10 = ax_cv.axhline(10.0, color="#a02020", linestyle="--", linewidth=1.3, label="10% target ceiling")
    ax_cv.axhspan(0, 10.0, color="#2ca02c", alpha=0.07)
    ax_cv.set_ylim(bottom=0, top=22.0)
    ax_cv.set_xticks(arity_workers)
    ax_cv.grid(True, which="major", linestyle="--", alpha=0.4)
    ax_cv.legend(handles=[target10], loc="upper left", fontsize=8.5, framealpha=0.92)

    handles, labels = ax_tput.get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", bbox_to_anchor=(0.5, 0.015), ncol=4, fontsize=8.6, frameon=True)
    fig.tight_layout(rect=[0, 0.13, 1, 0.86])
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, filename)
    fig.savefig(out_path, dpi=180)
    plt.close(fig)
    print(f"Wrote {out_path}")


def plot_arity_summary_inputs(data_dir: str, out_dir: str, filename: str) -> None:
    p_comp_base = _load_arity_logs(data_dir, "prover", "sha256-compact", "r25")
    p_comp_opt = _load_arity_logs(data_dir, "prover", "sha256-compact", "r26")
    p_full_base = _load_arity_logs(data_dir, "prover", "sha256", "r25")
    p_full_opt = _load_arity_logs(data_dir, "prover", "sha256", "r26")

    v_comp_base = _load_arity_logs(data_dir, "verifier", "sha256-compact", "r25")
    v_comp_opt = _load_arity_logs(data_dir, "verifier", "sha256-compact", "r26")
    v_full_base = _load_arity_logs(data_dir, "verifier", "sha256", "r25")
    v_full_opt = _load_arity_logs(data_dir, "verifier", "sha256", "r26")
    if len(p_comp_opt) < 4 or len(v_comp_opt) < 4:
        return

    inputs = [2, 3, 4, 5]
    x_labels = ["2×2\n(v13)", "3×2\n(v13)", "4×2\n(v12)", "5×2\n(v12)"]

    fig, axes = plt.subplots(2, 2, figsize=(15.0, 10.6), dpi=180)
    fig.suptitle(
        "ZKAT-SNARK Multi-Arity Scaling vs. Input Count (N = 2, 3, 4, 5 Inputs, 2 Outputs | rate=2, r25 vs. r26)\n"
        "Intel Xeon Sapphire Rapids (32 vCPUs / 16 cores, linux/amd64) | 64-bit, BN254, pqidemix, hyperplonk-johnson, native_lookups",
        fontsize=11.5,
        fontweight="bold",
        y=0.985,
    )
    ax_p1, ax_p32 = axes[0]
    ax_v1, ax_v32 = axes[1]

    # Top-Left: Prover W=1 P50 Latency
    ax_p1.plot(inputs, [p_comp_base[n][1]["p50"] for n in inputs], color="#1f77b4", marker="o", ls="--", lw=1.8, alpha=0.75, label="sha256-compact (r24/r25 base)")
    ax_p1.plot(inputs, [p_comp_opt[n][1]["p50"] for n in inputs], color="#1f77b4", marker="o", ls="-", lw=2.6, label="sha256-compact (r26 opt)")
    ax_p1.plot(inputs, [p_full_base[n][1]["p50"] for n in inputs], color="#d62728", marker="s", ls="--", lw=1.8, alpha=0.75, label="Full sha256 (r24/r25 base)")
    ax_p1.plot(inputs, [p_full_opt[n][1]["p50"] for n in inputs], color="#d62728", marker="s", ls="-", lw=2.6, label="Full sha256 (r26 opt)")
    ax_p1.set_title("Prover W=1 P50 Latency (ms) vs. Inputs (lower is better)", fontweight="bold", fontsize=11)
    ax_p1.set_ylabel("W=1 P50 Latency (ms)")
    ax_p1.set_xticks(inputs)
    ax_p1.set_xticklabels(["2×2\n(μ=15/16)", "3×2\n(μ=16/17)", "4×2\n(μ=16/17)", "5×2\n(μ=16/17)"])
    ax_p1.set_ylim(bottom=0)
    ax_p1.grid(True, linestyle="--", alpha=0.4)
    ax_p1.legend(loc="upper left", fontsize=8.4, framealpha=0.92)

    # Top-Right: Prover W=32 Throughput
    ax_p32.plot(inputs, [p_comp_base[n][32]["tput"] for n in inputs], color="#1f77b4", marker="o", ls="--", lw=1.8, alpha=0.75, label="sha256-compact (r24/r25 base)")
    ax_p32.plot(inputs, [p_comp_opt[n][32]["tput"] for n in inputs], color="#1f77b4", marker="o", ls="-", lw=2.6, label="sha256-compact (r26 opt)")
    ax_p32.plot(inputs, [p_full_base[n][32]["tput"] for n in inputs], color="#d62728", marker="s", ls="--", lw=1.8, alpha=0.75, label="Full sha256 (r24/r25 base)")
    ax_p32.plot(inputs, [p_full_opt[n][32]["tput"] for n in inputs], color="#d62728", marker="s", ls="-", lw=2.6, label="Full sha256 (r26 opt)")
    ax_p32.set_title("Prover W=32 Throughput (ops/s) vs. Inputs (higher is better)", fontweight="bold", fontsize=11)
    ax_p32.set_ylabel("W=32 Throughput (ops/s)")
    ax_p32.set_xticks(inputs)
    ax_p32.set_xticklabels(["2×2\n(μ=15/16)", "3×2\n(μ=16/17)", "4×2\n(μ=16/17)", "5×2\n(μ=16/17)"])
    ax_p32.set_ylim(bottom=0)
    ax_p32.grid(True, linestyle="--", alpha=0.4)
    ax_p32.legend(loc="upper right", fontsize=8.4, framealpha=0.92)

    # Bottom-Left: Verifier W=1 P50 Latency (including Sig||ZK par if present)
    ax_v1.plot(inputs, [v_comp_base[n][1]["p50"] for n in inputs], color="#1f77b4", marker="o", ls="--", lw=1.8, alpha=0.75, label="sha256-compact seq (r25 base)")
    ax_v1.plot(inputs, [v_comp_opt[n][1]["p50"] for n in inputs], color="#1f77b4", marker="o", ls="-", lw=2.6, label="sha256-compact seq (r26 opt)")
    ax_v1.plot(inputs, [v_full_base[n][1]["p50"] for n in inputs], color="#d62728", marker="s", ls="--", lw=1.8, alpha=0.75, label="Full sha256 seq (r25 base)")
    ax_v1.plot(inputs, [v_full_opt[n][1]["p50"] for n in inputs], color="#d62728", marker="s", ls="-", lw=2.6, label="Full sha256 seq (r26 opt)")
    # Optional Sig||ZK adaptive_parallel_verify points for N=3,4,5
    par_ns, par_vals = [], []
    for n in (3, 4, 5):
        ver = "v13" if n == 3 else "v12"
        p = os.path.join(data_dir, ARITY_BASE_FOLDER, f"verifier_sha256-compact_rate2_{n}x2_{ver}_par.txt")
        if os.path.isfile(p):
            dp = parse_log(p)
            if 1 in dp and "p50" in dp[1]:
                par_ns.append(n)
                par_vals.append(dp[1]["p50"])
    if par_ns:
        ax_v1.plot(par_ns, par_vals, color="#2ca02c", marker="^", ls="-.", lw=2.3, label="sha256-compact Sig||ZK par (r25)")
    ax_v1.set_title("Verifier W=1 P50 Latency (ms) vs. Inputs (+2.34 ms/input pqidemix)", fontweight="bold", fontsize=11)
    ax_v1.set_ylabel("W=1 P50 Latency (ms)")
    ax_v1.set_xticks(inputs)
    ax_v1.set_xticklabels(x_labels)
    ax_v1.set_ylim(bottom=0)
    ax_v1.grid(True, linestyle="--", alpha=0.4)
    ax_v1.legend(loc="upper left", fontsize=8.2, framealpha=0.92)

    # Bottom-Right: Verifier W=32 Throughput & CV reduction
    ax_v32.plot(inputs, [v_comp_base[n][32]["tput"] for n in inputs], color="#1f77b4", marker="o", ls="--", lw=1.8, alpha=0.75, label="sha256-compact Tput (r25 base)")
    ax_v32.plot(inputs, [v_comp_opt[n][32]["tput"] for n in inputs], color="#1f77b4", marker="o", ls="-", lw=2.6, label="sha256-compact Tput (r26 opt)")
    ax_v32.plot(inputs, [v_full_base[n][32]["tput"] for n in inputs], color="#d62728", marker="s", ls="--", lw=1.8, alpha=0.75, label="Full sha256 Tput (r25 base)")
    ax_v32.plot(inputs, [v_full_opt[n][32]["tput"] for n in inputs], color="#d62728", marker="s", ls="-", lw=2.6, label="Full sha256 Tput (r26 opt)")
    ax_v32.axvline(3.5, color="#555555", linestyle=":", linewidth=1.3)
    ax_v32.text(3.55, 3450, "v13 pinned |\n  unpinned v12 →", fontsize=8.5, color="#444444", fontweight="bold")
    for n in (3, 4, 5):
        cv_b = v_comp_base[n][32]["cv"]
        cv_o = v_comp_opt[n][32]["cv"]
        y = v_comp_opt[n][32]["tput"]
        x_off = n - 0.58 if n == 5 else n - 0.25
        ax_v32.annotate(
            f"CV {cv_b:.0f}%→{cv_o:.0f}%",
            xy=(n, y),
            xytext=(x_off, y - 480),
            fontsize=8.0,
            color="#1f77b4",
            fontweight="bold",
        )
    ax_v32.set_title("Verifier W=32 Throughput (ops/s) & CV Reduction vs. Inputs", fontweight="bold", fontsize=11)
    ax_v32.set_ylabel("W=32 Throughput (ops/s)")
    ax_v32.set_xticks(inputs)
    ax_v32.set_xticklabels(x_labels)
    ax_v32.set_ylim(bottom=0, top=4400)
    ax_v32.grid(True, linestyle="--", alpha=0.4)
    ax_v32.legend(loc="lower left", fontsize=8.2, framealpha=0.92)

    fig.tight_layout(rect=[0, 0.01, 1, 0.92])
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, filename)
    fig.savefig(out_path, dpi=180)
    plt.close(fig)
    print(f"Wrote {out_path}")


def main() -> int:
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "..", ".."))
    parser = argparse.ArgumentParser(description="Regenerate ZKAT-SNARK amd64 W-scaling plots.")
    parser.add_argument(
        "--data-dir",
        required=True,
        help="Directory containing milestone subdirs (e.g., synced from remote ~/baseline-results).",
    )
    parser.add_argument(
        "--out-dir",
        default=os.path.join(repo_root, "docs", "drivers", "images"),
        help="Output directory for PNG plots (default: <repo>/docs/drivers/images).",
    )
    args = parser.parse_args()

    plot_prover(args.data_dir, args.out_dir, 1, "zkatsnark-amd64-prover-rate1-w-scaling.png")
    plot_prover(args.data_dir, args.out_dir, 2, "zkatsnark-amd64-prover-rate2-w-scaling.png")
    plot_verifier(args.data_dir, args.out_dir, "zkatsnark-amd64-verifier-rate2-w-scaling.png")
    plot_sha256_full_prover(args.data_dir, args.out_dir, 1, "zkatsnark-amd64-sha256-full-prover-rate1-w-scaling.png")
    plot_sha256_full_prover(args.data_dir, args.out_dir, 2, "zkatsnark-amd64-sha256-full-prover-rate2-w-scaling.png")
    plot_sha256_full_verifier(args.data_dir, args.out_dir, "zkatsnark-amd64-sha256-full-verifier-rate2-w-scaling.png")
    plot_goldilocks_prover(args.data_dir, args.out_dir, 1, "zkatsnark-amd64-goldilocks-prover-rate1-w-scaling.png")
    plot_goldilocks_prover(args.data_dir, args.out_dir, 2, "zkatsnark-amd64-goldilocks-prover-rate2-w-scaling.png")
    plot_goldilocks_verifier(args.data_dir, args.out_dir, "zkatsnark-amd64-goldilocks-verifier-rate2-w-scaling.png")
    plot_arity_prover_w_scaling(args.data_dir, args.out_dir, "zkatsnark-amd64-arity-prover-rate2-w-scaling.png")
    plot_arity_verifier_w_scaling(args.data_dir, args.out_dir, "zkatsnark-amd64-arity-verifier-rate2-w-scaling.png")
    plot_arity_summary_inputs(args.data_dir, args.out_dir, "zkatsnark-amd64-arity-summary-2-to-5-inputs.png")
    return 0


if __name__ == "__main__":
    sys.exit(main())
