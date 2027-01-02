#!/usr/bin/env python3
# Copyright 2027 Panurus Labs Contributors
# SPDX-License-Identifier: Apache-2.0

"""Generate Sapphire Rapids (amd64) W-scaling plots comparing Binius64+1 against HyperPlonk+WHIR.

Usage:
    uv run --with matplotlib python3 x/token/core/zkatsnark/scripts/plot_binius64_amd64.py \
        --data-dir /tmp/zkatsnark-baseline-results \
        --out-dir docs/drivers/images
"""

import argparse
import os
import re

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.ticker as ticker
from matplotlib.lines import Line2D

WORKERS = [1, 2, 4, 8, 16, 24, 32]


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
            m = re.search(r"\bCV\s+([0-9.]+)%", line)
            if m:
                data[cur_w]["cv"] = float(m.group(1))
                continue
            m = re.search(r"Memory\s+([0-9]+)\s+B/op", line)
            if m:
                data[cur_w]["bop"] = float(m.group(1))
                continue
            m = re.search(r"Allocs\s+([0-9]+)\s+allocs/op", line)
            if m:
                data[cur_w]["allocs"] = float(m.group(1))
                continue
    return data


def load_series(data_dir: str, rel_path: str) -> dict[int, dict[str, float]] | None:
    full = os.path.join(data_dir, rel_path)
    if not os.path.isfile(full):
        return None
    d = parse_log(full)
    return d if d else None


def print_table(title: str, series_list: list[tuple[str, dict[int, dict[str, float]]]]) -> None:
    print(f"\n=== {title} ===")
    header = f"{'Series':<48} | " + " | ".join(f"W={w:<2} ops/s (P50ms, CV%)" for w in WORKERS)
    print(header)
    print("-" * len(header))
    for label, d in series_list:
        cells = []
        for w in WORKERS:
            if w in d and "tput" in d[w]:
                cells.append(f"{d[w]['tput']:6.1f} ({d[w]['p50']:5.1f}, {d[w]['cv']:4.1f}%)")
            else:
                cells.append(f"{'n/a':>21}")
        print(f"{label:<48} | " + " | ".join(cells))


def plot_2x2_prover(
    series: list[tuple[str, dict[int, dict[str, float]], str, str, str, float]],
    title: str,
    out_path: str,
) -> None:
    fig, axes = plt.subplots(2, 2, figsize=(15.5, 11.2), dpi=180)
    fig.suptitle(title, fontsize=11.5, fontweight="bold", y=0.985)
    ax_tput, ax_lat = axes[0]
    ax_eff, ax_cv = axes[1]

    for label, d, color, marker, ls, lw in series:
        ws = [w for w in WORKERS if w in d and "tput" in d[w]]
        tputs = [d[w]["tput"] for w in ws]
        p50s = [d[w]["p50"] for w in ws]
        p95s = [d[w]["p95"] for w in ws]
        cvs = [d[w]["cv"] for w in ws]
        effs = [1000.0 / t for t in tputs]

        ax_tput.plot(ws, tputs, label=label, color=color, marker=marker, linestyle=ls, linewidth=lw, markersize=6.0)
        ax_eff.plot(ws, effs, label=label, color=color, marker=marker, linestyle=ls, linewidth=lw, markersize=6.0)
        ax_cv.plot(ws, cvs, label=label, color=color, marker=marker, linestyle=ls, linewidth=lw, markersize=6.0)
        ax_lat.plot(ws, p50s, color=color, marker=marker, linestyle="-", linewidth=lw, markersize=5.8)
        ax_lat.plot(ws, p95s, color=color, marker=marker, linestyle="--", linewidth=max(1.2, lw - 0.8), markersize=4.0, alpha=0.8)

        # Annotate peak throughput at max W
        if ws:
            ax_tput.annotate(
                f"{tputs[-1]:.1f}",
                xy=(ws[-1], tputs[-1]),
                xytext=(4, 0),
                textcoords="offset points",
                color=color,
                fontweight="bold",
                fontsize=8.5,
                va="center",
            )

    ax_tput.set_title("Real Throughput (ops/s) vs. W (higher is better)", fontweight="bold", fontsize=11)
    ax_tput.set_xlabel("Concurrent Workers (W)")
    ax_tput.set_ylabel("Throughput (ops/s)")
    ax_tput.set_xticks(WORKERS)
    ax_tput.set_xlim(0.5, 35.0)
    ax_tput.grid(True, which="major", linestyle="--", alpha=0.4)

    ax_lat.set_title("P50 & P95 Latency (ms) vs. W (lower is better)", fontweight="bold", fontsize=11)
    ax_lat.set_xlabel("Concurrent Workers (W)")
    ax_lat.set_ylabel("Latency (ms, log scale)")
    ax_lat.set_yscale("log")
    ax_lat.set_xticks(WORKERS)
    ax_lat.grid(True, which="major", linestyle="--", alpha=0.4)
    ax_lat.grid(True, which="minor", linestyle=":", alpha=0.2)
    ax_lat.yaxis.set_major_formatter(ticker.FuncFormatter(lambda y, _: f"{int(y)}" if y >= 1 else f"{y:g}"))
    style_handles = [
        Line2D([0], [0], color="#222222", linestyle="-", linewidth=2.0, label="Solid: P50 (Median)"),
        Line2D([0], [0], color="#222222", linestyle="--", linewidth=1.4, label="Dashed: P95"),
    ]
    ax_lat.legend(handles=style_handles, loc="lower right", fontsize=8.5, framealpha=0.92)

    ax_eff.set_title("Effective Amortized Time / Transfer (ms) vs. W (lower is better)", fontweight="bold", fontsize=11)
    ax_eff.set_xlabel("Concurrent Workers (W)")
    ax_eff.set_ylabel("Effective Time (ms/op, log scale)")
    ax_eff.set_yscale("log")
    ax_eff.set_xticks(WORKERS)
    ax_eff.grid(True, which="major", linestyle="--", alpha=0.4)
    ax_eff.grid(True, which="minor", linestyle=":", alpha=0.2)
    ax_eff.yaxis.set_major_formatter(ticker.FuncFormatter(lambda y, _: f"{int(y)}" if y >= 1 else f"{y:g}"))
    target50 = ax_eff.axhline(50.0, color="#333333", linestyle=":", linewidth=1.3, label="50 ms target")
    ax_eff.legend(handles=[target50], loc="upper right", fontsize=8.5, framealpha=0.92)

    ax_cv.set_title("Latency Coefficient of Variation CV (%) vs. W (lower is better)", fontweight="bold", fontsize=11)
    ax_cv.set_xlabel("Concurrent Workers (W)")
    ax_cv.set_ylabel("CV (%)")
    target10 = ax_cv.axhline(10.0, color="#a02020", linestyle="--", linewidth=1.3, label="10% target ceiling")
    ax_cv.axhspan(0, 10.0, color="#2ca02c", alpha=0.07)
    ax_cv.set_ylim(bottom=0)
    ax_cv.set_xticks(WORKERS)
    ax_cv.grid(True, which="major", linestyle="--", alpha=0.4)
    ax_cv.legend(handles=[target10], loc="upper right", fontsize=8.5, framealpha=0.92)

    handles, labels = ax_tput.get_legend_handles_labels()
    fig.legend(
        handles,
        labels,
        loc="lower center",
        bbox_to_anchor=(0.5, 0.01),
        ncol=2,
        fontsize=9.0,
        frameon=True,
        framealpha=0.96,
    )
    fig.tight_layout(rect=[0, 0.11, 1, 0.92])
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    fig.savefig(out_path, dpi=180)
    plt.close(fig)
    print(f"Wrote {out_path}")


def plot_1x3_verifier(
    series: list[tuple[str, dict[int, dict[str, float]], str, str, str, float]],
    title: str,
    out_path: str,
) -> None:
    fig, axes = plt.subplots(1, 3, figsize=(16.5, 6.8), dpi=180)
    fig.suptitle(title, fontsize=11.5, fontweight="bold", y=0.98)
    ax_tput, ax_lat, ax_cv = axes

    for label, d, color, marker, ls, lw in series:
        ws = [w for w in WORKERS if w in d and "tput" in d[w]]
        tputs = [d[w]["tput"] for w in ws]
        p50s = [d[w]["p50"] for w in ws]
        p95s = [d[w]["p95"] for w in ws]
        cvs = [d[w]["cv"] for w in ws]

        ax_tput.plot(ws, tputs, label=label, color=color, marker=marker, linestyle=ls, linewidth=lw, markersize=6.0)
        ax_lat.plot(ws, p50s, color=color, marker=marker, linestyle="-", linewidth=lw, markersize=5.8)
        ax_lat.plot(ws, p95s, color=color, marker=marker, linestyle="--", linewidth=max(1.2, lw - 0.8), markersize=4.0, alpha=0.8)
        ax_cv.plot(ws, cvs, label=label, color=color, marker=marker, linestyle=ls, linewidth=lw, markersize=6.0)

        if ws:
            ax_tput.annotate(
                f"{tputs[-1]:.0f}",
                xy=(ws[-1], tputs[-1]),
                xytext=(4, 0),
                textcoords="offset points",
                color=color,
                fontweight="bold",
                fontsize=8.5,
                va="center",
            )

    ax_tput.set_title("Real Throughput (ops/s) vs. W (higher is better)", fontweight="bold", fontsize=11)
    ax_tput.set_xlabel("Concurrent Workers (W)")
    ax_tput.set_ylabel("Throughput (ops/s)")
    ax_tput.set_xticks(WORKERS)
    ax_tput.set_xlim(0.5, 35.5)
    ax_tput.grid(True, which="major", linestyle="--", alpha=0.4)

    ax_lat.set_title("P50 & P95 Latency (ms) vs. W (lower is better)", fontweight="bold", fontsize=11)
    ax_lat.set_xlabel("Concurrent Workers (W)")
    ax_lat.set_ylabel("Latency (ms, log scale)")
    ax_lat.set_yscale("log")
    ax_lat.set_xticks(WORKERS)
    ax_lat.grid(True, which="major", linestyle="--", alpha=0.4)
    ax_lat.yaxis.set_major_formatter(ticker.FuncFormatter(lambda y, _: f"{int(y)}" if y >= 1 else f"{y:g}"))
    style_handles = [
        Line2D([0], [0], color="#222222", linestyle="-", linewidth=2.0, label="Solid: P50 (Median)"),
        Line2D([0], [0], color="#222222", linestyle="--", linewidth=1.4, label="Dashed: P95"),
    ]
    ax_lat.legend(handles=style_handles, loc="lower right", fontsize=8.5, framealpha=0.92)

    ax_cv.set_title("Latency CV (%) vs. W (lower is better)", fontweight="bold", fontsize=11)
    ax_cv.set_xlabel("Concurrent Workers (W)")
    ax_cv.set_ylabel("CV (%)")
    target10 = ax_cv.axhline(10.0, color="#a02020", linestyle="--", linewidth=1.3, label="10% target ceiling")
    ax_cv.axhspan(0, 10.0, color="#2ca02c", alpha=0.07)
    ax_cv.set_ylim(bottom=0)
    ax_cv.set_xticks(WORKERS)
    ax_cv.grid(True, which="major", linestyle="--", alpha=0.4)
    ax_cv.legend(handles=[target10], loc="upper right", fontsize=8.5, framealpha=0.92)

    handles, labels = ax_tput.get_legend_handles_labels()
    fig.legend(
        handles,
        labels,
        loc="lower center",
        bbox_to_anchor=(0.5, 0.015),
        ncol=2,
        fontsize=9.0,
        frameon=True,
        framealpha=0.96,
    )
    fig.tight_layout(rect=[0, 0.14, 1, 0.90])
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    fig.savefig(out_path, dpi=180)
    plt.close(fig)
    print(f"Wrote {out_path}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", required=True)
    ap.add_argument("--out-dir", required=True)
    args = ap.parse_args()

    prover_specs = [
        ("Binius64+1 r3 (sha256-binius, rate=1/2, AVX512-Fused+Pool)", "binius64-r3-sapphire-rapids/prover_sha256-binius_binius64_rate1.txt", "#d62728", "o", "-", 2.8),
        ("Binius64+1 r3 (sha256-binius, rate=1/4, AVX512-Fused+Pool)", "binius64-r3-sapphire-rapids/prover_sha256-binius_binius64_rate2.txt", "#ff7f0e", "s", "-", 2.6),
        ("Binius64+1 r3 (sha256-binius, rate=1/8 default)", "binius64-r3-sapphire-rapids/prover_sha256-binius_binius64_rate3.txt", "#9467bd", "^", "-", 2.6),
        ("Binius64+1 r2 (sha256-binius, rate=1/2)", "binius64-r2-sapphire-rapids/prover_sha256-binius_binius64_rate1.txt", "#d62728", "o", ":", 1.5),
        ("Binius64+1 r0 (sha256-binius, rate=1/8 baseline)", "binius64-r0-sapphire-rapids/prover_sha256-binius_binius64_rate3.txt", "#9467bd", "^", ":", 1.5),
        ("HyperPlonk r24 PQ (sha256-compact, rate=1/2)", "amd64-ifma52-r24-pqidemix-sapphire-rapids/prover_sha256-compact_johnson_rate1.txt", "#00a86b", "P", "--", 2.0),
        ("HyperPlonk r24 PQ (sha256-compact, rate=1/4)", "amd64-ifma52-r24-pqidemix-sapphire-rapids/prover_sha256-compact_johnson_rate2.txt", "#1f77b4", "D", "--", 2.0),
        ("HyperPlonk r24 PQ (sha256-full, rate=1/2)", "sha256-full-r24-pqidemix-sapphire-rapids/prover_sha256_johnson_rate1.txt", "#555555", "v", "-.", 1.9),
        ("HyperPlonk r24 PQ (sha256-full, rate=1/4)", "sha256-full-r24-pqidemix-sapphire-rapids/prover_sha256_johnson_rate2.txt", "#8c564b", "X", "-.", 1.9),
    ]
    prover_loaded = []
    for label, rel, color, marker, ls, lw in prover_specs:
        d = load_series(args.data_dir, rel)
        if d:
            prover_loaded.append((label, d, color, marker, ls, lw))

    verifier_specs = [
        ("Binius64+1 r3 (sha256-binius, rate=1/8 default, pre-grouped)", "binius64-r3-sapphire-rapids/verifier_sha256-binius_binius64_rate3.txt", "#9467bd", "^", "-", 2.8),
        ("Binius64+1 r3 (sha256-binius, rate=1/4, pre-grouped)", "binius64-r3-sapphire-rapids/verifier_sha256-binius_binius64_rate2.txt", "#ff7f0e", "s", "-", 2.4),
        ("Binius64+1 r2 (sha256-binius, rate=1/8)", "binius64-r2-sapphire-rapids/verifier_sha256-binius_binius64_rate3.txt", "#9467bd", "^", ":", 1.5),
        ("Binius64+1 r0 (sha256-binius, rate=1/8 baseline)", "binius64-r0-sapphire-rapids/verifier_sha256-binius_binius64_rate3.txt", "#7f7f7f", "x", ":", 1.4),
        ("HyperPlonk r25 PQ (sha256-compact, rate=1/4)", "amd64-ifma52-r25-pqidemix-opt-sapphire-rapids/verifier_sha256-compact_johnson_rate2.txt", "#00a86b", "*", "--", 2.2),
        ("HyperPlonk r25 PQ (sha256-full, rate=1/4)", "sha256-full-r25-pqidemix-opt-sapphire-rapids/verifier_sha256_johnson_rate2.txt", "#1f77b4", "D", "-.", 2.1),
    ]
    verifier_loaded = []
    for label, rel, color, marker, ls, lw in verifier_specs:
        d = load_series(args.data_dir, rel)
        if d:
            verifier_loaded.append((label, d, color, marker, ls, lw))

    print_table("PROVER SCALING (Sapphire Rapids, 32 vCPUs / 16 cores, 2x2 Transfer, pqidemix)", [(x[0], x[1]) for x in prover_loaded])
    print_table("VERIFIER SCALING (Sapphire Rapids, 32 vCPUs / 16 cores, 2x2 Transfer, pqidemix)", [(x[0], x[1]) for x in verifier_loaded])

    plot_2x2_prover(
        prover_loaded,
        "ZKAT-SNARK Prover Scaling: Pure-Go Binius64+1 (r0 → r2 → r3) vs. HyperPlonk+WHIR (r24 PQ)\n"
        "Intel Xeon Sapphire Rapids (32 vCPUs / 16 cores, linux/amd64) | 2-in / 2-out Transfer, 64-bit, pqidemix, 30s/step (unprofiled)",
        os.path.join(args.out_dir, "zkatsnark-amd64-binius64-prover-w-scaling.png"),
    )
    plot_1x3_verifier(
        verifier_loaded,
        "ZKAT-SNARK Validator Scaling: Pure-Go Binius64+1 (r0 → r2 → r3) vs. HyperPlonk+WHIR (r25 PQ)\n"
        "Intel Xeon Sapphire Rapids (32 vCPUs / 16 cores, linux/amd64) | 2-in / 2-out Transfer, 64-bit, pqidemix, 30s/step (unprofiled)",
        os.path.join(args.out_dir, "zkatsnark-amd64-binius64-verifier-w-scaling.png"),
    )


if __name__ == "__main__":
    main()
