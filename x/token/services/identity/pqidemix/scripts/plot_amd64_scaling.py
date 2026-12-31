#!/usr/bin/env python3
# Copyright IBM Corp. All Rights Reserved.
#
# SPDX-License-Identifier: Apache-2.0
"""Generate unified 3x2 worker-scaling figures for pqidemix and classical idemix.

Reads raw logs produced by run_scaling_sweep.sh (Panurus token/services/benchmark
output delimited by `=== WORKERS=<N> ===` headers) and generates:
  - <out-dir>/pqidemix-amd64-scaling.png
  - <out-dir>/idemix-amd64-scaling.png

Usage:
  uv run --with matplotlib python3 \
    x/token/services/identity/pqidemix/scripts/plot_amd64_scaling.py \
    --pq-log /tmp/pqidemix-results/pqidemix_sweep.log \
    --idemix-log /tmp/pqidemix-results/idemix_sweep.log \
    --out-dir docs/services/images
"""

import argparse
import json
import re
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.patches import Patch


def parse_duration_us(s: str) -> float:
    s = s.strip()
    if s.endswith("ns"):
        return float(s[:-2]) / 1000.0
    if s.endswith("µs") or s.endswith("us"):
        return float(s[:-2])
    if s.endswith("ms"):
        return float(s[:-2]) * 1000.0
    if s.endswith("s"):
        return float(s[:-1]) * 1e6
    raise ValueError(f"Unknown duration unit: {s!r}")


def parse_sweep_log(path: Path) -> dict[str, list[dict]]:
    text = path.read_text(encoding="utf-8")
    data: dict[str, list[dict]] = {}
    cur_workers: int | None = None
    cur_func: str | None = None
    cur: dict = {}

    def flush() -> None:
        nonlocal cur
        if cur_func and cur_workers is not None and "throughput" in cur:
            cur["workers"] = cur_workers
            data.setdefault(cur_func, []).append(cur)
        cur = {}

    for line in text.splitlines():
        m = re.match(r"^=== WORKERS=(\d+) ===", line)
        if m:
            flush()
            cur_workers = int(m.group(1))
            cur_func = None
            continue
        m = re.match(r"^=== RUN\s+TestParallelBenchmark(?:PQIdemix|Idemix)(\w+)", line)
        if m:
            flush()
            cur_func = m.group(1)
            continue
        m = re.match(r"^\s*Real Throughput\s+([0-9.]+)/s", line)
        if m:
            cur["throughput"] = float(m.group(1))
            continue
        m = re.match(r"^\s*P50 \(Median\)\s+(\S+)", line)
        if m:
            cur["p50_us"] = parse_duration_us(m.group(1))
            continue
        m = re.match(r"^\s*P95\s+(\S+)", line)
        if m:
            cur["p95_us"] = parse_duration_us(m.group(1))
            continue
        m = re.match(r"^\s*P99\s+(\S+)", line)
        if m:
            cur["p99_us"] = parse_duration_us(m.group(1))
            continue
        m = re.match(r"^\s*IQR\s+(\S+)", line)
        if m:
            cur["iqr_us"] = parse_duration_us(m.group(1))
            continue
        m = re.match(r"^\s*CV\s+([0-9.]+)%", line)
        if m:
            cur["cv"] = float(m.group(1))
            continue
        m = re.match(r"^\s*Error Rate\s+([0-9.]+)%", line)
        if m:
            cur["error_rate"] = float(m.group(1))
            continue

    flush()
    for rows in data.values():
        rows.sort(key=lambda r: r["workers"])
    return data


def plot_suite(
    title: str,
    data: dict[str, list[dict]],
    left_funcs: list[str],
    right_funcs: list[str],
    left_label: str,
    right_label: str,
    colors: dict[str, str],
    markers: dict[str, str],
    out_png: Path,
    labels: dict[str, str] | None = None,
    cv_ylim_left: tuple[float, float] | None = None,
    cv_ylim_right: tuple[float, float] | None = None,
    right_tput_k: bool = True,
    right_lat_log: bool = True,
) -> None:
    plt.rcParams.update(
        {
            "font.size": 10,
            "axes.grid": True,
            "grid.alpha": 0.3,
            "axes.spines.top": False,
            "axes.spines.right": False,
        }
    )

    fig, axes = plt.subplots(3, 2, figsize=(14, 12.2), dpi=180, sharex=True)
    all_workers = sorted({r["workers"] for rows in data.values() for r in rows})
    xticks = all_workers or [1, 2, 4, 8, 16, 24, 32]
    phys_cores = 16 if max(xticks) >= 24 else None

    # Row 0: Throughput
    ax = axes[0, 0]
    for fn in left_funcs:
        if fn not in data:
            continue
        xs = [r["workers"] for r in data[fn]]
        ys = [r["throughput"] for r in data[fn]]
        ax.plot(xs, ys, color=colors[fn], marker=markers[fn], lw=2.2, ms=6)
    if phys_cores:
        ax.axvline(phys_cores, color="gray", ls=":", alpha=0.75, lw=1.3)
    ax.set_title(f"{left_label} — Throughput", fontweight="bold", pad=8)
    ax.set_ylabel("Throughput (ops/sec)")
    ax.set_ylim(bottom=0)

    ax = axes[0, 1]
    scale = 1000.0 if right_tput_k else 1.0
    for fn in right_funcs:
        if fn not in data:
            continue
        xs = [r["workers"] for r in data[fn]]
        ys = [r["throughput"] / scale for r in data[fn]]
        ax.plot(xs, ys, color=colors[fn], marker=markers[fn], lw=2.2, ms=6)
    if phys_cores:
        ax.axvline(phys_cores, color="gray", ls=":", alpha=0.75, lw=1.3)
    ax.set_title(f"{right_label} — Throughput", fontweight="bold", pad=8)
    ax.set_ylabel("Throughput (k ops/sec)" if right_tput_k else "Throughput (ops/sec)")
    ax.set_ylim(bottom=0)

    # Row 1: Latency (P50 solid, P95 dashed)
    ax = axes[1, 0]
    for fn in left_funcs:
        if fn not in data:
            continue
        xs = [r["workers"] for r in data[fn]]
        p50 = [r["p50_us"] / 1000.0 for r in data[fn]]
        p95 = [r["p95_us"] / 1000.0 for r in data[fn]]
        ax.plot(xs, p50, color=colors[fn], marker=markers[fn], lw=2.2, ms=6)
        ax.plot(xs, p95, color=colors[fn], ls="--", alpha=0.6, lw=1.5)
    if phys_cores:
        ax.axvline(phys_cores, color="gray", ls=":", alpha=0.75, lw=1.3)
    ax.set_title(f"{left_label} — Latency (P50 solid / P95 dashed)", fontweight="bold", pad=8)
    ax.set_ylabel("Latency (ms)")
    ax.set_ylim(bottom=0)

    ax = axes[1, 1]
    for fn in right_funcs:
        if fn not in data:
            continue
        xs = [r["workers"] for r in data[fn]]
        p50 = [r["p50_us"] for r in data[fn]]
        p95 = [r["p95_us"] for r in data[fn]]
        ax.plot(xs, p50, color=colors[fn], marker=markers[fn], lw=2.2, ms=6)
        ax.plot(xs, p95, color=colors[fn], ls="--", alpha=0.6, lw=1.5)
    if phys_cores:
        ax.axvline(phys_cores, color="gray", ls=":", alpha=0.75, lw=1.3)
    ax.set_title(f"{right_label} — Latency (P50 solid / P95 dashed)", fontweight="bold", pad=8)
    ax.set_ylabel("Latency (µs, log scale)" if right_lat_log else "Latency (µs)")
    if right_lat_log:
        ax.set_yscale("log")
    else:
        ax.set_ylim(bottom=0)

    # Row 2: CV (%)
    ax = axes[2, 0]
    for fn in left_funcs:
        if fn not in data:
            continue
        xs = [r["workers"] for r in data[fn]]
        ys = [r["cv"] for r in data[fn]]
        ax.plot(xs, ys, color=colors[fn], marker=markers[fn], lw=2.2, ms=6)
    ax.axhspan(0, 5, color="#2ca02c", alpha=0.10)
    ax.axhline(20, color="#d62728", ls="--", alpha=0.75, lw=1.4)
    if phys_cores:
        ax.axvline(phys_cores, color="gray", ls=":", alpha=0.75, lw=1.3)
    ax.set_title(f"{left_label} — Coefficient of Variation (CV)", fontweight="bold", pad=8)
    ax.set_xlabel("Workers")
    ax.set_ylabel("CV (%)")
    if cv_ylim_left:
        ax.set_ylim(*cv_ylim_left)
    else:
        ax.set_ylim(bottom=0)

    ax = axes[2, 1]
    for fn in right_funcs:
        if fn not in data:
            continue
        xs = [r["workers"] for r in data[fn]]
        ys = [r["cv"] for r in data[fn]]
        ax.plot(xs, ys, color=colors[fn], marker=markers[fn], lw=2.2, ms=6)
    ax.axhspan(0, 5, color="#2ca02c", alpha=0.10)
    ax.axhline(20, color="#d62728", ls="--", alpha=0.75, lw=1.4)
    if phys_cores:
        ax.axvline(phys_cores, color="gray", ls=":", alpha=0.75, lw=1.3)
    ax.set_title(f"{right_label} — Coefficient of Variation (CV)", fontweight="bold", pad=8)
    ax.set_xlabel("Workers")
    ax.set_ylabel("CV (%)")
    if cv_ylim_right:
        ax.set_ylim(*cv_ylim_right)
    else:
        ax.set_ylim(bottom=0)

    for row in axes:
        for a in row:
            a.set_xticks(xticks)
            a.tick_params(labelbottom=True)

    all_funcs = [fn for fn in left_funcs + right_funcs if fn in data]
    label_map = labels or {}
    func_handles = [
        Line2D([0], [0], color=colors[fn], marker=markers[fn], lw=2.2, ms=6, label=label_map.get(fn, fn))
        for fn in all_funcs
    ]
    ref_handles = [
        Line2D([0], [0], color="black", ls="-", lw=2.0, label="Solid: Throughput / P50 / CV"),
        Line2D([0], [0], color="black", ls="--", lw=1.5, alpha=0.65, label="Dashed (Latency): P95"),
        Line2D([0], [0], color="#d62728", ls="--", lw=1.4, alpha=0.75, label="20% Panurus CV threshold"),
        Patch(facecolor="#2ca02c", alpha=0.15, label="Excellent Stability (<5% CV)"),
    ]
    if phys_cores:
        ref_handles.append(
            Line2D([0], [0], color="gray", ls=":", lw=1.3, label=f"{phys_cores} physical cores (SMT > {phys_cores})")
        )

    fig.suptitle(title, fontsize=13.5, fontweight="bold", y=0.985)
    legend_rows = 2 if len(all_funcs) > 4 and labels else 1
    bottom_margin = 0.175 if legend_rows == 2 else 0.15
    fig.subplots_adjust(left=0.065, right=0.98, top=0.935, bottom=bottom_margin, wspace=0.18, hspace=0.30)

    leg1 = fig.legend(
        handles=func_handles,
        loc="lower center",
        bbox_to_anchor=(0.5, 0.068 if legend_rows == 2 else 0.065),
        ncol=3 if legend_rows == 2 else len(all_funcs),
        frameon=True,
        facecolor="#f8f9fa",
        edgecolor="#d0d7de",
        fontsize=9.2,
        title="Functions (End-to-End Single-Use Operations)",
        title_fontsize=9.5,
    )
    fig.legend(
        handles=ref_handles,
        loc="lower center",
        bbox_to_anchor=(0.5, 0.008),
        ncol=len(ref_handles),
        frameon=True,
        facecolor="#f8f9fa",
        edgecolor="#d0d7de",
        fontsize=8.6,
    )
    fig.add_artist(leg1)

    out_png.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_png, bbox_inches="tight", dpi=180)
    plt.close(fig)
    print(f"Saved {out_png}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Plot pqidemix and classical idemix worker-scaling figures.")
    parser.add_argument("--pq-log", type=Path, help="Path to pqidemix_sweep.log")
    parser.add_argument("--idemix-log", type=Path, help="Path to idemix_sweep.log")
    parser.add_argument("--out-dir", type=Path, required=True, help="Output directory for PNG figures")
    parser.add_argument("--dump-json", action="store_true", help="Also write parsed JSON summaries next to logs")
    parser.add_argument(
        "--host-label",
        default="Intel Xeon Sapphire Rapids (16 Physical Cores / 32 SMT, Go 1.27.5 amd64)",
        help="Host description shown in figure suptitles",
    )
    args = parser.parse_args()

    if not args.pq_log and not args.idemix_log:
        parser.error("at least one of --pq-log or --idemix-log is required")

    if args.pq_log:
        pq = parse_sweep_log(args.pq_log)
        for fn, rows in pq.items():
            errs = sum(1 for r in rows if r.get("error_rate", 0.0) != 0.0)
            print(f"  pqidemix {fn}: {len(rows)} points, non-zero errors={errs}")
        if args.dump_json:
            args.pq_log.with_suffix(".json").write_text(json.dumps(pq, indent=2), encoding="utf-8")

        pq_colors = {
            "KMIdentity": "#1f77b4",
            "Verify": "#d62728",
            "MatchIdentity": "#ff7f0e",
            "DeserializeSigner": "#8c564b",
            "Sign": "#9467bd",
            "SpendSign": "#2ca02c",
        }
        pq_markers = {
            "KMIdentity": "o",
            "Verify": "s",
            "MatchIdentity": "^",
            "DeserializeSigner": "X",
            "Sign": "v",
            "SpendSign": "D",
        }
        pq_labels = {
            "KMIdentity": "KMIdentity (fresh nym)",
            "Verify": "Verify (DeserVerifier+Verify, validation)",
            "MatchIdentity": "MatchIdentity (cold audit)",
            "DeserializeSigner": "DeserializeSigner (cold streaming)",
            "Sign": "Sign (no cached key)",
            "SpendSign": "SpendSign (DeserSigner+Sign, spend)",
        }
        plot_suite(
            f"pqidemix Single-Use Worker Scaling on {args.host_label}",
            pq,
            ["KMIdentity", "Verify", "MatchIdentity"],
            ["DeserializeSigner", "Sign", "SpendSign"],
            "Validation, Audit & Nym Gen (Cold)",
            "Signing & Signer Deser (Cold)",
            pq_colors,
            pq_markers,
            args.out_dir / "pqidemix-amd64-scaling.png",
            labels=pq_labels,
            cv_ylim_left=(0, 55),
            cv_ylim_right=(0, 240),
            right_tput_k=True,
            right_lat_log=False,
        )

    if args.idemix_log:
        cl = parse_sweep_log(args.idemix_log)
        for fn, rows in cl.items():
            errs = sum(1 for r in rows if r.get("error_rate", 0.0) != 0.0)
            print(f"  idemix {fn}: {len(rows)} points, non-zero errors={errs}")
        if args.dump_json:
            args.idemix_log.with_suffix(".json").write_text(json.dumps(cl, indent=2), encoding="utf-8")

        cl_colors = {
            "KMIdentity": "#1f77b4",
            "DeserializeSigner": "#8c564b",
            "Verify": "#2ca02c",
            "Sign": "#9467bd",
        }
        cl_markers = {
            "KMIdentity": "o",
            "DeserializeSigner": "X",
            "Verify": "D",
            "Sign": "v",
        }
        plot_suite(
            f"Classical idemix (BLS12_381_BBS_GURVY) Worker Scaling on {args.host_label}",
            cl,
            ["KMIdentity", "DeserializeSigner"],
            ["Verify", "Sign"],
            "Identity & Signer Deserialization",
            "Sign & Verify",
            cl_colors,
            cl_markers,
            args.out_dir / "idemix-amd64-scaling.png",
            cv_ylim_left=(0, 32),
            cv_ylim_right=(0, 145),
            right_tput_k=True,
            right_lat_log=False,
        )


if __name__ == "__main__":
    main()
