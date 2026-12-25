# ZKAT-SNARK Performance Evaluation & Regression-Testing Directives

!!! note "Mandatory Process"
    Every performance optimization cycle for `zkatsnark` (prover, verifier, circuits, GPU backends, or memory/concurrency
    tuning) **must** follow the directives in this document. Microbenchmark improvements or single-worker wins are
    **not sufficient** to accept a change; end-to-end, multi-worker, statistically stable measurements are required.

---

## 1. The Mandatory Performance Improvement Cycle

Follow these six stages in strict order for every optimization:

1. **Measure the Baseline (No Profiling First):**
   Run the exact target workload on the unmodified baseline commit with **no profiler attached**, sequentially, with
   zero concurrent CPU/GPU load, for a sufficient duration (§2), across the full worker scaling sweep (§3). Archive the
   raw output.
2. **Profile the Baseline (When Needed):**
   If the bottleneck is not already quantified on the exact target configuration (e.g., specific commitment scheme,
   rate, worker count, or Metal vs. CPU), run a **separate** profiling pass on the baseline and save the `.prof` files.
   Never reuse timing numbers from a profiled run as your baseline.
3. **Implement Isolated, Toggleable Changes:**
   Prefer one logical optimization per commit/PR. Where an optimization introduces a heuristic or trade-off (e.g., GPU
   dispatch threshold, background mask pool, multi-core verification), expose a runtime toggle or flag so it can be
   A/B-isolated without reverting code.
4. **Re-Measure After Changes (No Profiling First):**
   Re-run the **exact same** unprofiled command, duration, worker sweep, build tags, and flags as Step 1. Compare
   throughput, latency percentiles (P50/P95/P99), variance (CV), allocations, and GC against Step 1 before drawing any
   conclusion.
5. **Profile After Changes:**
   Run a **separate** profiling pass (`-profile` / `-cpuprofile` / `-memprofile` / `-mutexprofile` / `-blockprofile`)
   to verify that the targeted hotspot actually shrank, identify the new dominant bottleneck, and—when a regression or
   smaller-than-expected gain appears—compare directly against the baseline profile with `go tool pprof -diff_base`.
6. **Verify Correctness & Gate Acceptance:**
   A change is accepted only when it passes `-race` (CPU, `purego`, and `-tags metal` where applicable), preserves
   cryptographic soundness/HVZK, and shows **no unapproved regression** across the worker sweep (§3–§4).

---

## 2. Duration, Isolation, and Statistical Rigor

Short runs (`-duration=2s` or `-benchtime=2x`) are noisy and frequently produce false positives or hide regressions due
to cold caches, turbo-boost transients, GC cycle alignment, and low sample sizes.

### Minimum Measurement Durations

| Purpose | Minimum Duration (`-duration`) | Minimum Samples | Acceptable Variance (`CV`) |
|---|---:|---:|---:|
| Rapid A/B iteration / hypothesis check | **10 s** per worker step | $\ge 50$ ops | `< 15%` |
| Authoritative baseline vs. candidate / PR sign-off | **30 s – 1 m** per worker step | $\ge 200$ ops (or $\ge 1$ min for heavy circuits) | **`< 10%`** |

### Host & Execution Hygiene
- **Strictly sequential execution:** Never run two benchmark processes, builds, or heavy background tasks concurrently
  on the same machine.
- **Stable thermal & power state:** Run on AC power, wait for background OS indexing/builds to settle, and keep
  `GOMAXPROCS` identical between baseline and candidate runs.
- **Discard cold setup:** Ensure circuit compilation and key setup happen outside the timed loop (already handled by
  `TestParallelBenchmarkTransferServiceTransfer` and `TestParallelBenchmarkValidatorTransfer`).
- **Verify sample stability:** Check the harness `Throughput Timeline` and `CV`. If `CV > 15%` or the timeline ramps
  steeply across the run, increase `-duration` and re-run before comparing.

---

## 3. Worker Scaling Sweep & Sweet-Spot Discovery

Single-worker latency and saturated multi-worker throughput stress **different hardware resources** (single-stream ALU
and dispatch latency vs. memory bandwidth, lock contention, `par.Claim` worker-pool oversubscription, and GPU command
queue occupancy).

### Required Worker Progression
Always sweep workers from `1` up to the **maximum available cores** (`NumCPU`) in steps that expose both linear scaling
and saturation, e.g.:

- On a **10-core host** (e.g., Apple M1 Max): `-workers=1,2,4,6,8,10`
- On a **16-core host**: `-workers=1,2,4,8,12,16`
- On a **32+ core host**: `-workers=1,2,4,8,16,24,32` (up to `NumCPU`)

### Metrics to Evaluate Across the Sweep
1. **Single-worker latency (`W = 1`):** P50, P95, P99 — governs interactive/low-load transfer generation time.
2. **Scaling efficiency:**
   $$\text{Efficiency}(W) = \frac{\text{Real Throughput}(W)}{W \cdot \text{Real Throughput}(1)}$$
   A sharp drop before `NumCPU` signals contention (mutexes, shared scratch pools, `par.Claim` starvation, memory
   bandwidth wall, or GPU serialization).
3. **Effective amortized time per transfer:**
   $$T_{\text{eff}}(W) = \frac{1}{\text{Real Throughput}(W)}$$
4. **Operating sweet spot:** Identify the worker count $W^*$ that maximizes `Real Throughput` while keeping P95/P99
   latency and `CV` well-behaved.

### Case Study: Why Single-Worker Tuning Alone Causes Regressions
During Metal GPU tuning on Apple M1 Max (10 cores), raising `defaultGPUMinDomainSize` from `1<<16` to `1<<20`
eliminated a single-worker Metal regression on small `poseidon2` circuits ($N = 2^{17}$, where 10 idle CPU cores beat
GPU dispatch overhead). However, under `-workers=10` on `sha256-compact` (`hyperplonk-johnson`, `rate=2`, where
Round 0 is $2^{20}$ and Rounds 1–2 are $2^{19}, 2^{18}$):

- With `1<<20`: Rounds 1–2 fell back onto the already-saturated 10 CPU cores, dropping throughput to **21.37 ops/s**
  (P50 447.5 ms).
- With `1<<16`: Offloading Rounds 1–2 to Metal freed CPU cores for concurrent PIOPs, raising throughput to
  **27.68 ops/s (+29.5%)** (P50 349.7 ms, effective **36.1 ms/transfer**).

**Directive:** Never change a CPU/GPU offload threshold, concurrency limit, or background worker pool based only on
`W = 1` or microbenchmarks. Always verify across `W = 1 .. NumCPU` and keep workload-specific heuristics configurable
at runtime.

---

## 4. Additional Regression-Catching Rules

1. **Always A/B-Isolate Individual Levers:**
   When a PR bundles multiple optimizations, measure with each individual toggle on/off (e.g., `-mask_pool=0` vs. `4`,
   GPU Merkle on/off, `SetHyperPlonkGPUMinDomainSize`, `SetHyperPlonkBatchVerifySHA256`,
   `SetHyperPlonkParallelVerify`). Keep only changes that demonstrably help or are explicitly opt-in.
2. **Validate Microbenchmarks Against End-to-End Harnesses:**
   Microbenchmarks (`BenchmarkProve16`, `BenchmarkVerify16`, `BenchmarkMetalEncodeAndBuildTree`) isolate kernels, but
   can miss allocation pressure, serialization cost, and multi-worker contention. Always confirm with
   `TestParallelBenchmarkTransferServiceTransfer` (prover) and `TestParallelBenchmarkValidatorTransfer` (verifier).
3. **Track All System Health Columns (Not Just Median):**
   Every comparison table must inspect:
   - `Real Throughput` (ops/s) and `Effective Time / Op`
   - `P50`, `P95`, and `P99` latency (tail regressions often expose GC pauses or lock contention)
   - `CV` (variance)
   - `B/op`, `allocs/op`, `Alloc Rate (MB/s)`, and `GC Pause` / `GC Cycles`
   - `Goroutines Created` (must remain `0` or strictly bounded; non-zero growth flags a goroutine leak)
   - `Error Rate` (must be `0.0000%`)
4. **Test Both Build Modes When Applicable:**
   On Apple Silicon, test both pure CPU (no tags) and Metal (`-tags metal`), and confirm `-tags purego` still compiles
   and passes tests whenever assembly kernels are touched.
5. **Never Skip `-race` and Cross-Verification:**
   Run `go test -race` across all touched packages (including concurrent multi-worker tests) before accepting any
   benchmark number.

---

## 5. Standard Evaluation Commands

### Unprofiled Worker Scaling Sweep (Prover — Transfer)

**Metal GPU (`sha256-compact`, `hyperplonk-johnson`, `rate=2`):**
```bash
cd x/token/core/zkatsnark && go test -tags metal ./nogh/v1 \
  -run='^TestParallelBenchmarkTransferServiceTransfer$' \
  -proof_system=hyperplonk-johnson \
  -commitment_scheme=sha256-compact \
  -native_lookups \
  -whir_log_inv_rate=2 \
  -bits=64 \
  -curves=BN254 \
  -num_inputs=2 \
  -num_outputs=2 \
  -workers=1,2,4,6,8,10 \
  -duration=1m \
  -v
```

**Pure CPU (`poseidon2` or `sha256-compact` `rate=1`):**
```bash
cd x/token/core/zkatsnark && go test ./nogh/v1 \
  -run='^TestParallelBenchmarkTransferServiceTransfer$' \
  -proof_system=hyperplonk-johnson \
  -commitment_scheme=sha256-compact \
  -native_lookups \
  -whir_log_inv_rate=1 \
  -bits=64 \
  -curves=BN254 \
  -num_inputs=2 \
  -num_outputs=2 \
  -workers=1,2,4,6,8,10 \
  -duration=1m \
  -v
```

### Unprofiled Worker Scaling Sweep (Verifier — Validator)
```bash
cd x/token/core/zkatsnark && go test ./nogh/v1/validator \
  -run='^TestParallelBenchmarkValidatorTransfer$' \
  -proof_system=hyperplonk-johnson \
  -commitment_scheme=sha256-compact \
  -native_lookups \
  -whir_log_inv_rate=2 \
  -bits=64 \
  -curves=BN254 \
  -num_inputs=2 \
  -num_outputs=2 \
  -workers=1,2,4,6,8,10 \
  -duration=30s \
  -v
```

### Separate Profiling Pass (Baseline & Candidate)
Run **after** the unprofiled timing measurement, targeting the sweet-spot or bottleneck worker count:
```bash
# Capture CPU, memory, and mutex profiles (save baseline vs. candidate separately)
cd x/token/core/zkatsnark && go test -tags metal ./nogh/v1 \
  -run='^TestParallelBenchmarkTransferServiceTransfer$' \
  -proof_system=hyperplonk-johnson \
  -commitment_scheme=sha256-compact \
  -native_lookups \
  -whir_log_inv_rate=2 \
  -bits=64 \
  -curves=BN254 \
  -num_inputs=2 \
  -num_outputs=2 \
  -workers=10 \
  -duration=30s \
  -cpuprofile=/tmp/transfer_cpu.prof \
  -memprofile=/tmp/transfer_mem.prof \
  -mutexprofile=/tmp/transfer_mutex.prof

# Inspect top hotspots or diff candidate against baseline
go tool pprof -top -cum /tmp/transfer_cpu.prof
go tool pprof -top -diff_base=/tmp/baseline_cpu.prof /tmp/candidate_cpu.prof
```

### Kernel Microbenchmarks (`BenchmarkProve16` / `BenchmarkVerify16`)
```bash
cd x/token/core/zkatsnark && \
  go test ./nogh/v1/crypto/internal/hyperplonk/bn254 -run='^$' -bench='Benchmark(Prove|Verify)16' -benchtime=10s -count=3 && \
  go test -tags metal ./nogh/v1/crypto/internal/hyperplonk/bn254 -run='^$' -bench='Benchmark(Prove|Verify)16' -benchtime=10s -count=3
```

---

## 6. Reproducing Intel Xeon Sapphire Rapids (`amd64`) Benchmarks & Regenerating Plots

The authoritative `amd64` scaling figures under `docs/drivers/images/` are generated from raw `30s`/step sequential
unprofiled logs archived on the Intel Xeon Sapphire Rapids benchmark machine (32 vCPUs / 16 physical cores,
AVX-512F/BW/VL/IFMA52/VBMI2 + SHA-NI + ADX/BMI2).

### Remote Directory Layout & Naming Conventions

On the benchmark host (`PERF_HOST`, accessed with `PERF_SSH_KEY`), repositories and raw logs follow a fixed layout:

- **Workspace:** `~/panurus-labs/x/token/core/zkatsnark/`
- **Archived raw logs:** `~/baseline-results/<milestone>/`
  - Historical milestones already archived: `0a1c9fa-sapphire-rapids`, `amd64-asm-sapphire-rapids`,
    `amd64-ifma52-r3-sapphire-rapids` through `amd64-ifma52-r12-sapphire-rapids`.
  - New optimization waves should be stored under `~/baseline-results/amd64-ifma52-r<N>-sapphire-rapids/`.
- **Required files per milestone directory:**
  - `prover_sha256-compact_johnson_rate1.txt`
  - `prover_sha256-compact_johnson_rate2.txt`
  - `verifier_sha256-compact_johnson_rate2.txt`
  - Optional: `microbench_prove_verify16.txt` and separate `.prof` files (`r1_w1_cpu.prof`, `r1_w24_cpu.prof`, etc.).

### Step-by-Step Remote Run & Plot Regeneration

Set `PERF_HOST` (e.g. `user@host`) and `PERF_SSH_KEY` (path to the SSH private key) in your shell:

```bash
export PERF_HOST="user@<sapphire-rapids-host>"
export PERF_SSH_KEY="~/.ssh/perf_machine"
export SSH_OPTS="-n -i $PERF_SSH_KEY -o ServerAliveInterval=30 -o ServerAliveCountMax=6"
export MILESTONE="amd64-ifma52-r13-sapphire-rapids"
```

1. **Sync `zkatsnark` to the remote host:**
   ```bash
   rsync -az --exclude='.git' --exclude='plan.md' \
     -e "ssh -i $PERF_SSH_KEY -o ServerAliveInterval=30 -o ServerAliveCountMax=6" \
     x/token/core/zkatsnark/ "$PERF_HOST:~/panurus-labs/x/token/core/zkatsnark/"
   ```

2. **Verify correctness on `amd64` (`-race` and `-tags purego`):**
   ```bash
   ssh $SSH_OPTS "$PERF_HOST" 'export PATH=$PATH:/usr/local/go/bin && cd ~/panurus-labs/x/token/core/zkatsnark && \
     go test -race -count=1 ./nogh/v1/crypto/internal/hyperplonk/internal/frvec/... \
       ./nogh/v1/crypto/internal/hyperplonk/internal/whir/... \
       ./nogh/v1/crypto/internal/hyperplonk/internal/cbip/... \
       ./nogh/v1/crypto/internal/hyperplonk/internal/piop/... \
       ./nogh/v1/crypto/backend/... && \
     go test -tags purego -count=1 ./nogh/v1/crypto/internal/hyperplonk/internal/frvec/... \
       ./nogh/v1/crypto/internal/hyperplonk/internal/whir/... \
       ./nogh/v1/crypto/internal/hyperplonk/internal/cbip/...'
   ```

3. **Run the authoritative sequential unprofiled `30s`/step sweep (~12 min total):**
   ```bash
   ssh $SSH_OPTS "$PERF_HOST" "export PATH=\$PATH:/usr/local/go/bin && cd ~/panurus-labs/x/token/core/zkatsnark && \
     OUT=~/baseline-results/$MILESTONE && mkdir -p \"\$OUT\" && \
     go test -v -count=1 -timeout=40m ./nogh/v1 \
       -run='^TestParallelBenchmarkTransferServiceTransfer\$' \
       -proof_system=hyperplonk-johnson -commitment_scheme=sha256-compact -native_lookups \
       -whir_log_inv_rate=1 -bits=64 -curves=BN254 -num_inputs=2 -num_outputs=2 \
       -workers=1,2,4,8,16,24,32 -duration=30s > \"\$OUT/prover_sha256-compact_johnson_rate1.txt\" 2>&1 && \
     go test -v -count=1 -timeout=40m ./nogh/v1 \
       -run='^TestParallelBenchmarkTransferServiceTransfer\$' \
       -proof_system=hyperplonk-johnson -commitment_scheme=sha256-compact -native_lookups \
       -whir_log_inv_rate=2 -bits=64 -curves=BN254 -num_inputs=2 -num_outputs=2 \
       -workers=1,2,4,8,16,24,32 -duration=30s > \"\$OUT/prover_sha256-compact_johnson_rate2.txt\" 2>&1 && \
     go test -v -count=1 -timeout=40m ./nogh/v1/validator \
       -run='^TestParallelBenchmarkValidatorTransfer\$' \
       -proof_system=hyperplonk-johnson -commitment_scheme=sha256-compact -native_lookups \
       -whir_log_inv_rate=2 -bits=64 -curves=BN254 -num_inputs=2 -num_outputs=2 \
       -workers=1,2,4,8,16,24,32 -duration=30s > \"\$OUT/verifier_sha256-compact_johnson_rate2.txt\" 2>&1"
   ```
   > **Cloud-VM Host Variance Check:** Always inspect `verifier_sha256-compact_johnson_rate2.txt` alongside prover
   > results. When verifier code is untouched, any >1.5% shift or CV spike in the verifier run signals shared-host
   > noisy-neighbor / DRAM-bandwidth contention on the VPC VM; verify with `vmstat 1 2` and re-run on a quiet window
   > before making accept/reject calls on marginal high-`W` deltas.

4. **Sync raw logs locally and regenerate all 3 plots under `docs/drivers/images/`:**
   ```bash
   mkdir -p /tmp/zkatsnark-baseline-results
   rsync -az -e "ssh -i $PERF_SSH_KEY -o ServerAliveInterval=30 -o ServerAliveCountMax=6" \
     "$PERF_HOST:~/baseline-results/" /tmp/zkatsnark-baseline-results/

   # If adding a new milestone r<N>, append its folder/label entry to PROVER_MILESTONES
   # (and VERIFIER_MILESTONES) in x/token/core/zkatsnark/scripts/plot_amd64_scaling.py first.
   uv run --with matplotlib python3 x/token/core/zkatsnark/scripts/plot_amd64_scaling.py \
     --data-dir /tmp/zkatsnark-baseline-results \
     --out-dir docs/drivers/images
   ```
   This regenerates:
   - `docs/drivers/images/zkatsnark-amd64-prover-rate1-w-scaling.png`
   - `docs/drivers/images/zkatsnark-amd64-prover-rate2-w-scaling.png`
   - `docs/drivers/images/zkatsnark-amd64-verifier-rate2-w-scaling.png`
   - When `sha256-full-f5fdbb9-sapphire-rapids/` is present, also regenerates the full `sha256` vs. `sha256-compact`
     comparison plots (`zkatsnark-amd64-sha256-full-{prover-rate1,prover-rate2,verifier-rate2}-w-scaling.png`).

5. **Validate documentation build (strict mode):**
   ```bash
   make docs
   ```
