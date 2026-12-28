# PQIdemix Performance Evaluation & Experiment Directives (`amd64`)

Performance evaluation, optimization summary, worker-scaling analysis, and reproducible benchmarking directives for
`x/token/services/identity/pqidemix` compared against classical `idemix` (`BLS12_381_BBS_GURVY`).

!!! note "Mandatory Process"
    Every performance optimization cycle for `pqidemix` (lattice LNP prover/verifier, assembly kernels, ephemeral ML-DSA
    signing/verification, serialization, or caching/concurrency tuning) **must** preserve full cryptographic security
    (parameters, constant-time Gaussian/rejection sampling, KAT bit-exactness, secret zeroization) and be validated with
    end-to-end multi-worker measurements (`Error Rate = 0.0000%`, `-race`, `-tags purego`, and parser fuzz tests).

---

## 1. Test Environment

| Property | Value |
|---|---|
| Host | Intel Xeon Processor (Sapphire Rapids) |
| Topology | 32 logical CPUs (2 sockets × 8 physical cores × 2 SMT threads) |
| ISA Extensions | AVX2, AVX-512F/DQ/BW/VL/IFMA, AES-NI, SHA-NI |
| RAM | 78 GiB |
| Go Toolchain | Go 1.27.5 `linux/amd64` (`CGO_ENABLED=0`) |
| Harnesses | Standard Go `testing.B` (`bench_test.go`, `km_bench_test.go`) and Panurus parallel benchmark framework (`token/services/benchmark`) |

All 49 `pqidemix` runs (`1, 2, 4, 8, 16, 24, 32` workers × 7 functions) and all 28 classical `idemix` runs
(`1, 2, 4, 8, 16, 24, 32` workers × 4 functions) completed with **0 errors (`0.0000%` error rate)** and
`require.Zero(t, r.ErrorCount)`.

---

## 2. Unified Worker-Scaling Plots

### `pqidemix` (Post-Quantum)

![pqidemix Worker Scaling on Intel Xeon Sapphire Rapids](images/pqidemix-amd64-scaling.png)

### Classical `idemix` (`BLS12_381_BBS_GURVY`)

![Classical idemix Worker Scaling on Intel Xeon Sapphire Rapids](images/idemix-amd64-scaling.png)

---

## 3. Comparison vs Classical `idemix` and Baseline

### Single-Threaded Go Benchmarks (`testing.B`)

| Benchmark | Classical `idemix` | `pqidemix` Baseline | `pqidemix` Optimized | Speedup vs Baseline | vs Classical `idemix` |
|---|---:|---:|---:|---:|---:|
| `Identity` (`BenchmarkKmIdentity`) | 4.48 ms | 113.9 ms (123k allocs) | **10.3–11.6 ms** (490–518 KB, 78 allocs) | **9.8–11.0×** | 2.3–2.6× slower (lattice P2 proof) |
| `Sign` | ~0.27 ms | ~0.35 ms | **285 µs** (53.1 KB, 5 allocs) | **1.2×** | **Parity** |
| `VerifyCold` | ~0.36 ms | 32.4 ms (2.97 MB, 925 allocs) | **2.22 ms** (33.8 KB, 8 allocs) | **14.6×** | 6.2× slower (cold lattice verify) |
| `VerifyCached` | ~0.36 ms | 220 µs | **68.3 µs** (546 B, 4 allocs) | **3.2×** | **5.3× faster** |
| `MatchIdentityCold` | — | ~33 ms | **2.15 ms** (776 B, 8 allocs) | **15.4×** | — |
| `MatchIdentityCached` | — | ~500 µs | **85.0 µs** (272 B, 5 allocs) | **5.9×** | — |

### Parallel Throughput & CV (`token/services/benchmark`, 32 workers, 3s)

| Benchmark | Classical `idemix` (32w) | `pqidemix` Baseline (32w) | `pqidemix` Optimized (32w) | P50 (32w) | CV (1w / 16w / 32w) | Errors |
|---|---:|---:|---:|---:|---:|---:|
| `KMIdentity` | 5,451/s (CV 24.5%) | 29.2/s | **2,783/s** (**95× baseline**) | 9.70 ms | 36.4% / 43.9% / 42.3% | 0 |
| `Sign` | 61,242/s (CV 106.8%) | 70,673/s | **97,163/s** (**1.59× idemix**) | 230 µs | 79.4% / 82.5% / 105.6% | 0 |
| `VerifyCold` | 72,164/s (CV 100.4%) | 834/s | **14,404/s** (**17.3× baseline**) | 2.18 ms | 4.1% / 4.0% / 6.6% | 0 |
| `VerifyCached` | 72,164/s (CV 100.4%) | 44,791/s | **460,680/s** (**6.4× idemix**) | 67.6 µs | 13.0% / 15.2% / 37.7% | 0 |
| `DeserializeSigner` | 6,505/s (CV 26.9%) | 22,136/s | **161,272/s** (**24.8× idemix**) | 132 µs | 14.9% / 56.5% / 153.5% | 0 |
| `MatchIdentityCold` | — | 822/s | **14,819/s** (**18.0× baseline**) | 2.14 ms | 1.4% / 8.0% / 3.8% | 0 |
| `MatchIdentityCached` | — | 46,099/s | **365,183/s** (**7.9× baseline**) | 84.7 µs | 3.8% / 6.7% / 11.4% | 0 |

### Worker-Scaling Data (`1 → 32` Workers)

| Function | 1w (ops/s) | 2w (ops/s) | 4w (ops/s) | 8w (ops/s) | 16w (ops/s) | 24w (ops/s) | 32w (ops/s) | 1→32w Scaling |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `pqidemix KMIdentity` | 92.8 | 183.1 | 373.6 | 706.4 | 1,408 | 2,109 | **2,783** | **30.0×** |
| `idemix KMIdentity` | 221.6 | 435.9 | 865.5 | 1,711 | 3,236 | 4,644 | **5,451** | 24.6× |
| `pqidemix VerifyCold` | 457.1 | 897.0 | 1,833 | 3,624 | 7,298 | 10,897 | **14,404** | **31.5×** |
| `pqidemix MatchIdentityCold` | 469.6 | 926.6 | 1,868 | 3,724 | 7,342 | 11,101 | **14,819** | **31.6×** |
| `pqidemix VerifyCached` | 14,576 | 29,168 | 57,752 | 116,044 | 232,042 | 348,189 | **460,680** | **31.6×** |
| `idemix Verify` | 2,925 | 5,726 | 11,286 | 21,249 | 38,718 | 52,840 | **72,164** | 24.7× |
| `pqidemix Sign` | 3,540 | 7,131 | 13,816 | 27,606 | 53,978 | 79,216 | **97,163** | **27.5×** |
| `idemix Sign` | 3,897 | 7,670 | 15,168 | 29,333 | 53,771 | 63,928 | **61,242** | 15.7× |
| `pqidemix MatchIdentityCached` | 11,826 | 23,392 | 46,670 | 93,332 | 185,435 | 276,912 | **365,183** | **30.9×** |
| `pqidemix DeserializeSigner` | 8,155 | 16,027 | 31,501 | 60,970 | 114,925 | 157,306 | **161,272** | **19.8×** |
| `idemix DeserializeSigner` | 227.7 | 452.6 | 906.1 | 1,792 | 3,516 | 5,206 | **6,505** | 28.6× |

---

## 4. Performance Improvement Cycle & Evaluation Directives

Follow these stages for every `pqidemix` optimization:

1. **Measure the Baseline (Unprofiled, Sequential):** Run both `testing.B` and `TestParallelBenchmarkPQIdemix*` with no
   profiler attached and zero concurrent load on the host. Archive the raw logs.
2. **Profile Separately:** Capture `-cpuprofile` and `-memprofile` in a dedicated pass; never report timing numbers
   from a profiled run.
3. **Track Full System Health:** Inspect `Real Throughput`, `P50`/`P95`/`P99`, `IQR`, `CV`, `B/op`, `allocs/op`,
   `Alloc Rate (MB/s)`, `GC Cycles` / `GC Pause`, `Goroutines Created`, and `Error Rate` (must be `0.0000%`).
   - Note that `KMIdentity` (~41–45% CV) and `Sign` (~80–85% CV) have inherent geometric rejection-sampling variance
     even at `W = 1`; deterministic verification paths (`VerifyCold`, `MatchIdentityCold`, `MatchIdentityCached`,
     `VerifyCached`) should keep `CV < 10–20%` on physical cores.
4. **Verify Correctness & Security:** Before accepting any change, pass `go test -race ./...`,
   `go test -tags=purego -race ./...`, parser fuzz tests (`FuzzDeserializers`, `FuzzDeserializeAuditInfo`,
   `FuzzSignerInfoDecode`), `go vet`, and `golangci-lint`.

---

## 5. Standard Evaluation Commands

### Single-Threaded Go Benchmarks (`testing.B`)

```bash
cd x/token/services/identity/pqidemix && \
  CGO_ENABLED=0 go test -run='^$' -bench='Benchmark(PQIdemix|KmIdentity)' -benchtime=2s -benchmem .
```

### Panurus Parallel Benchmarks (`token/services/benchmark`)

```bash
# Default (NumCPU workers)
cd x/token/services/identity/pqidemix && \
  CGO_ENABLED=0 go test -v -count=1 -run='^TestParallelBenchmarkPQIdemix' .

# Specific worker count (e.g. 16 physical cores) and custom duration
cd x/token/services/identity/pqidemix && \
  CGO_ENABLED=0 go test -v -count=1 -run='^TestParallelBenchmarkPQIdemix' . -workers=16 -duration=10s
```

### Separate Profiling Pass (CPU & Allocation Hotspots)

```bash
cd x/token/services/identity/pqidemix && \
  CGO_ENABLED=0 go test -run='^$' -bench='BenchmarkPQIdemix/(Identity|VerifyCold|VerifyCached|MatchIdentityCached)$' \
    -benchtime=2s -benchmem \
    -cpuprofile=/tmp/pq_cpu.prof \
    -memprofile=/tmp/pq_mem.prof .

go tool pprof -top -nodecount=20 /tmp/pq_cpu.prof
go tool pprof -top -alloc_space -nodecount=20 /tmp/pq_mem.prof
```

---

## 6. Reproducing Sapphire Rapids (`amd64`) Sweeps & Regenerating Plots

The scripts under `x/token/services/identity/pqidemix/scripts/` automate the full sequential sweep and plot generation:

- `x/token/services/identity/pqidemix/scripts/run_scaling_sweep.sh` — compiles `pqidemix` and classical `idemix` test
  binaries once and runs sequential unprofiled sweeps across `WORKERS` (`1 2 4 8 16 24 32` by default).
- `x/token/services/identity/pqidemix/scripts/plot_amd64_scaling.py` — parses the raw sweep logs, verifies `0` errors
  across all data points, and generates the unified 3×2 figures under `docs/services/images/`.

### Step-by-Step Remote Run & Plot Regeneration

Set `PERF_HOST` and `PERF_SSH_KEY` in your shell:

```bash
export PERF_HOST="user@<sapphire-rapids-host>"
export PERF_SSH_KEY="~/.ssh/perf_machine"
export SSH_OPTS="-n -i $PERF_SSH_KEY -o ServerAliveInterval=30 -o ServerAliveCountMax=6"
```

1. **Sync `pqidemix` to the remote host:**
   ```bash
   rsync -az --delete \
     -e "ssh -i $PERF_SSH_KEY -o ServerAliveInterval=30 -o ServerAliveCountMax=6" \
     x/token/services/identity/pqidemix/ "$PERF_HOST:~/pqidemix-perf/"
   ```

2. **Verify correctness on `amd64` (`-race`, `-tags=purego`, and parser fuzz tests):**
   ```bash
   ssh $SSH_OPTS "$PERF_HOST" 'cd ~/pqidemix-perf && \
     CGO_ENABLED=1 go test -race -run="^Test[^P]" ./... && \
     CGO_ENABLED=1 go test -tags=purego -race -run="^Test[^P]" ./... && \
     CGO_ENABLED=0 go test . -run="^$" -fuzz="^FuzzDeserializers$" -fuzztime=10s && \
     CGO_ENABLED=0 go test . -run="^$" -fuzz="^FuzzDeserializeAuditInfo$" -fuzztime=10s && \
     CGO_ENABLED=0 go test . -run="^$" -fuzz="^FuzzSignerInfoDecode$" -fuzztime=10s'
   ```

3. **Run the sequential unprofiled worker-scaling sweep (both `pqidemix` and classical `idemix`):**
   ```bash
   ssh $SSH_OPTS "$PERF_HOST" \
     'cd ~/pqidemix-perf && OUT_DIR=/tmp/pqidemix-results WORKERS="1 2 4 8 16 24 32" ./scripts/run_scaling_sweep.sh'
   ```
   *(Optional: pass `DURATION=10s` or `DURATION=30s` for longer authoritative runs, or `RUN_IDEMIX=0` to sweep only `pqidemix`.)*

4. **Fetch raw logs locally and regenerate both figures under `docs/services/images/`:**
   ```bash
   mkdir -p /tmp/pqidemix-results
   rsync -az -e "ssh -i $PERF_SSH_KEY" \
     "$PERF_HOST:/tmp/pqidemix-results/" /tmp/pqidemix-results/

   uv run --with matplotlib python3 \
     x/token/services/identity/pqidemix/scripts/plot_amd64_scaling.py \
     --pq-log /tmp/pqidemix-results/pqidemix_sweep.log \
     --idemix-log /tmp/pqidemix-results/idemix_sweep.log \
     --out-dir docs/services/images
   ```
   This regenerates:
   - `docs/services/images/pqidemix-amd64-scaling.png`
   - `docs/services/images/idemix-amd64-scaling.png`

5. **Validate documentation build (strict mode):**
   ```bash
   make docs
   ```

---

## 7. Summary of Optimizations & Security Invariants

1. **Algorithmic & Go-Level (`internal/lnp`, `prover`, `pqidemix`)**:
   - Word-level 64-bit bitstream `Encoder`/`Decoder`, zero-division `div2ModQCentered`, fused `nttInverseScaled`, and
     Montgomery CRT reconstruction.
   - Algebraic factorization & contraction of `VerifyP2`: direct contraction of Z4 (`oDs_az1 = ODs * auto(z1)`,
     reducing 268 → 14 dot products with 14 mod-`Q` CRT reductions preserving $|S(k)| < 2^{108} \ll P/2$) and Z3
     beta columns (eliminating `betaCol0`/`betaCol1` and 622 KB of scratch), 0-NTT `diagToCRTDispatch`, exact
     2-prime CRT + branchless Garner mod `Q` ($Q - p_0 = 2356$) for short-vector dot products, division-free
     `remPosQ` ($Q = 2^{50} + 565$), pulled-out `inv2`, and single-prime `p0`-NTT (`AcomNTT`) for `OpeningVerify`
     and `computeNym`.
   - Prover statement cache (`NewProverStmtCache`, `ProveP2Cached`), cached credential verification hash
     (`verifiedCredHash`), and `DefaultProverLimit()` scaled to `GOMAXPROCS`.
   - Strict canonical zero-copy DER (`unmarshalSignatureInto`), SIMD `bytes.IndexByte`-accelerated canonical JSON
     decoders (`scanJSONBase64` with explicit `\r`/`\n`/`\\` rejection), and pre-sized canonical JSON marshalers
     (`marshalAuditInfoCanonical`, `marshalSignerInfoCanonical`).
2. **amd64 Assembly (`internal/lnp/asm_amd64.s`, `internal/lnp/aes_amd64.s`)**:
   - 52-bit Montgomery (`R = 2^52`) AVX-512IFMA kernels for forward/inverse NTT, fused `PolyToCRT`, **lazy-reduced
     104-bit `crtPolyDotIFMA`** (1 Montgomery reduction per ≤252 terms), and P2 ECRT recombination.
   - **Register-resident 16-row tiled `szAcc4RowsBlockAVX512`** (16× less L1D traffic), `dotFromBitsAVX512`, and
     inline 4-block parallel AES-256-CTR (`aes256CTRBlocksNI`).
   - Runtime CPU feature dispatch via `golang.org/x/sys/cpu` with portable `purego` fallback.
3. **AVX-to-SSE Stall, Escape & CV Stabilization (`ephem`, `pqidemix`, `internal/lnp`)**:
   - Added `VZEROUPPER` (`ephem/vzeroupper_amd64.s`) after `cloudflare/circl` ML-DSA calls to prevent 70-cycle
     AVX-to-SSE transition stalls in `crypto/sha256.blockSHANI`.
   - Fixed `RNG` fallback escape (`rng.go`) and stack-buffered `ctxP2HashedInto`, `ctxSigHashedInto`,
     `presCacheKeyDirect`, and `hashZ34` so `VerifyCold`/`MatchIdentityCold` drop from 38 → 8 allocs/op and
     `KMIdentity` drops from 229 → 78 allocs/op.
   - Replaced `sync.Pool` with bounded GC-immune free-list channels (`verifyScratchCh`, `proveP2ScratchCh`,
     `auditDecodeScratchCh`) with explicit secret wiping (`clear(...)`) before reuse.
   - Replaced `container/list` + write-lock-on-hit LRU in `presCache` and `epkCache` with flat padded per-shard
     second-chance CLOCK arrays (pure `RLock` on hit, zero pointer chasing), added a bounded **public-only**
     `signerInfoCache` (verified by exact `bytes.Equal`, zero secrets cached), and shortened `secretMu.RLock` in
     `openESK`/`sealESK` using a stack-wiped key copy.
4. **Security Invariants Preserved**:
   - Identical cryptographic parameters and KAT bit-exactness across all profiles.
   - Constant-time Gaussian rejection sampling preserved via branchless degree-13 Estrin `expNegUnit` (`< 2^-56` error)
     and full-table `cdfSampler155`.
   - All secret-bearing buffers (`proveP2Scratch`, `RNG.rk`, `KeyManager.Close()`, stack `siKey` copies, `AuditInfo`
     openings in `MatchIdentity`) are explicitly zeroized after use; no private keys or expanded AES round keys are
     cached in `KeyManager`.
