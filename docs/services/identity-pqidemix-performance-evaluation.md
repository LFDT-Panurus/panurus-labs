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
| ISA Extensions | AVX2, AVX-512F/DQ/BW/VL/IFMA, VAES, AES-NI, SHA-NI |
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

| Benchmark | Classical `idemix` | `pqidemix` Baseline | `pqidemix` Optimized (Stage C3) | Speedup vs Baseline | vs Classical `idemix` |
|---|---:|---:|---:|---:|---:|
| `Identity` (`BenchmarkKmIdentity`) | 4.48 ms | 113.9 ms (123k allocs) | **8.89 ms** (531 KB, 78 allocs) | **12.8×** | 2.0× slower (lattice P2 proof) |
| `Sign` | ~0.27 ms | ~0.35 ms | **281 µs** (49.6 KB, 4 allocs) | **1.2×** | **Parity** |
| `VerifyCold` | ~0.36 ms | 32.4 ms (2.97 MB, 925 allocs) | **1.69 ms** (33.8 KB, 8 allocs) | **19.2×** | 4.7× slower (cold lattice verify) |
| `VerifyCached` | ~0.36 ms | 220 µs | **68.7 µs** (546 B, 4 allocs) | **3.2×** | **5.2× faster** |
| `MatchIdentityCold` | — | ~33 ms | **1.61 ms** (776 B, 8 allocs) | **20.5×** | — |
| `MatchIdentityCached` | — | ~500 µs | **84.9 µs** (272 B, 5 allocs) | **5.9×** | — |

### Parallel Throughput & CV (`token/services/benchmark`, 32 workers, 3s)

| Benchmark | Classical `idemix` (32w) | `pqidemix` Baseline (32w) | `pqidemix` Stage C3 (32w) | P50 (32w) | CV (1w / 16w / 32w) | Errors |
|---|---:|---:|---:|---:|---:|---:|
| `KMIdentity` | 5,451/s (CV 24.5%) | 29.2/s | **3,370/s** (**115× baseline**) | 7.99 ms | 42.9% / 43.6% / 46.0% | 0 |
| `Sign` | 61,242/s (CV 106.8%) | 70,673/s | **99,032/s** (**1.62× idemix**) | 228 µs | 79.1% / 82.0% / 122.6% | 0 |
| `VerifyCold` | 72,164/s (CV 100.4%) | 834/s | **18,515/s** (**22.2× baseline**) | 1.67 ms | 2.4% / 7.0% / 28.8% | 0 |
| `VerifyCached` | 72,164/s (CV 100.4%) | 44,791/s | **463,391/s** (**6.4× idemix**) | 67.7 µs | 16.8% / 8.7% / 13.2% | 0 |
| `DeserializeSigner` | 6,505/s (CV 26.9%) | 22,136/s | **158,942/s** (**24.4× idemix**) | 132 µs | 13.4% / 53.9% / 156.0% | 0 |
| `MatchIdentityCold` | — | 822/s | **19,668/s** (**23.9× baseline**) | 1.61 ms | 1.6% / 2.6% / 4.2% | 0 |
| `MatchIdentityCached` | — | 46,099/s | **366,980/s** (**8.0× baseline**) | 84.5 µs | 4.3% / 4.9% / 10.3% | 0 |

### Worker-Scaling Data (`1 → 32` Workers)

| Function | 1w (ops/s) | 2w (ops/s) | 4w (ops/s) | 8w (ops/s) | 16w (ops/s) | 24w (ops/s) | 32w (ops/s) | 1→32w Scaling |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `pqidemix KMIdentity` | 109.3 | 214.0 | 462.0 | 892.6 | 1,760 | 2,577 | **3,370** | **30.8×** |
| `idemix KMIdentity` | 221.6 | 435.9 | 865.5 | 1,711 | 3,236 | 4,644 | **5,451** | 24.6× |
| `pqidemix VerifyCold` | 608.8 | 1,213 | 2,406 | 4,801 | 9,562 | 14,377 | **18,515** | **30.4×** |
| `pqidemix MatchIdentityCold` | 637.5 | 1,251 | 2,494 | 4,982 | 9,988 | 14,804 | **19,668** | **30.8×** |
| `pqidemix VerifyCached` | 14,561 | 29,011 | 58,123 | 116,155 | 230,828 | 347,781 | **463,391** | **31.8×** |
| `idemix Verify` | 2,925 | 5,726 | 11,286 | 21,249 | 38,718 | 52,840 | **72,164** | 24.7× |
| `pqidemix Sign` | 3,578 | 7,035 | 13,890 | 27,701 | 55,632 | 81,543 | **99,032** | **27.7×** |
| `idemix Sign` | 3,897 | 7,670 | 15,168 | 29,333 | 53,771 | 63,928 | **61,242** | 15.7× |
| `pqidemix MatchIdentityCached` | 11,778 | 23,438 | 46,681 | 93,299 | 186,055 | 277,119 | **366,980** | **31.2×** |
| `pqidemix DeserializeSigner` | 8,167 | 16,098 | 31,262 | 60,990 | 115,386 | 163,768 | **158,942** | **19.5×** |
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

## 7. Summary of Optimizations and Security Invariants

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
