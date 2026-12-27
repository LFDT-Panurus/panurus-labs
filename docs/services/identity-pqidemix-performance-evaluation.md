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
| `Identity` (`BenchmarkKmIdentity`) | 4.48 ms | 113.9 ms (123k allocs) | **12.6–12.9 ms** (588–620 KB, 228–229 allocs) | **8.9×** | 2.8–2.9× slower (lattice P2 proof) |
| `Sign` | ~0.27 ms | ~0.35 ms | **282 µs** (53.1 KB, 5 allocs) | **1.2×** | **Parity** |
| `VerifyCold` | ~0.36 ms | 32.4 ms (2.97 MB, 925 allocs) | **3.14 ms** (56.6 KB, 38 allocs) | **10.3×** | 8.7× slower (cold lattice verify) |
| `VerifyCached` | ~0.36 ms | 220 µs | **68.5 µs** (546 B, 4 allocs) | **3.2×** | **5.3× faster** |
| `MatchIdentityCold` | — | ~33 ms | **3.30 ms** (23.6 KB, 38 allocs) | **10.0×** | — |
| `MatchIdentityCached` | — | ~500 µs | **326 µs** (272 B, 5 allocs) | **1.5×** | — |

### Parallel Throughput & CV (`token/services/benchmark`, 32 workers, 3s)

| Benchmark | Classical `idemix` (32w) | `pqidemix` Baseline (32w) | `pqidemix` Optimized (32w) | P50 (32w) | CV (1w / 16w / 32w) | Errors |
|---|---:|---:|---:|---:|---:|---:|
| `KMIdentity` | 5,451/s (CV 24.5%) | 29.2/s | **2,284/s** (**78× baseline**) | 11.5 ms | 48.0% / 45.4% / 45.1% | 0 |
| `Sign` | 61,242/s (CV 106.8%) | 70,673/s | **97,500/s** (**1.59× idemix**) | 230 µs | 78.7% / 83.3% / 104.6% | 0 |
| `VerifyCold` | 72,164/s (CV 100.4%) | 834/s | **9,662/s** (**11.6× baseline**) | 3.22 ms | 6.0% / 5.7% / 9.9% | 0 |
| `VerifyCached` | 72,164/s (CV 100.4%) | 44,791/s | **453,834/s** (**6.3× idemix**) | 67.7 µs | 27.3% / 19.3% / 127.6% | 0 |
| `DeserializeSigner` | 6,505/s (CV 26.9%) | 22,136/s | **66,366/s** (**10.2× idemix**) | 260 µs | 12.9% / 163.9% / 167.4% | 0 |
| `MatchIdentityCold` | — | 822/s | **9,592/s** (**11.7× baseline**) | 3.29 ms | 4.7% / 4.2% / 5.5% | 0 |
| `MatchIdentityCached` | — | 46,099/s | **97,533/s** (**2.1× baseline**) | 326 µs | 2.2% / 14.5% / 2.7% | 0 |

### Worker-Scaling Data (`1 → 32` Workers)

| Function | 1w (ops/s) | 2w (ops/s) | 4w (ops/s) | 8w (ops/s) | 16w (ops/s) | 24w (ops/s) | 32w (ops/s) | 1→32w Scaling |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `pqidemix KMIdentity` | 68.8 | 154.6 | 309.7 | 594.3 | 1,186 | 1,754 | **2,284** | **33.2×** |
| `idemix KMIdentity` | 221.6 | 435.9 | 865.5 | 1,711 | 3,236 | 4,644 | **5,451** | 24.6× |
| `pqidemix VerifyCold` | 298.6 | 620.1 | 1,222 | 2,442 | 4,955 | 7,473 | **9,662** | **32.4×** |
| `pqidemix MatchIdentityCold` | 272.3 | 580.0 | 1,197 | 2,374 | 4,780 | 7,106 | **9,592** | **35.2×** |
| `pqidemix VerifyCached` | 14,594 | 27,712 | 58,307 | 116,542 | 231,013 | 347,656 | **453,834** | **31.1×** |
| `idemix Verify` | 2,925 | 5,726 | 11,286 | 21,249 | 38,718 | 52,840 | **72,164** | 24.7× |
| `pqidemix Sign` | 3,606 | 6,553 | 14,076 | 27,354 | 53,976 | 80,821 | **97,500** | **27.0×** |
| `idemix Sign` | 3,897 | 7,670 | 15,168 | 29,333 | 53,771 | 63,928 | **61,242** | 15.7× |
| `pqidemix MatchIdentityCached` | 3,058 | 6,121 | 12,181 | 24,401 | 47,531 | 73,160 | **97,533** | **31.9×** |
| `pqidemix DeserializeSigner` | 4,252 | 8,173 | 15,630 | 28,147 | 46,725 | 65,077 | **66,366** | **15.6×** |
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
   - Algebraic factorization of quadratic Schwartz-Zippel verification (`quadManyVerify`) and proving
     (`g1Vec = r1 + R2*s + R2^T*s`), transposed `ODsT`, and 1-prime NTT mod `p0` for small-norm products.
   - Prover statement cache (`NewProverStmtCache`, `ProveP2Cached`), cached credential verification hash
     (`verifiedCredHash`), and `DefaultProverLimit()` scaled to `GOMAXPROCS`.
   - Strict canonical zero-copy DER (`unmarshalSignatureInto`) and canonical JSON (`unmarshalAuditInfoCanonicalInto`,
     `unmarshalSignerInfoCanonical`) fast paths.
2. **amd64 Assembly (`internal/lnp/asm_amd64.s`, `internal/lnp/aes_amd64.s`)**:
   - 52-bit Montgomery (`R = 2^52`) AVX-512IFMA kernels for forward/inverse NTT, fused `PolyToCRT`, batched dot-product
     MAC (`crtPolyDotIFMA`), and P2 ECRT recombination.
   - AVX-512 fused bitmask accumulation (`szAcc4RowsFromBitsAVX512`, `dotFromBitsAVX512`) with L1D cache tiling and
     inline 4-block parallel AES-256-CTR (`aes256CTRBlocksNI`).
   - Runtime CPU feature dispatch via `golang.org/x/sys/cpu` with portable `purego` fallback.
3. **AVX-to-SSE Stall & CV Stabilization (`ephem`, `pqidemix`, `internal/lnp`)**:
   - Added `VZEROUPPER` (`ephem/vzeroupper_amd64.s`) after `cloudflare/circl` ML-DSA calls to prevent 70-cycle
     AVX-to-SSE transition stalls in `crypto/sha256.blockSHANI`.
   - Made `RNG.Urandom` non-escaping so `urandomI64` and `szAccumulateZ3`/`Z4` perform zero heap allocations for working
     buffers.
   - Replaced `sync.Pool` with bounded GC-immune free-list channels (`verifyScratchCh`, `proveP2ScratchCh`,
     `auditDecodeScratchCh`) with explicit secret wiping (`clear(...)`) before reuse.
   - Eliminated write-lock contention on `epkCache` hits (`!epkHit`), converted `KeyManager.closed` and
     `presVerifier.closed` to `atomic.Bool`, and consolidated duplicate ML-DSA key expansions via
     `ephem.KeyGenWithSigner` and `ephem.NewSignerChecked`.
4. **Security Invariants Preserved**:
   - Identical cryptographic parameters and KAT bit-exactness across all profiles.
   - Constant-time Gaussian rejection sampling preserved via branchless degree-13 `expNegUnit` (`< 2^-56` error).
   - All secret-bearing buffers (`proveP2Scratch`, `RNG.rk`, `KeyManager.Close()`, `AuditInfo` openings in
     `MatchIdentity`) are explicitly zeroized after use; no private keys are cached beyond the `Signer` lifetime.
