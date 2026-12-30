# PQIdemix Performance Evaluation & Experiment Directives (`amd64`)

Performance evaluation, optimization summary, worker-scaling analysis, and reproducible benchmarking directives for
`x/token/services/identity/pqidemix` compared against classical `idemix` (`BLS12_381_BBS_GURVY`).

!!! note "Mandatory Process"
    Every performance optimization cycle for `pqidemix` (lattice LNP prover/verifier, assembly kernels, ephemeral ML-DSA
    signing/verification, serialization, or concurrency tuning) **must** preserve full cryptographic security
    (parameters, constant-time-oriented Gaussian/rejection helpers, KAT bit-exactness, secret zeroization) and be validated with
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

> **Single-Use Update (re-measured on the same Intel Xeon Sapphire Rapids host, Go 1.27.5 `linux/amd64`, `CGO_ENABLED=0`):** `presCache`, `epkCache`, and `signerInfoCache` were removed from `pqidemix` and `Signer` was switched to lazy decrypt-expand-sign-wipe (`ephem.SignCheckedTo`), so every benchmark below measures **100% cold single-use pseudonym / single-verify behavior** matching real `zkatsnark` nodes:
> - **Validation path (`Verify` = `DeserializeVerifier + Verify`):** Measures the exact Endorser/Validator path in `zkatsnark` (`GetOwnerVerifier` syntactic 337 B check + `Verifier.Verify` ML-DSA-65 + cold P2 presentation verification, zero pseudonym/signature caches). Reaches **19,169/s** @ 32w (**32.8×** reported 1→32w ratio on 16 physical cores × 2 SMT—super-linear, likely reflecting cold P-state/governor ramp-up during the 3s 1w run or hypervisor vCPU topology misreporting; use 10–30s runs for capacity planning) with **3.2%–6.3% CV** across all `1 → 32` workers (no CV spike).
> - **Owner spend path (`SpendSign` = `DeserializeSignerNoProbe + Sign`):** Measures the exact 1-shot spend path (cold streaming `SignerInfo` decode + AES-GCM ownership check + ML-DSA-65 expand/check/sign/wipe, zero cached private keys).
> - **Auditor path (`MatchIdentity`):** Measures cold `OpeningVerify` (×2) + cold P2 verification (**19,692/s** @ 32w, **3.0% CV**); `zkatsnark`'s `pqidemixIssuers` adds a localized 256-entry `MatchIdentity`-only cache strictly for Panurus's multi-pass request validation (`Verify` never touches it).

### Single-Threaded Go Benchmarks (`testing.B`)

| Benchmark | Classical `idemix` | `pqidemix` Baseline | `pqidemix` Single-Use (Current) | Speedup vs Baseline | vs Classical `idemix` |
|---|---:|---:|---:|---:|---:|
| `Identity` (`BenchmarkPQIdemix/Identity`) | 4.48 ms | 113.9 ms (123k allocs) | **9.26 ms** *(490 KB, 75 allocs; 1w P50 7.80 ms)* | **12.3×** | 2.1× slower (lattice P2 proof) |
| `SpendSign` (`DeserializeSignerNoProbe + Sign`) | ~4.6 ms *(est. Deser+Sign)* | — | **527 µs** *(140 KB, 18 allocs)* | — | **~8.7× faster** than classical `idemix` spend |
| `DeserializeSigner` *(cold streaming, no `siCache`)* | ~4.3 ms | — | **68.2 µs** *(7.6 KB, 9 allocs)* | — | **~63× faster** |
| `Sign` *(lazy decrypt-expand-sign-wipe)* | ~0.27 ms | ~0.35 ms | **437 µs** *(133 KB, 9 allocs)* | — | 1.6× slower (no cached private key) |
| `Verify` *(`DeserializeVerifier + Verify`, cold)* | ~0.36 ms | 32.4 ms (2.97 MB, 925 allocs) | **1.70 ms** *(34.2 KB, 10 allocs)* | **19.1×** | 4.7× slower (cold lattice verify) |
| `MatchIdentity` *(cold)* | — | ~33 ms | **1.68 ms** *(776 B, 8 allocs)* | **19.6×** | — |

### Parallel Throughput & CV (`token/services/benchmark`, 32 workers, 3s)

| Benchmark | Classical `idemix` (32w) | `pqidemix` Baseline (32w) | `pqidemix` Single-Use (32w) | P50 (32w) | CV (1w / 16w / 32w) | Errors |
|---|---:|---:|---:|---:|---:|---:|
| `KMIdentity` | 5,451/s (CV 24.5%) | 29.2/s | **3,374/s** (**116× baseline**) | 8.12 ms | 45.5% / 43.9% / 43.3% | 0 |
| `SpendSign` *(1-shot `Deser+Sign`)* | — | — | **47,140/s** | 494 µs | 44.4% / 52.1% / 93.5% | 0 |
| `Sign` *(no cached key)* | 61,242/s (CV 106.8%) | 70,673/s | **55,667/s** (**0.91× idemix**) | 406 µs | 56.3% / 58.6% / 95.2% | 0 |
| `Verify` *(cold `Deser+Verify`)* | 72,164/s (CV 100.4%) | 834/s | **19,169/s** (**23.0× baseline**) | 1.65 ms | 3.2% / 6.3% / 5.7% | 0 |
| `DeserializeSigner` *(cold streaming)* | 6,505/s (CV 26.9%) | 22,136/s | **459,436/s** (**70.6× idemix**) | 66.3 µs | 8.7% / 63.7% / 139.9% | 0 |
| `MatchIdentity` *(cold)* | — | 822/s | **19,692/s** (**24.0× baseline**) | 1.61 ms | 4.1% / 2.8% / 3.0% | 0 |

### Worker-Scaling Data (`1 → 32` Workers)

| Function | 1w (ops/s) | 2w (ops/s) | 4w (ops/s) | 8w (ops/s) | 16w (ops/s) | 24w (ops/s) | 32w (ops/s) | 1→32w Scaling |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `pqidemix KMIdentity` | 108.5 | 213.4 | 422.9 | 910.4 | 1,742 | 2,528 | **3,374** | **31.1×** |
| `idemix KMIdentity` | 221.6 | 435.9 | 865.5 | 1,711 | 3,236 | 4,644 | **5,451** | 24.6× |
| `pqidemix Verify` | 584.4 | 1,148 | 2,390 | 4,700 | 9,605 | 14,466 | **19,169** | **32.8×** |
| `pqidemix MatchIdentity` | 621.4 | 1,237 | 2,494 | 4,997 | 9,914 | 14,800 | **19,692** | **31.7×** |
| `idemix Verify` | 2,925 | 5,726 | 11,286 | 21,249 | 38,718 | 52,840 | **72,164** | 24.7× |
| `pqidemix SpendSign` | 2,036 | 3,895 | 7,869 | 15,527 | 30,208 | 44,432 | **47,140** | **23.1×** |
| `pqidemix Sign` | 2,437 | 5,006 | 9,699 | 19,330 | 37,312 | 53,492 | **55,667** | **22.8×** |
| `idemix Sign` | 3,897 | 7,670 | 15,168 | 29,333 | 53,771 | 63,928 | **61,242** | 15.7× |
| `pqidemix DeserializeSigner` | 15,044 | 29,410 | 59,295 | 119,377 | 232,890 | 351,584 | **459,436** | **30.5×** |
| `idemix DeserializeSigner` | 227.7 | 452.6 | 906.1 | 1,792 | 3,516 | 5,206 | **6,505** | 28.6× |

### Discrepancies vs. Earlier Stage C3 Numbers

| Metric | Prior Stage C3 | Current Single-Use | Delta & Root Cause |
|---|---:|---:|---|
| `Verify` (`testing.B` / 32w) | `1.69 ms` / `18,515/s` (CV 28.8%) | **`1.70 ms` / `19,169/s` (CV 5.7%)** | `+0.6%` 1t (now includes `DeserializeVerifier`); **`+3.5%` 32w throughput & 5.1× better 32w CV** (`5.7%` vs `28.8%`) after removing cache lock/alloc overhead. |
| `VerifyCached` / `MatchIdentityCached` | `68.7 µs` (`463k/s`) / `84.9 µs` (`367k/s`) | **Removed** | Unrealizable under single-use pseudonyms (0% hit rate on Endorsers); `MatchIdentity` intra-tx dedup moved to `zkatsnark/driver/pqidemix.go`. |
| `SpendSign` vs prior `Sign` | `281 µs` / `99,032/s` *(cached `Signer` only)* | **`527 µs` / `47,140/s`** *(`Deser+Sign`)* | **1.88× higher latency / 2.10× lower 32w tput** than the former cached `Sign` headline because real Panurus spends run cold `DeserializeSignerNoProbe` + ML-DSA key expansion + `Sign` + secret wipe on every UTXO. Streaming `presB64` + 64-shard `secretShards` cut 16w/24w CV from `87%/100%` down to `52%/58%` (flat at ML-DSA-65's ~45% geometric floor). |
| `Sign` *(standalone)* | `281 µs` / `99,032/s` | **`437 µs` / `55,667/s`** | `+156 µs` (`+56%`) because `Signer` no longer caches the expanded ML-DSA-65 private key (moves ~143 µs key expansion from `DeserializeSigner` into `Sign` and wipes immediately). |
| `DeserializeSigner` | `158,942/s` *(P50 `132 µs`, 100% `siCache` hit)* | **`459,436/s`** *(30.5× scaling, P50 `66.3 µs`, P95 `74.2 µs`)* | **2.89× higher 32w throughput & 2× faster P50** despite removing `siCache`, via streaming `presB64` decode (`42.7 KB → 7.6 KB/op`, zero `>32 KB` `mheap_.lock` allocs), 64×128 B padded `secretShards`, and moving ML-DSA-65 key expansion to `Sign`. |
| `KMIdentity` (`testing.B` / 32w) | `8.89 ms` (531 KB, 78 allocs) / `3,370/s` | **`9.26 ms` (490 KB, 75 allocs) / `3,374/s`** | `-41 KB` & `-3 allocs` (no unused `derPrefix`/`ephem.Signer`); 32w throughput identical (`+0.1%`). |
| `MatchIdentity` (`testing.B` / 32w) | `1.61 ms` / `19,668/s` (CV 4.2%) | **`1.68 ms` / `19,692/s` (CV 3.0%)** | Identical 32w throughput (`+0.1%`) with **3.0% CV** across all 32 workers. |

---

## 4. Performance Improvement Cycle & Evaluation Directives

Follow these stages for every `pqidemix` optimization:

1. **Measure the Baseline (Unprofiled, Sequential):** Run both `testing.B` and `TestParallelBenchmarkPQIdemix*` with no
   profiler attached and zero concurrent load on the host. Archive the raw logs.
2. **Profile Separately:** Capture `-cpuprofile` and `-memprofile` in a dedicated pass; never report timing numbers
   from a profiled run.
3. **Track Full System Health:** Inspect `Real Throughput`, `P50`/`P95`/`P99`, `IQR`, `CV`, `B/op`, `allocs/op`,
   `Alloc Rate (MB/s)`, `GC Cycles` / `GC Pause`, `Goroutines Created`, and `Error Rate` (must be `0.0000%`).
   - Note that `KMIdentity` (~45% CV at 1w), `Sign` (~56% CV at 1w), and `SpendSign` (~44% CV at 1w) have inherent
     geometric rejection-sampling variance even at `W = 1` (plus SMT/allocator jitter at 16–32w); deterministic
     verification paths (`Verify`, `MatchIdentity`) should keep `CV < 10–20%` on physical cores.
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
  CGO_ENABLED=0 go test -run='^$' -bench='BenchmarkPQIdemix/(Identity|SpendSign|Sign|Verify|MatchIdentity)$' \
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
     and `hashZ34` so `Verify` drops to 10 allocs/op, `MatchIdentity` to 8 allocs/op, and
     `KMIdentity` to 75 allocs/op.
   - Replaced `sync.Pool` with bounded GC-immune free-list channels (`verifyScratchCh`, `proveP2ScratchCh`,
     `auditDecodeScratchCh`, bounded to `min(max(GOMAXPROCS, 1), 64)`) with explicit secret wiping (`clear(...)`, including
     rejected `z1`/`z21`) before reuse.
   - Removed `presCache`, `epkCache`, and `signerInfoCache` from `pqidemix` (single-use pseudonym / single-verify
     invariant; `Verify` uses zero-alloc fixed-size 128-entry `mldsa65PKPool`/`mldsa44PKPool` directly), switched `Signer` to lazy
     decrypt-expand-sign-wipe (`ephem.SignCheckedTo` + freshly allocated canonical DER buffer, zero cached private keys),
     and replaced a single lock with 64 cache-line-padded `secretShards` in `openESK`/`sealESK` using a stack-wiped key copy.
4. **Security Invariants Preserved & Open Side-Channel Hardening**:
   - Identical cryptographic parameters and KAT bit-exactness across all profiles.
   - Constant-time-oriented sampling helpers preserved via branchless degree-13 Estrin `expNegUnit` (`< 2^-56` error)
     and full-table `cdfSampler155` *(note: **not** end-to-end constant-time—`RejStandard`/`RejBimodal`/`RejOnetime` still
     call `float64` `math.Log`/`math.Exp`, `prove.go` short-circuits on `RejStandard`, and `dudect` gating remains open;
     see [Performance Design §3.3 #4](identity-pqidemix-performance-design.md#33-open-cryptographic-and-side-channel-issues))*.
   - All secret-bearing buffers (`proveP2Scratch`, `RNG.rk`, `KeyManager.Close()`, stack `siKey` copies, `AuditInfo`
     openings in `MatchIdentity`) are explicitly zeroized after use; no private keys or expanded AES round keys are
     cached in `KeyManager`.
