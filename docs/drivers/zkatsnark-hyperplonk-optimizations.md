# ZKAT-SNARK HyperPlonk + WHIR: Performance Optimization Study

!!! note "Scope & Target"
    This document tracks concrete optimizations for **prover latency**, **verifier latency**, and **proof size** in
    the in-tree **HyperPlonk + WHIR** transparent proof system family (`hyperplonk`, `hyperplonk-johnson`,
    `hyperplonk-capacity`) under `x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk`.
    The primary latency target is **end-to-end transfer generation under 50 ms**.
    See [ZKAT-SNARK Driver](zkatsnark.md) for architecture/circuits and
    [ZKAT-SNARK Performance Evaluation](zkatsnark-performance-evaluation.md) for the mandatory benchmarking directives.

---

## Executive Summary

End-to-end 2×2 64-bit BN254 transfer generation (`BenchmarkTransferServiceTransfer`, Apple M1 Max, 10 cores) spans two
distinct operating regimes depending on the commitment scheme:

- **`poseidon2` (default, $\mu = 12$):** Already **28.7 ms** on CPU (`UniqueDecoding`, $\log_2(1/\rho_0) = 3$) and
  **26.6 ms** at $\log_2(1/\rho_0) = 1$, meeting the **< 50 ms** target today. Enabling `-tags metal` currently
  *regresses* to **46.1 ms** because the GPU dispatch threshold (`size >= 1<<16`) is too low for small domains.
- **`sha256-compact` + `NativeLookups` ($\mu = 16$):** Currently **425.0 ms** on CPU (**252.1 ms** Metal) at
  `UniqueDecoding` $\log_2(1/\rho_0) = 3$, and **164.2 ms** on CPU (**179.9 ms** Metal) at `Johnson`
  $\log_2(1/\rho_0) = 1$.

Profiling `BenchmarkProve16` (**199.2 ms** CPU / **73.7 ms** Metal) and `BenchmarkVerify16` (**2.76 ms**
`UniqueDecoding`, **1.50 ms** `Johnson`, **1.07 ms** `Capacity`) confirms that **WHIR dominates every metric**:

- **Prover:** ~75%+ of worker CPU is spent in WHIR Round-0 Reed–Solomon encoding (`difFFTLazy`, ~67%) and SHA-256
  Merkle hashing (~11%) across **two** full-size $2^{m + \log_2(1/\rho_0)}$ codewords (`W` and the ZK mask `M`).
  The HyperPlonk PIOP accounts for ~8–15% without lookups (and ~45–55 ms at $\mu = 16$ with LogUp-GKR lookups).
- **Verifier:** 86.7% is `whir.verifyBatch` (69% of that in `checkQueriesWithScratch`, which currently hashes queries
  1-by-1 using scalar Go `sha256.Sum256` instead of the existing 2-way ARMv8 HW SHA-256 kernel); only 13.3% is
  `piop.VerifyWithScratch`.
- **Proof size:** Dominated by Round-0 WHIR queries ($t_0 = 155$ `UniqueDecoding`, $t_0 = 90$ `Johnson`, $t_0 = 44$
  `Capacity`), un-deduplicated Merkle paths, redundant `u32` wire length prefixes, and an uneconomical final folding
  round (`FinalVars < 4`).

The highest-ROI, **zero-new-assumption** wins on the BN254 stack split cleanly by objective:

1. **Prover latency (< 50 ms target):**
   - **Offline `(MaskSeed, *whir.Committed)` background pool:** Eliminates one of the two full-size WHIR commitments
     from the critical path (**~25–35% faster** proving, zero protocol change).
   - **Metal GPU pipeline & shader fixes:** Expose a configurable GPU offload threshold (`SetHyperPlonkGPUMinDomainSize`,
     keeping `1<<16` as the default because raising it to `1<<20` regresses 10-worker `sha256-compact` throughput by
     29.5% — see `zkatsnark-performance-evaluation.md`), move Merkle internal levels to GPU with a zero-copy slab,
     replace synchronous single-threaded CPU `clear()` with parallel clear, and switch Metal shaders to 32-bit `mulhi`
     + Harvey lazy `[0, 2q)` + shift/mask (**25–40% faster** Metal proving).
   - **WHIR sumcheck, CPU RS/Merkle, and PIOP fusion:** Eliminate `s(0)` via `claim - s(1)` + fused `productEval12Asm`,
     parallelize `addPowEqsFFT`, fuse `rotate`+`fromMont`+`bitReverse` and `sha256TwoLeaves16Asm`, and eliminate 16 MiB
     PIOP Round-0 copies (**20–30%** faster CPU commit, **40–50%** faster WHIR sumcheck, **15–20%** faster PIOP).
   - **Circuit shrinking:** Fit 2×2 `poseidon2` into $\mu = 11$ on `Johnson`/`Capacity` (**~2× faster**); trim
     redundant 254-bit decompositions in `sha256-compact` and bypass `frontend.NewWitness` reflection.
2. **Verifier latency (zero protocol change):**
   - **2-way ARMv8 HW SHA-256 batching** in `checkQueriesWithScratch` (**1.5–1.8× faster** single-threaded).
   - **Optional multi-core Round-0 query verification** (**2.5–3× faster** on multi-core hosts).
   - **Eliminate leaf endian round-trip**, **lazy `claimScale`** in `cbip.VerifyRoundsInto`, and **`polyC` column
     permutation** (14→13 WHIR forms under `NativeLookups`).
3. **Proof size (zero cryptographic trade-off):**
   - **Early-stopping `FinalVars = 6` (`8` at $m = 16$):** Saves **118.9–221.8 KiB** (`UniqueDecoding`) / **18.6–18.8 KiB**
     (`Johnson`) and removes 1–2 WHIR folding rounds.
   - **Octopus Merkle multi-proofs (`RootCache`-aware) + wire prefix cleanup:** Saves **~187–190 KiB** across Rounds
     0–2 at $m = 18$ `UniqueDecoding`.

---

## Empirical Baseline (Apple M1 Max, 10 Cores)

### End-to-End 2×2 64-Bit BN254 Transfer (`BenchmarkTransferServiceTransfer`)

Every standard SNARK transfer produces **1 monolithic `ActionCircuit` proof** (`TransferAction.BalanceProof`).

| Commitment Scheme | Regime & $\log_2(1/\rho_0)$ | $\mu$ (rows) | $m = \mu+2$ | $N = |L_0|$ | CPU | Metal (`-tags metal`) |
|---|---|---:|---:|---:|---:|---:|
| **`poseidon2`** *(default)* | `UniqueDecoding`, rate 3 | 12 ($4{,}096$) | 14 | $2^{17}$ | **28.7 ms** | 46.1 ms *(threshold bug)* |
| **`poseidon2`** | `UniqueDecoding`, rate 1 | 13 ($8{,}192$)* | 15 | $2^{16}$ | **26.6 ms** | — |
| **`sha256-compact`** (`NativeLookups`) | `UniqueDecoding`, rate 3 | 16 ($65{,}536$) | 18 | $2^{21}$ | **425.0 ms** | **252.1 ms** |
| **`sha256-compact`** (`NativeLookups`) | `Johnson`, rate 1 | 16 ($65{,}536$) | 18 | $2^{19}$ | **164.2 ms** | 179.9 ms *(threshold bug)* |
| **`sha256`** (`NativeLookups`) | `UniqueDecoding`, rate 3 | 17 ($131{,}072$) | 19 | $2^{22}$ | **850.0 ms** | **426.7 ms** |
| **`sha256`** (`NativeLookups`) | `Johnson`, rate 1 | 17 ($131{,}072$) | 19 | $2^{20}$ | **589.4 ms** | **279.0 ms** |

*\*At `rate = 1`, HVZK blinding (`minRows`) floors $\mu_{\min} = 13$ for `UniqueDecoding`/`Johnson` ($t_0 = 309 / 298$), vs $\mu_{\min} = 12$ for `Capacity` ($t_0 = 138$).*

### Synthetic $\mu = 16$ Microbenchmarks (`BenchmarkProve16` / `BenchmarkVerify16`, No Lookups, `rate = 3`)

| Regime | Prove (CPU) | Prove (Metal) | Verify (CPU) | Hot Functions |
|---|---:|---:|---:|---|
| `UniqueDecoding` | **199.2 ms** | **73.7 ms** | **2.76 ms** | Prover: `whir.difFFTLazy` (~67% worker CPU), `hashBitRevBlock` (~11%), PIOP (~8–15%) |
| `Johnson` | **~199 ms*** | **73.0 ms** | **1.50 ms** | Verifier: `whir.verifyBatch` (86.7%: `checkQueriesWithScratch` 69% of WHIR), `piop.VerifyWithScratch` (13.3%) |
| `Capacity` | **153.5 ms** | **69.4 ms** | **1.07 ms** | — |

*\*At `rate = 3`, Round-0 FFT/Merkle sizes are identical across regimes; prover differences come from query openings and later rounds.*

---

## Tier 1 — Prover Latency Optimizations (Targeting < 50 ms)

### 1.1 Offline `(MaskSeed, *whir.Committed)` Background Pool

- **Bottleneck:** In `bn254/hyperplonk.go`, `Prove` generates the full-size ZK-WHIR mask `M` ([CFW26] Construction 7.2)
  on demand via `preMaskCh` during `spr.Solve` (~0.2–1.4 ms). Because `spr.Solve` finishes almost immediately,
  `MaskSeed.Commit`—a full $4n$ RS FFT plus salted Merkle tree—contends with `W.Commit` and stalls the critical path.
- **Optimization:** `M` depends **only** on `whir.Params`, with zero dependence on the witness, circuit inputs, or
  proving key. Maintain a bounded, thread-safe background pool of pre-computed `(MaskSeed, *whir.Committed)` pairs per
  `whir.Params` (replenished asynchronously after each `Prove` pops one, with on-demand fallback if empty).
- **Security & HVZK:** Preserved identically—each mask is fresh, single-use, never reused across proofs, and wiped on
  release.
- **Impact:** Removes one of the two full-size WHIR commitments from transfer latency (**~25–35% faster** proving, zero
  protocol or proof-format change).
- **Architectural trade-off:** Mutually exclusive with committing `(W, M)` in a single joint Merkle tree (§3.3). Prioritize
  offline mask pooling whenever prover latency is the primary objective.

### 1.2 Metal GPU Pipeline & Shader Optimizations (`darwin && arm64 && metal`)

- **Configurable GPU dispatch threshold (`whir/gpu.go`):** Keeping `size >= (1<<16)` as the default maximizes
  multi-worker throughput on `sha256-compact` (raising it to `1<<20` regresses 10-worker throughput by 29.5% as
  documented in `zkatsnark-performance-evaluation.md`), while exposing `SetHyperPlonkGPUMinDomainSize` lets
  single-worker small-domain workloads tune or disable GPU offload.
- **Async Metal submission (`whir/internal/metal/metal_darwin_arm64.m`):** `whir_metal_encode_and_hash` currently blocks
  synchronously on `[cmd waitUntilCompleted]`. Submit `W.Commit` first; if an unpooled `M` commit runs, submit it
  asynchronously so GPU execution overlaps 100% with CPU PIOP and `EvaluationsWithMaskAndWeights`.
- **Build Merkle internal levels on GPU + zero-copy slab (`metal_darwin_arm64.m`, `metal_darwin_arm64.go`, `whir.go`):**
  Metal currently hashes only leaves, copies `ws.digest` (2–4 MiB) back to Go, and runs `buildMerkleLevelsFromSlab` on
  CPU. Adding a `hash_merkle_level` kernel inside the same `MTLCommandBuffer` writing directly into a unified-memory
  `2*nbLeaves - 1` slab eliminates CPU tree construction and leaf copy (**~5–10 ms saved** across commits).
- **Eliminate synchronous single-threaded CPU `clear()` (`metal_darwin_arm64.go`, `whir/pool.go`):** `putCoeffsBuf`
  (`metal_darwin_arm64.go`) executes a single-threaded `clear(b.frSlice(size))` over 32–256 MiB synchronously in
  `defer` before `Prove` returns (**~3–6 ms wasted**). Replace with an async `MTLBlitCommandEncoder fillBuffer:0` (or
  parallel CPU clear), and in `whir/pool.go` (where `putFrSlice` already uses `clearFrParallel` for large slices) skip
  wiping public-only slices (`oodW`, `eq`, `addPowEqsFFT` buckets).
- **Metal shader ALU & memory fixes (`metal_darwin_arm64.m`):**
  1. Replace 32-bit integer divisions (`gid / q`, `gid / halfLen`, `gid / n`, `tid / h`) with shifts and masks.
  2. Switch `dif_stage_r4` / `dif_fft_tg512` from canonical `fr_add`/`fr_sub`/`fr_mul` (64-bit `ulong` on 32-bit native
     Apple GPU ALUs) to Harvey lazy `[0, 2q)` arithmetic with native 32-bit `mulhi` carry chains.
  3. Index `hash_leaves_sha256` threads by `revLeaf` for contiguous coalesced 512-byte reads from `coeffs`, scattering
     only the 32-byte digest write, and load/store `saltBuf`/`digests` as `uint` rather than byte-by-byte `uchar`.
- **Combined impact:** **25–40% faster** end-to-end Metal proving (~10–20 ms saved at $\mu = 16$).

### 1.3 WHIR Sumcheck & Weight-Update Acceleration

- **Eliminate `s(0)` and fuse `productEval12` + `Fold` (`whir/whir.go`, `sumcheck/sumcheck.go`, `frvec/frvec_arm64.go`):**
  `whir.OpenBatch` currently computes `s(0), s(1), s(2)` via three separate kernel calls (`innerProdAsm` × 2 +
  `productEval2Asm`) over 256 KiB tiles (exceeding Apple's 128 KiB L1D). Passing the known running `claim` lets the
  prover derive `s(0) = claim - s(1)` (exact, zero transcript change) and fuse `s(1), s(2)` into a single-pass ARM64
  kernel `productEval12Asm` using two 576-bit accumulators, plus fuse `Fold(f, r)` and `Fold(w, r)` into one
  `par.Range` barrier (**40–50% faster WHIR sumcheck**, ~2–4 ms at $\mu = 16$).
- **Parallelize `addPowEqsFFT` post-processing (`whir/rs.go`):** The Horner combination loop (`r * n` muls), `M^T`
  subtraction passes, and `dst += v` are currently single-threaded for $n = 16{,}384\text{–}65{,}536$. Parallelizing via
  `par.Range` yields a **2–4× speedup** on Round-1 weight updates (~1–2 ms).

### 1.4 CPU RS Encoding, Hashing & PIOP Memory-Bandwidth Fusion

- **CPU RS encoding & Merkle leaf hashing (`whir/rs.go`, `whir/fft_arm64.s`, `whir/sha256_arm64.s`, `whir/merkle.go`):**
  - Fuse `rotatePooled` into the initial `coeffs[:n]` copy (eliminating an 8 MiB alloc, transpose pass, and wipe at
    $\mu = 16$) and fuse `fromMontLazy` into `subBottom3Stages` or a cache-tiled COBRA `bitReverse + fromMont` pass.
  - Coset-tile pruned expansion in L1D so `logInvRate = 3` computes all $2^k - 1$ coset blocks in one DRAM sweep
    instead of 3 barriers (~2.5× less expansion DRAM traffic).
  - 2-way interleave Montgomery multiplications in `difStageRadix4LazyRangeAsm` / `difStageRadix4LazyBlocksAsm` to hide
    the 3–4 cycle `MUL`/`UMULH` latency chain (+20–30% CPU FFT throughput).
  - Add a zero-buffer fused `sha256TwoLeaves16Asm` loading `fr.Element` limbs directly into NEON registers and swapping
    only 32-bit halves, eliminating the double byte-swap and 1 KiB stack round-trip between `packStdLeaf16Fast` and
    `sha256TwoBlocksAsm` (+15–25% CPU leaf hashing).
  - **Combined CPU RS+Merkle impact:** **20–30% faster** CPU commit.
- **PIOP memory-bandwidth reductions (`piop/protocol.go`, `piop/index.go`, `frvec/frvec_arm64.s`, `bn254/hyperplonk.go`):**
  - Fuse Round-0 Gruen evaluation + first fold directly from immutable/interleaved sources in `evGateStart` and
    `evLayerStart` (eliminates two 16 MiB `memcpy` sweeps at $\mu = 16$).
  - Fuse `WiringLeaves` with the bottom layer of `grandprod.TreeInto` (avoids writing/re-reading 16 MiB of `num`/`den`).
  - 2-way unroll `foldAsm` (+15–25% across all gate/layer/lookup/WHIR folds), consolidate 4 `rnd.Fill` calls in
    `WiresInto` into 1, and skip the redundant `piop.VerifyWithScratch` self-check inside `Prove` (~0.35 ms).
  - **Combined PIOP impact:** **15–20% faster** PIOP.

### 1.5 `ActionCircuit` & Prover Pipeline Shrinking

- **Fit 2×2 `poseidon2` transfers into $\mu = 11$ ($2{,}048$ rows, ~2× faster on `Johnson` `rate=3` or `Capacity` `rate=2..3`):**
  - **Drop redundant input `ToBinary(MaxBits)` (`circuit/action.go`):** On the full ledger validation path
    (`VerifyTokenRequest` / `TransferSignatureValidate`), every SNARK input is bound to an on-ledger output already
    range-proven in $[1, 2^{\text{MaxBits}})$ at creation time, and in-place fabtoken upgrades enforce
    `fab.Value <= MaxTokenValue()` natively. Removing input range checks saves ~96–127 SCS per input (~192–254 SCS for
    2×2 64-bit, including SCS bit-summation gates). *(Note: standalone `Validator.ValidateTransfer` has no ledger
    lookup, so this relies on the same ledger-binding trust boundary as `MigrationCircuit`.)*
  - **Merge `TypeCommitmentCircuit` (`circuit/gadgets/poseidon2.go`):** Apply the same merged round-key / dropped-lane
    optimization used in `NoteCompressCircuit` to width-2 compression (~50–80 SCS saved).
- **Trim `sha256-compact` bit decompositions (`circuit/gadgets/sha256_compact.go`, `prover/action.go`):** Avoid full
  254-bit `ToBinary` on 160-bit randomness (`compactRandomnessBytes = 20`) and 208-bit token type
  (`compactTokenTypeBytes = 26`), passing pre-truncated witnesses from `prover/action.go` (~470+ bit-check constraints
  plus SCS summation gates saved across 5 randomness decompositions and cached `tokenType`).
- **Bypass `frontend.NewWitness` reflection (`prover/action.go`):** Construct the `fr.Vector` directly and pre-warm
  `prepared.Prover.ActionCircuitAndKey` for common arities (`(1,0,2)`, `(2,0,2)`).

### 1.6 Intel (`amd64`) SHA-NI, ADX/BMI2, AVX-512 IFMA52 & Fair-Share `par` *(Implemented)*

- **Root-cause findings on Intel Xeon Sapphire Rapids (32 vCPUs, 2 sockets × 8 cores × 2 threads, 2 NUMA nodes,
  `go1.27.5 linux/amd64`):**
  1. **~90× SHA-256 slowdown in Go stdlib `blockSHANI` (75% of baseline CPU):** Go's
     `crypto/internal/fips140/sha256.blockSHANI` lacks `VZEROUPPER` at entry and interleaves VEX (`VMOVDQU`/`VMOVDQA`)
     with legacy non-VEX SSE (`PSHUFB`, `PADDD`, `SHA256RNDS2`, `SHA256MSG1/2`). When prior code dirties upper
     YMM/ZMM state, every round incurs AVX↔SSE state-transition stalls (~72 µs/leaf vs. 0.4 µs/leaf), inflating
     baseline `BenchmarkProve16` to **1,837.8 ms**.
  2. **Round-0 parallelism cap:** `hasRadix4Range = false` limited Round-0 FFT+hash parallelism to `numBlocks` (`2`
     cores at `rate=1`, `4` at `rate=2`, `8` at `rate=3`) out of 32 vCPUs.
  3. **Greedy `par.Claim` starvation (`W=2..24` CV 16–31%) & `Gosched` spin storm (`W=1` 22.7% CPU in `runtime.lock2`):**
     First-come `par.Claim` let one prover hoard all idle cores while siblings ran single-threaded, and 32 pool workers
     calling `runtime.Gosched()` every 64 spin iterations hammered `sched.lock`.
- **Delivered optimizations (35 `amd64` assembly kernels + fair-share `par`, zero security trade-off):**
  1. **2-way SHA-NI + SSSE3 leaf packing (`whir/sha256_amd64.s`, `sha256_amd64.go`):** `CPUID` leaf-7 EBX bit-29
     detection (`hasSHANIAsm`), entry `VZEROUPPER`, 100% pure legacy SSE 2-way interleaved `sha256TwoBlocksAsm`
     (unlocking both prover Merkle trees and 2-way verifier batching §2.1), and `PSHUFB`-based `packStdLeaf16Asm`.
  2. **10 ADX/BMI2 WHIR FFT/vector kernels (`whir/fft_amd64.s`, `fft_amd64.go`):** `MULX`/`ADCX`/`ADOX` lazy radix-4
     DIF butterflies with `i == 0` (`tw == 1`) peel, `hasRadix4Range = hasAMD64ADX`, and 512-bit deferred-reduction
     `addScaledVec2Asm`.
  3. **19 ADX/BMI2 `frvec` kernels (`frvec/frvec_amd64.s`, `frvec_amd64.go`):** Complete parity with ARM64, including
     512-bit deferred-reduction accumulation (`innerProd`, `innerProdStrided4`, `productEval2/12`, `layerGruenEval`,
     `logUpLayerGruenEval`, `gateGruenEval`) and lazy `hi - lo + q` subtraction in `foldAsm`/`foldPublicAsm`.
  4. **4 runtime-dispatched 8-way AVX-512 IFMA52 kernels (`frvec/frvec_ifma_amd64.s`, `whir/fft_ifma_amd64.s`):**
     Radix-$2^{52}$ (5 limbs × 8 elements/ZMM, `VPMADD52LUQ`/`VPMADD52HUQ`, `VZEROUPPER` on exit) for `foldIFMAAsm`,
     `mulVecLazyIFMAAsm`, `difStageRadix4LazyRangeIFMAAsm`, and `difStageRadix4LazyBlocksIFMAAsm`.
  5. **Fair-share `par.Claim` & spin-loop fix (`internal/par/par.go`):** Caps each concurrent prover to
     `GOMAXPROCS / activeProvers` (`W=1` unchanged) and removes the `runtime.Gosched()` lock storm.
- **Verified Sapphire Rapids results (`sha256-compact`, `hyperplonk-johnson`, `native_lookups`, unprofiled `1m`/step):**

| Workload | Baseline (`0a1c9fa`) | Final (`amd64` + IFMA52 + fair `par`) | Speedup | Final CV |
|---|---:|---:|---:|---:|
| Prover `rate=1`, `W=1` (P50 / Tput) | 1,006 ms / 0.97 ops/s | **94.2 ms / 10.58 ops/s** | **10.9×** | **2.21%** |
| Prover `rate=1`, `W=32` (Tput / Eff. Time) | 7.74 ops/s / 129.2 ms | **63.22 ops/s / 15.8 ms** | **8.17×** | **1.67%** |
| Prover `rate=2`, `W=1` (P50 / Tput) | 1,071 ms / 0.92 ops/s | **99.3 ms / 10.04 ops/s** | **10.9×** | **2.14%** |
| Prover `rate=2`, `W=32` (Tput / Eff. Time) | 3.25 ops/s / 307.7 ms | **46.65 ops/s / 21.4 ms** | **14.35×** | **1.68%** |
| Verifier `rate=2`, `W=32` (Real / Pure Tput) | 1,497 / 2,614 ops/s | **2,898 / 2,899 ops/s** | **1.94×** | **9.37%** |
| `BenchmarkProve16-32` (`UniqueDecoding` / `Johnson` / `Capacity`) | 1,838 / 1,820 / 1,827 ms | **81.6 / 80.4 / 80.7 ms** | **22.5–22.6×** | — |
| `BenchmarkVerify16-32` (`UniqueDecoding` / `Johnson` / `Capacity`) | 3.92 / 2.17 / 1.51 ms | **3.31 / 1.89 / 1.36 ms** | **1.11–1.18×** | — |

- **Remaining `amd64` & steady-state opportunities (not yet implemented):**
  1. **Additional AVX-512 IFMA52 kernels:** Port `innerProdIFMAAsm`, `innerProdStrided4IFMAAsm`,
     `addScaledVec2IFMAAsm`, `eqLevelIFMAAsm`, and `difLastTwoStagesReduceIFMAAsm` (and keep L1-resident `difFFTLazy`
     blocks in radix-$2^{52}$ SOA across stages to eliminate intermediate `4×64 ↔ 5×52` transposes).
  2. **Reduce ~12 MB/op steady-state allocations** (profiled at `W=24`, 7.29 GB total): `gnark`
     `solver.initSparseLRO` + `newSolver` (**34.9%**), `whir.getFrSlice` pool misses under concurrency (**29.5%**),
     `piop.ProveWiresInPlaceWithCommitments` (**15.7%**), and `proto.Marshal` + `bytes.growSlice` (**11.7%**).
  3. **Non-SHA-NI `amd64` fallback:** Add 8-way AVX2 / 16-way AVX-512 multi-buffer SHA-256 in `sha256_amd64.s` for
     older Xeon CPUs (e.g., Cascadelake) that lack `SHA-NI`.
  4. **Fractional `par.Claim` fair-share at `W=24` on 32 cores:** `floor(32/24) = 1` leaves 8 cores idle (47.95 ops/s
     at `W=24` vs. 54.37 at `W=16` and 63.22 at `W=32`); distributing the remainder (`ceil` with bounded extra tokens)
     would eliminate the `W=24` dip while preserving `< 5%` CV.

---

## Tier 2 — Verifier Latency Optimizations

### 2.1 2-Way ARMv8 HW SHA-256 Batching in Merkle Verification (Zero Protocol Change)

- **Bottleneck:** `checkQueriesWithScratch` (`whir/whir.go`, `whir/merkle.go`) verifies queries 1-by-1 using scalar Go
  `sha256.Sum256` and pure-Go `putStdElement`, never invoking the existing `sha256TwoPadded` ARMv8 SHA-2 assembly kernel
  even though Merkle hashing accounts for 65–80% of total verification time.
- **Optimization:**
  1. In Round 0, every query opens `W` and `Mask` at the **same index and depth** with identical 16-element salted
     leaves (545 B = 9 SHA-256 blocks). Pack both via a natural-order `packStdLeaf16NaturalAsm` and hash
     `(W_leaf, M_leaf)` and their internal paths `(W_path[lvl], M_path[lvl])` in lockstep using `sha256TwoPadded`.
  2. For tree 0 (`vk.Root`) and Rounds $1 \dots M$ (`singleOne`), process queries in pairs `(j, j+1)` via
     `sha256TwoPadded`.
- **Impact:** **1.5–1.8× faster** single-threaded verification (35–45% total verify time reduction), with zero wire or
  protocol change.

### 2.2 Multi-Core Query Verification & Decode/PIOP Verifier Cleanups

- **Optional multi-core Round-0 query verification (`whir/whir.go`):** Once `idx` is drawn from the transcript, all
  $t_0$ Round-0 queries are independent. Sharding across 2–4 goroutines (using lock-free `RootCache` for tree 0 and
  per-worker `merkleCache`) cuts single-proof verification latency by **2.5–3×** on multi-core hosts.
- **Eliminate leaf endian round-trip (`bn254/marshal.go`, `whir/merkle.go`):** `ProofDecoder` parses 100–300 KiB of
  big-endian leaf bytes into `fr.Element`, and `hashLeafBuf` immediately re-encodes them back to big-endian. Hash raw
  wire slices directly in a fused `DecodeAndVerify` (or pack via `packStdLeaf16NaturalAsm`).
- **Permute `polyC` columns under `NativeLookups` (`bn254/hyperplonk.go`, `piop/index.go`):** Placing
  `(QLuSel, QLuTID, QC)` in columns `(0, 1, 2)` (when `LookupTableVars > 0`, where `sparseCol0Mask == 0`) reuses
  `(q_Q, 0, 0)`, `(q_Q, 0, 1)`, and `(r, 1, 0)`, reducing WHIR evaluation forms from **14 → 13** (1 fewer `eq` weight
  expansion in both prover and verifier, -160 B). Simultaneously tighten `MinLookupRandomRows` from **3 → 2** (all three
  `OracleLuT` points open column 3, leaving only 2 standalone openings on columns `a, b`).
- **Lazy scaling in `cbip.VerifyRoundsInto` (`cbip/cbip.go`) & stack `vk.digest()` (`bn254/hyperplonk.go`):** Track a
  running `claimScale` to cut `claim.terms` rescaling from $O(k^2) \to O(k)$ (~2,900 muls saved across wiring + lookup
  GKR layers), use `addScaledVec2` for inline multi-polynomial leaf combination in `checkQueriesWithScratch`
  (`whir/whir.go`), and switch `vk.digest()` from heap `sha256.New()` to stack `sha256.Sum256` (or cached digest).

---

## Tier 3 — Proof-Size & Wire-Format Optimizations

### 3.1 Early-Stopping `FinalVars`

- **Current state:** `bn254/hyperplonk.go` passes uniform `folding = 4` to `whir.NewParams` (`whir/params.go`), which
  loops while `remaining >= folding`, stopping only at `FinalVars < 4` ($\le 8$ elements).
- **Exact savings of eliminating the final round(s)** ($\log_2(1/\rho_0) = 3, k = 4, \lambda = 128$, 0 PoW):

| $m = \mu+2$ | Regime | Eliminated Round(s) | Eliminated Opening Cost | Clear `Final` Cost | Net Proof-Size Savings |
|---:|---|---|---:|---:|---:|
| $16$ ($\mu=14$) | `UniqueDecoding` | Round 3 ($m_3 = 4, t_3 = 129, D = 12$) | 112.9 KiB | 0.50 KiB ($2^4$ elems) | **112.4 KiB** |
| $16$ ($\mu=14$) | `UniqueDecoding` | Rounds 2–3 (`FinalVars = 8`, $t_2 = 129$) | 229.8 KiB | 8.00 KiB ($2^8$ elems) | **221.8 KiB** |
| $16$ ($\mu=14$) | `Johnson` | Round 3 ($m_3 = 4, t_3 = 22, D = 12$) | 19.3 KiB | 0.50 KiB | **18.8 KiB** |
| $18$ ($\mu=16$) | `UniqueDecoding` | Round 3 ($m_3 = 6, t_3 = 129, D = 14$) | 120.9 KiB | 2.00 KiB ($2^6$ elems) | **118.9 KiB** |
| $18$ ($\mu=16$) | `Johnson` | Round 3 ($m_3 = 6, t_3 = 22, D = 14$) | 20.6 KiB | 2.00 KiB | **18.6 KiB** |

  *(Excludes eliminated `Root`, `OOD`, `Sumcheck`, and `u32` prefixes, which add another ~0.5–2.5 KiB.)*

- **Soundness, HVZK & engineering notes:**
  - **Soundness & HVZK:** Strictly preserved—removing a round removes its `out`/`shift`/`fold` error terms while
    retaining `Rounds[M-1]` at $(1-\delta_{M-1})^{t_{M-1}} \le 2^{-\lambda}$; Round-0 $t_0, k_0$ and `blindingSlack`
    are unchanged.
  - **VK binding required:** `VerifyingKey.digest()` (`bn254/hyperplonk.go`) hashes `folding = 4` but not `FinalVars` or
    a per-round schedule; bump the format version and bind the stopping threshold / schedule into `vk.digest()`.
  - **`FinalVars = 6` vs `8`:** `whir.Params.Check()`, `marshal.go` (`maxFinal = 256`), and `finalUnivarBuf [64]`
    support `FinalVars = 6` with zero heap allocation. At `FinalVars = 8` ($m = 16$ `UniqueDecoding`, where Round 1 is
    the last remaining round with $t_1 = 131$), `evalUnivar(finalUnivar, zTail)` runs not only for `FinalQueries` (131
    calls) but also for every `hasPow` term (~157 calls, totaling ~288 × 256 Horner muls), so evaluating `Final` via a
    small FFT or capping at `FinalVars = 6` is preferable.
  - **Why early stopping beats asymmetric $k_i$ in `Johnson`:** Verified against `logMCA` at $m_0 = 19,
    \log_2(1/\rho_0) = 3$ (comparing the minimum field-size floor $\log_2|\mathbb{F}|$ required for 128-bit `Johnson`
    soundness): `(5, 4, 3, 2)` yields the exact same `fold[3, 1]` floor (**204.16 bits**) as `(4, 4, 4, 4)` while
    doubling Round-0 leaf size and `minRows` leakage $t_0 2^{k_0}$; `(4, 4, 3, 2)` gives **202.66 bits**—worse than
    early-stopping `(4, 4, 4)` at `FinalVars = 7` (**201.66 bits**); and Round-0 `batch` ($s = 16$) sets a **202.57-bit**
    minimum field-size floor regardless of $k_i$.

### 3.2 Octopus Batched Merkle Multi-Proofs & Wire Deduplication

- **Current state:** `whir/whir.go` (`openQueriesInto`) and `bn254/marshal.go` (`writeQueries`) serialize all
  $t_i \times D$ authentication digests independently per query, emit redundant `u32` length prefixes for fixed-length
  query/tree/leaf/path/salt slices, and repeat leaves/salts if `queryIndicesInto` samples duplicate indices.
- **Octopus multi-proofs ([BBHR18]):** For $t$ i.i.d. queries in a depth-$D$ binary Merkle tree ($N = 2^D$ leaves), a
  sibling pair at level $\ell \in [0, D)$ needs a co-path digest on the wire iff exactly one of its two subtrees is hit:
  $$\mathbb{E}[\#\text{digests}] = \sum_{\ell=0}^{D-1} 2^{D - 1 - \ell} \cdot 2\left[\left(1 - \frac{2^\ell}{N}\right)^t - \left(1 - \frac{2^{\ell+1}}{N}\right)^t\right].$$
- **Exact Round-0 co-path savings across 3 trees (`vk.Root`, `W`, `M`, 0 PoW):**

| $m = \mu+2$ | Regime | $t_0$ | Depth $D_0$ | Naive Round-0 Paths | Octopus Multi-Proof | Round-0 Savings |
|---:|---|---:|---:|---:|---:|---:|
| $16$ ($\mu=14$) | `UniqueDecoding` | 155 | 15 | 218.0 KiB | 99.5 KiB | **118.5 KiB (54.4%)** |
| $16$ ($\mu=14$) | `Johnson` | 90 | 15 | 126.6 KiB | 64.4 KiB | **62.2 KiB (49.1%)** |
| $18$ ($\mu=16$) | `UniqueDecoding` | 155 | 17 | 247.0 KiB | 128.5 KiB | **118.6 KiB (48.0%)** |
| $18$ ($\mu=16$) | `Johnson` | 90 | 17 | 143.4 KiB | 81.2 KiB | **62.2 KiB (43.4%)** |

  Across Rounds 0–2 at $m = 18$ `UniqueDecoding`, Octopus (~176.9 KiB) + removing fixed `u32` prefixes (~10.1 KiB;
  expected duplicate query indices at $m = 18$ are $< 0.5$, though deduplicating leaves/salts also helps at smaller $m$)
  saves **~187–190 KiB** with **zero cryptographic trade-off**.
- **Critical security requirement (`RootCache` cache-invariance):** `whir/merkle.go` caches upper-tree nodes of
  `vk.Root` across proofs (`maxRootCacheShift = 15`). A `RootCache`-aware Octopus verifier **must still read and
  byte-compare every expected wire co-path digest against `rc.nodes[siblingHeapIdx]`** at cached levels rather than
  skipping them on a cache hit. Skipping them would allow warm-cache verifiers to accept corrupted upper digests that
  cold-cache verifiers reject, breaking cache-invariance and introducing proof malleability.

### 3.3 Joint `(W, M)` Salted Merkle Tree (Proof-Size vs. Prover-Latency Trade-Off)

- **Soundness & HVZK:** Committing `(W, M)` together in **one** salted Merkle tree (`nbPolys = 2`, 32-byte salt
  `prefixSaltedLeaf = 0x12`) before the PIOP is **sound and preserves HVZK** under [CFW26]: `M` is bound strictly
  earlier, unopened leaves remain hidden in the ROM ([BCS16] §7.4), opened Round-0 leaves already reveal both `W` and
  `M` at identical indices, and `WOOD` / `MaskValues` / `MaskOOD` transcript binding is preserved.
- **Savings ($m = 18$ `UniqueDecoding`):** Leaf hashing drops from $2 \times 9 = 18$ to **17 SHA-256 blocks** (1057 B),
  eliminates $2^{17} - 1$ internal prover nodes, saves **~47.7 KiB** on the wire (post-Octopus; ~87.2 KiB naive), and
  cuts **~24.3% of Round-0 verifier SHA-256** (**~14.7%** of total verifier SHA-256 across Rounds 0–3, or **~16.9%**
  after early-stopping Round 3).
- **Why this should be deferred if < 50 ms proving is the priority:**
  1. **Conflicts with offline mask pooling (§1.1):** Joining `(W, M)` prevents pre-computing `Commit(M)` offline and
     forces `M`'s FFT + joint Merkle build onto the critical path before the PIOP can start.
  2. **Requires a dedicated 2-polynomial HW-SHA256 / Metal path:** `whir.commit()` (`whir/whir.go`) and
     `newMerkleTreeFromBitRevCodewords` (`whir/merkle.go`) only take the ARM64 2-way HW SHA-256 and Metal zero-copy
     fast paths when `len(tables) == 1`.
- **HVZK caveat — Why a low-degree mask `M` breaks zero-knowledge in WHIR:** Shrinking `M` to degree
  $d_{\text{mask}} \approx t_0 2^{k_0} \ll 2^m$ breaks **HVZK**. In the smooth RS encoding
  $u(x) = \hat{f}(x, x^2, \dots, x^{2^{m-1}})$ (`whir/rs.go`), a low-degree univariate `M` has zero coefficients for
  higher variables; once WHIR folds $X_1, \dots, X_{k_0}$, $\hat{M}(\alpha, \cdot)$ collapses to a constant and fails to
  mask $W$'s columns 0–2 in folded rounds and `Final`.

### 3.4 Round-0 Asymmetric Proof-of-Work (PoW) Grinding

- **Theory ([BCS16]; [ACFY25] §6.1):** Prepending a $w$-bit PoW nonce before sampling Round-0 query indices reduces
  query soundness error by $2^{-w}$ (classical ROM) or $2^{-w/2}$ (quantum Grover adversaries).
- **PQ budgeting & asymmetry:** To preserve 128-bit **post-quantum** query soundness, $w = 16\text{–}20$ bits yields
  **8–10 bits** of PQ grinding (**6.5–7.8%** query reduction, vs 12.2–15.6% classically; using the classical formula
  would drop PQ query soundness to 118–120 bits). Apply PoW **only to Round 0** ($w_0 = 16\text{–}20$, where each query
  costs ~4.16 KiB naive / ~3.48 KiB post-Octopus across 3 trees, costing ~2.5–5 ms on M1 Max) and keep $w_{i>0} = 0$.

---

## Tier 4 — Lower-ROI PIOP & Long-Term Paradigm Directions

### 4.1 Lower-ROI BN254 PIOP Ideas (Defer)

- **3-column leaf-product compression (`permcheck` / `grandprod`) & hybrid fan-in 4/2 GKR:** Column 3 of `Sigma` is
  always 100% fixed points (`piop/index.go`), so compressing leaves to $L_{\text{num}}(x) = \prod_{j=0}^2 (\gamma + jn
  + x + \beta w_j(x))$ is sound (`MinRandomRows`: $1 \to 2$, or $3 \to 4$ with `NativeLookups`). After accounting for
  the replacement $\mu$-round degree-3 Gruen leaf sumcheck (~21–24$n$ muls vs $30n$ for the two eliminated layers;
  $6n-2$ vs $8n-2$ tree muls), net GKR prover work drops by **~15–20%** (modest end-to-end; optionally unlocks packing
  `C` into `S` col 3 when lookups are disabled, saving 77.5 KiB `UniqueDecoding` / 45 KiB `Johnson`). Combining with
  fan-in 4 upper GKR layers **increases** CBIP linearizations (`36 -> 46`, +28%) and cuts `total_wiring_pad` by only
  14.2% (`604 -> 518`)—not recommended.
- **High-degree custom gates ([CBBZ23] §4):** `minRows` (`bn254/hyperplonk.go`) floors $\mu$ at **12** (`UniqueDecoding`,
  $4{,}096$ rows) and **11** (`Johnson`/`Capacity`, $2{,}048$ rows), so degree-5 Poseidon2 S-box gates yield **0×
  speedup** on standard 2×2 transfers (and raise `gateTimesEq` degree from 4 to 7). Only relevant for large-arity
  (8×8+) `poseidon2` transfers.
- **Small-value / sparse-selector sumcheck ([BDT25]):** In `proveGateGruen`, `QC` holds 254-bit Poseidon2/SHA-256
  constants and public inputs (`qcPi`), `QL/QR/QO` hold MDS weights and powers of 2, only `QM` is predominantly
  $\{0, \pm 1\}$, and `frvec.FoldPublic` already skips equal halves (`piop/protocol.go`). Further selector
  specialization yields **~1–3%** end-to-end prover speedup.

### 4.2 Small-Field WHIR & Paradigm Shifts (Multi-Month Rewrites)

| Direction | Potential | Constraints & Trade-Offs for `zkatsnark` |
|---|---|---|
| **Small-field WHIR (`KoalaBear` $\mathbb{F}_p^5 / \mathbb{F}_p^7$ or `Goldilocks` $\mathbb{F}_p^4$)** | **5–15× faster** Round-0 FFTs, **~2.1–3.4× smaller** Round-0 proofs (128-bit `UniqueDecoding` on `KoalaBear` $\mathbb{F}_p^5$, 128-bit `Johnson` on `KoalaBear` $\mathbb{F}_p^7$ / `Goldilocks` $\mathbb{F}_p^4$). | **Breaks 64-bit value conservation** (both $p < 2^{64}$ wrap mod $p$, enabling trivial inflation without multi-limb arithmetic + carry checks); breaks 248-bit `TokenType`, 128-bit `ActionHashHi/Lo`, bit-251 domain packing, and gnark's `scs` frontend; scales CBIP `PadSize` and `MinRandomRows` by $e\times$ ($4\times$ for `Goldilocks` $\mathbb{F}_p^4$, $5\times\text{–}7\times$ for `KoalaBear` $\mathbb{F}_p^5/\mathbb{F}_p^7$). |
| **Linear-time / binary-field PCS: Blaze ([BCFZ24]) / FRI-Binius ([DP24])** | Removes $O(N \log N)$ RS FFT wall at $\mu \ge 20$; **FRI-Binius** excels for bit-oriented hashes (`sha256`/`sha3`/`keccak256`). | Full PCS + PIOP backend rewrite. |
| **One-hot / decomposable lookups: Lasso ([STW23]) / Shout ([ST25])** | Avoids large lookup tables for $2^{32}/2^{64}$ ops. | Under BN254 WHIR, extra one-hot witness commitments add expensive RS FFTs; Native LogUp-GKR wins until paired with a small-field or linear-time PCS. |
| **CCS folding: HyperNova ([KS23]) / ProtoGalaxy / Neo** | Folds $N$ instances via one sumcheck with **zero per-instance WHIR FFTs**, emitting one decider proof. | Ideal for multi-action `TokenRequest`s, multi-input `MigrationCircuit`s, or block-level aggregation ($N\times$ on-chain proof size reduction). |

---

## Path to < 50 ms Transfers & Prioritized Roadmap

- **`poseidon2` (2×2 64-bit):** **16.0 ms P50** on CPU (`UniqueDecoding`, `rate=3`, 1 worker; **30.5 ms P50** at 4
  workers / 130 ops/s). Shrinking the circuit to $\mu = 11$ (`Johnson` `rate=3`, or `Capacity` `rate=2..3`, §1.5)
  reaches **~10 ms proving on CPU**.
- **`sha256-compact` + `NativeLookups` ($\mu = 16$):** Under 10 concurrent workers on Apple M1 Max (`-tags metal`,
  `hyperplonk-johnson`, `rate=2`), reaches **30.62 ops/s (32.7 ms effective amortized time/transfer)** with Phases 1–2
  and gains an additional **+11.3% throughput / -9.7% P50 / -15.6% P95** with Phase 3 (`-max_final_vars=6 -octopus`,
  which also cuts $\mu = 16$ `UniqueDecoding` proof size by **-297.1 KiB / -30.6%**). Single-worker latency is
  **~87.6 ms P50** on Metal; reaching `< 50 ms` single-worker latency on `sha256-compact` requires shrinking to
  $\mu = 15$ or adopting a small-field / binary-field PCS (§4.2).

| Priority | Optimization | Status | Target | Verified / Expected Gain | Effort |
|---:|---|---|---|---|---|
| **1** | Offline `(MaskSeed, *whir.Committed)` background pool (`SetHyperPlonkMaskPoolCapacity`, §1.1) | **Implemented (opt-in)** | Prover | Single-use, `vkDigest`-bound, `runtime.AddCleanup` wipe; lowers burst/1-worker latency | Done |
| **2** | 2-way ARMv8 HW SHA-256 verifier (`SetHyperPlonkBatchVerifySHA256`) + opt-in multi-core Round-0 verify (`SetHyperPlonkParallelVerify`) + lazy CBIP `claimScale` (§2.1–2.2) | **Implemented** | Verifier | **-11–15%** `BenchmarkVerify16` (0.95 ms `Capacity`); **+10.5%** 10-worker validator throughput (**-17.5% P95**) | Done |
| **3** | Metal GPU Merkle tree (`hash_merkle_level`), Harvey lazy `[0, 2q)` FFT, coalesced `revLeaf`, parallel buffer zeroization, configurable `SetHyperPlonkGPUMinDomainSize` (§1.2) | **Implemented** | Prover (Apple Silicon) | **13.2 ms** for $2^{21}$ RS+262k-node tree; **+4.3–4.9%** 8–10w throughput (**-59% GC pause**); *remaining: async `M` submission* | Done *(partial)* |
| **4** | Early-stopping `MaxFinalVars` (`SetupOptions.MaxFinalVars`, `v11` VK binding, `versionV9`, §3.1) | **Implemented (opt-in)** | Proof size, Prover, Verifier | **-121.5 KiB** ($\mu=16$ `UniqueDecoding`), **+10.0%** 10w Metal throughput alone | Done |
| **5** | Octopus Merkle multi-proofs (`SetHyperPlonkOctopusProofs`, `RootCache`-aware cache-invariant, `versionV9` compact wire format, §3.2) | **Implemented (opt-in)** | Proof size, Prover, Verifier | **-214.2 KiB** alone (**-297.1 KiB / -30.6%** with `MaxFinalVars=6`); **+11.3%** 10w Metal throughput combined | Done |
| **6** | WHIR `s(0)` elimination + `productEval12Asm` + parallel `addPowEqsFFT` + zero-copy Round-0 `evGateStart` + single-call `WiresInto` + L1D coset-tiled CPU RS expansion (§1.3–1.4) | **Implemented** | Prover (CPU & Metal) | **-21.3%** ARM64 CPU RS (**-10.5%** `purego`); **-11.8%** allocs/op; *remaining: `rotate` fusion, `sha256TwoLeaves16Asm`, `WiringLeaves` fusion* | Done *(partial)* |
| **7** | Intel (`amd64`) 2-way SHA-NI + `VZEROUPPER` (`sha256_amd64.s`), ADX/BMI2 (`fft_amd64.s`, `frvec_amd64.s`), 8-way AVX-512 IFMA52 (`*_ifma_amd64.s`), and fair-share `par.Claim` (§1.6) | **Implemented** | Prover & Verifier (Intel) | **22.5×** `BenchmarkProve16` (**81.6 ms**); **14.35×** `rate=2` 32w (**46.65 ops/s**, 21.4 ms eff.); **8.17×** `rate=1` 32w (**63.22 ops/s**, 15.8 ms eff.); **1.94×** 32w verifier (**2,898 ops/s**); CV `< 6%` | Done |
| **8** | Remaining `amd64` AVX-512 IFMA52 kernels (`innerProdIFMAAsm`, `addScaledVec2IFMAAsm`, SOA L1 FFT), ~12 MB/op steady-state allocation reduction (`gnark` solver / `whir.getFrSlice` / `piop`), non-SHA-NI AVX2 multi-buffer SHA-256, and `W=24` remainder `par.Claim` (§1.6) | **Pending** | Prover (Intel & CPU) | Further cuts single-core work and GC pressure across all worker counts | Medium |
| **9** | `ActionCircuit` shrink ($\mu=11$ `poseidon2`, trim `sha256-compact` bits, bypass `frontend.NewWitness`) + `polyC` permute (14→13 forms) (§1.5, §2.2) | **Pending** | Prover, Verifier | **~2× faster** `poseidon2` (`Johnson`/`Capacity`); 1 fewer WHIR form | Low |
| **10** | Round-0-only asymmetric PoW grinding (PQ-budgeted, §3.4) | **Pending** | Proof size, Verifier | **6.5–7.8%** PQ-sound Round-0 query reduction | Low |
| **Defer** | Joint `(W, M)` tree (§3.3) / 3-col permcheck / BDT25 / Custom gates / Small-field WHIR (§4) | **Deferred** | Proof size or full rewrite | Joint `(W, M)` conflicts with #1; others low ROI on BN254 or full rewrite | Med–Very High |

---

## Bibliography

- **[ACFY25]** Gal Arnon, Alessandro Chiesa, Giacomo Fenzi, and Eylon Yogev. *WHIR: Reed–Solomon Proximity Testing with Super-Fast Verification.* EUROCRYPT 2025 / [IACR ePrint 2024/1586](https://eprint.iacr.org/2024/1586).
- **[BCFZ24]** Martijn Brehm, Binyi Chen, Ben Fisch, and Hadas Zeilberger. *Blaze: Fast SNARKs from Interleaved RAA Codes.* [IACR ePrint 2024/1609](https://eprint.iacr.org/2024/1609).
- **[BCS16]** Eli Ben-Sasson, Alessandro Chiesa, and Nicholas Spooner. *Interactive Oracle Proofs.* TCC 2016 / [IACR ePrint 2016/116](https://eprint.iacr.org/2016/116).
- **[BBHR18]** Eli Ben-Sasson, Iddo Bentov, Yinon Horesh, and Michael Riabzev (and batched Merkle multi-proof / Octopus constructions). *Scalable, Transparent, and Post-Quantum Secure Computational Integrity.* [IACR ePrint 2018/046](https://eprint.iacr.org/2018/046).
- **[BDT25]** Suyash Bagad, Yuval Domb, and Justin Thaler. *Speeding Up Sum-Check Proving.* [IACR ePrint 2025/1117](https://eprint.iacr.org/2025/1117).
- **[CBBZ23]** Binyi Chen, Benedikt Bünz, Dan Boneh, and Zhenfei Zhang. *HyperPlonk: Plonk with Linear-Time Prover and High-Degree Custom Gates.* EUROCRYPT 2023 / [IACR ePrint 2022/1355](https://eprint.iacr.org/2022/1355).
- **[CFW26]** Alessandro Chiesa, Giacomo Fenzi, and Zijing Weissenberg. *Zero-Knowledge Polynomial Commitments from Proximity Testing.* [IACR ePrint 2026/391](https://eprint.iacr.org/2026/391).
- **[DP24]** Benjamin E. Diamond and Jim Posen. *Polylogarithmic Proofs for Multilinears over Binary Towers (FRI-Binius).* [IACR ePrint 2024/504](https://eprint.iacr.org/2024/504).
- **[KS23]** Abhiram Kothapalli and Srinath Setty. *HyperNova: Recursive Arguments for Customizable Constraint Systems.* CRYPTO 2024 / [IACR ePrint 2023/573](https://eprint.iacr.org/2023/573).
- **[ST25]** Srinath Setty and Justin Thaler. *Twist and Shout: Faster Memory Checking Arguments via One-Hot Addressing and Increments.* [IACR ePrint 2025/105](https://eprint.iacr.org/2025/105).
- **[STW23]** Srinath Setty, Justin Thaler, and Riad Wahby. *Unlocking the Lookup Singularity with Lasso.* EUROCRYPT 2024 / [IACR ePrint 2023/1216](https://eprint.iacr.org/2023/1216).
