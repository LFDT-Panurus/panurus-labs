# ZKAT-SNARK HyperPlonk + WHIR: Optimization History & Deep-Dive Archive

!!! note "Archive Document"
    This is the full historical archive (`0a1c9fa` → `r20`) of the HyperPlonk + WHIR optimization study, including
    Apple M1 Max baselines, Tier 1–4 design analyses, and per-wave Sapphire Rapids measurements.
    For the compact, agent-fast index of **current baselines, pending backlog, and hard invariants**, see
    [ZKAT-SNARK HyperPlonk Optimizations](zkatsnark-hyperplonk-optimizations.md).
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
- **Delivered optimizations (64 `amd64` assembly kernels + fractional fair-share `par` + COBRA bit-reversal + public-slice pool, zero security trade-off):**
  1. **2-way SHA-NI + SSSE3 leaf packing & fused `hashBitRevLeaves16Asm` (`whir/sha256_amd64.s`, `sha256_amd64.go`, `whir.go`, `merkle.go`):**
     `CPUID` leaf-7 EBX bit-29 detection (`hasSHANIAsm`), entry `VZEROUPPER`, 100% pure legacy SSE 2-way interleaved
     `sha256TwoBlocksAsm` (unlocking both prover Merkle trees and 2-way verifier batching §2.1), `PSHUFB`-based
     `packStdLeaf16Asm`, sequential bit-reversed `saltBuf` (`Committed.saltBitRev`) eliminating L2/L3 cache misses and
     `runtime.memmove` on salt reads, and fused `hashBitRevLeaves16Asm` (single `VZEROUPPER` per block, `PREFETCHT0`
     for bit-reversed level writes, inline salt copy + leaf packing + 2-way SHA-NI).
  2. **10 ADX/BMI2 WHIR FFT/vector kernels (`whir/fft_amd64.s`, `fft_amd64.go`):** `MULX`/`ADCX`/`ADOX` lazy radix-4
     DIF butterflies with `i == 0` (`tw == 1`) peel, `hasRadix4Range = hasAMD64ADX`, register-cached `subVecInPlaceAsm`,
     and 512-bit deferred-reduction `addScaledVec2Asm`.
  3. **19 ADX/BMI2 `frvec` kernels (`frvec/frvec_amd64.s`, `frvec_amd64.go`):** Complete parity with ARM64, including
     512-bit deferred-reduction accumulation (`innerProd`, `innerProdStrided4`, `productEval2/12`, `layerGruenEval`,
     `logUpLayerGruenEval`, `gateGruenEval`) and lazy `hi - lo + q` subtraction in `foldAsm`/`foldPublicAsm`.
  4. **31 runtime-dispatched 8-way AVX-512 IFMA52 + VBMI2 kernels (`frvec/frvec_ifma_amd64.s`, `whir/fft_ifma_amd64.s`):**
     Radix-$2^{52}$ (5 limbs × 8 elements/ZMM, `VPMADD52LUQ`/`VPMADD52HUQ`, `AVX-512VBMI2` `VPSHRDQ` for `4×64 → 5×52`
     limb extraction, `VZEROUPPER` on exit) covering:
     - `whir` (14 kernels): `mulVecLazyIFMAAsm`, `fromMontLazyIFMAAsm` (5 reduction-only CIOS steps),
       `addScaledVec2IFMAAsm`, AoS butterflies (`difStageRadix4LazyRangeIFMAAsm`, `difStageRadix4LazyBlocksIFMAAsm`,
       `difStageRadix4LazyBlocksQ4IFMAAsm`, `difLastTwoStagesReduceIFMAAsm`), pre-converted 5×52 twiddle cache
       (`aosToSOA52Asm`, `aosToSOA52Scaled16Asm`, `difStageRadix4LazyRangeTw52IFMAAsm` with unaligned-prefix peeling for
       parallel top stages), and L2-resident AoSoA-8 `difFFTLazy` subtree (`n <= 4096` via pooled 160 KiB scratch:
       `difStageRadix4SOAIFMAAsm`, `difStageRadix4Q4SOAIFMAAsm`, `difStage4SOAIFMAAsm`,
       `difLastTwoStagesReduceFromSOAIFMAAsm`) eliminating repeated `4×64 ↔ 5×52` transposes across the bottom 6 FFT
       stages.
     - `frvec` (17 kernels): `foldIFMAAsm`, `foldPublicIFMAAsm` (with 8-lane `VPCMPEQQ` constant-chunk skip),
       deferred-reduction 10-limb schoolbook `innerProdIFMAAsm` / `innerProdStrided4IFMAAsm` / `productEval12IFMAAsm`,
       `eqLevelIFMAAsm`, `eqLevelSplitIFMAAsm`, `addScaledStrided4IFMAAsm`, `mulPairsIFMAAsm`, `mulByConstIFMAAsm`,
       `halvesScaledIFMAAsm`, `wiringLeavesIFMAAsm`, `logUpCombineLayerIFMAAsm`, `logUpBuildLeavesIFMAAsm`, and the
       three Gruen sumcheck kernels (`layerGruenEvalIFMAAsm`, `logUpLayerGruenEvalIFMAAsm`, `gateGruenEvalIFMAAsm`).
  5. **Fractional fair-share `par.Claim`, deterministic `TryClaimMask` + `CommitSerial`, fused RS copy/sub, COBRA `bitReversePar`, `polyC` 14→13 permutation & isolated public-slice pool (`internal/par/par.go`, `bn254/hyperplonk.go`, `whir/rs.go`, `whir/pool.go`):**
     Caps each concurrent prover to `ceil(GOMAXPROCS / activeProvers) - 1` (`W=1` unchanged), scales dynamically to any
     host core count (`GOMAXPROCS`), replaces the `preMaskCh` `par.Claim(1)` lottery with deterministic `par.TryClaimMask`
     (`activeProvers*2 <= GOMAXPROCS`) + `MaskSeed.CommitSerial` when `activeProvers*4 >= GOMAXPROCS` (collapsing `rate=2`
     CV from 10.92–11.19% down to `< 10%` across every `W`), fuses the initial `table` copy with the first `half = n/2`
     subtraction pass and raises L2-tiled bottom passes to `half <= 4096`, permutes `polyC` columns `(QLuSel, QLuTID, QC)`
     under `NativeLookups` (14 → 13 WHIR evaluation forms, -160 B), replaces `bitReverseNaive` with L1D-tiled COBRA
     bit-reversal (`q = 4`), keeps `b=20` pool retention at `2*GOMAXPROCS`, and isolates provably public challenge/weight
     slices (`getPublicFrSlice`/`putPublicFrSlice`) while keeping all secret slices wiped on release.
#### Waves `r1`–`r11` (Sapphire Rapids Verified Results)

- **Verified Sapphire Rapids results (`sha256-compact`, `hyperplonk-johnson`, `native_lookups`, unprofiled):**

| Workload | Baseline (`0a1c9fa`) | Phase 2 (`r5`: 31 IFMA52 + SOA + COBRA) | Phase 3 (`r6`: VBMI2 + L2 SOA + CV fix) | Phase 4 (`r11`: AVX-512 SHA-256 + 2× IFMA + 4-col + pooled solver) | Speedup vs. `0a1c9fa` | Final CV (`r11`) |
|---|---:|---:|---:|---:|---:|---:|
| Prover `rate=1`, `W=1` (P50 / Tput) | 1,006 ms / 0.97 ops/s | 76.8 ms / 12.92 ops/s | 73.8 ms / 13.51 ops/s | **71.9 ms / 13.82 ops/s** | **14.2×** | **2.40%** |
| Prover `rate=1`, `W=8` (P50 / Tput) | 1,284 ms / 5.79 ops/s | 125.9 ms / 62.83 ops/s | 120.4 ms / 65.55 ops/s | **112.2 ms / 70.43 ops/s** | **12.2×** | **4.76%** |
| Prover `rate=1`, `W=16` (P50 / Tput) | 2,140 ms / 7.36 ops/s | 209.0 ms / 75.53 ops/s | 202.0 ms / 78.45 ops/s | **187.0 ms / 84.65 ops/s** | **11.5×** | **5.91%** |
| Prover `rate=1`, `W=24` (P50 / Tput) | 2,759 ms / 7.89 ops/s | 279.1 ms / 84.92 ops/s | 289.6 ms / 82.27 ops/s | **266.7 ms / 89.23 ops/s** | **11.3×** | **6.66%** |
| Prover `rate=1`, `W=32` (Tput / Eff. Time) | 7.74 ops/s / 129.2 ms | 90.45 ops/s / 11.1 ms | 93.03 ops/s / 10.75 ms | **102.59 ops/s / 9.75 ms** | **13.25×** | **2.08%** |
| Prover `rate=2`, `W=1` (P50 / Tput) | 1,071 ms / 0.92 ops/s | 80.1 ms / 12.40 ops/s | 78.6 ms / 12.65 ops/s | **76.1 ms / 13.03 ops/s** | **14.2×** | **3.12%** |
| Prover `rate=2`, `W=8` (P50 / P95 / Tput) | 2,429 ms / — / 2.94 ops/s | 155.8 / 206.9 ms / 49.70 ops/s | 159.5 / 177.8 ms / 49.22 ops/s | **143.0 / 162.6 ms / 54.71 ops/s** | **18.6×** | **6.63%** |
| Prover `rate=2`, `W=16` (P50 / P95 / Tput) | 4,625 ms / — / 3.41 ops/s | 273.5 / 326.6 ms / 57.62 ops/s | 269.8 / 320.1 ms / 57.85 ops/s | **241.4 / 285.2 ms / 64.76 ops/s** | **19.0×** | **8.44%** |
| Prover `rate=2`, `W=24` (P50 / P95 / Tput) | 6,053 ms / — / 3.68 ops/s | 365.0 / 469.5 ms / 63.66 ops/s | 399.0 / 459.5 ms / 59.79 ops/s | **356.1 / 406.6 ms / 66.95 ops/s** | **18.2×** | **8.70%** |
| Prover `rate=2`, `W=32` (Tput / Eff. Time) | 3.25 ops/s / 307.7 ms | 66.00 ops/s / 15.2 ms | 66.38 ops/s / 15.06 ms | **74.47 ops/s / 13.43 ms** | **22.91×** | **1.98%** |
| Verifier `rate=2`, `W=32` (Real Tput / P50 / P95) | 1,497 ops/s / 11.23 / 13.37 ms | 2,898 ops/s / 10.85 / 11.96 ms | 2,889 ops/s / 10.87 / 11.96 ms | **2,879 ops/s / 10.90 / 11.88 ms** | **1.92×** | **11.03%** *(2.2–5.1% for W≤24)* |
| `BenchmarkProve16-32` (`Johnson` / `Capacity`) | 1,820 / 1,827 ms | 66.3 / 65.9 ms | 65.0 / 63.2 ms | **64.1 / 63.5 ms** *(61.2–62.9 cold)* | **28.4–28.8×** | — |
| `BenchmarkVerify16-32` (`Johnson` / `Capacity`) | 2.17 / 1.51 ms | 1.89 / 1.36 ms | 1.89 / 1.36 ms | **1.90 / 1.36 ms** | **1.11–1.14×** | — |

#### Waves `r12`–`r14` (`T_work`, `PAUSE` `par`, L1D/L2 Fusion)

- **Worker Scaling (`W = 1..32`) & Evolution Plots (Intel Xeon Sapphire Rapids):**
  Regenerated from raw `30s`/step unprofiled logs using `x/token/core/zkatsnark/scripts/plot_amd64_scaling.py`
  (see [ZKAT-SNARK Performance Evaluation §6](zkatsnark-performance-evaluation.md#6-reproducing-intel-xeon-sapphire-rapids-amd64-benchmarks--regenerating-plots)
  for remote data layout, sweep commands, and plot regeneration steps). In `r12`, `W=1` P50 dropped to
  **67.1 ms** (`rate=1`, **15.0×** vs. `0a1c9fa`) and **71.9 ms** (`rate=2`, **14.9×** vs. `0a1c9fa`).
  In **`r13`** (adaptive `PAUSE`-spin `par.go` without `runtime.Gosched()`, single-store `job.rem`, `activeMasks`
  fair-share accounting, raised small-round inline thresholds, native `sha256SplitLimbsHint`, single-`FromMont` `Bits()`,
  `bpKind` jump table, level-parallel `spr.Levels`, L1D-hot `WiresIntoRotatedConsume` wipe, and parallel `mult`
  histograms), `rate=1` dropped further to **`65.88 ms`** (`15.12 ops/s`, **15.3×** vs. `0a1c9fa`) at `W=1`,
  **`66.71 ms`** (`29.74 ops/s`) at `W=2`, **`79.08 ms`** (`50.37 ops/s`) at `W=4`, and **+5.2%–+5.7%** throughput
  over `r12` at `W=16..32` (`100.86 ops/s`, up to `104.53 ops/s` on quiet windows); `rate=2` broke under 70 ms at `W=1`
  (**`69.99 ms`**, `14.20 ops/s`, **15.3×** vs. `0a1c9fa`).
  In **`r14`** (hoisted `soa4096Pool` with `maxUsed` prefix clearing, depth-first `1024`-elem L1D sub-blocks + fused
  `4096`-elem L2-hot leaf hashing, fused `k=1` coset+Stage-0 radix-4 in 128-butterfly L1D tiles, pre-converted 5×52
  `innerProdEq52` / `innerProdStrided4Eq52` + dense form batching, `addScaledVecIFMAAsm`, AVX-512 `subVec4` /
  `copySub4`, and lifted `runBottom` 8-core cap), every single `(rate, W)` point set a new record: `rate=1` reached
  **`64.86 ms`** (`15.32 ops/s`, **15.5×** vs. `0a1c9fa`) at `W=1`, **`65.78 ms`** (`30.22 ops/s`) at `W=2`,
  **`76.86 ms`** (`51.63 ops/s`) at `W=4`, and **`299.20 ms`** (**`105.88 ops/s`**, **+5.0%** vs. `r13`) at `W=32`;
  `rate=2` reached **`69.52 ms`** (`14.32 ops/s`) at `W=1`, **`73.69 ms`** (`26.87 ops/s`) at `W=2`, and
  **`418.80 ms`** (**`75.51 ops/s`**, **+7.1%** vs. `r13`) at `W=32`; `BenchmarkProve16Johnson-32` dropped to
  **`60.47 ms`** (vs. `64.1 ms` in `r11`).
#### Waves `r15`–`r16` (PIOP Fusion & Sub-Domain LogUp-GKR)

  In **`r15`** (deferred 10-limb `SCHOOLBOOK_5X5_ACC` `* eq` + zero redundant `LOAD8_TO_52` + 2-way interleaved
  `X=1`/`X=2` CIOS in `layerGruenEvalIFMAAsm` and `gateGruenEvalIFMAAsm`, algebraic `λ` elimination of
  `logUpLayerGruenEvalIFMAAsm` via `pL' = pL + λ·qL`, `addScaledIFMAAsm` + 2-way `eqLevelSplitIFMAAsm`, L2-tiled
  (`1024`/`2048`) `Fold+Eval` & `Halves+Eval` fusion across GrandProd, LogUp-GKR, Gate, and WHIR sumcheck,
  single-barrier L2-tiled `buildEqSuffixes`, 2D-factorized `evalMultiLin4` (`nLo = 1024`) with `ToSOA52` in
  `runLookup`, single-barrier L2-resident subtree builders in `evWiringStart` / `grandprod` / `logupgkr`, sparse
  `qcPatches` eliminating the 4 MiB `idx.QC` copy, 2D tensor-product `eqFactored` (`mLo = 10`, `nLo = 1024`) across
  WHIR's `evaluationsWithMask` / `OpenBatchWithMaskValuesAndWeights` / `combineCachedForms` / `evalMultiLin`, and
  fused `k=2` coset+Stage-0 radix-4 with cached `tw52`), **every single `(rate, W)` point set a new record with zero
  regressions**: `rate=1` dropped **-16.0%** at `W=1` to **`54.46 ms`** (`18.25 ops/s`, **18.5×** vs. `0a1c9fa`),
  **`56.29 ms`** (`35.33 ops/s`, `-14.4%`) at `W=2`, **`66.72 ms`** (`59.54 ops/s`, `-13.2%`) at `W=4`, **`158.94 ms`**
  (`99.52 ops/s`, `+12.7%`) at `W=16`, and **`279.61 ms`** (**`113.72 ops/s`**, `8.79 ms/op`, **+7.4%** vs. `r14`, CV
  `2.41%`) at `W=32`; `rate=2` dropped **-14.7%** at `W=1` to **`59.34 ms`** (`16.70 ops/s`, **18.0×** vs. `0a1c9fa`),
  **`216.23 ms`** (`72.15 ops/s`, `+9.5%`) at `W=16`, and **`398.26 ms`** (**`79.70 ops/s`**, `12.55 ms/op`, **+5.6%**
  vs. `r14`, CV `2.33%`) at `W=32`; `BenchmarkProve16-32` dropped to **`51.25 ms`**.
  In **`r16`** (sub-domain LogUp-GKR query tree `k_Q = 16 -> 14` with `versionV10` VK/PK binding, `k_T = 14 -> 13`
  via `w13 -> [6, 7]`, and full-field-safe canonical `< r` $\sigma_0$-aligned limb decomposition of compact SHA-256
  `randomness` and cached `tokenType` inputs; `MaxFinalVars` kept opt-in after A/B showed `MaxFinalVars = 6` regressed
  verifier `W=32` by `-5.2%`), **all 14 prover `(rate, W)` points and all 7 verifier P50 points set new records**:
  `rate=1` reached **`53.21 ms`** (`18.71 ops/s`, **18.9×** vs. `0a1c9fa`) at `W=1`, **`153.58 ms`**
  (`103.10 ops/s`, `+3.6%`) at `W=16`, and **`266.14 ms`** (**`119.11 ops/s`**, `8.40 ms/op`, **+4.7%** vs. `r15`, CV
  `2.89%`) at `W=32`; `rate=2` reached **`56.93 ms`** (`17.44 ops/s`, **18.8×** vs. `0a1c9fa`) at `W=1` and
  **`380.58 ms`** (**`83.37 ops/s`**, `11.99 ms/op`, **+4.6%** vs. `r15`, CV `3.08%`) at `W=32`; verifier `rate=2`
  improved across every `W` to **`10.55 ms`** (`W=1`) and **`10.83 ms` / `2,897.66 ops/s`** (`W=32`);
  `BenchmarkProve16-32` dropped to **`50.80 ms`**.
#### Waves `r17`–`r18` (M2+M3 Packer & Security Hardening)

  In **`r17`** (M2+M3 `x ⊕ 1` paired-row + `col3` `d` post-compilation row packer shrinking `ActionCircuit(2,0,2,64)`
  from $\mu = 16 \to 15$ and `W: 2^18 -> 2^17` with zero gnark fork, `versionV11` VK/PK/Proof binding with `OracleQ2`,
  AVX-512 IFMA52 `layerGruenEval12IFMAAsm` for the 4 degree-2 paired-gate terms, `fastSolveSparseR1CSWithValues`
  skipping unused `l/r/o` buffers, plus zero-copy `TransferAction.DeserializeZeroCopy`, zero-reflection BN254 public
  witness, stack-allocated `vk.digest()`, `sync.RWMutex` action cache, and adaptive `TransferSigAndZKValidate`),
  **all 14 prover `(rate, W)` points delivered a step-change speedup with zero regressions**:
  `rate=1` reached **`46.04 ms`** (`21.59 ops/s`, `-13.5%` P50 vs. `r16`, **21.9×** vs. `0a1c9fa`) at `W=1`,
  **`47.90 ms`** (`82.63 ops/s`, `-27.4%` P50) at `W=4`, **`61.63 ms`** (`128.65 ops/s`, `-37.5%` P50) at `W=8`,
  **`98.86 ms`** (`161.62 ops/s`, `+56.8%` tps) at `W=16`, and **`149.77 ms`** (**`212.43 ops/s`**, `4.71 ms/op`,
  **+78.4%** vs. `r16`, CV `2.94%`) at `W=32`; `rate=2` reached **`47.22 ms`** (`21.02 ops/s`, `-17.1%` P50 vs. `r16`,
  **22.6×** vs. `0a1c9fa`) at `W=1`, **`117.97 ms`** (`133.44 ops/s`, `+76.6%` tps) at `W=16`, and **`205.90 ms`**
  (**`154.26 ops/s`**, `6.48 ms/op`, **+85.0%** vs. `r16`, CV `2.19%`) at `W=32`; verifier `rate=2` dropped **-31.5% to
  -36.5%** across `W=1..16` to **`6.78 ms`** (`146.36 ops/s`, `+55.7%`) at `W=1` and **`6.81 ms`** (`2,310.70 ops/s`,
  `+56.4%`) at `W=16`, while maintaining `W=24,32` parity (**`10.70 ms`** / **`10.83 ms`**, `2,883.51 ops/s`).
  In **`r18`** (intra-transaction `(NymEID, sig.Creator)` IdemixNym deduplication in `driver/deserializer.go` +
  `validator_transfer_sig.go`, bounded parsed X.509 verifier cache, unimodal `activeRequests`-gated `Sig || ZK`
  overlap for `W <= GOMAXPROCS/4` gated on cached VK lookup to prevent unauthenticated on-demand compilation, plus full
  4-agent security-audit hardening: `piop/packer.go` constant-contradiction fallback, 7 remaining IFMA52 secret stack
  wipes in `frvec_ifma_amd64.s`, strict `versionV11` PK/Proof wire validation in `marshal.go`, `wRot`/`origValues`
  error-path wiping, closed-issuer redeem check in `audit/auditor.go`, duplicate `InputIDs` checks, and `assertSumEqual`
  / `MaxBits` guards), **verifier `rate=2` eliminated the `r17` `W=16→24` dip, brought CV below 10% across `W=1..24`
  (`5.6%–9.4%`), and beat every prior milestone across all 7 worker counts**: `W=1` **`5.04 ms`** (`197.12 ops/s`,
  `+109.7%` vs. `r16`), `W=8` **`4.91 ms`** (`1,592.27 ops/s`, `+104.0%`), `W=16` **`8.82 ms`** (`1,791.49 ops/s`,
  `+21.3%`, CV `5.60%`), `W=24` **`8.92 ms`** (`2,644.26 ops/s`, `+19.5%`, CV `7.44%`), and `W=32` **`9.19 ms`**
  (**`3,356.53 ops/s`**, `+15.8%` vs. `r16`), while prover held parity (`rate=1` `W=1` **`46.11 ms`**, `W=32`
  **`208.38 ops/s`**; `rate=2` `W=1` **`47.49 ms`**, `W=32` **`157.08 ops/s`**, `+88.4%` vs. `r16`).
#### Waves `r19`–`r20` (4K+ Verifier & Flat Scaling)

  In **`r19`** (fixed `proofArena.allocElems`/`allocDigests`/`allocSalts` in `bn254/marshal.go` capping `newCap` by
  shrinking remaining bytes `(len(r.src)-r.pos)/32` instead of total `len(r.src)/32`, eliminating **654 KB/op** /
  **33.6 GB over 15s** of per-verify arena reallocations; remaining ~4.3 MB/op upstream request/signature copies tracked
  in [LFDT-Panurus/panurus#3108](https://github.com/LFDT-Panurus/panurus/issues/3108)), **verifier `rate=2` improved
  across all 7 worker counts over `r18`**: `W=1` **`4.87 ms`** (`202.20 ops/s`, `+2.6%` vs. `r18`, `+115.1%` vs. `r16`),
  `W=8` **`4.87 ms`** (`1,605.01 ops/s`), `W=16` **`8.60 ms`** (`1,836.38 ops/s`, `+2.5%`), `W=24` **`8.65 ms`**
  (`2,727.33 ops/s`, `+3.1%`), and `W=32` **`8.77 ms`** (**`3,488.30 ops/s`**, `+3.9%` vs. `r18`, `+20.4%` vs. `r16`).
  In **`r20`** (zero-allocation streaming BN254 `fastBN254NymVerifier` with 2-way lockstep SHA-NI batching across
  intra-tx inputs via `internal/fastsha256`, `fastECDSAVerifier` avoiding Go stdlib `blockSHANI` AVX↔SSE stalls on
  the ~1.1 MB signed request, `fastsha256` 2-way `Sum256Pair` in `transcript.Challenge` + single-call short-buffer
  `Sum256`, `frvec.AddScaled` in `whir.combineAndFoldQuery`, 16-way AVX-512F SHA-256 `verifyPaths16Fast` Merkle
  climbing, flat sequential default in `TransferSigAndZKValidate` with opt-in `SetParallelTransferVerify` eliminating
  the `W=8→16` cliff, and 8-element `taskSize` alignment in `par.Range` fixing the `r15..r19` `W=2,4,8` AoSoA-8
  `tw52` alignment bug), **verifier `rate=2` broke 4,000 ops/s with razor-flat P50 latency, 96.4% linear scaling, and
  0.0000% error rate across all 7 worker counts**: `W=1` **`7.51 ms`** (`132.35 ops/s`, CV `3.21%`), `W=8` **`7.52 ms`**
  (`1,053.64 ops/s`, CV `5.19%`), `W=16` **`7.55 ms`** (`2,086.52 ops/s`, `+13.6%` vs. `r19`, CV `7.63%`), `W=24`
  **`7.53 ms`** (`3,137.70 ops/s`, `+15.0%` vs. `r19`, CV `7.77%`), and `W=32` **`7.59 ms`** (**`4,082.62 ops/s`**,
  `+17.0%` vs. `r19`, `+40.9%` vs. `r16`, **2.73×** vs. `0a1c9fa`, CV **`14.59%`** vs. `24.84%` in `r19`, Alloc Rate
  `-29%` from `13.75` to `9.77 GB/s`); `BenchmarkVerify16-32` dropped **-14.1%** from `3.33 ms` to **`2.86 ms`**, while
  prover set new all-time records (`rate=1` `W=1` **`45.56 ms`**, `W=16` **`162.99 ops/s`**, `W=32` **`210.86 ops/s`**;
  `rate=2` `W=1` **`46.61 ms`**, `W=16` **`136.02 ops/s`**, `W=24` **`142.11 ops/s`**, `W=32` **`158.08 ops/s`**,
  `6.33 ms/op`, CV `3.00%`).

#### How to Read the Scaling Plots

Each prover scaling figure contains four panels measured across concurrent worker counts $W \in \{1, 2, 4, 8, 16, 24, 32\}$:

- **Real Throughput (ops/s) vs. $W$ (higher is better):** Observed wall-clock transfer proofs completed per second across all $W$ concurrent workers.
- **P50 & P95 Latency (ms, log scale) vs. $W$ (lower is better):** Per-transfer wall-clock response time (median and 95th percentile). At $W=1$, a single transfer uses all available cores via internal parallelism (`par.Range`); as $W$ increases, each proof receives fewer internal cores so individual latency rises while aggregate throughput climbs.
- **Effective Amortized Time / Transfer (ms/op, log scale) vs. $W$ (lower is better):** The inverse of Real Throughput:
  $$\text{Effective Time (ms/op)} = \frac{1000}{\text{Real Throughput (ops/s)}} \approx \frac{\text{Mean Latency (ms)}}{W}$$
  It measures the average wall-clock time the machine spends per completed transfer when $W$ proofs run concurrently:
  - At **$W=1$**, it equals single-transfer latency (one proof occupying the whole machine).
  - As **$W$ grows toward the vCPU count ($W=32$)**, intra-proof synchronization and Amdahl overhead disappear because each worker runs mostly single-threaded on its own proof, driving effective time per transfer down to its minimum (e.g., $\sim 9\text{ ms/op}$ at $110\text{ ops/s}$).
  - Plotting `ms/op` on a **log scale** complements linear throughput: a uniform percentage speedup shifts the curve downward by the same vertical distance at every $W$ (making both $W=1$ and $W=32$ improvements equally legible) and allows direct comparison against a per-transfer budget (the dotted `50 ms target` line).
  - **Capacity-planning rule of thumb:** Use **P50/P95 at $W=1$** for single-user interactive latency SLAs, and multiply **Effective Amortized Time at $W=32$** by batch size to estimate server cost or batch clearing time (e.g., $1{,}000\text{ transfers} \times 9\text{ ms/op} \approx 9\text{ s}$ on one 32-vCPU node).
- **Latency Coefficient of Variation CV (%) vs. $W$ (lower is better):** $\text{stddev}/\text{mean}$ of per-transfer latency, measuring predictability and tail stability (green shaded band marks the `< 10%` stability target).

![Prover rate=1 scaling vs. W across optimization phases](images/zkatsnark-amd64-prover-rate1-w-scaling.png)

![Prover rate=2 scaling vs. W across optimization phases](images/zkatsnark-amd64-prover-rate2-w-scaling.png)

![Verifier rate=2 scaling vs. W across optimization phases](images/zkatsnark-amd64-verifier-rate2-w-scaling.png)

#### Full SHA-256 Commitment Scheme (`-commitment_scheme=sha256`) vs. `sha256-compact`

Authoritative sequential unprofiled `30s`/step sweeps (`-workers=1,2,4,8,16,24,32`) on the same Intel Xeon Sapphire
Rapids host (`angelo-perf`, 32 vCPUs / 16 cores, Go `1.27.5`, commit `f5fdbb9`) for the full 32-byte field-element
SHA-256 commitment scheme (`-commitment_scheme=sha256`, `hyperplonk-johnson`, `-native_lookups`, `bits=64`, `BN254`,
`2-in/2-out`, `Error Rate = 0.0000%`):

| Workload | `sha256-compact` (`W=1` / Peak `W=32`) | Full `sha256` (`W=1` / Peak `W=32`) | Full `sha256` `W=1` P50 / `W=32` $T_{\text{eff}}$ | Ratio (Full vs. Compact) |
|---|---:|---:|---:|---:|
| **Prover `rate=1`** | 21.77 / 210.86 ops/s | 12.52 / 51.29 ops/s | 79.11 ms / 19.50 ms | **0.58×** at `W=1`, **0.24×** at `W=32` |
| **Prover `rate=2`** | 21.32 / 158.08 ops/s | 11.11 / 35.62 ops/s | 89.12 ms / 28.07 ms | **0.52×** at `W=1`, **0.23×** at `W=32` |
| **Verifier `rate=2`** | 132.35 / 4,082.62 ops/s | 125.73 / 3,728.38 ops/s | 7.90 ms / 0.27 ms | **0.95×** at `W=1`, **0.91×** at `W=32` |

- **Prover scaling (`sha256`):** Peak throughput is reached at `W=32` (**51.29 ops/s** at `rate=1`, **35.62 ops/s** at
  `rate=2`, both with `CV < 4.5%`), while `W=16` is the latency-balanced sweet spot (**47.23 ops/s** at 333.6 ms P50
  for `rate=1`; **34.21 ops/s** at 449.7 ms P50 for `rate=2`). Hashing full 32-byte field elements requires multiple
  SHA-256 compression blocks per commitment (vs. 1-block `sha256-compact`), enlarging the HyperPlonk witness/domain and
  hitting DRAM bandwidth earlier above `W=8`.
- **Verifier scaling (`sha256`):** Verification remains ~91–95% as fast as `sha256-compact`, scaling linearly through
  `W=16` (**2,021.38 ops/s**, 100.5% efficiency, 7.84 ms P50, `CV = 5.36%`) and reaching **3,728.38 ops/s** at `W=32`.

![Prover rate=1 scaling vs. W: full sha256 vs. sha256-compact](images/zkatsnark-amd64-sha256-full-prover-rate1-w-scaling.png)

![Prover rate=2 scaling vs. W: full sha256 vs. sha256-compact](images/zkatsnark-amd64-sha256-full-prover-rate2-w-scaling.png)

![Verifier rate=2 scaling vs. W: full sha256 vs. sha256-compact](images/zkatsnark-amd64-sha256-full-verifier-rate2-w-scaling.png)

- **Remaining `amd64` opportunities (post-`r17` targets):**
  1. **Prover `W=1` below `30 ms`:** `fastSolveSparseR1CSWithValues` (~12 ms serial on `47,640` SCS constraints) +
     `WiresFromValuesRotated` (~3.5 ms) now dominate `W=1` (~34% of `46.0 ms`); pre-compiling witness-evaluation
     bytecode or eliminating gnark's per-instruction `CallData` indirection + opt-in `MaskPool = 4` (`-3–5 ms`) are
     the main remaining `W=1` levers.
  2. **Verifier `W=32` doubling (`> 5,600 ops/s`):** Eliminating the remaining ~700 KB proof copies in
     `VerifyTokenRequestFromRaw` + intra-transaction `(NymEID, sig.Creator)` deduplication + 16-way AVX-512 Merkle
     internal-node climbing.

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
| **Small-field WHIR (`KoalaBear` $\mathbb{F}_p^6 / \mathbb{F}_p^7$ or `Goldilocks` $\mathbb{F}_p^4$)** | **4–10× faster** prover, **~2.1–4× smaller** Round-0 proofs (128-bit `UniqueDecoding` on `KoalaBear` $\mathbb{F}_p^6$, 128-bit `Johnson` on `KoalaBear` $\mathbb{F}_p^7$ / `Goldilocks` $\mathbb{F}_p^4$). | **Breaks single-wire BN254 `ActionCircuit`** (both $p < 2^{64}$ wrap mod $p$, requiring multi-limb 64-bit conservation + carry checks, multi-limb `TokenType`/`ActionHash`, and small-field commitment gadgets); scales CBIP `PadSize` and `MinRandomRows` by $e\times$. **No `gnark` fork needed:** `gnark v0.16.5` already ships `frontend.CompileU32`/`CompileU64W1` and `constraint/koalabear.SparseR1CS`. |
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
| **3** | Metal GPU Merkle tree (`hash_merkle_level`), Harvey lazy `[0, 2q)` FFT, coalesced `revLeaf`, parallel buffer zeroization, configurable `SetHyperPlonkGPUMinDomainSize` (§1.2) | **Implemented** | Prover (Apple Silicon) | **13.2 ms** for $2^{21}$ RS+262k-node tree; **+4.3–4.9%** 8–10w throughput (**-59% GC pause**) | Done |
| **4** | Early-stopping `MaxFinalVars` (`SetupOptions.MaxFinalVars`, `v11` VK binding, `versionV9`, §3.1) | **Implemented (opt-in)** | Proof size, Prover, Verifier | **-121.5 KiB** ($\mu=16$ `UniqueDecoding`), **+10.0%** 10w Metal throughput alone | Done |
| **5** | Octopus Merkle multi-proofs (`SetHyperPlonkOctopusProofs`, `RootCache`-aware cache-invariant, `versionV9` compact wire format, §3.2) | **Implemented (opt-in)** | Proof size, Prover, Verifier | **-214.2 KiB** alone (**-297.1 KiB / -30.6%** with `MaxFinalVars=6`); **+11.3%** 10w Metal throughput combined | Done |
| **6** | WHIR `s(0)` elimination + `productEval12Asm` + parallel `addPowEqsFFT` + zero-copy Round-0 `evGateStart` + single-call `WiresInto` + L1D coset-tiled CPU RS expansion (§1.3–1.4) | **Implemented** | Prover (CPU & Metal) | **-21.3%** ARM64 CPU RS (**-10.5%** `purego`); **-11.8%** allocs/op | Done |
| **7** | Intel (`amd64`) 2-way SHA-NI + `VZEROUPPER` (`sha256_amd64.s`), ADX/BMI2 (`fft_amd64.s`, `frvec_amd64.s`), 16× 8-way AVX-512 IFMA52 (`*_ifma_amd64.s`), and fractional fair-share `par.Claim` (§1.6) | **Implemented** | Prover & Verifier (Intel) | **24.6×** `BenchmarkProve16` (**74.3–76.1 ms**); **16.6×** `rate=2` 32w (**53.91 ops/s**, 18.5 ms eff.); **9.54×** `rate=1` 32w (**73.83 ops/s**, 13.5 ms eff.); `W=1` **82.6 ms** (`rate=1`); `W=24` dip eliminated (**+45.7%**) | Done |
| **8** | SOA L2-resident `difFFTLazy` (`n<=4096`) + `AVX-512VBMI2` `VPSHRDQ` + `tw52` top stages, sequential `saltBuf` + fused `hashBitRevLeaves16Asm`, COBRA `bitReversePar`, fused RS copy+sub (`half<=4096`), `polyC` 14→13 permute, `TryClaimMask` + `CommitSerial` CV stabilization, isolated public-slice pool, and 7 remaining `frvec` IFMA52 kernels (§1.4, §1.6, §2.2) | **Implemented** | Prover & Verifier (Intel & CPU) | `rate=1` 32w **93.03 ops/s** (**10.75 ms** eff., **12.02×** vs. `0a1c9fa`), `W=1` **73.8 ms**; `rate=2` 32w **66.38 ops/s** (**15.06 ms** eff., **20.42×**), `W=1` **78.6 ms**; **all `W=1..32` CV < 10%** (1.90–9.31%) | Done |
| **9** | `r7–r11`: 16-way AVX-512F SHA-256 (`sha256_avx512_amd64.s`) + 512-bit AVX-512BW `packStdLeaf16AVX512Asm`, 2-way interleaved IFMA52 CIOS (`difStageRadix4SOA`, `difStageRadix4LazyRangeTw52`, `difStageRadix4Q4SOA`, `mulVecLazy`, `fold`, `eqLevel`), fused L1D-tiled 4-column `innerProd4ColsIFMAAsm` + `innerProductStridedGroupOffset`, vectorized parallel `buildEqSuffixes` (`EqLevelSplitRange`), `VMOVNTDQ` non-temporal zeroing (`>= 2 MiB`), fused `copySub4Asm`/`subVec4InPlaceAsm`, single-pass `WiringLeaves`+`TreeIntoFromLayer`, zero-alloc pooled SparseR1CS solver (`bn254/solver.go`), NUMA-local sharded `whir/pool.go`, `WiresIntoRotated`, challenge-replay claim derivation, merged width-2 `CompressCircuit`, zero-reflection `buildBN254ActionWitness`, and `RawLeaves` verifier zero-reencode (§1.4–1.6, §2.2) | **Implemented** | Prover (`W=1..N`), Verifier | **-55.8%** total `alloc_space` (`21.5 GB -> 9.5 GB`); **1.67×** faster SHA-256; `rate=1` `W=32` **102.59 ops/s** (**9.75 ms** eff., **13.25×** vs. `0a1c9fa`, **+10.3%** vs. `r6`, CV **2.08%**); `rate=2` `W=32` **74.47 ops/s** (**13.43 ms** eff., **22.91×** vs. `0a1c9fa`, **+12.2%** vs. `r6`, CV **1.98%**); `rate=2` `W=8..24` P50 **-10.3% to -10.8%** vs. `r6` | Done |
| **10** | Round-0-only asymmetric PoW grinding (PQ-budgeted `w/2` Grover-safe, `NewParamsWithOptions`, §3.4) | **Implemented (opt-in)** | Proof size, Verifier | **6.5–7.8%** PQ-sound Round-0 query reduction (`w = 16–20`, default `0`) | Done |
| **11** | `r12` (`T_work` wave): exact $O(m \log m)$ L'Hôpital/Cauchy NTT `cbip.ProveLinearization` + `fillLagrange`, `piop.Index.LookupValueFr` + `frOne` bit assignment + `smallMontFr` (eliminating hot `fr.SetUint64`), batched `packStdLeaves16BatchAVX512Asm` + in-register AVX-512 digest transpose in `sha256SixteenBlocksAVX512Asm`, 2-way interleaved IFMA52 CIOS on `addScaledStrided4`/`mulPairs`/`halvesScaled`/`wiringLeaves`, stack wipe in `difLastTwoStagesReduceFromSOAIFMAAsm`, and L1D `tile=256` `InnerProdStrided4` in `whir.go` (after A/B microbenchmark showed `InnerProdMaskedCols` 3.4–4.8% slower due to 6.6 KiB stack & 8× more reductions) | **Implemented** | Prover (`W=1..N`) | `fr.mul` CPU **-57%** (`2.71% -> 1.16%`); `AVX512F-16way` SHA-256 **1.72×** vs. 2-way SHA-NI (`779 µs` vs. `1344 µs`); `rate=1` `W=1` P50 **67.14 ms** (**-6.7%** vs. `r11`), `W=2` **68.61 ms** (**-6.9%**); `rate=2` `W=1` **71.90 ms** (**-5.5%**). *(Note: during the `r12` `W=8..32` sweep, the shared cloud VM had host-level contention that also slowed the untouched verifier control by 2.2–3.3%.)* | Done |
| **Defer** | Joint `(W, M)` tree (§3.3) / 3-col permcheck / BDT25 / Custom gates / Small-field WHIR (§4) / CUDA live HW kernels (`whir/internal/cuda` scaffolded) | **Deferred** | Proof size or full rewrite | Joint `(W, M)` conflicts with #1; CUDA needs NVIDIA GPU host; others low ROI on BN254 or full rewrite | Med–Very High |

### What Remains to Implement

Under high concurrency (`W = 8..32`), per-transfer latency follows Little's Law ($\text{Latency}(W) \approx W / \text{Throughput}(W)$). Pushing down latency across **both** `W = 1` and high `W` requires reducing total CPU-seconds, DRAM bandwidth, L3/NUMA contention, and heap allocation churn per proof. The items below are still **pending** (excluding deferred Tier-4 rewrites):

- **Multi-Worker Memory Bandwidth, NUMA & Allocation Reduction (Priority 9 — Implemented in `r7`):**
  - [x] **Memory-bandwidth & PIOP fusion (§1.4):**
    - Fused `WiringLeaves` with the bottom layer of `grandprod.TreeIntoFromLayer` (`26n -> 18n` `p.buf`, saving 16.8 MiB/worker).
    - Fused `rotatePooled` into `WiresIntoRotated` (eliminating separate 8 MiB strided transpose pass).
    - Fused 2 hypercube-to-monomial passes at a time (`subVec4Chunked` radix-4 `subVec` in `whir/rs.go`, `subVecInPlaceAsm` CPU `3.48% -> 2.95%`).
    - Replaced redundant `piop.VerifyWithScratch` SHA-256 transcript pass inside `Prove` with `ProveWiresInPlaceWithCommitmentsAndClaims` (challenge replay).
  - [x] **Eliminated `gnark` solver's ~12.5 MB/op allocation storm (`bn254/solver.go`):** Zero-allocation pooled SparseR1CS witness solver with native `fr.Element` `nBits` and `NativeLookupHintPlaceholder` fast paths (all scratch wiped on release), slashing total `alloc_space` by **-55.8%** (`21.5 GB -> 9.5 GB`, `4.96 MB/op` at `rate=2 W=32`).
  - [x] **NUMA-local slice pooling (`whir/pool.go`, `pool_numa_linux.go`):** Sharded `frRetained`/`publicFrRetained`/`digestRetained`/`saltRetained` by Linux NUMA node (`SYS_GETCPU`) with cross-shard fallback stealing for low-`W` socket migration.
  - [x] **A/B tested configurable `proveSem` admission cap (`SetHyperPlonkMaxConcurrentProvers`, `-max_provers`):** Capping `rate=2` to `16` (`GOMAXPROCS/2`) regressed `W=32` by **-17.3%** (`55.87` vs `67.57 ops/s`) and `W=24` by **-6.2%** (`57.09` vs `60.86 ops/s`); kept default `GOMAXPROCS` (`0`) with `-max_provers` retained as opt-in.
- **Compute, Kernel & GPU Acceleration (Priorities 3, 6, 9):**
  - [x] **16-way AVX-512F SHA-256 (`VPTERNLOGD` + `VPRORD`) for `whir/sha256_avx512_amd64.s` (§1.6):** Verified bit-for-bit against `crypto/sha256` and 2-way SHA-NI with stack wipe; **1.67× faster** than 2-way SHA-NI on Sapphire Rapids (`806 µs` vs `1,343 µs` per 4096 leaves), cutting total SHA-256 CPU share from **11.43% → 5.87%** across both leaves and internal Merkle nodes (and serving as the multi-buffer fast path on non-SHA-NI AVX-512 Xeons).
  - [ ] **ARM64 fused `sha256TwoLeaves16Asm` (§1.4):** Port single-pass NEON+SHA2 leaf hashing to `whir/sha256_arm64.s` *(Metal `M` already overlaps with CPU PIOP via `par.Suspend()` in the `preMaskCh`/`maskCh` goroutine)*.
  - [ ] **CUDA GPU backend (`whir/internal/cuda`):** Scaffold in place (`cuda.go`); live kernel implementation and benchmarking deferred to an NVIDIA GPU host.
- **Protocol, Circuit & Verifier (Priority 9 — cross-architecture, zero security impact):**
  - [x] **Width-2 Poseidon2 `CompressCircuit` round-key merge (`circuit/gadgets/poseidon2.go`):** Exact mathematical equivalence to `stdperm.NewPoseidon2FromParameters`, saving ~65 SCS per call. *(Input `ToBinary(MaxBits)` range checks in `ActionCircuit` intentionally retained to preserve standalone `Validator.ValidateTransfer` soundness.)*
  - [x] **Bypassed `frontend.NewWitness` reflection (`prover/action.go`):** Direct BN254 `fr.Vector` witness construction (`buildBN254ActionWitness`) with `defer clear(dw.vec)`.
  - [x] **`polyC` column permutation under `NativeLookups` (§2.2):** Placed `(QLuSel, QLuTID, QC)` in columns `(0, 1, 2)` to cut WHIR forms **14 → 13** (-160 B).
  - [x] **Zero-reencode verifier leaf hashing (`bn254/marshal.go`, `whir/merkle.go`):** `Query.RawLeaves` captures zero-copy canonical big-endian wire slices after `setBytesCanonicalStd` `< r` validation, eliminating big-endian re-encoding in `hashLeafBuf` and `fillLeafPadded`.
- **Proof Size & Evaluation Tooling (Priority 10):**
  - [x] **Round-0-only PQ-budgeted PoW grinding (`whir/params.go`, `whir/whir.go`, §3.4):** Opt-in `NewParamsWithOptions(..., round0PoWBits)` with Grover-safe `w/2` PQ soundness budget, parallel `grindPoW`, and `ErrPoW` verification.
  - [ ] **Adopt upstream benchmark suite metrics (`LFDT-Panurus/panurus#3100`, once upstream review fixes land in `panurus`):** Current `go.mod` pins `panurus v0.28.1-0.20261204154123-22ea89e5bc8c`; adopt `WorkerMaxOps/WorkerMinOps`, `Sched Wait P99`, `Mutex Wait`, and `GCPauseMax`/`GCCPUFraction` once merged upstream.

---

## Post-`r20` Investigation: Doubling Prover & Verifier Throughput (2× Study)

This section records an epistemically honest feasibility study for **doubling** the `r20` Intel Xeon Sapphire Rapids
(32 vCPU) transfer generation and verification throughput while keeping `W=1` latency low and `CV < 10%`.

### Baseline (`r20`) vs. 2× Targets

| Workload (`sha256-compact`, `hyperplonk-johnson`, `native_lookups`, 2×2 64-bit BN254, $\mu = 15$) | `r20` `W=1` P50 | `r20` `W=32` Tput (Eff. Time / CV) | **2× Target (`W=32`)** |
|---|---:|---:|---:|
| **Prover `rate=1`** | 45.56 ms | **210.86 ops/s** (4.74 ms/op, CV ~2.9%) | **~422 ops/s** (2.37 ms/op) |
| **Prover `rate=2`** | 46.61 ms | **158.08 ops/s** (6.33 ms/op, CV 3.00%) | **~316 ops/s** (3.16 ms/op) |
| **Verifier `rate=2`** | 7.51 ms | **4,082.62 ops/s** (7.59 ms P50, CV 14.59%, 9.77 GB/s alloc) | **~8,165 ops/s** (< 4 ms P50, CV < 10%) |

### Amdahl's Law Reality Check (Empirical `r20` Breakdown)

Diagnostic CPU & memory profiles of `TestParallelBenchmarkTransferServiceTransfer` and
`TestParallelBenchmarkValidatorTransfer` (`rate=2`, `W=1`, measured locally on Apple Silicon ARM64 CPU; exact kernel
percentages shift slightly on Sapphire Rapids AVX-512 IFMA52, but the structural split holds) expose two hard walls:

1. **Prover (CPU-only BN254 `sha256-compact` cannot reach 2×):**
   - **~81%** of total prover CPU-seconds is spent in **WHIR Round-0 RS encoding + Merkle leaf hashing** across **two**
     full-size $2^{m+\log_2(1/\rho)}$ codewords (`W` and the `[CFW26]` ZK mask `M`).
   - **~11%** is WHIR opening/evaluations (`EvaluationsWithMaskAndWeights`, `OpenBatchWithMaskValuesAndWeights`).
   - **~5%** is HyperPlonk PIOP (gate, wiring, LogUp-GKR, CBIP).
   - **~2–10%** is witness solving (`fastSolveSparseR1CSWithValues` + `WiresFromValuesRotated`; larger share of serial
     `W=1` latency, ~12–15 ms on Sapphire Rapids).
   - Incremental BN254 CPU-only engineering has **~10–25% steady-state headroom**, not 100%. Reaching 2× requires
     changing at least one boundary condition: **CUDA GPU offload**, **commitment scheme (`poseidon2`)**, **field/PCS
     (Small-Field WHIR or FRI-Binius)**, or **proof amortization (CCS folding)**.

2. **Verifier (2× IS achievable on 32-vCPU CPU, but NOT from HyperPlonk+WHIR alone):**
   - **~46.5%** in `TransferSignatureValidate`: **~30.8%** in `idemix.DeserializeAgainstNymEID` → `Identity.Validate` →
     `idemix.Signature.ver` (BN254 credential proof / pairing check) + **~15.6%** in `fastBN254NymVerifier` (2× G1
     scalar mults + 2-way SHA-256 over the ~1 MB request).
   - **~43.7%** in `TransferZKValidate` (`bn254.Verify`): **~26.0%** in `whir.verifyBatch` (`checkQueriesWithScratch`
     ~47%, **`bindStatementWithBuf` ~21%** from ~2,000 per-term `tr.AppendElements` SHA-256 calls on `padForm`,
     `evalEqPowPrecomp` + `fr.Mul` ~21%), **~12.2%** in `piop.VerifyWithScratch`, **~5.5%** in proof decode /
     `ActionHash` / `vk.digest`.
   - **~9.8%** in upstream `VerifyTokenRequestFromRaw` (protobuf unmarshal + 2× ASN.1 re-marshal + auditor ECDSA over
     ~1 MB), which drives **74.2% of all verifier heap allocations** (`9.77 GB/s` at `W=32`, tracked in
     [LFDT-Panurus/panurus#3108](https://github.com/LFDT-Panurus/panurus/issues/3108)) and causes the `W=32` CV spike
     (`14.59%`).
   - By Amdahl's Law, even `0 ms` HyperPlonk+WHIR verification caps end-to-end speedup at **$1 / (1 - 0.437) = 1.78\times$**.
     Clearing **8,165+ ops/s (< 4 ms P50, CV < 10%)** requires addressing all three pillars together.

### Verifier 2× Path (Same BN254 + `sha256-compact` + CPU-Only)

| Lever | Realistic End-to-End Gain | Latency & CV Impact | Caveats / Trade-Offs |
|---|---:|---|---|
| **1A. Upstream zero-copy `VerifyTokenRequestFromRaw` (`panurus#3108`)** | **+15–25%** at `W=32` | Cuts ~74% of allocs (`9.77 → ~2.5 GB/s`); brings `W=32` CV from `14.6% → < 8%` | Requires upstream `panurus` PR (no fork). |
| **1B. `Octopus` + `MaxFinalVars=6` (or `5`) + batched `bindStatementWithBuf`** | **+20–30%** verifier, **+5–10%** prover | Cuts proof size ~30% (shrinking proto copy + 3× SHA-256 over request by ~30%) and eliminates ~2,000 tiny SHA-256 calls in `whir.bindStatementWithBuf` | `bindStatementWithBuf` batching needs a `versionV12` transcript bump; re-A/B `MaxFinalVars` alongside `Octopus` (since `r16` saw `MaxFinalVars=6` alone regress `W=32` verifier by -5.2%). |
| **1C. Fast BN254 Idemix credential verification (or non-pairing owner identity)** | **+15–25%** (fast BN254 Idemix) or **+40%** (X.509/Lazer) | Directly attacks the largest non-ZK hotspot (~31% of total verify) | Either add a zero-alloc `gnark-crypto` BN254 fast path for `idemix.Signature.ver` in `driver/deserializer.go` or evaluate non-Idemix owner identities. |
| **1D. Round-0 PQ-safe PoW (`w=16..20`)** | **+5–7%** verifier | Adds ~2.5–5 ms to prover `W=1` | Net negative for prover; opt-in only when verifier/proof size dominates. |

**Combined Verifier Projection (1A + 1B + 1C):** **~1.8×–2.2×** (**~7,300–9,000 ops/s** at `W=32`, **~3.5–4.5 ms P50**,
**CV < 8%**), zero new cryptographic assumptions.

### Prover 2× Options Matrix

| Option | Realistic Prover Gain (`W=32` / `W=1`) | Verifier Gain | Latency & CV Impact | Honest Caveats / Trade-Offs |
|---|---:|---:|---|---|
| **2A. Remaining BN254 CPU-only opts** (pruned solver bytecode, `k_Q=14`, `Octopus`, `MaxFinalVars`) | **~1.10×–1.20×** `W=32` / **~1.25×** `W=1` (~35 ms) | +10–20% | Lowers `W=1` serial floor; CV < 5% | **Cannot reach 2×.** `MaskPool` lowers burst `W=1` (-25–35%) but gives **0% steady-state `W=32` throughput** (same 32 cores still replenish masks). |
| **2B. CUDA GPU backend (`whir/internal/cuda`)** | **2×–5×** `W=32` / **2×–3×** `W=1` (~15–22 ms) | None | Low latency; tune GPU queue & offload threshold across `W=1..NumCPU` to keep CV < 10% | Requires NVIDIA GPU on prover nodes; zero protocol, circuit, or security change. |
| **2C. Switch commitment scheme to `poseidon2`** ($\mu = 12 \to 11$) | **8×–12×** `W=32` / **4×–5×** `W=1` (~10 ms) | **2×–3×** | Ultra-low latency & very stable CV | Uses algebraic Poseidon2 instead of NIST SHA-256 (already the default scheme). |
| **2D. Small-field WHIR (`KoalaBear` $\mathbb{F}_p^6/\mathbb{F}_p^7$ or `Goldilocks` $\mathbb{F}_p^4$)** | **4×–10×** `W=32` & `W=1` (< 12 ms) | **2×–3×** (~120–220 KiB proofs) | Excellent CV (2 MiB working set fits L2/L3) | Requires local small-field `ActionCircuit` + small-field WHIR/PIOP backend (multi-month effort; **no `gnark` fork needed**). |
| **2E. Binary-tower `FRI-Binius`** | **5×–15×** on `sha256-compact` | **2×–3×** (~100–200 KiB proofs) | Excellent CV (1-bit native witness) | Optimal for SHA-256, weak for algebraic hashes (`poseidon2`/`pedersen`); full PCS + PIOP + circuit rewrite. |
| **2F. CCS folding (HyperNova / ProtoGalaxy) across $B$ transfers** | **3×–10×** amortized throughput | **$B\times$** amortized | **Hurts single-transfer latency** (batching delay) | Multi-month protocol change; fits rollup/server batching, not interactive wallets. |
| **2G. Drop/shrink `[CFW26]` ZK mask `M` or mask only Round 1 ($f_1$)** | ~1.6×–1.8× | +10–15% | — | **Cryptographically unsound:** Round-0 query checks verify $\text{fold}(W, \alpha) = f_1(z_j)$, so any mask on $f_1$ must be the folding of a full Round-0 codeword; low-degree `M` breaks HVZK after folding (§3.3). |

### Why More Aggressive Post-Compilation Cannot Reach $\mu = 14$

Exact compiled statistics for `ActionCircuit(2,0,2,64)` (`sha256-compact`, `NativeLookups`):

```text
Total SCS constraints : 47,640  (bool = 4,823, otherQuad = 20, linear = 42,797)
Total wires           : 77,637  (public = 8, secret = 10, internal = 77,619)
Lookup queries        : 16,480
Total table entries   :  7,928  (k_T = 13)
  - sha256_unspread_even_k6 : 4,096 entries, 12,198 queries
  - sha256_spread_w11       : 2,048 entries,    636 queries
  - sha256_spread_w10       : 1,024 entries,    446 queries
  - sha256_spread_w9        :   512 entries,    315 queries
  - sha256_spread_w3..w7    :   248 entries,  2,885 queries
```

Because WHIR's codeword size is a strict power of two ($4 \cdot 2^\mu = 2^{\mu+2}$; doubling columns from 4 to 8 at
$\mu = 14$ keeps $8 \cdot 2^{14} = 2^{17}$, yielding **0×** WHIR speedup), post-compilation only delivers ~2× if it
fits into **$\mu = 14$ ($16{,}384$ rows) with 4 columns**. That hits three hard mathematical walls:

1. **Lookup-query floor (`16,480 > 16,384`):** With column 3 reserved for `Pad + mult + HVZK blinding`, only 3 witness
   columns `(a, b, c)` remain — at most 1 `(Key, Val)` lookup pair per row.
2. **Table-size & HVZK blinding floor ($k_T \le 12$, $\le 4{,}096$ entries):** `polyC` col 3 requires $3 \cdot 2^{k_T} \le 2^\mu$
   ($k_T \le \mu - 2 = 12$) and `W` col 3 `uniformTail` drops to $0$ at $\mu = 14, k_T = 13$ (`hyperplonk.go`). Yet
   `sha256_unspread_even_k6` alone is `4,096` entries; dropping to $K=5$ (`1,024` entries) adds `+2,032` queries, and
   splitting `w11/w10/w9` adds another `~500–1,400` queries (`~19,000–19,900 > 16,384`).
3. **Wire-slot budget (`49,152` `(a,b,c)` slots at $\mu = 14$):** Lookups alone consume `~32,960` slots (67%), leaving
   only `~16,192` `c`-slots for `4,823` boolean gates, `20` quadratic gates, and all `SynthLinearOp` accumulator wires.

**Two real, modest post-compilation wins remain within $\mu = 15$ (~5–8% `W=32` prover, ~15% `W=1`):**

- **Reclaim $k_Q = 15 \to 14$ (~2–4% prover & verifier):** `16,480` queries is only 96 above `16,384`, forcing
  `tryPackPairedIndex` (`piop/packer.go`) to fall back to `k_Q = 15`. Converting `spread_w3` (`355` queries) to
  `ToBinary(3)` drops queries to `16,125`, halving the LogUp-GKR query tree back to $k_Q = 14$.
- **Pruned flat-bytecode solver DAG (~10–15% `W=1` latency, ~3–5% `W=32`):** Compiling a flat solver bytecode over only
  the surviving post-Gaussian-elimination wires avoids solving all `47,640` original SCS constraints (~30k+ eliminated
  linear intermediates) before running `SynthLinearOp`.

### Post-Quantum PCS Design Trade-Offs

If designing a new post-quantum PCS specifically for `zkatsnark`'s 2×+ throughput, low latency, and stable CV targets:

| PCS Family | Prover vs. `r20` BN254 WHIR | Proof Size (2×2 `sha256-compact`) | Verifier (PCS only) | CV at `W=32` | Honest Trade-Offs & Risks |
|---|---|---|---|---|---|
| **Small-field WHIR (`KoalaBear` $\mathbb{F}_p^6/\mathbb{F}_p^7$ or `Goldilocks` $\mathbb{F}_p^4$ + BLAKE3 + Octopus)** *(Recommended for general circuits)* | **4×–10× faster** (`W=1` < 12 ms) | **~120–220 KiB** (4×–5× smaller) | **~0.5–1.0 ms** (2×–3× faster) | **Excellent** (2 MiB codeword stays in L2/L3) | Base-field `W` is 8× smaller (4 B/elem, 16 elems/ZMM AVX-512); extension-field `M` still ~4×–6× faster than BN254. Requires local small-field `ActionCircuit` + backend rewrite. |
| **Binary-tower `FRI-Binius`** *(Recommended if `sha256-compact` is sole focus)* | **5×–15× faster** on `sha256-compact` | **~100–200 KiB** | **~0.5–1.2 ms** | **Excellent** (1-bit witness) | Eliminates spread/unspread lookups completely, but weak for algebraic hashes (`poseidon2`/`pedersen`); full PCS + PIOP + circuit rewrite. |
| **Lattice PCS (`Greyhound` / `LaBRADOR` / `Neo`)** | **2×–5× faster** (NTTs, cheap Gaussian ZK blinding — no `M` FFT) | **~30–60 KiB** (15×–20× smaller) | **~4–12 ms** ($O(\sqrt{N})$, slower than WHIR unless recursed) | **Very good** | Requires bounded-norm small-integer witnesses (incompatible with 254-bit BN254 wires without gadget blowup); harder norm-soundness / side-channel audit surface. |
| **Linear-time RAA PCS (`Blaze`, over BN254)** | **2×–3× faster** (addition-only $O(N)$ encoder) | **~200–350 KiB** | **~1.5–3.0 ms** | **Risky** (random permutations over 16 MiB thrash L3/DRAM) | Only option keeping BN254 `ActionCircuit` intact, but relies on conjectured RAA proximity gaps (less mature than WHIR's proven theorems). |

### `gnark` Modification Assessment (Zero Fork Required)

Verified against pinned `gnark v0.16.5` and `gnark-crypto v0.22.1`: **no fork or modification of `gnark` is required
in either direction:**

- **Small-field `scs` is already upstream:** `gnark v0.16.5` ships `frontend.CompileU32` (31-bit), `frontend.CompileU64W1`
  (64-bit), generic `scs.NewBuilder[E constraint.Element]`, and `constraint/koalabear.SparseR1CS` (plus `babybear`).
  `gnark-crypto v0.22.1` ships `field/koalabear` (+ `extensions.{E2,E4,E6}`, where `E6` = 186 bits suffices for 128-bit
  `UniqueDecoding` WHIR; 128-bit `Johnson` needs either `field/goldilocks` `E4` = 256 bits or a local `koalabear` `E7` =
  217 bits).
- **Custom builders & solvers stay local:** `frontend.Compile` / `CompileU32` accept any local `newBuilder` callback,
  and `zkatsnark` already bypasses `spr.Solve` and `frontend.NewWitness` locally.
- **Architectural boundary:** Keeping the exact BN254 `ActionCircuit` unchanged (single-wire 64-bit values, 248-bit
  `TokenType`, 128-bit `ActionHashHi/Lo`) mathematically fixes the field to $\ge 254$ bits — modifying `gnark` cannot
  bypass that. Thus the clean choice is either **(a) keep BN254 `ActionCircuit` + add CUDA GPU (prover) and `panurus#3108`
  + `Octopus`/`bindStatementWithBuf` + fast Idemix (verifier)**, or **(b) write a local small-field `ActionCircuit` +
  Small-Field WHIR backend** using upstream `gnark`'s `CompileU32`/`CompileU64W1`.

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
