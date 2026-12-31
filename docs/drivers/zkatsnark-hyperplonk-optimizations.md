# ZKAT-SNARK HyperPlonk + WHIR: Performance Optimization Study

> **Scope:** Prover throughput/latency, verifier throughput/latency, CV stability, and proof size for in-tree BN254
> HyperPlonk + WHIR (`x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk`).
> **Mandatory benchmarking protocol:** [ZKAT-SNARK Performance Evaluation](zkatsnark-performance-evaluation.md).
> **Architecture & circuits:** [ZKAT-SNARK Driver](zkatsnark.md).

**Quick Map:**
[Executive Verdict](#executive-verdict) ·
[Baseline](#baseline) ·
[1. Pending Work](#1-pending-work-priorities) ·
[2. 2× PQ AnonCred Analysis](#2-2-performance-low-latency-stability-post-quantum-anonymous-credential-analysis) ·
[3. Hard Walls & Invariants](#3-hard-walls-soundness-invariants) ·
[4. Scaling Plots](#4-sapphire-rapids-scaling-plots) ·
[5. Implemented History](#5-implemented-history-0a1c9fa-r22) ·
[6. Bibliography](#6-bibliography)

---

## Executive Verdict

> [!IMPORTANT]
> **Can we achieve a 2× speedup over `r20`/`r21` on the current 32-vCPU Sapphire Rapids CPU while preserving NIST SHA-256 and unlinkable post-quantum anonymous credentials? No.**
>
> 1. **NIST SHA-256 Prover (CPU):** Only **~10–25%** single-node CPU headroom remains on BN254 (witness solver DAG + verified NUMA tuning). Reaching **2×–5×** on SHA-256 requires **GPU/APU offload** or **128-core EPYC Turin / Granite Rapids** hardware; reaching **5×–15×** on CPU requires a multi-quarter binary-tower **`Binius64` / `FRI-Binius`** rewrite.
> 2. **True PQ Anonymous Verifier (`pqidemix`):** Using external unmerged PR #40 `pqidemix` (`feat/identity-pqidemix`), a 2×2 SHA-256 transfer *after* `r22 + Local vk + panurus#3108` lands at **`~3,300–3,700 ops/s`** (Stage C1 `3.14 ms` `VerifyCold`, 21–29% *below* baseline `r22` Idemix) or **`~4,100–4,600 ops/s`** (Stage C2 `2.22 ms` `VerifyCold`, approaching baseline `r22` Idemix `4,665 ops/s`, while still trailing an apples-to-apples `r22 + Local vk + panurus#3108` classical Idemix stack by ~30–40%) — far short of `8,165 ops/s` (`2× r20`). Even classical Shor-broken Idemix caps at `~6,800–7,900 ops/s` without `rate=3` or validator-side intra-block batching.
> 3. **Immediate Top-3 Engineering Actions:** (a) Land upstream **`panurus#3108`** zero-copy deserialization to restore the mandatory **`CV < 10%`** verifier sign-off gate (currently failing at `12.1–16.8%`); (b) promote opt-in **`r22` (`v12 + Octopus`)** to default (bound in `PublicParams`) and add deterministic pinned-arity **Local `vk` (`v13`)** to cut proof size & network ingress by **-50.8%** (`610 → ~300 KiB`); (c) add adaptive **`par.Claim` (`Sig || ZK`)** + cost-ordered early-reject (`-30–45%` `W=1` latency) and run the mandatory `30s` end-to-end `pqidemix` + `zkatsnark` sweep once PR #40 merges.

---

## Baseline

### Sapphire Rapids (32 vCPUs / 16 cores, `linux/amd64`, 2×2 64-bit BN254, `hyperplonk-johnson`, `native_lookups`)

> **Default & Provisional Gate Note:** `r22` (`v12 + Octopus`) is now **enabled by default** (`octopusProofs` and `batchedStatement` default to `true` in `whir/whir.go:1976-1979`), and `versionV13` Local `vk` + adaptive `par.Claim` (`Sig || ZK`) + cost-ordered early-reject are implemented in-tree (pending Sapphire Rapids `30s` sweep after `panurus#3108`). All `W=32` verifier numbers below remain **provisional** because their CV (`12.1–16.8%`) fails the mandatory `< 10%` sign-off gate in [Performance Evaluation](zkatsnark-performance-evaluation.md) and `P95`/`P99` latencies are not yet tabulated.

| Workload | $\mu$ / `PairedGate` / $k_T$ / $k_Q$ | `W=1` P50 | `W=32` Tput (Eff. Time / P50) | CV (`W=1..24` / `W=32`) | Realistic CPU Ceiling (`W=32`) |
|---|---|---:|---:|---:|---|
| **`sha256-compact` Prover `rate=1`** (`r20` / `r22` opt-in `v12+Octopus`) | `15` / `true` / `13` / `15` | **45.56 ms** / *—* | **210.86** / **208.9 ops/s** (4.74 / 4.79 ms/op) | 2.4–6.5% / **~2.9%** | ~230–260 ops/s *(2× = 422 needs GPU/128C/`Binius64`)* |
| **`sha256-compact` Prover `rate=2`** (`r20` / `r22` opt-in `v12+Octopus`) | `15` / `true` / `13` / `15` | **46.61 ms** / *—* | **158.08** / **159.0 ops/s** (6.33 / 6.29 ms/op) | 2.9–8.4% / **3.00%** | ~175–195 ops/s *(2× = 316 needs GPU/128C/`Binius64`)* |
| **`sha256-compact` Verifier `rate=2`** (`r20` / `r22` opt-in `v12+Octopus`)* | `15` / `true` / `13` / `15` | **7.51 ms** / **6.56 ms** | **4,082.6** / **4,665.0 ops/s** (`r22` 6.64 ms P50) | 3.2–8.0% / **14.6–15.3%** *(9.77 GB/s alloc)* | ~6.8–7.9k classical Idemix / **~3.3–4.6k PQ `pqidemix`** (CV<8%) |
| **Full `sha256` Prover `rate=1`** (`r21` / `r22` opt-in `v12+Octopus`) | `16` / `true` / `13` / `15` | **63.88 ms** / **62.93 ms** | **108.62** / **107.85 ops/s** (9.21 / 9.27 ms/op) | 2.9–7.6% / **2.1–3.4%** *(2.12× / 2.10× vs. `f5fdbb9`)* | ~120–135 ops/s *(2× = 217 needs GPU/128C/`Binius64`)* |
| **Full `sha256` Prover `rate=2`** (`r21` / `r22` opt-in `v12+Octopus`) | `16` / `true` / `13` / `15` | **68.19 ms** / **67.60 ms** | **79.03** / **79.29 ops/s** (12.65 / 12.61 ms/op) | 2.8–9.5% / **1.8–2.1%** *(2.22× / 2.23× vs. `f5fdbb9`)* | ~87–98 ops/s *(2× = 158 needs GPU/128C/`Binius64`)* |
| **Full `sha256` Verifier `rate=2`** (`r21` / `r22` opt-in `v12+Octopus`)* | `16` / `true` / `13` / `15` | **7.60 ms** / **6.67 ms** | **4,054.2** / **4,565.3 ops/s** (`r22` 6.79 ms P50) | 2.8–7.0% / **12.1–16.8%** *(+22.4% vs. `f5fdbb9`)* | ~6.5–7.7k classical Idemix / **~3.3–4.5k PQ `pqidemix`** (CV<8%) |

*\*Verifier rows show full `W=1..32` sweep numbers (`4,665.0 ops/s`, `+14.3%` vs. `r20`, CV `15.3%`). A separate isolated `r22` A/B run measured `base_v11 4,098.6` (`7.43 ms`, CV `15.2%`) → `+v12+Octopus 4,678.6 ops/s` (`6.56 ms` / `-11.7%`, `+14.2%` tput, CV `13.9%`); see [§5](#5-implemented-history-0a1c9fa-r22).*

*Apple M1 Max (10 cores) reference:* `poseidon2` ($\mu=12$, CPU `UniqueDecoding` `rate=3`) **16.0 ms** P50 `W=1`, **130 ops/s** at `W=4`; `sha256-compact` ($\mu=16$, `-tags metal`, `Johnson` `rate=2`, `W=10`) **30.62 ops/s** (+11.3% with `-max_final_vars=6 -octopus`).

### Empirical `r20` Hotspots (ARM64 `W=1` diagnostic profile; caveat: `amd64` `W=32` shifts toward L3/DRAM & GC)

- **Prover (`rate=2`):** WHIR Round-0 RS+Merkle (`W` + `M` mask) **~81%** · WHIR opening/evals **~11%** · PIOP **~5%** · Witness solver **~2–10%** (~12–15 ms serial on Sapphire Rapids `W=1`, i.e., **26–32%** of `W=1` wall time).
- **Verifier (`VerifyTokenRequestFromRaw`, `rate=2`, classical BN254 `idemixnym`):**
  - `TransferSignatureValidate` **~46.5%** = `idemix.Signature.ver` (**~30.8%**) + `fastBN254NymVerifier` (**~15.6%**).
  - `TransferZKValidate` (`bn254.Verify`) **~43.7%** = `whir.verifyBatch` (**~26.0%**: `checkQueriesWithScratch` 47%, `bindStatementWithBuf` 21% / ~2,888 SHA-256 calls, `evalEqPowPrecomp`+`fr.Mul` 21%) + `piop.VerifyWithScratch` (**~12.2%**) + decode/`ActionHash`/`vk.digest` (**~5.5%**).
  - Upstream `VerifyTokenRequestFromRaw` **~9.8%** CPU, **74.2% of heap allocs** (`9.77 GB/s` at `W=32`, 3× request copies — [panurus#3108](https://github.com/LFDT-Panurus/panurus/issues/3108)).

> [!WARNING]
> **Epistemic & PQ Framing Caveat:** The baseline verifier above runs **classical BN254 Idemix pairings** and **X.509 ECDSA** (both Shor-broken), and its `W=32` CV (**12.1–16.8%**) currently fails the mandatory `< 10%` sign-off gate in [Performance Evaluation](zkatsnark-performance-evaluation.md). See [§2](#2-2-performance-low-latency-stability-post-quantum-anonymous-credential-analysis) for the full post-quantum anonymous credential reality check and devil's-advocate audit.

---

## 1. Pending Work & Priorities

*(Completed waves `r21` — Full `sha256` $\mu=17\to 16$ `PairedGate`, 2.12×–2.22× — and `r22` — opt-in 16-way AVX-512F `Octopus` + `versionV12` batched statement — are recorded in [§5 Implemented History](#5-implemented-history-0a1c9fa-r22).)*

### 1A. Verifier Stability, Wire Format & PQ Identity Path

- [ ] **Upstream zero-copy `VerifyTokenRequestFromRaw`** ([panurus#3108](https://github.com/LFDT-Panurus/panurus/issues/3108)): cuts ~74% of allocs (`9.77 → ~2.5 GB/s`), eliminates `W=32` GC tail CV spikes (`14.6–15.3%` compact / `12.1–16.8%` full `sha256`, up to `65%` pre-`r21` `f5fdbb9` → `< 8%`), projected **+15–25%** `W=32` verifier.
- [x] **Promote `r22` (`versionV12 + Octopus`) to default & fix `SetupWithSRS`** (`whir/whir.go`, `crypto/backend/srs.go`, **✅ DONE**): flipped `octopusProofs` and `batchedStatement` defaults to `true`, fixed `SetupWithSRS` to honor `hyperplonk.DefaultMaxFinalVars()`. *(Optional follow-up: bind in `PublicParams` and deprecate legacy `v6`–`v11` decode paths once migration completes.)*
- [x] **Local Preprocessed `vk` Codeword (`versionV13`, deterministic pinned arities)** (`whir/local_tree0.go`, `whir/whir.go`, `bn254/marshal.go`, `bn254/hyperplonk.go`, `nogh/v1/prepared/prepared.go`, **✅ DONE**, opt-in via `SetHyperPlonkLocalVKProofs(true)`): retains the already-computed 4-poly RS codeword in standard form (`LocalTree0`, verified against `vk.Root`) for a deterministic 8-arity pinned hot set (`IsPinnedLocalVKArity`), binds `v13` in Fiat-Shamir (`whir/merkle-format` `[]byte{2}`), normalizes `StdLeaves`/Montgomery with zero-alloc fast path, bounds `actionVerifierCache` (`maxNonPinned = 64`, failed-arity cleanup, `DisableMaskPool` on discarded verifier `pk`), and seeds `v7`/`v9`/`v12`/`v13` in `FuzzUnmarshalProofV7`. *(Pending Sapphire Rapids `W=32` L3/TLB benchmark after `panurus#3108`.)*
- [x] **Adaptive `par.Claim` (`Sig || ZK`) + EWMA Circuit Breaker & Cost-Ordered Early-Reject** (`validator/validator.go`, `validator/validator_transfer_sig.go`, `bn254/maskpool.go`, `crypto/backend/hyperplonk.go`, **✅ DONE**): added Phase 0 `validateTransferActionShape` + Phase 1 all-input `GetState`/`CommitmentIn`/verifier-deserialization early-reject before crypto, opt-in adaptive `par.Claim` `Sig || ZK` overlap (`SetAdaptiveParallelTransferVerify(true)`, monotonic `active <= max(1, GOMAXPROCS/4)` cutoff for `~3.23 ms` `W=1..8` latency; `false` by default for flat linear scaling), and linearizable packed-atomic EWMA invalid-sig circuit breaker (`> 1.00%` trip, `< 0.50%` recovery).
- [ ] **Post-Quantum Anonymous Owner Identity & `ML-DSA-44` Issuer/Auditor Sigs** (`driver/deserializer.go:487-489`, `x/token/services/identity/lazer`, external PR #40 `feat/identity-pqidemix`):
  - Gate **`pqidemix`** integration on PR #40 merging with in-tree security audit and `30s` end-to-end `W=1..32` sweep ([§2.3 Track A](#track-a-true-post-quantum-anonymous-credentials-pr-40-pqidemix-vs-legacy-lazer)); if legacy `lazer` is retained, fix its 4 verified C/Go bottlenecks.
  - Replace Shor-broken X.509 ECDSA Issuer/Auditor sigs with NIST **`ML-DSA-44`** ([FIPS204]) (`<1–2%` `W=32` verify cost, `+2.35 KB`, pure-Go zero-CGO) and replace `cachedX509Deserializer`'s full `clear()` flush (`driver/deserializer.go:487-489`) with bounded LRU.
  - *(Classical Idemix Track B only)* Zero-alloc `gnark-crypto` `MultiExp`/`fastsha256` fast path for `idemix.Signature.ver` (~30.8% of `r20` verify) ± queue-depth-gated intra-block pairing batching.

### 1B. Remaining BN254 CPU, GPU & Measurement Items

- [ ] **Required Measurements Before Next Sign-Off:** (1) Sapphire Rapids `W=32` `pprof` (prover & verifier); (2) `numactl --hardware`, `/sys/kernel/mm/transparent_hugepage/enabled`, and `perf stat` remote-NUMA LLC misses; (3) `panurus#3108` fix to restore `CV < 10%` with `P50/P95/P99` tables; (4) `30s` end-to-end `pqidemix` + `zkatsnark` sweep post-PR #40 merge.
- [ ] **Reclaim $k_Q = 15 \to 14$ on `sha256-compact`** (`circuit/gadgets/sha256_native_lookup.go:122`): convert `sha256_spread_w3` (`355` queries) to `ToBinary(3)` to drop queries `16,480 → 16,125` (below `16,378` cutoff); verify prefix fits `8,188` pairs under `splitSuffix` (**~2–4%** prover/verifier).
- [ ] **Pruned flat-bytecode solver DAG** (`bn254/solver.go`): skip ~30k+ linear intermediates eliminated by `packer.go` (**-10–15%** `W=1` latency, **+3–5%** `W=32`).
- [ ] **CUDA GPU backend** (`whir/internal/cuda`, `whir/gpu.go:90,108`): wire CUDA into both `gpuEncodeBitRevAndHashZeroCopy` (`:90`) and `gpuEncodeBitRevAndBuildTreeZeroCopy` (`:108`, currently Metal-only); tune offload threshold across `W=1..NumCPU` to keep CV `< 10%` ([§2.2](#22-path-to-2-prover-performance-nist-sha-256-first-low-w1-latency-58-cv)).
- [ ] **ARM64 fused `sha256TwoLeaves16Asm`** (`whir/sha256_arm64.s`): +15–25% ARM64 CPU leaf hashing.
- [ ] **Adopt upstream benchmark metrics** ([panurus#3100](https://github.com/LFDT-Panurus/panurus/issues/3100)) once merged.

### 1C. Empirical Falsifications & Next-Gen PQ PCS Summary

*(See [§2.5](#25-epistemic-humility-devils-advocate-decision-matrix-sha-256-first) for the authoritative decision matrix.)*
- **Archived / Falsified — Small-Field Prime WHIR (`Goldilocks` $\mathbb{F}_{p^4}$, git tag `archive/goldilocks-r2`):** Removed from active tree (-16.8k LOC / 5 ASM files) after empirical falsification on SHA-256. Despite `M2+M3` `PairedGate`, `e4_amd64.s`, 8-wide AVX-512F FFT, SoA `E4` `gvec`, and 16-way AVX-512F SHA-256 Merkle (`goldilocks-r2`, `30s`/step): `sha256-compact` ($\mu=16$) `W=1` **`202.3 / 219.9 ms`**, `W=32` **`44.85 / 35.53 ops/s`**, verifier **`12.32 ms` (`2,096.7 ops/s`)**; full `sha256` ($\mu=17$) `W=1` **`315.2 / 350.1 ms`**, `W=32` **`21.84 / 16.20 ops/s`**, verifier **`12.80 ms` (`2,033.8 ops/s`)** (prover CV `1.9–6.6%`, `379–413 KiB` proofs). Still trailed `r20`/`r22` BN254 by **4.45×–4.94×** on prover and **2.22×–2.24×** on verifier due to 16-bit spread halves ($\mu+1$) and 256-bit $\mathbb{F}_{p^4}$ `[CFW26]` mask `M` & folded sumchecks (32 B/elem, 9 base muls/`E4.Mul`).
- **Rejected — Lattice PCS (`Kestrel` [Ram26]):** Non-ZK as published (leaks witness across 5 messages), incompatible with BN254/Goldilocks ring splitting, and 3×–7× slower `1t` verify (`8.7–21.6 ms`, $\le 100\text{–}165$ ops/s PCS-only) at `zkatsnark` scale ($M \approx 2^{17}\text{–}2^{21}$); see [Kestrel Feasibility](zkatsnark-kestrel-feasibility.md).
- **Long-Term CPU-Only SHA-256 Candidate — Binary-Tower `Binius64` [Bin64] / `FRI-Binius` [DP24]:** Multi-quarter full rewrite (~5×–15× CPU prover, ~100–250 KiB proofs, ~0.5–1.5 ms verify); see [§2.2](#22-path-to-2-prover-performance-nist-sha-256-first-low-w1-latency-58-cv) for HVZK & binary-field proximity-gap caveats.

---

## 2. 2× Performance, Low Latency & Stability: Post-Quantum Anonymous Credential Analysis

> **Epistemic Stance & Priority Rule:** **NIST SHA-256 (`sha256` / `sha256-compact`) is our primary focus** — every SHA-256-preserving improvement is ranked first, and non-SHA-256 commitment hashes (`BLAKE3`/`BLAKE2s`, `poseidon2`) are treated strictly as secondary alternatives if FIPS 180-4 SHA-256 is ever relaxed. Every claim explicitly separates **measured** facts from **modeled** extrapolations, **external/unmerged** PR claims, and **theoretical** projections, alongside its strongest devil's-advocate objection.

### 2.1 End-to-End Post-Quantum Security & Benchmark Reality Check ("Weakest Link" Audit)

Optimizing the currently benchmarked configuration (`idemixnym` + X.509 ECDSA + `sha256-compact` + `hyperplonk-johnson`) without auditing the full stack risks optimizing a configuration that is **not end-to-end 128-bit post-quantum**:

| Layer | Benchmarked Configuration (`r20`–`r22`) | True PQ Anonymous Credential Target | Weakest-Link Security & Performance Gap |
|---|---|---|---|
| **Owner Anonymous Identity** | `idemixnym` (BN254 pairings, ~3.5 ms / 2 inputs) | **External PR #40 `pqidemix`** (`feat/identity-pqidemix`, `k=3`, `ML-DSA-65`, `CGO_ENABLED=0`) or hardened `lazer` | Benchmarked Idemix is **Shor-broken**. In-tree `lazer` uses 2-row $\mathbf{A}_{\mathrm{com}}$ (~78C/71Q core-SVP). Unmerged PR #40 `pqidemix` hardens Ajtai binding to `k=3` (~141C/128Q), **but** retains a global `~96C/87Q` ($2\beta$ diff) / `~120C/109Q` ($\text{NTRU-ISIS}^{\mathcal{O}}$) floor, unproven classical-ROM weak SSE / open QROM SSE for `P2`, `P1` $O(Q^Q)$ multi-session gap, and Cold-`Verify` CPU DoS. |
| **Issuer / Auditor Signatures** | X.509 ECDSA-SHA256 (`fastECDSAVerifier`) | NIST `ML-DSA` ([FIPS204]) / `FN-DSA` | Benchmarked ECDSA is **Shor-broken**. |
| **Note Commitment Hash** | `sha256-compact` (55 B preimage, 208-bit `TokenType`, 160-bit randomness) | Full `sha256` ($\mu=16$, `r21`/`r22`) or audited PQ hash | `sha256-compact` has **104-bit classical / ~69.3-bit quantum BHT query lower bound** (assuming free QRAM; higher under memory-constrained models) on `TokenType` collisions, and **~80-bit single-target Grover hiding** on 160-bit randomness — degrading to **$2^{80 - \frac{1}{2}\log_2 M}$** under multi-target Grover across $M$ low-entropy $(v,t)$ notes (e.g., ~70-bit for $M = 2^{20}$). Note also that even full `sha256` reduced mod BN254 $r$ (~253.6 bits) has a **~126.8-bit classical / ~84.5-bit quantum BHT** output-binding floor ([ZKAT-SNARK Driver](zkatsnark.md)). Full `sha256` avoids truncation at a **~2× prover cost** (`107.9` vs. `210.9 ops/s` `rate=1`). |
| **WHIR Proximity Regime** | `hyperplonk-johnson` ($\delta = 1 - 1.05\sqrt{\rho}$) | `UniqueDecoding` ($\delta = (1-\rho)/2$, proven [ACFY25]) | `Johnson` rests on **unreviewed 2025 MCA preprints** ([ePrint25-2051], [ePrint25-2110]). `hyperplonk-capacity` is **refuted in general** ([ePrint25-2010], [ePrint25-2046], [ECCC26-237]) and must remain benchmark-only. |
| **Fiat-Shamir / QROM Bound** | `securityBits = 128` classical RBR (`whir/params.go`) | 128-bit classical RBR (~62–64-bit unbounded QROM) | Applies to **all** 128-bit RBR WHIR regimes (`UniqueDecoding` and `Johnson` alike): unbounded QROM Fiat-Shamir loses a square root ($T^2\varepsilon \implies$ **~62.7–64-bit** query bound, plus missing Merkle position-binding caveat in `whir/params.go:114`). Round-0 PoW (`w/2` Grover penalty) is disabled by default and cannot close this gap. |

**HNDL (Retroactive Privacy) vs. Online Soundness Asymmetry:** On a permanent ledger, **retroactive Harvest-Now-Decrypt-Later (HNDL) privacy** is immediately exposed by Shor-broken `idemixnym` unlinkability and `sha256-compact`'s 160-bit randomness (~70–80-bit Grover hiding), whereas WHIR's HVZK hiding (`[CFW26]` mask `M` + 32-byte salts) is unaffected by `Johnson` conjectures or QROM Fiat-Shamir. By contrast, `Johnson` MCA preprints and ~62–64-bit unbounded QROM Fiat-Shamir affect only **online forgery/soundness** (requiring $2^{63}$ sequential quantum SHA-256 evaluations at transaction time). Prioritizing `pqidemix` + full `sha256` (256-bit randomness) therefore delivers far higher near-term PQ risk reduction than switching WHIR away from `Johnson`.

**Methodological & Statistical Caveats on the Baseline Table:**
1. **Sign-off gate violation (`W=32` Verifier CV):** [Performance Evaluation](zkatsnark-performance-evaluation.md) mandates **`CV < 10%`** and **`P50/P95/P99`** reporting. Current `W=32` verifier CV is **12.1–16.8%** (driven by `panurus#3108`'s `9.77 GB/s` GC churn). While `r22`'s `+14.2–14.3%` throughput shift (over 30 1-second buckets, standard error `~2.5%`, corroborated by `-11.7%` at `W=1`) is directionally real, sub-1% deltas (such as `MaxFinalVars=0` vs. `5|6`) are pure noise, and `r22` remains **provisional** until `panurus#3108` restores `CV < 10%`.
2. **Missing tail & `rate=1` verifier columns:** Reporting only `W=1` P50 and `W=32` throughput hides P95/P99 GC pauses and omits `rate=1` verifier throughput/proof-size penalties (`rate=1` more than doubles Round-0 queries `138 → 298`).
3. **Profile extrapolation:** The `r20` CPU breakdown was profiled on ARM64 `W=1`; a Sapphire Rapids `W=32` `pprof` is needed to quantify exact L3/DRAM, NUMA, and GC shares at saturation.

---

### 2.2 Path to 2× Prover Performance — NIST SHA-256 First (Low `W=1` Latency & `< 5–8%` CV)

**Hard Reality (High Confidence):** On Sapphire Rapids, BN254 SHA-256 proving (`sha256-compact` $\mu=15$, full `sha256` $\mu=16$) is **mathematically floored** on $\mu$ (under the 4-column `PairedGate`, single-tx 2×2 design) and already near the AVX-512 IFMA52 / 16-way SHA-256 roofline (~85–90% of CPU-seconds). Neither `Twist & Shout` [ST25], `Lasso` [STW23], high-degree custom gates [CBBZ23], `BaseFold`, nor `Jagged PCS` breaks this floor. Meanwhile, **small-field prime WHIR** is **empirically falsified** for `Goldilocks` $\mathbb{F}_{p^4}$ (`goldilocks-r2` trails BN254 by **4.45×–4.94×**) and **analytically eliminated** for `KoalaBear` $\mathbb{F}_{p^7}$ ([ZKAT-SNARK Driver](zkatsnark.md) §4), and **`Kestrel`** [Ram26] is blocked by no HVZK and slower `1t` verify ([Kestrel Feasibility](zkatsnark-kestrel-feasibility.md)).

#### Priority 1 — SHA-256-Preserving Prover Roadmap (Ordered by Horizon)

1. **Near-Term CPU & 2-Socket NUMA Tuning (`+5–15%` `W=32`, `-10–15%` `W=1`, zero protocol change):**
   - **Pruned flat-bytecode solver DAG (`bn254/solver.go`):** Skips ~30k+ eliminated linear intermediates (**-10–15% `W=1`**, `+3–5%` `W=32`).
   - **2-Socket NUMA & THP Audit (`2 × 8C × 2 SMT`):** Note two critical code-verified distinctions:
     - `par/par.go:115-161` worker pools are **idle at `W=32`** (`fairExtra = 0` at `par/par.go:240`), so NUMA-local `par` pools only help `W=2..16`.
     - At `W=32`, eliminating cross-shard stealing in `whir/pool.go:199-205` alone is **insufficient** because Go's M:N scheduler migrates goroutines across sockets; preventing cross-socket DRAM traffic requires OS-thread/NUMA pinning of prover workers or per-socket process sharding (`numactl`). *(Replicating `pk.committed` per socket is skipped: `Prove` reads only ~138–298 random leaves / ~300 KiB = `<0.3%` of RS+Merkle traffic.)*
     - Go's Linux runtime already issues `madvise(MADV_HUGEPAGE)` on aligned 2 MiB heap spans when OS THP is `madvise` (and `fr.Element`/`Digest` are already Go `noscan`, so off-heap `mmap` saves ~0% GC scan CPU). Measure `numactl --hardware`, `/sys/kernel/mm/transparent_hugepage/enabled`, and `perf stat` remote-NUMA LLC misses before implementing (**Low confidence** on `+8–18%` `W=32` until measured; `LockOSThread` can hurt `W=1..8`, and THP compaction can spike P99).
2. **Medium-Term 2×–5× SHA-256 Prover — GPU / APU Offload or Next-Gen CPU Hardware (Zero Protocol/Circuit Change):**
   - **Unified-Memory GPU/APU (GH200/GB200, MI300A, M4 Max) vs. Discrete PCIe CUDA (`whir/internal/cuda`, `whir/gpu.go:90,108`):** Offloading WHIR RS+Merkle eliminates the ~1.5–4 ms PCIe DMA copy tax on unified-memory APUs (or shards 1 GPU/NUMA node on discrete CUDA to keep `W=32` CV `< 5–8%`; note `whir/gpu.go:108` `gpuEncodeBitRevAndBuildTreeZeroCopy` currently dispatches only to Metal and must be wired for CUDA too).
     - *Devil's Advocate (Separate `W=1` vs. `W=32` Amdahl & Security):*
       - **`W=1` wall-clock Amdahl:** Because the serial witness solver takes `~12–15 ms` out of `46.6 ms` (**26–32%** of `W=1` wall time), WHIR-only offload caps `W=1` latency speedup at **`~1.8–2.2×`** (`~21–26 ms`) unless the solver and PIOP are also accelerated.
       - **`W=32` throughput Amdahl:** Governed by CPU-seconds, where WHIR RS+Merkle is **~81%** (92% total WHIR on ARM64 `W=1`), giving a theoretical WHIR-only throughput ceiling of **`~3–5×`** (after ~10–15% dispatch/PCIe overhead, to be confirmed by Sapphire Rapids `W=32` `pprof`); adding PIOP sumcheck/LogUp-GKR offload pushes `W=32` toward **`4×–10×`**.
       - Discrete PCIe CUDA risks `W=32` CV > 10–20% without stream pooling & `SetGPUMinDomainSize` tuning (`1<<16 → 1<<20` regressed Metal `W=10` by `-29.5%`), and copies secret witness `W` and mask `M` into VRAM — mandating single-tenant GPU isolation and non-elidable zeroization on every error/panic path. APUs cost $30k–$40k/node.
   - **128-Core EPYC Turin (Zen 5) / Intel Granite Rapids + Horizontal Scaling:** Existing **84 AMD64 assembly kernels** (42 AVX-512 IFMA52, 31 ADX/BMI2, 7 SHA-NI, 3 AVX-512F SHA-256, 1 `PAUSE`) run out-of-the-box at projected **2.0–4.0× `W=32..128` throughput** (`< 5%` CV) via 2–4× cores + 12-ch DDR5, and prover throughput scales horizontally across stateless clients/nodes — *caveat:* unmeasured on Zen 5/GNR (`maxPoolShards=8` and `par.go` atomics must be checked at 128–256 threads), and hardware scaling gives only `+10–25%` on single-tx `W=1` latency.
3. **Long-Term 5×–15× CPU-Only NIST SHA-256 Prover + Verifier + Proof Size — Binary-Tower `Binius64` [Bin64] / `FRI-Binius` [DP24]:**
   - 64-bit word-native (`Binius64`) or 1-bit (`FRI-Binius`) binary towers (`VPCLMULQDQ`) eliminate prime-field spread/unspread lookups completely and keep the `GF(2^128)` mask at 16 B/elem. Literature projection: **5×–15× CPU prover**, **~100–250 KiB proofs**, **~0.5–1.5 ms verify**, L2-resident (`< 3%` CV).
   - *Devil's Advocate:* Multi-quarter full rewrite (0 LOC in repo, drops `gnark` `SparseR1CS`; `Binius64` is currently Rust-only, implying either reintroducing CGO/FFI or a full Go port); weak on `poseidon2` / prime-field `MigrationCircuit`; binary-tower HVZK must be designed and formally audited from scratch; **small-characteristic / binary-field RS proximity gaps** are specifically where capacity counterexamples arise ([ePrint25-2010]), and strict 128-bit RBR Johnson soundness must be verified for $\mathbb{F}_{2^{128}}$ (potentially requiring $\mathbb{F}_{2^{192}}$/$\mathbb{F}_{2^{256}}$).

#### Secondary Alternatives (Only If FIPS 180-4 SHA-256 Is Relaxed)

- **In-Circuit `BLAKE3` / RFC 7693 `BLAKE2s` (Non-Algebraic ARX):** 64 B single block eliminates `sha256-compact`'s 208-bit `TokenType` truncation; tightly fits **$\mu=14$** (**~2×** over `sha256-compact`, **~4×** over full `sha256`) using a `k_T <= 11` nibble-XOR table (e.g., `k_T=10`, `~13.4k` lookups + `~2.0k` bools ≈ `15.5k/16,384` rows; *caveat:* `k_T=12` breaks `rate=1` `uniformTail`, and exact fit is **Med-Low confidence until compiled**). Breaks SHA-256 wire compatibility.
- **Commitment Switch to `poseidon2` ($\mu=12 \to 11$):** **8×–12× `W=32`**, **~10 ms `W=1`**, rock-solid CV, 2×–3× faster verify — *caveat:* non-NIST algebraic hash with active Gröbner-basis/interpolation cryptanalysis risk.

*(Rejected for interactive low-latency 2×: **prover-side CCS folding / `HyperNova` [KS23]** destroys `W=1` latency and introduces coordinator privacy risk; **linear-time RAA / `Blaze` [BCFZ24]** is non-ZK as published, relies on conjectured proximity gaps, and uses 16 MiB random permutations that thrash L3/DRAM at `W=32`; **`MaskPool`** gives **0%** steady-state `W=32` throughput while holding live secret masks in un-`mlock`ed RAM; **FPGA/ASIC** has $1M–$10M+ NRE and protocol lock-in.)*

---

### 2.3 Path to 2× End-to-End Verifier Performance (`pqidemix`, Idemix, Local `vk`, Pipeline)

#### Priority 1 — SHA-256-Preserving Verifier & Wire-Format Wins (Apply to ALL Identity Modes)

1. **Local Preprocessed `vk` Codeword (`versionV13`, deterministic pinned arities):**
   - `nogh/v1/prepared/prepared.go:158-174` **already compiles `ActionCircuit` and runs `pk.commit()`** (`bn254/hyperplonk.go:653-660`), computing the exact 4-poly (`Q, C, S, Q2`) RS codeword (`64 MiB`/arity at $\mu=15, \text{rate}=2$; `128 MiB` at $\mu=16, \text{rate}=2$) and **throwing `pk` away**.
   - Retaining it leaf-interleaved (`[nbLeaves][64]fr.Element`, verified once against `vk.Root` at cache insertion) removes `2,048 B/query` of `vk` leaves (`276.0 KiB` at `rate=2`) + `~34.1–38.4 KiB` of `vk` Octopus co-paths: **`-50.8%` proof size & network ingress** (`610 → ~300 KiB` compact, `627 → ~313 KiB` full `sha256`), **`-32.3% to -33.6%` `whir.verifyBatch` SHA-256 blocks**, **`-50%` `DecodeForVerify`**, and **`-48%` `panurus#3108` copy allocs** (`~4.9 GB/s`) → projected **`+10–14%` end-to-end `W=32` verifier** (`4,665 → ~5,150–5,350 ops/s` on opt-in `r22`) with **zero soundness or HVZK loss** (`bindStatementV2` hashes `roots[0] = vk.Root`, not wire leaves).
   - *Devil's Advocate & Required Protocol Hardening:*
     - **No LRU eviction for `v13`:** An LRU with "wire fallback" fails because a `v13` proof omits `vk` leaves on the wire — an evicted arity would either force `~50–200 ms` on-demand `pk.commit()` (**CPU/RAM DoS**) or cause validators with differing LRU states to **disagree on validity (consensus split)**. Instead, define a **deterministic `PublicParams`-pinned hot-arity set** (e.g., `8–16` common arities, `1–2 GiB` cap) that accepts `v13`, reject `v13` outside that set, require full `v12` proofs for rare arities and stateless light clients, and add an admission cap to `prepared.actionVerifierCache`.
     - **Proof-byte malleability vs. light-client hydration (`v12` ↔ `v13`):** Because `bindStatementV2` does not hash the wire version, anyone with a valid `v12` proof can strip `vk` leaves into a valid `v13` proof (and vice versa). **Design choice required:** binding the wire version (`v12` vs `v13`) into Fiat-Shamir prevents malleability *but* makes full-node `v13 → v12` hydration impossible for stateless light clients verifying on-chain pinned-arity proofs; conversely, keeping `v12↔v13` hydratable requires guaranteeing that raw `BalanceProof` bytes are never hashed into txids or non-malleable commitments.
     - **Form normalization & verifier memory hierarchy:** Wire leaves can arrive in standard form (`StdLeaves = true` in `whir/whir.go:3036-3130`) while `pk.committed` lives in Montgomery form — normalize strictly before `combineAndFoldQuery` and add negative tests. Also note that `8–16` pinned arities (`1–2 GiB`, or even 1 arity at $\mu=16$ = `128 MiB`) overflow Sapphire Rapids L3 and turn `v12` sequential wire reads into `~690k` random `2 KiB` cache-line/TLB reads/s at `5,000 ops/s` (potentially cross-NUMA — unlike the `100–200 ops/s` prover where `pk.committed` traffic was negligible); benchmark on `W=32` to verify whether per-socket replication is needed for the verifier.
   - *(Note on WHIR $k_0=3$ folding & salts: once Local `vk` is used, $k_0=3$ saves only `46 KiB` while slowing prover `-7–10%` and requiring new `k=3` assembly — skip. Round-0 salt shrinking `32 → 16 B` saves `0` SHA-256 blocks on 1-poly $k_0=4$ leaves — `ceil(554/64) = ceil(538/64) = 9` blocks in `whir/merkle.go:57-73` — while halving PQ [BCS16] hiding to ~64-bit; keep `SaltSize = 32`.)*
2. **Adaptive `par.Claim` (`Sig || ZK` + Multi-Input `Sig`) & Cost-Ordered Early-Reject (`validator/validator.go:25-42,125-145`):**
   - `parallelTransferVerify` is currently a blunt global `atomic.Bool` (default `false`) with no `par.Enter()`/`par.Claim()` budget. Replacing it with adaptive `par.Claim` cuts **`W=1` latency by `-30–45%`** (`6.56 → ~3.8–4.5 ms` Idemix; `~2.6–3.8 ms` `pqidemix` Cold when parallelizing `VerifyCold_0 || VerifyCold_1 || ZK` across 3 cores) while staying 100% flat sequential at `W=32` (`0%` regression, `< 8%` CV).
   - Run `validateTransferActionShape` + all inputs' `GetState`/commitment checks *before* launching any signature or speculative ZK check (**10–100× DoS rejection speedup**).
   - *Devil's Advocate:* (1) Add hysteresis at mid-`W` to prevent bimodal CV cliffs; (2) speculative `ZK` before `Sig` amplifies unauthenticated forged-sig CPU DoS by ~2×–3× — enforce a concrete **invalid-sig circuit breaker** (e.g., EWMA invalid-tx rate > 1% disables speculative `ZK`); (3) parallelizing multi-input `Sig` (`VerifyCold_0 || VerifyCold_1`) requires auditing/synchronizing upstream `ctx.SignatureProvider.HasBeenSignedBy` and pre-deduplicating owner identities before spawning goroutines (`validator_transfer_sig.go:75-151` currently maintains unsynchronized local `nymCache`/`nymBatch` state); (4) document the ledger-visibility assumption (pre-signature `GetState` rejection is a UTXO-existence oracle if exposed to parties without ledger read access).
3. **Stability (`W=32` CV `< 8%`) & Batching Distinction:**
   - Land **`panurus#3108`** (primary fix: `9.77 → ~2.5 GB/s` allocs, CV `12–17% → < 8%`); use **`GOGC=400` / `GOMEMLIMIT=8GiB`** as an interim RAM-trading mitigation.
   - **Batching nuance:** Reject **prover-side cross-tx batching / folding (`HyperNova`)** (destroys `W=1` latency and introduces coordinator anonymity risk). By contrast, **validator-side queue-depth-gated intra-block batch verification** (only triggered when `block_size > 1`, e.g., $B = 8\text{–}16$ with binary-split bisection on failure) adds `0 ms` at `W=1`, preserves validator-visible anonymity, and remains a viable lever for Track B BN254 Idemix *(note: requires a block-level validator boundary in upstream `panurus`, which currently invokes `VerifyTokenRequestFromRaw` tx-by-tx; standard FIPS 204 `ML-DSA` is not natively batch-verifiable due to non-linear `UseHint`/`HighBits` rounding checks)*.

#### Track A — True Post-Quantum Anonymous Credentials: PR #40 `pqidemix` vs. Legacy `lazer`

> [!NOTE]
> **External / Unmerged Branch Caveat:** `x/token/services/identity/pqidemix` and `docs/services/identity-pqidemix-performance-design.md` **do not exist on this branch** — they live on unmerged PR #40 (`feat/identity-pqidemix`). All `pqidemix` and Sapphire Rapids `lazer` numbers below are **[External / Unmerged PR #40 — unverified in-tree, `3s` parallel runs]** and show an internal discrepancy in PR #40's own doc between its Stage C2 table (`:28`, `2.22 ms`) and its warning box (`:39`, earlier Stage C1 `3.14 ms`).

| PQ AnonCred Engine (Sapphire Rapids 32 vCPUs, External PR #40 unless noted) | `Identity` (`PresGen`) | `Sign` | `VerifyCold` (Fresh Unlinkable) | `VerifyCached` (Cached `pres`) | Per-Input / 2-Input Wire Size |
|---|---:|---:|---:|---:|---:|
| **PR #40 `pqidemix` Stage C2** *(table `:28`, pure-Go + AVX-512IFMA, `CGO_ENABLED=0`, `3s`)* | **10.3–11.6 ms** (`2,783/s` 32w) | **285 µs** (`97,163/s` 32w) | **2.22 ms** (`14,404/s` 32w, **CV 6.6%**, **37.7×** vs `lazer`) | **68.3 µs** (`460,680/s` 32w) | **`~43.3 KiB`** (`44.3 KB`) / **`88.7 KB`** |
| **PR #40 `pqidemix` Stage C1** *(warning `:39`, conservative)* | **12.6–12.9 ms** (`2,284/s` 32w, CV 45%) | **282 µs** (`97,500/s` 32w, CV 80–105%) | **3.14 ms** (`9,662/s` 32w, **CV 6.0–9.9%**, **26.7×** vs `lazer`) | **68.5 µs** (`453,834/s` 32w, CV 128%) | **`44,346 B`** (`43.3 KiB`) / **`88.7 KB`** |
| **In-Tree `lazer` (Sapphire Rapids, PR #40 baseline `:27`)** *(M1 Max scalar HEXL: `240.2 / 40.3 / 68.9 ms`)* | **232–239 ms** | **156.6 ms** | **83.8 ms** | N/A (no cache) | `53,367 B` (`52.1 KiB`) / `106.7 KB` |

- **End-to-End 2×2 SHA-256 Transfer with PR #40 `pqidemix` (Cold Unlinkable Spends):**
  - **Epistemic Honesty on `presCache` (`68.3–68.5 µs`):** Confirmed verbatim in PR #40 `docs/services/identity-pqidemix-performance-design.md:39` (`feat/identity-pqidemix`) — **`presCache` has a `0%` cross-transaction hit rate on fresh unlinkable spends**. It only hits on intra-tx same-pseudonym multi-input spends, same-node endorse→commit re-verification, or linkable pseudonym reuse.
  - **Realistic Cold Budget (with opt-in `r22` + Local `vk` + `panurus#3108`):**
    - *Conservative (Stage C1 `3.14 ms`):* `2 × 3.14 + 2.00..2.35 (ZK) + 0.20 (residual) = 8.48–8.83 ms` → **`~3,300–3,700 ops/s` at `W=32`** (**21–29% below** classical `r22` Idemix `4,665 ops/s`), `W=1` **`~3.5–3.8 ms`** with 3-core `par.Claim`.
    - *Stage C2 (`2.22 ms`):* `2 × 2.22 + 2.00..2.35 (ZK) + 0.20 (residual) = 6.64–6.99 ms` → **`~4,100–4,600 ops/s` at `W=32`** (approaching *baseline* `r22` Idemix `4,665 ops/s`, though still ~30–40% below an apples-to-apples `r22 + Local vk + panurus#3108` classical Idemix stack), `W=1` **`~2.6–2.9 ms`** with 3-core `par.Claim`. *(Note: Stage C2's `2.22 ms` vs `14,404/s` at 32w implies 99.9% scaling on 16C/32T — re-verify `W=1` vs `W=32` in the mandatory `30s` sweep.)*
  - *Devil's Advocate on PR #40 `pqidemix`:* Unmerged & unverified in-tree; parallel benchmarks ran `3s` (must re-verify at mandatory `30s` gate); `VerifyCached` (`127.6%` CV) and `DeserializeSigner` (`167.4%` CV) show high 32w tail variance; Cold-`Verify` CPU DoS (`~0.4 ms` attacker work triggers `2.2–3.1 ms` `PresVer`); security relies on `~96C/87Q` ($2\beta$ diff) floor with unproven classical-ROM weak SSE and open QROM SSE for `P2` (reaching ≥128-bit PQ without interactive assumptions requires Falcon-1024 `Profile256-F1024`, ~1.7–2.0× slower `P2`).
- **Legacy `lazer` (if retained):** Fix 4 verified C/Go bugs (`verifierPoolSize = 4` in `lazer/identity.go:20,130-161`, unpooled `SokVerify` in `lazer/anoncreds/anoncreds.c:1854-1890`, per-call CRT rebuild of static `14×75` matrix `A` in `lazer/anoncreds/anoncreds.c:529-597,1836-1838`, and per-call 53.4 KB `asn1.Marshal` + 5× `C.malloc` in `lazer/identity.go:69`, `lazer/anoncreds/anoncreds.go:696-713`) for **2×–5× over current `lazer`**, though PR #40 `pqidemix` already delivers **26.7×–37.7×** over `lazer` with `CGO_ENABLED=0`.
- **Long-Term Path to `8,000–10,000+ ops/s` True PQ Anonymous Verifier:** Even with `pqidemix` Stage C2 (`2 × 2.22 ms = 4.44 ms`), cold lattice verification caps `W=32` at `~4,600 ops/s`. Breaking past `8,000+ ops/s` requires either:
  1. **In-circuit Merkle credential accumulator inside `ActionCircuit`** (`~2.0–2.5 ms` / `~9,000–12,000 ops/s` total verify, `0 B` external sigs, `<1 µs` interactive auditor check) — viable under **future `Binius64`/`FRI-Binius` for NIST SHA-256** (on BN254, pure `sha256` Merkle creds blow up to $\mu=18\text{–}19$, 8×–16× slower; only `poseidon2` fits $\mu=14\text{–}16$ today, with global Merkle path-sync and epoch-revocation trade-offs); OR
  2. **One-time issuer-signed NIST `ML-DSA-44`/`FN-DSA-512` certs** (`~2.8 ms` `W=1`, `~8,500–11,000 ops/s` `W=32`, zero circuit changes) — *only if* the deployment threat model accepts **issuer-linkable, public/validator-unlinkable** privacy (common in regulated CBDCs, weaker than full issuer-blindness).

#### Track B — Classical Idemix + PQ-ZKAT (`r20` `4,083 ops/s` → opt-in `r22` `4,665 ops/s`)

Approximate Amdahl bound (extrapolated from ARM64 `W=1` CPU shares: `idemix.Signature.ver` 30.8%, `fastBN254NymVerifier` 15.6%, `bn254.Verify` 43.7%, `panurus#3108` 9.8%; $T_{r22} = 0.875\,T_{r20}$ — to be re-anchored with a Sapphire Rapids `W=32` `pprof`):
- Combining opt-in `r22` + Local `vk` + `panurus#3108` + fast BN254 `idemix.Signature.ver` (50–65% cut) yields **~6,800–7,900 ops/s** (`1.67×–1.94×` of `r20`, `1.46×–1.69×` of `r22`) — approaching, but still shy of, `8,165 ops/s` (`2× r20`) or `9,330 ops/s` (`2× r22`).
- Clearing `8,165+ ops/s` additionally requires **asymmetric WHIR `rate=2 → rate=3`** (`+12–18%` verify, `-29%` proof size, `~2×` slower prover), **non-Idemix owner auth** (`X.509` / `ML-DSA-44` → `~9,000–11,200 ops/s`, forfeiting unlinkability), or **validator-side queue-depth-gated intra-block BN254 pairing/MSM batching**.

---

### 2.4 System-Level Network Ingress Wall & Local `vk` Relief

Single-node in-memory CPU benchmarks omit wire ingress. Because `PairedGate=true` commits **4** preprocessed polynomials in `vk.Root` (`bn254/hyperplonk.go:653-660`), each Round-0 query carries `3,136 B` of leaves+salts before Merkle co-paths — **50.1–55.4% of which is eliminated by Local `vk` (`versionV13`)** (assuming opt-in `r22` `v12+Octopus` is promoted to default; default `v11` non-Octopus is `~907 KiB`):

| BN254 SHA-256 Workload (`Johnson`, `PairedGate`, `NativeLookups`) | Queries ($t_0,t_1,t_2,t_3$) | Opt-in `r22` Octopus | Octopus + **Local `vk` (`v13`)** | Raw Ingress @ `4,665 ops/s` (`r22` → **`v13`**)* | Raw Ingress @ `8,500 ops/s` (`r22` → **`v13`**)* |
|---|---|---:|---:|---:|---:|
| **`sha256-compact` ($\mu=15$), `rate=2`** | `138, 53, 33, 24` | ~610 KiB | **~300 KiB (-50.8%)** | 23.3 Gbps → **11.5 Gbps** | 42.5 Gbps → **20.9 Gbps** |
| **Full `sha256` ($\mu=16$), `rate=2`** | `138, 53, 33, 24` | ~627 KiB | **~313 KiB (-50.1%)** | 24.0 Gbps → **12.0 Gbps** | 43.7 Gbps → **21.8 Gbps** |
| **`sha256-compact` ($\mu=15$), `rate=1`** | `298, 67, 38, 26` | ~1,175 KiB | **~524 KiB (-55.4%)** | 44.9 Gbps → **20.0 Gbps** | 81.8 Gbps → **36.5 Gbps** |
| **Full `sha256` ($\mu=16$), `rate=1`** | `298, 67, 38, 26` | ~1,207 KiB | **~547 KiB (-54.7%)** | 46.1 Gbps → **20.9 Gbps** | 84.0 Gbps → **38.1 Gbps** |
| *Reference: `sha256-compact` ($\mu=15$), `rate=3`* | `90, 44, 29, 22` | *~435 KiB* | ***~225 KiB (-48.3%)*** | *16.6 Gbps → **8.6 Gbps*** | *30.3 Gbps → **15.7 Gbps*** |

*\*Constant-TPS comparison: `rate=1` (298 Round-0 queries) cannot sustain `4,665 ops/s` on a single 32-vCPU verifier; its row illustrates wire scaling at equal TPS.*

Adding 2× `pqidemix` signatures (`+88.7 KB/tx`, or `+106.7 KB/tx` for `lazer`) brings `rate=2` `v13` tx payload to **`~387 KiB` (`~396 KB`)** → **`~14.8 Gbps`** at `4,665 ops/s`.
- **Systems caveats omitted by in-memory benchmarks:** (1) Terminating TLS + gRPC + protobuf at `15–25 Gbps` consumes ~2–6+ CPU cores on the validator; (2) persisting unpruned `396 KB` proofs at `4,665 ops/s` generates **`~1.85 GB/s` (~160 TB/day)** of ledger storage (requiring proof pruning after finality); (3) **Consensus/Proof DA Separation** (ordering ~300 B headers in BFT consensus and streaming proofs out-of-band) relieves consensus leader fanout, **but** requires a DA availability committee/erasure-coded DA layer and adds two-phase finality latency. Cross-tx proof deduplication saves **0%** (salted/randomized proofs), so full validators still need Local `vk` + 25–50 GbE NICs (or sharded validation / future `Binius64` ~100–250 KiB proofs).

---

### 2.5 Epistemic Humility & Devil's-Advocate Decision Matrix (SHA-256 First)

| Priority & Lever | Evidence Basis | `W=1` Latency | `W=32` Throughput | CV / Stability | Confidence | Strongest Devil's-Advocate Objection |
|---|---|---:|---:|---|:---:|---|
| **P1 (SHA): Local `vk` codeword (`v13`, pinned arities)** | Verified code (`prepared.go:158`) + exact wire math | **`-10–15%`** *(verify)* | **`+10–14%`** *(+6–10% post-`#3108`)*, **`-50.8%` BW** | **Win** (`-48%` copy allocs) | **High** *(wire)* / **Med** *(`W=32`)* | Needs deterministic `PublicParams` pinned-arity set, explicit `v12↔v13` hydration vs. malleability choice, `StdLeaves` normalization, and `W=32` L3/TLB random-read check. |
| **P1 (SHA): Upstream `panurus#3108` zero-copy** | Measured (`r20` alloc profile: 9.8% CPU, 74.2% allocs) | `-5–10%` | **`+15–25%`** *(sub-additive w/ Local `vk`)* | **Major win** (`12–17% → <8%`) | **High** *(CV)* / **Med** *(tput)* | Requires upstream `panurus` PR; `+15–25%` `W=32` magnitude unmeasured without Sapphire Rapids `W=32` `pprof` (interim: `GOGC=400`/`GOMEMLIMIT=8GiB`). |
| **P1 (SHA): Adaptive `par.Claim` (`Sig\|\|ZK` + multi-in `Sig`) + Early-Reject** | Verified code (`validator.go:125`) | **`-30–45%`** (`~2.6–4.5 ms`) | **0% regression**; 10–100× DoS | **Flat `<8%`** at `W=32` | **Med-High** *(`Sig\|\|ZK`)* / **Med** *(multi-in)* | Unimplemented; needs mid-`W` hysteresis, EWMA invalid-sig circuit breaker, `SignatureProvider` thread-safety + `nymCache` pre-dedup audit, and ledger-visibility review. |
| **P1 (SHA+PQ): Integrate PR #40 `pqidemix` + `ML-DSA-44` Issuer/Auditor** | External PR #40 (`3s`, `CGO_ENABLED=0`, unmerged) | `~2.6–3.8 ms` *(3-core)* / `~6.6–8.8 ms` *(1t)* | **`~3.3–3.7k`** (C1) / **`~4.1–4.6k`** (C2) *(27–38× vs `lazer`)* | Cold `6–9.9%`; Cached `128%` | **High** *(vs `lazer`)* / **Med** *(32w e2e)* | Unmerged; `presCache` = **0% hit** on fresh unlinkable spends; re-verify at `30s`; `96C/87Q` $2\beta$ diff floor; unproven ROM / open QROM SSE; Cold-`Verify` DoS. |
| **P1 (SHA): Pruned solver DAG + 2-socket NUMA/THP audit** | Code audit (`solver.go`, `pool.go`, `par.go`) | **`-10–15%`** *(prover)* | **`+5–15%`** *(prover)* | **Lower CV** *(if NUMA-bound)* | **Med** *(solver)* / **Low** *(NUMA)* | `par.go` is idle at `W=32`; Go M:N scheduler defeats pool-only NUMA fixes without pinning; THP may already be active; measure `numactl`/`perf stat` first. |
| **P1 (SHA): Unified-Memory GPU/APU (GH200/MI300A) or Multi-GPU CUDA** | M1 Max Metal (`2.7×`) + separated `W=1`/`W=32` Amdahl | **`1.8–2.2×`** *(WHIR-only)* | **`3–5×`** *(WHIR-only)* / **`4–10×`** *(+PIOP)* | `<5–8%` *(APU/sharded)*; **high risk** *(1 PCIe GPU)* | **Med** *(bounds)* / **Low-Med** *(APU/CV)* | `W=1` capped by 12–15 ms serial solver; `whir/gpu.go:108` tree build needs CUDA wiring; single-tenant VRAM hygiene mandatory; $30k–$40k APU TCO. |
| **P1 (SHA): 128C EPYC Turin (Zen 5) / Granite Rapids** | 84 AMD64 ASM kernels compatible | `+10–25%` | **`2.0–3.0×`** *(1-sock)* / **`≤4.0×`** *(2-sock/horiz.)* | **Flat `<5%`** | **Med** | Unmeasured on Zen 5/GNR (12-ch DDR5 per-core BW compression & `maxPoolShards=8` contention at 128–256t); does not halve `W=1` latency. |
| **P1 (SHA, Long-Term): Binary-tower `Binius64` [Bin64] / `FRI-Binius` [DP24]** | Theoretical / Literature | **`-75–90%`** (<10 ms) | **`5×–15×`** CPU prover; ~100–250 KiB | **Low** (L2-resident) | **Low-Med** | 0 LOC in repo; Rust-only (CGO/FFI or Go port); drops `gnark`; undesigned HVZK; binary-field proximity-gap fragility ([ePrint25-2010]) & $\mathbb{F}_{2^{128}}$ RBR floor. |
| **P2 (Non-SHA): In-circuit `BLAKE3` / `BLAKE2s` ($\mu=14$, `k_T<=11`)** | First-principles lookup/bool audit | **`-45–50%`** *(prover)* | **`~2×`** *(compact)* / **`~4×`** *(full)* | **Low** (`<3%`) | **Med-Low** *(uncompiled)* | Non-NIST; breaks SHA-256 note wire compat; tight ~900-row margin at $\mu=14$ (`k_T=10` needed for `rate=1`). |
| **P2 (Non-SHA): `poseidon2` ($\mu=12\to 11$) alone** | Measured (M1 Max `16 ms`) + exact SCS | **`-75–80%`** (~10 ms) | **`8×–12×`** prover; **2–3×** ZK verify | **Very Low** (`<6%`) | **High** | Non-NIST algebraic hash with active Gröbner-basis/interpolation cryptanalysis risk. |
| **P2 (Non-SHA): `poseidon2` + In-circuit Merkle creds ($\mu=14\text{–}16$)** | Analytical SCS estimate | `~20–50 ms` *(prover)* | **`~9–12k ops/s`** verify *(prover regresses vs $\mu=11$)* | **Low** | **Low-Med** | Unimplemented; inflates $\mu=11 \to 14\text{–}16$ (erasing most of `poseidon2`'s prover win); adds global Merkle root sync & epoch-revocation ops. |
| **Conditional: Validator-side intra-block batching ($B=8\text{–}16$, queue-gated)** | Analytical (Track B BN254 Idemix) | **0% penalty** *(skipped at `W=1`)* | **`+15–35%`** *(Idemix sigs)* | **Med** *(bisect on bad tx)* | **Med** | Needs block-level validator boundary in upstream `panurus` + binary-split bisection & peer rate-limiting; does not apply to FIPS 204 `ML-DSA`. |
| **Rejected: `Goldilocks` WHIR, `Kestrel`, Prover-side `HyperNova` / `Blaze`** | **Measured** (`goldilocks-r2`, [Ram26]) + arch | **Regression** | **Regression** *(or kills `W=1`)* | **High risk** | **High** | `Goldilocks` 4.5–5× slower on SHA-256; `Kestrel` non-ZK + 3–7× slower `1t` verify; `HyperNova` kills `W=1` & privacy; `Blaze` non-ZK + conjectured RAA. |

---

### 2.6 Non-Negotiable Security & Privacy Invariants for 2× Work

1. **Zero-Knowledge & Blinding:** Never drop, shrink, or defer `[CFW26]` mask `M` or relax `uniformTail` blinding (`bn254/hyperplonk.go:572-580`, `blindingSlack = 16` at `:469` — re-audit if evaluation points grow); never reuse a `MaskSeed`; keep `defaultMaskPoolCapacity` atomic default at `0` (`bn254/maskpool.go:21`) to avoid persistent un-`mlock`ed secret residency. *(Note: `[CFW26]` is a 2026 preprint and the in-tree PIOP + `piop/packer.go` + HVZK composition remains unaudited research code.)*
2. **Soundness:** Never deploy `hyperplonk-capacity` in production or relax `whir.Params.Check()` (`whir/params.go:268`, note hardcoded `Errors(64, 16)` limits) below 128-bit classical RBR / `w/2` Grover-budgeted PoW.
3. **Honest PQ Claims:** Never claim "128-bit post-quantum security" while using Shor-broken Idemix/ECDSA, `sha256-compact` (104-bit classical / 69.3-bit BHT `TokenType`, ~80-bit single-target Grover hiding), 2-row Lazer $\mathbf{A}_{\mathrm{com}}$ (~71-bit quantum core-SVP), PR #40 `pqidemix` Falcon-512 (~87-bit quantum $2\beta$ diff), or unbounded QROM Fiat-Shamir (~62–64-bit) without explicit caveats.
4. **Verifier & Cache Safety:** Never skip `RootCache` co-path byte comparisons in `verifyOctopusTree` / `verifyOctopusClimb16`; bind protocol options (`v12`, `Octopus`, `v13` pinned arities) in `PublicParams` and deprecate legacy proof versions (`v6`–`v11`) once `v12` is default to prevent slow-path DoS amplification; replace `cachedX509Deserializer`'s full `clear()` flush (`driver/deserializer.go:487-489`) with bounded LRU; add an admission bound to `prepared.actionVerifierCache` (`nogh/v1/prepared/prepared.go:158-174`).
5. **GPU & Memory Hygiene:** Never place secret witness `W` or mask `M` in un-wiped public pools (`putPublicFrSlice`) or multi-tenant GPU VRAM; mandate single-tenant GPU isolation and non-elidable zeroization on every error/panic path for any CUDA backend.
6. **Anonymity Isolation:** Never introduce prover-side cross-user batching or cross-transaction verifier caching without formal anonymity-set preservation; any validator-side intra-block signature batching must be queue-depth-gated with bisection DoS protection.
7. **Statistical Gate:** Fix `panurus#3108` and complete the Required Measurements checklist ([§1B](#1b-remaining-bn254-cpu-gpu-measurement-items)) before signing off on further verifier micro-optimizations (`CV < 10%` and `P50/P95/P99` mandatory).

---

## 3. Hard Walls & Soundness Invariants

*Scoping assumptions for the $\mu$ floors below: (1) prime field $\ge 254$-bit, (2) 4-column `PairedGate` with at most 1 `(Key, Val)` lookup per row, (3) single 2×2 transfer per proof (larger arities like `4×4`/`8×8` amortize per-transfer overhead), and (4) `K=6` spread/unspread SHA-256 gadget.*

- **`sha256-compact` $\mu = 15$ is a hard floor on BN254:** Exact compiled stats: `47,640` SCS (`bool=4,823`, `otherQuad=20`, `linear=42,797`), `16,480` lookup queries, `7,928` table entries (`unspread_even_k6=4,096`, `spread_w11=2,048`, `w10=1,024`, `w9=512`, `w3..w7=248`). $\mu = 14$ ($16{,}384$ rows) is blocked by: (1) `16,480 > 16,384` queries, (2) `k_T <= mu - 2 = 12` ($\le 4{,}096$ entries) + `uniformTail = 0` at $k_T=13$, while shrinking $K=6 \to 5$ pushes queries to `~19k–19.9k`, and (3) lookups saturate all `(a, b)` slots needed by `4,823` bool + `20` quad gates. Doubling columns 4→8 at $\mu=14$ keeps $8\cdot 2^{14} = 2^{17}$ (0× WHIR gain).
- **Full `sha256` $\mu = 16$ is a hard floor on BN254:** 10 SHA-256 blocks require **`30,820` (`maxBits=32`) to `30,996` (`maxBits=64`)** lookup queries at `K=6` (`k_T=13`), leaving too few free rows in $\mu = 15$ ($32{,}768$ rows) once `bool`/quad gates, wiring, and `col3` blinding are packed. Exceeding `sha256-compact`'s `210 ops/s` on full `sha256` requires **GPU/APU offload** or **binary-tower `Binius64` / `FRI-Binius`** (`Goldilocks` was empirically falsified by `goldilocks-r2`).
- **BN254 CPU-only prover cannot double `r20` `sha256-compact`:** ~81% of CPU is already AVX-512 IFMA52 + 16-way AVX-512F SHA-256 RS+Merkle across `W` and `M`. Remaining single-node CPU headroom is ~10–25% (solver DAG + verified NUMA tuning). Reaching 2× on NIST SHA-256 requires **GPU/APU offload**, **128C EPYC Turin / Granite Rapids**, or **binary-tower `Binius64` / `FRI-Binius`** (or relaxing FIPS 180-4 SHA-256 to `BLAKE3`/`poseidon2`).
- **Verifier Amdahl caps:**
  - *Classical `idemixnym`:* `bn254.Verify` is **~43.7%** of `VerifyTokenRequestFromRaw` → even `0 ms` ZK verify caps speedup at **$1.78\times$** without fixing `idemix.Signature.ver` (~30.8%) and `panurus#3108` (~9.8% CPU, 74.2% allocs).
  - *True PQ `pqidemix` (PR #40):* `bn254.Verify` (`~2.35 ms`) is only **~27–34%** of cold transfer verify (`8.83 ms` Stage C1 / `6.99 ms` Stage C2) → even `0 ms` ZK verify caps speedup at **$1.36\times$–$1.51\times$**.
- **`[CFW26]` ZK mask `M` invariants:** (1) Dropping `M`, shrinking `M` to low degree, or masking only Round 1 ($f_1$) **breaks HVZK or Round-0 folding consistency** ($\text{fold}(W,\alpha) = f_1$). (2) `MaskPool` lowers burst `W=1` latency (-25–35%) but gives **0% steady-state `W=32` throughput** (same cores refill masks).
- **Other hard invariants / deferred low-ROI items:**
  - `RootCache`-aware Octopus verifier **must** byte-compare every expected wire co-path digest against cached nodes (skipping breaks cache-invariance).
  - Keep `defaultGPUMinDomainSize = 1<<16` (`whir/gpu.go:19`; raising to `1<<20` regresses 10-worker Metal `sha256-compact` by -29.5%).
  - Zero-fork `gnark v0.16.5` / `gnark-crypto v0.22.1` (pre-release pseudo-version) already ships `CompileU32`/`CompileU64W1`, generic `scs.NewBuilder`, `koalabear` `E2/E4/E6`, and `goldilocks` `E2` (local `E4`/`E7` needed for 128-bit `Johnson`); keeping single-wire BN254 `ActionCircuit` mathematically fixes the field to $\ge 254$ bits.
  - Deferred on BN254: Joint `(W, M)` tree (conflicts with `MaskPool`), 3-col permcheck (~15–20% GKR only), high-degree custom gates [CBBZ23] (0× on 2×2 `poseidon2` due to `minRows`), sparse-selector sumcheck [BDT25] (~1–3%).

---

## 4. Sapphire Rapids Scaling Plots

### `sha256-compact` Evolution (`0a1c9fa` → `r23`)

![Prover rate=1 scaling vs. W across optimization phases](images/zkatsnark-amd64-prover-rate1-w-scaling.png)

![Prover rate=2 scaling vs. W across optimization phases](images/zkatsnark-amd64-prover-rate2-w-scaling.png)

![Verifier rate=2 scaling vs. W across optimization phases](images/zkatsnark-amd64-verifier-rate2-w-scaling.png)

### Full `sha256` (`f5fdbb9` → `r23`) vs. `sha256-compact` (`r20` / `r23`)

![Full sha256 vs sha256-compact prover rate=1 scaling](images/zkatsnark-amd64-sha256-full-prover-rate1-w-scaling.png)

![Full sha256 vs sha256-compact prover rate=2 scaling](images/zkatsnark-amd64-sha256-full-prover-rate2-w-scaling.png)

![Full sha256 vs sha256-compact verifier rate=2 scaling](images/zkatsnark-amd64-sha256-full-verifier-rate2-w-scaling.png)

### Goldilocks $\mathbb{F}_{p^4}$ (`goldilocks-r1` → `goldilocks-r2`, archived at `archive/goldilocks-r2`) vs. BN254 Reference

*(Note: the Goldilocks comparison plots below reference pre-`r21` `f5fdbb9` for full `sha256`; text ratios in [§1C](#1c-empirical-falsifications-next-gen-pq-pcs-summary) compare against current `r20`/`r22`.)*

![Goldilocks vs BN254 prover rate=1 scaling](images/zkatsnark-amd64-goldilocks-prover-rate1-w-scaling.png)

![Goldilocks vs BN254 prover rate=2 scaling](images/zkatsnark-amd64-goldilocks-prover-rate2-w-scaling.png)

![Goldilocks vs BN254 verifier rate=2 scaling](images/zkatsnark-amd64-goldilocks-verifier-rate2-w-scaling.png)

*Regeneration:* `uv run --with matplotlib python3 x/token/core/zkatsnark/scripts/plot_amd64_scaling.py --data-dir /tmp/zkatsnark-baseline-results --out-dir docs/drivers/images` (see [Performance Evaluation §6](zkatsnark-performance-evaluation.md#6-reproducing-intel-xeon-sapphire-rapids-amd64-benchmarks-regenerating-plots)).

---

## 5. Implemented History (`0a1c9fa` → `r22`)

*Full per-wave narrative, Apple M1 Max baselines, and Tier 1–4 derivations are archived in [Optimization History & Deep-Dive Archive](zkatsnark-hyperplonk-optimizations-history.md).*

| Wave | Key Changes & Files | Verified Headline Result (`sha256-compact`, Sapphire Rapids unless noted) |
|---|---|---|
| [**Pre-`r1`** (ARM64 / Metal / Wire)](zkatsnark-hyperplonk-optimizations-history.md#tier-1-prover-latency-optimizations-targeting-50-ms) | Opt-in `MaskPool` (`bn254/maskpool.go`), [2-way ARMv8 SHA-256 verifier](zkatsnark-hyperplonk-optimizations-history.md#tier-2-verifier-latency-optimizations) + opt-in parallel Round-0 verify + lazy CBIP `claimScale`, Metal GPU Merkle + Harvey lazy FFT + parallel clear (`whir/internal/metal`), [opt-in `MaxFinalVars` + `RootCache`-invariant `Octopus`](zkatsnark-hyperplonk-optimizations-history.md#tier-3-proof-size-wire-format-optimizations) (`versionV9`, -297.1 KiB / -30.6%), WHIR `s(0)` elim + `productEval12Asm` + L1D coset-tiled RS, opt-in Round-0 PQ-budgeted PoW (`whir/params.go`). | M1 Max Metal `W=10` `rate=2`: **30.62 ops/s** (+11.3% w/ `MaxFinalVars=6`+`Octopus`); ARM64 CPU RS **-21.3%**; `BenchmarkVerify16` **-11–15%**. |
| [**`r1`–`r6`** (`amd64` ASM + IFMA52 + Fair `par`)](zkatsnark-hyperplonk-optimizations-history.md#waves-r1r11-sapphire-rapids-verified-results) | Pure-SSE 2-way SHA-NI + entry `VZEROUPPER` (fixed ~90× Go stdlib `blockSHANI` AVX↔SSE stall), 29 ADX/BMI2 kernels (`whir/fft_amd64.s`, `frvec/frvec_amd64.s`), 31 8-way AVX-512 IFMA52 + VBMI2 kernels (`*_ifma_amd64.s`), L2-resident AoSoA-8 `difFFTLazy` (`n<=4096`), pre-converted `tw52`, sequential bit-reversed `saltBuf` + fused `hashBitRevLeaves16Asm`, COBRA `bitReversePar`, fractional fair-share `par.Claim` + `TryClaimMask`/`CommitSerial`, `polyC` 14→13 permute, isolated public-slice pool. | `rate=1` `W=32` **93.03 ops/s** (12.0× vs. `0a1c9fa`), `W=1` **73.8 ms**; `rate=2` `W=32` **66.38 ops/s** (20.4×), `W=1` **78.6 ms**; all `W=1..32` CV `< 10%`. |
| [**`r7`–`r11`** (AVX-512 SHA-256 + Zero-Alloc Solver)](zkatsnark-hyperplonk-optimizations-history.md#what-remains-to-implement) | 16-way AVX-512F SHA-256 (`whir/sha256_avx512_amd64.s`, 1.67× vs. SHA-NI), 2-way interleaved IFMA52 CIOS, `innerProd4ColsIFMAAsm`, `VMOVNTDQ` non-temporal clear, fused `WiringLeaves`+`TreeIntoFromLayer`, `WiresIntoRotated`, zero-alloc pooled `bn254/solver.go` (-55.8% `alloc_space`), NUMA-sharded `whir/pool.go`, merged width-2 Poseidon2 `CompressCircuit`, zero-reflection `buildBN254ActionWitness`, zero-reencode `Query.RawLeaves`. | `rate=1` `W=32` **102.59 ops/s** (CV 2.08%); `rate=2` `W=32` **74.47 ops/s** (CV 1.98%); `W=1` **71.9 / 76.1 ms**. |
| [**`r12`–`r14`** (`T_work` + `PAUSE` `par` + L1D/L2 Fusion)](zkatsnark-hyperplonk-optimizations-history.md#waves-r12r14-t_work-pause-par-l1dl2-fusion) | $O(m \log m)$ NTT `cbip.ProveLinearization`, batched AVX-512 leaf pack + in-register digest transpose, adaptive `PAUSE`-spin `par.go` (no `Gosched`), native `sha256SplitLimbsHint`, level-parallel `spr.Levels`, depth-first `1024`-elem L1D sub-blocks + fused `4096`-elem leaf hash, fused `k=1` coset+Stage-0, `innerProdEq52`, AVX-512 `subVec4`/`copySub4`. | `rate=1` `W=1` **64.86 ms**, `W=32` **105.88 ops/s**; `rate=2` `W=1` **69.52 ms**, `W=32` **75.51 ops/s**; `BenchmarkProve16` **60.47 ms**. |
| [**`r15`–`r16`** (PIOP Fusion + Sub-Domain LogUp-GKR)](zkatsnark-hyperplonk-optimizations-history.md#waves-r15r16-piop-fusion-sub-domain-logup-gkr) | Deferred 10-limb Gruen `SCHOOLBOOK_5X5_ACC`, algebraic $\lambda$ elim in `logUpLayerGruenEval`, L2-tiled `Fold+Eval`/`Halves+Eval`, sparse `qcPatches`, 2D-factored `eqFactored`, fused `k=2` coset+Stage-0; sub-domain LogUp-GKR ($k_Q=16\to 14$, $k_T=14\to 13$ via `w13→[6,7]`, `versionV10`), canonical `< r` $\sigma_0$-aligned limb decomposition for compact SHA-256 `r`/`TokenType`. | `rate=1` `W=1` **53.21 ms**, `W=32` **119.11 ops/s**; `rate=2` `W=1` **56.93 ms**, `W=32` **83.37 ops/s**; `BenchmarkProve16` **50.80 ms**. |
| [**`r17`–`r18`** (M2+M3 Packer $\mu=16\to 15$ + Security Hardening)](zkatsnark-hyperplonk-optimizations-history.md#waves-r17r18-m2m3-packer-security-hardening) | Post-compilation M2+M3 `x ⊕ 1` paired-row + `col3` packer (`piop/packer.go`, `versionV11`, `OracleQ2`, `layerGruenEval12IFMAAsm`), `fastSolveSparseR1CSWithValues`, `TransferAction.DeserializeZeroCopy`, stack `vk.digest()`, intra-tx `(NymEID, sig.Creator)` IdemixNym dedup, cached X.509 verifier, full 4-agent security audit hardening (IFMA52 stack wipes, `v11` wire checks, error-path wipes). | `rate=1` `W=1` **46.04 ms**, `W=32` **212.43 ops/s** (+78.4%); `rate=2` `W=1` **47.22 ms**, `W=32` **157.08 ops/s** (+88.4%); Verifier `W=32` **3,356.53 ops/s**. |
| [**`r19`–`r20`** (4K+ Verifier + Flat Scaling)](zkatsnark-hyperplonk-optimizations-history.md#waves-r19r20-4k-verifier-flat-scaling) | Capped `proofArena` by remaining bytes (-654 KB/op), zero-alloc streaming `fastBN254NymVerifier` w/ 2-way lockstep SHA-NI (`internal/fastsha256`), `fastECDSAVerifier`, 2-way `Sum256Pair` transcript, 16-way AVX-512F `verifyPaths16Fast` Merkle climbing, flat sequential `TransferSigAndZKValidate` (opt-in `SetParallelTransferVerify`), 8-aligned `par.Range` fixing `tw52` alignment. | **Verifier `W=32` 4,082.62 ops/s** (2.73× vs. `0a1c9fa`, P50 7.51–7.59 ms, 96.4% linear scaling); **Prover `W=1` 45.56 / 46.61 ms**, `W=32` **210.86 / 158.08 ops/s**. |
| **`r21`** (Full `sha256` $\mu=17\to 16$ `PairedGate`) | Unified native LogUp-GKR SHA-256 on `K=6` (`k_T=13`, `7,928` entries), eliminated redundant 254-bit decompositions (`decomposeFullFieldWords` + cached `TokenType` + constant `v + Δ` prefix + `skipValueRangeCheck`), linear-batched `bindUnusedSpreadLimbs` (`circuit/gadgets/sha256_native_lookup.go`, `hash.go`, `action.go`). Unlocked `30,820` (`bits=32`) / `30,996` (`bits=64`) lookups. *(Dropped `retainLimit(21) = 2*p` in `whir/pool.go`: unused at $\mu=16$ and risks OOM on 16–32 GiB hosts.)* | Full `sha256` (`bits=64`): `rate=1` `W=32` **108.62 ops/s** (**2.12×**, `W=1` **63.88 ms**, CV 2.14%); `rate=2` `W=32` **79.03 ops/s** (**2.22×**, `W=1` **68.19 ms**, CV 1.81%); Verifier `W=32` **4,054.24 ops/s** (+8.7%, `W=32` CV 12.12%). |
| **`r22`** (16-way AVX-512F `Octopus` + `versionV12` Batched Statement) | 16-way AVX-512F `verifyOctopusClimb16` (`whir/merkle.go`, `whir/sha256_amd64.go`), single-absorb `bindStatementV2` (`whir/whir.go`, `bn254/marshal.go` `versionV12`, `ProofDecoder` reset), `SetHyperPlonkDefaultMaxFinalVars` + `SetHyperPlonkBatchedStatement` + A/B harness flags *(promoted to default `true` in Wave 2)*. | Full sweep (`v12+Octopus`, provisional CV `15.3–16.8%`): `sha256-compact` Verifier `W=32` **4,665.0 ops/s (+14.3% vs `r20`)**, `W=1` **6.56 ms**; Prover `rate=1/2` **208.9 / 159.0 ops/s**. Full `sha256` Verifier `W=32` **4,565.3 ops/s (+12.6% vs `r21`)**, `W=1` **6.67 ms**; Prover `rate=1/2` **107.9 / 79.3 ops/s**. Isolated `sha256-compact` A/B (`30s`/step): `base_v11` `4,098.6` → `+v12` `4,344.5` (+6.0%) → `+v12+Octopus` `4,678.6 ops/s` (+14.2%, `W=1` `-11.7%`, CV 13.9%); `MaxFinalVars=5\|6` (`4,666.7` / `4,658.3`) statistically indistinguishable from `0` inside ~14% CV. |
| **Wave 2 / `r23`** (`v12+Octopus` Default, Local `vk` `versionV13`, Cost-Ordered Early-Reject + Opt-in Adaptive `par.Claim`) | Default `octopusProofs`/`batchedStatement` (`whir/whir.go`), `SetupWithSRS` `DefaultMaxFinalVars` parity (`backend/srs.go`); `whir.LocalTree0` + `OmitTree0` (`whir/local_tree0.go`, `bn254/marshal.go` `versionV13`, transcript `[]byte{2}`), deterministic 8-arity pinned set + bounded `actionVerifierCache` (`prepared/prepared.go`); two-phase cost-ordered early-reject + opt-in monotonic `max(1, GOMAXPROCS/4)` adaptive `par.Claim` `Sig \|\| ZK` (`zkErrChPool`, `false` by default for flat scaling) + packed-atomic EWMA invalid-sig circuit breaker (`validator/validator.go`, `validator_transfer_sig.go`). | **Sapphire Rapids (`30s`/step, `bits=64`, `rate=2`, 0% err, flat linear scaling `W=1..32`):** **`sha256-compact` Verifier (`+v13 Local VK`)** `W=1` **`5.67 ms`** (`174.3/s`), **`W=32` `5,378.7 ops/s` (+15.3% vs `r22`, +31.7% vs `r20`, 96.4% linear)**, P50 `5.82 ms`, P95 `6.50 ms`, P99 `8.84 ms`, CV **`2.6–7.2%` (`W=1..24`) / `11.17%` (`W=32`)**, alloc **`5.87 GB/s` (-37.0%)**. **Full `sha256` Verifier (`+v13 Local VK`):** `W=1` **`5.83 ms`** (`169.7/s`), **`W=32` `5,269.6 ops/s` (+15.4% vs `r22`, +30.0% vs `r21`, 97.1% linear)**, P50 `5.95 ms`, P95 `6.42 ms`, P99 `8.83 ms`, CV **`3.0–5.7%` (`W=1..24`) / `11.15%` (`W=32`)**, alloc **`5.98 GB/s` (-36.0%)**. *(Opt-in `-adaptive_parallel_verify=true` cuts `W=1..8` P50 to `3.23–3.31 ms` with `< 9.5%` CV. `W=32` `pprof` confirmed `83.25%` of remaining heap allocs are upstream `panurus#3108`.)* |

---

## 6. Bibliography

- **[ACFY25]** Arnon, Chiesa, Fenzi, Yogev. *WHIR: Reed–Solomon Proximity Testing with Super-Fast Verification.* EUROCRYPT 2025 / [ePrint 2024/1586](https://eprint.iacr.org/2024/1586).
- **[BCFZ24]** Brehm, Chen, Fisch, Zeilberger. *Blaze: Fast SNARKs from Interleaved RAA Codes.* [ePrint 2024/1609](https://eprint.iacr.org/2024/1609).
- **[BCS16]** Ben-Sasson, Chiesa, Spooner. *Interactive Oracle Proofs.* TCC 2016 / [ePrint 2016/116](https://eprint.iacr.org/2016/116).
- **[BDT25]** Bagad, Domb, Thaler. *Speeding Up Sum-Check Proving.* [ePrint 2025/1117](https://eprint.iacr.org/2025/1117).
- **[Bin64]** Irreducible. Binius64 (64-bit word-oriented binary-tower SNARK system, 2025; [binius.xyz](https://www.binius.xyz/)).
- **[CBBZ23]** Chen, Bünz, Boneh, Zhang. *HyperPlonk: Plonk with Linear-Time Prover and High-Degree Custom Gates.* EUROCRYPT 2023 / [ePrint 2022/1355](https://eprint.iacr.org/2022/1355).
- **[CFW26]** Chiesa, Fenzi, Weissenberg. *Zero-Knowledge Polynomial Commitments from Proximity Testing.* [ePrint 2026/391](https://eprint.iacr.org/2026/391).
- **[DP24]** Diamond, Posen. *Polylogarithmic Proofs for Multilinears over Binary Towers (FRI-Binius).* [ePrint 2024/504](https://eprint.iacr.org/2024/504).
- **[ECCC26-237]** ECCC TR26-237 (2026) — capacity-approaching proximity-gap counterexample referenced in `whir/params.go:44-45`.
- **[ePrint25-2010]** IACR [ePrint 2025/2010](https://eprint.iacr.org/2025/2010) — capacity-conjecture counterexample referenced in `whir/params.go:44` and [ZKAT-SNARK Driver](zkatsnark.md).
- **[ePrint25-2046]** IACR [ePrint 2025/2046](https://eprint.iacr.org/2025/2046) — capacity-conjecture counterexample referenced in `whir/params.go:44` and [ZKAT-SNARK Driver](zkatsnark.md).
- **[ePrint25-2051]** IACR [ePrint 2025/2051](https://eprint.iacr.org/2025/2051) — unreviewed 2025 mutual correlated agreement (Johnson bound) preprint referenced in `whir/params.go` and [ZKAT-SNARK Driver](zkatsnark.md).
- **[ePrint25-2110]** IACR [ePrint 2025/2110](https://eprint.iacr.org/2025/2110) — unreviewed 2025 correlated agreement preprint referenced in `whir/params.go` and [ZKAT-SNARK Driver](zkatsnark.md).
- **[FIPS204]** NIST. *Module-Lattice-Based Digital Signature Standard (ML-DSA).* FIPS 204 (2024).
- **[KS23]** Kothapalli, Setty. *HyperNova: Recursive Arguments for Customizable Constraint Systems.* CRYPTO 2024 / [ePrint 2023/573](https://eprint.iacr.org/2023/573).
- **[Ram26]** Ramakrishna. *Birds of a Feather Fold Together (Kestrel).* 2026 (`2026-3585.pdf`; see [Kestrel Feasibility](zkatsnark-kestrel-feasibility.md)).
- **[ST25]** Setty, Thaler. *Twist and Shout: Faster Memory Checking Arguments via One-Hot Addressing and Increments.* [ePrint 2025/105](https://eprint.iacr.org/2025/105).
- **[STW23]** Setty, Thaler, Wahby. *Unlocking the Lookup Singularity with Lasso.* EUROCRYPT 2024 / [ePrint 2023/1216](https://eprint.iacr.org/2023/1216).
