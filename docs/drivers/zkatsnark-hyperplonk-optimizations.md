# ZKAT-SNARK HyperPlonk + WHIR: Performance Optimization Study

> **Scope:** Prover throughput/latency, verifier throughput/latency, CV stability, and proof size for in-tree BN254
> HyperPlonk + WHIR (`x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk`).
> **Mandatory benchmarking protocol:** [ZKAT-SNARK Performance Evaluation](zkatsnark-performance-evaluation.md).
> **Architecture & circuits:** [ZKAT-SNARK Driver](zkatsnark.md).

**Quick Map:**
[Baseline](#baseline) ·
[1. Pending Work](#1-pending-work-priorities) ·
[2. 2× PQ AnonCred Analysis](#2-2-performance-low-latency-stability-post-quantum-anonymous-credential-analysis) ·
[3. Hard Walls & Invariants](#3-hard-walls-soundness-invariants) ·
[4. Scaling Plots](#4-sapphire-rapids-scaling-plots) ·
[5. Implemented History](#5-implemented-history-0a1c9fa-r22) ·
[6. Bibliography](#6-bibliography)

---

## Baseline

### Sapphire Rapids (32 vCPUs / 16 cores, `linux/amd64`, 2×2 64-bit BN254, `hyperplonk-johnson`, `native_lookups`)

| Workload | $\mu$ / `PairedGate` / $k_T$ / $k_Q$ | `W=1` P50 | `W=32` Tput (Eff. Time) | CV (`W=1..24` / `W=32`) | 2× Target (`W=32`) |
|---|---|---:|---:|---:|---:|
| **`sha256-compact` Prover `rate=1`** (`r20`) | `15` / `true` / `13` / `15` | **45.56 ms** | **210.86 ops/s** (4.74 ms/op) | 2.4–6.5% / **~2.9%** | ~422 ops/s |
| **`sha256-compact` Prover `rate=2`** (`r20`) | `15` / `true` / `13` / `15` | **46.61 ms** | **158.08 ops/s** (6.33 ms/op) | 2.9–8.4% / **3.00%** | ~316 ops/s |
| **`sha256-compact` Verifier `rate=2`** (`r20` / `r22` opt-in `v12+Octopus`) | `15` / `true` / `13` / `15` | **7.51 ms** / **6.56 ms** | **4,082.6 ops/s** / **4,665.0 ops/s** (6.64 ms P50) | 3.2–8.0% / **14.6–15.3%** *(9.77 GB/s alloc)* | ~8,165 ops/s (<4 ms, CV<10%) |
| **Full `sha256` Prover `rate=1`** (`r21` / `r22` `v12+Octopus`) | `16` / `true` / `13` / `15` | **63.88 ms** / **62.93 ms** | **108.62** / **107.85 ops/s** (9.27 ms/op) | 2.9–7.6% / **2.1–3.4%** *(2.12× vs. `f5fdbb9`)* | ~217 ops/s |
| **Full `sha256` Prover `rate=2`** (`r21` / `r22` `v12+Octopus`) | `16` / `true` / `13` / `15` | **68.19 ms** / **67.60 ms** | **79.03** / **79.29 ops/s** (12.61 ms/op) | 2.8–9.5% / **1.8–2.1%** *(2.23× vs. `f5fdbb9`)* | ~158 ops/s |
| **Full `sha256` Verifier `rate=2`** (`r21` / `r22` `v12+Octopus`) | `16` / `true` / `13` / `15` | **7.60 ms** / **6.67 ms** | **4,054.2** / **4,565.3 ops/s** (6.79 ms P50) | 2.8–7.0% / **12.1–16.8%** *(+22.5% vs. `f5fdbb9`)* | ~6,500–8,500+ ops/s (CV<8%) |

*Apple M1 Max (10 cores) reference:* `poseidon2` ($\mu=12$, CPU `UniqueDecoding` `rate=3`) **16.0 ms** P50 `W=1`, **130 ops/s** at `W=4`; `sha256-compact` ($\mu=16$, `-tags metal`, `Johnson` `rate=2`, `W=10`) **30.62 ops/s** (+11.3% with `-max_final_vars=6 -octopus`).

### Empirical `r20` Hotspots (ARM64 `W=1` diagnostic profile; caveat: `amd64` `W=32` shifts toward L3/DRAM & GC)

- **Prover (`rate=2`):** WHIR Round-0 RS+Merkle (`W` + `M` mask) **~81%** · WHIR opening/evals **~11%** · PIOP **~5%** · Witness solver **~2–10%** (~12–15 ms serial on Sapphire Rapids `W=1`).
- **Verifier (`VerifyTokenRequestFromRaw`, `rate=2`, classical BN254 `idemixnym`):**
  - `TransferSignatureValidate` **~46.5%** = `idemix.Signature.ver` (**~30.8%**) + `fastBN254NymVerifier` (**~15.6%**).
  - `TransferZKValidate` (`bn254.Verify`) **~43.7%** = `whir.verifyBatch` (**~26.0%**: `checkQueriesWithScratch` 47%, `bindStatementWithBuf` 21% / ~2,888 SHA-256 calls, `evalEqPowPrecomp`+`fr.Mul` 21%) + `piop.VerifyWithScratch` (**~12.2%**) + decode/`ActionHash`/`vk.digest` (**~5.5%**).
  - Upstream `VerifyTokenRequestFromRaw` **~9.8%** CPU, **74.2% of heap allocs** (`9.77 GB/s` at `W=32`, 3× request copies — [panurus#3108](https://github.com/LFDT-Panurus/panurus/issues/3108)).

> [!WARNING]
> **Epistemic & PQ Framing Caveat:** The baseline verifier above runs **classical BN254 Idemix pairings** and **X.509 ECDSA** (both Shor-broken), and its `W=32` CV (**12.1–16.8%**) currently fails the mandatory `< 10%` sign-off gate in [Performance Evaluation](zkatsnark-performance-evaluation.md). See [§2](#2-2-performance-low-latency-stability-post-quantum-anonymous-credential-analysis) for the full post-quantum anonymous credential (`lazer`) reality check and devil's-advocate audit.

---

## 1. Pending Work & Priorities

### 1A. Full `sha256` Prover: Unlock $\mu = 17 \to 16$ (`PairedGate`) & $k_Q = 15$ — **✅ DONE (`r21`, 2.12×–2.22×)**

Completed in `r21`: unified native LogUp-GKR SHA-256 on `K=6` (`k_T: 15 → 13`, `7,928` entries), eliminated redundant 254-bit decompositions (cached `TokenType`, constant `v + Δ` prefix, `skipValueRangeCheck`, alignment-aware `decomposeFullFieldWords` with canonical `< r`), and linear-batched `bindUnusedSpreadLimbs`. Unlocked `mu = 16`, `PairedGate = true`, `k_T = 13`, `k_Q = 15` for both `maxBits = 32` (`30,820` lookups) and `maxBits = 64` (`30,996` lookups).

- **Verified Sapphire Rapids (`30s`/step, `bits=64`):** `rate=1` `W=32` `51.3 → 108.62 ops/s` (**2.12×**, `W=1` `63.88 ms`, `W=32` CV `2.14%`); `rate=2` `W=32` `35.6 → 79.03 ops/s` (**2.22×**, `W=1` `68.19 ms`, `W=32` CV `1.81%`); Verifier `rate=2` `W=32` `3,728 → 4,054.24 ops/s` (**+8.8%**, `W=1..24` CV `2.2–6.7%`, `W=32` CV `12.12%`).
- *(Dropped `retainLimit(21) = 2*p` in `whir/pool.go`: unused at $\mu=16$ and risks OOM on 16–32 GiB hosts.)*

### 1B. Verifier 2× Path (`4,083 → 6,500–9,000 ops/s`, Crush `W=32` CV to `< 8%`)

- [ ] **Upstream zero-copy `VerifyTokenRequestFromRaw`** ([panurus#3108](https://github.com/LFDT-Panurus/panurus/issues/3108)): **+15–25%** at `W=32`, cuts ~74% of allocs (`9.77 → ~2.5 GB/s`), eliminates `W=32` GC tail CV spikes (`14.6%` compact / `65%` full `sha256` → `< 8%`).
- [x] **Upgrade `verifyOctopusTree` internal Merkle climbing to 16-way AVX-512F + batched `bindStatementV2` (`versionV12`) + A/B `Octopus` (`MaxFinalVars=5|6`)** (`whir/merkle.go`, `whir/whir.go`, `bn254/marshal.go`, **✅ DONE `r22`**):
  - Verified Sapphire Rapids A/B (`sha256-compact`, `rate=2`, `30s`/step, `bits=64`):
    - `base_v11`: Verifier `W=1` `7.43 ms`, `W=32` `4,098.6 ops/s` (CV `15.2%`) · Prover `W=1` `45.13 ms`, `W=32` `159.9 ops/s`
    - `+v12` (`bindStatementV2` only): Verifier `W=1` `7.00 ms`, `W=32` **`4,344.5 ops/s`** (**+6.0%**, CV `14.2%`) · Prover `W=32` `160.5 ops/s` (+0.4%)
    - **`+v12 + Octopus (16-way AVX-512F, MaxFinalVars=0)`**: Verifier `W=1` **`6.56 ms`** (-11.6%), `W=32` **`4,678.6 ops/s`** (**+14.2%**, P50 `6.63 ms`, CV `13.9%`) · Prover `W=1` `44.85 ms`, `W=32` `160.8 ops/s` (+0.6%)
    - `+v12 + Octopus + MaxFinalVars=5|6`: Verifier `W=32` `4,666.7` / `4,658.3 ops/s` (+13.9% / +13.7%), Prover `W=1` `44.72` / `44.50 ms`, `W=32` `160.4` / `161.3 ops/s` (+0.3% / +0.9% — `MaxFinalVars=0` already wins on CPU verifier at $\mu=15$).
- [ ] **Local Preprocessed `vk` Codeword (`versionV13`, bounded LRU)** (`prepared/prepared.go:167-182`, `bn254/hyperplonk.go:636-646,1656-1671`): validator already computes and discards the 4-poly RS codeword (`64 MiB`/arity at $\mu=15$, `128 MiB` at $\mu=16$, `rate=2`). Retaining it leaf-interleaved cuts **SHA-256 proof size & network ingress by `-50.1% to -55.4%`** (`610 → ~300 KiB` compact, `627 → ~313 KiB` full `sha256`), removes **32.3–33.6% of `whir.verifyBatch` SHA-256 blocks**, halves `panurus#3108` copy allocs (`~4.9 GB/s`), and boosts `W=32` verifier by **+10–14%** (`~5,150–5,350 ops/s`) with zero soundness/HVZK loss.
- [ ] **Adaptive `par.Claim` (`Sig || ZK` + multi-input `Sig`) & Cost-Ordered Early-Reject** (`validator/validator.go:25-39,124-142`, `validator_transfer_sig.go:75`): replace blunt `parallelTransferVerify` boolean with `par.Claim`-gated parallelism (**-30–45% `W=1` latency**: `6.56 → ~3.8–4.5 ms` Idemix, `~8.5 → ~3.5–3.8 ms` `pqidemix` Cold; **0% `W=32` regression**) and reorder structural/ledger checks before crypto (**10–100× DoS rejection speedup**).
- [ ] **Accelerate or replace owner identity verification** (`driver/deserializer.go`, `x/token/services/identity/{pqidemix,lazer}`):
  - **Post-Quantum Anonymous Credentials — Integrate PR #40 `pqidemix` (`feat/identity-pqidemix`, pure-Go + AVX-512IFMA, `CGO_ENABLED=0`):** Hardened `Profile128` (`k=3`, ~141C/128Q Ajtai binding), `ML-DSA-65` ephemeral sigs (`44.3 KB`/input), Sapphire Rapids `VerifyCold` **`3.14 ms` (`9,662/s` at 32w, CV `6.0–9.9%` — 26.7× faster than `lazer`)** and `Sign` `282 µs` (**555× faster**). Paired with SHA-256 `r22` + Local `vk` + `panurus#3108`: **`~3,300–3,700 ops/s` `W=32`** (`W=1` `~3.5–3.8 ms` with 3-core `par.Claim` — see [§2.3](#23-path-to-2-end-to-end-verifier-performance-pqidemix-idemix-local-vk-pipeline)).
  - **Legacy `lazer` (`x/token/services/identity/lazer`, CGO):** Empirical `BenchmarkLazer` on M1 Max measures `68.92 ms/sig` (`53.4 KB` DER), ~10×–30× slower than Idemix. Superseded on performance and PQ binding by PR #40 `pqidemix`; if retained, fix its 4 verified C/Go bottlenecks ([§2.3](#23-path-to-2-end-to-end-verifier-performance-pqidemix-idemix-local-vk-pipeline)).
  - **Classical BN254 `idemix.Signature.ver` (~30.8% of `r20` verify):** zero-alloc `gnark-crypto` `MultiExp`/`fastsha256` fast path (+15–25%); combined with `r22` + `panurus#3108`, reaches **~6,200–7,300 ops/s** (`1.5×–1.8×` of `r20`, still short of `8,165 ops/s`). *Not post-quantum.*
  - **Non-anonymous owner identities (`X.509` ECDSA or NIST `ML-DSA-44`/`FN-DSA-512`):** eliminates both Idemix components (`46.4%`) → **~9,000–11,200 ops/s** (`2.2×–2.75×` of `r20`), but **forfeits unlinkable anonymity** (`X.509` is also classical).
- [ ] **Replace Shor-broken X.509 ECDSA Issuer/Auditor sigs with NIST `ML-DSA-44` (FIPS 204)** (`driver/deserializer.go`): mandatory PQ security fix at `<1–2%` `W=32` verify cost (`+0.05–0.13 ms`, `+2.35 KB` = `<0.4%` of a 610 KiB WHIR proof), pure-Go zero-CGO; replace `cachedX509Deserializer`'s full `clear()` flush (`deserializer.go:433`) with bounded LRU.

### 1C. Remaining BN254 CPU, GPU & Tooling Items

- [ ] **Reclaim $k_Q = 15 \to 14$ on `sha256-compact`** (`circuit/gadgets/sha256_native_lookup.go`): convert `spread_w3` (`355` queries) to `ToBinary(3)` to drop queries `16,480 → 16,125` (below `16,378` cutoff); verify prefix fits `8,188` pairs under `splitSuffix` (**~2–4%** prover/verifier).
- [ ] **Pruned flat-bytecode solver DAG** (`bn254/solver.go`): skip ~30k+ linear intermediates eliminated by `packer.go` (**~10–15%** `W=1` latency, **~3–5%** `W=32`).
- [ ] **CUDA GPU backend** (`whir/internal/cuda`, scaffolded): **2×–5×** `W=32` prover (`W=1` ~15–22 ms) on NVIDIA GPU with zero protocol/circuit change; tune offload threshold across `W=1..NumCPU` to keep CV `< 10%`.
- [ ] **ARM64 fused `sha256TwoLeaves16Asm`** (`whir/sha256_arm64.s`): +15–25% ARM64 CPU leaf hashing.
- [ ] **Adopt upstream benchmark metrics** ([panurus#3100](https://github.com/LFDT-Panurus/panurus/issues/3100)) once merged.

### 1D. Next-Gen Post-Quantum PCS (4×–15× CPU Prover, 2×–3× Verifier — Multi-Month, Zero `gnark` Fork)

| PCS Family | Prover vs. `r20` BN254 | Proof Size | PCS Verifier | `W=32` CV | Trade-Offs |
|---|---:|---:|---:|---|---|
| **Small-field WHIR (`Goldilocks` $\mathbb{F}_p^4$, archived at git tag `archive/goldilocks-r2`)** | **Sapphire Rapids (`goldilocks-r2`, `hyperplonk-goldilocks-johnson`, `native_lookups`, `30s`/step):** `sha256-compact` ($\mu=16$, `PairedGate`) `W=1` **`202.3 ms`** / **`219.9 ms`**, `W=32` **`44.85`** / **`35.53 ops/s`** (**16.3× / 12.0×** vs. `r1`); full `sha256` ($\mu=17$, `PairedGate`) `W=1` **`315.2 ms`** / **`350.1 ms`**, `W=32` **`21.84`** / **`16.20 ops/s`** (**24.3× / 17.1×** vs. `r1`). *(All `W=1..32` prover CV `1.9–6.6%`, `44–82 MB/op`, 0% error rate.)* | **~285 KiB** (`poseidon2` 2×2), **~379–413 KiB** (`sha256*`) | **Sapphire Rapids `rate=2`:** `sha256-compact` **`12.32 ms`** (`W=32` **`2,096.7 ops/s`**, 5.8× vs. `r1`, CV `3.1–8.6%` `W=1..24`), full `sha256` **`12.80 ms`** (`W=32` **`2,033.8 ops/s`**, 33.7× vs. `r1`, CV `3.5–7.9%` `W=1..24`) | `W=32` prover CV `2.5–6.6%`; verifier `W=1..24` CV `< 9%` | **Archived (`archive/goldilocks-r2`) & removed from active tree** (-16.8k LOC / 5 ASM files) after empirical falsification on SHA-256: even with `M2+M3` `PairedGate`, `e4_amd64.s`, 8-wide AVX-512F FFT, SoA `E4` `gvec`, and 16-way AVX-512F SHA-256 Merkle, Goldilocks still trailed `r20`/`r22` BN254 by **4.45×–4.94×** on prover and **2.22×–2.24×** on verifier due to (1) 64-bit spread overflow forcing 16-bit halves ($\mu+1$), and (2) 256-bit $\mathbb{F}_{p^4}$ `[CFW26]` mask `M` & folded sumchecks (32 B/elem, 9 base muls per `E4.Mul`). Beating BN254 by **5×–15×** on NIST SHA-256 requires **binary-tower `Binius64` / `FRI-Binius`** (shares 0% code with Goldilocks). |
| **Binary-tower `FRI-Binius` ([DP24])** *(best for SHA-256)* | **5×–15×** | **~100–200 KiB** | **~0.5–1.2 ms** | **Excellent** (1-bit witness) | Eliminates spread/unspread lookups; weak for algebraic hashes (`poseidon2`/`pedersen`); full PCS + PIOP + circuit rewrite. |
| **Lattice PCS (`Kestrel` / `Greyhound` / `LaBRADOR` / `Neo`)** | **Regression at `zkatsnark` scale** ($\le 100\text{–}165$ ops/s PCS-only; 2×–5× only at $M \ge 2^{24}$) | **~51–115 KiB** | **~8.7–21.6 ms** (`1t` PCS-only; 3×–7× slower than WHIR) | **Medium** (rejection sampling if ZK added) | **Rejected for `ActionCircuit`** ([Kestrel Feasibility](zkatsnark-kestrel-feasibility.md)): non-ZK as published (leaks witness across 5 messages), incompatible with BN254/Goldilocks ring splitting, and slower `1t` verify at $M \approx 2^{17}\text{–}2^{21}$. Relevant only for future $M \ge 2^{24}$ non-ZK aggregation. |
| **Linear-time RAA (`Blaze` [BCFZ24], over BN254)** | **2×–3×** (add-only $O(N)$) | **~200–350 KiB** | **~1.5–3.0 ms** | **Risky** (random perms over 16 MiB) | Keeps BN254 `ActionCircuit`, but relies on conjectured RAA proximity gaps. |

---

## 2. 2× Performance, Low Latency & Stability: Post-Quantum Anonymous Credential Analysis

> **Epistemic Stance & Priority Rule:** **NIST SHA-256 (`sha256` / `sha256-compact`) is our primary focus** — every SHA-256-preserving improvement is ranked first, and non-SHA-256 commitment hashes (`BLAKE3`/`BLAKE2s`, `poseidon2`) are treated strictly as secondary alternatives if FIPS 180-4 SHA-256 is ever relaxed. This section synthesizes two multi-agent research & adversarial red-team cycles (covering prover/PCS roofline, verifier/wire format, PR #40 `pqidemix` vs. `lazer`, systems/NUMA/hardware, and cryptographic security). Every claim explicitly separates **measured** facts from **modeled** extrapolations and **theoretical** projections, alongside its strongest devil's-advocate objection.

### 2.1 End-to-End Post-Quantum Security & Benchmark Reality Check ("Weakest Link" Audit)

Optimizing the currently benchmarked configuration (`idemixnym` + X.509 ECDSA + `sha256-compact` + `hyperplonk-johnson`) without auditing the full stack risks doubling throughput on a configuration that is **not end-to-end 128-bit post-quantum**:

| Layer | Benchmarked Configuration (`r20`–`r22`) | True PQ Anonymous Credential Target | Weakest-Link Security & Performance Gap |
|---|---|---|---|
| **Owner Anonymous Identity** | `idemixnym` (BN254 pairings, ~3.5 ms / 2 inputs) | **PR #40 `pqidemix`** (`Profile128` `k=3`, `ML-DSA-65`, `CGO_ENABLED=0`) or hardened `lazer` | Benchmarked Idemix is **Shor-broken**. Legacy `lazer` uses 2-row $\mathbf{A}_{\mathrm{com}}$ (~78C/71Q core-SVP). PR #40 `pqidemix` hardens Ajtai binding to `k=3` (~141C/128Q), **but** retains a global `~96C/87Q` ($2\beta$ diff) / `~120C/109Q` ($\text{NTRU-ISIS}^{\mathcal{O}}$) floor, unproven classical-ROM weak SSE / open QROM SSE for `P2`, `P1` $O(Q^Q)$ multi-session gap, and Cold-`Verify` CPU DoS. |
| **Issuer / Auditor Signatures** | X.509 ECDSA-SHA256 (`fastECDSAVerifier`) | NIST `ML-DSA` / `FN-DSA` | Benchmarked ECDSA is **Shor-broken**. |
| **Note Commitment Hash** | `sha256-compact` (55 B preimage, 208-bit `TokenType`, 160-bit randomness) | Full `sha256` ($\mu=16$, `r21`/`r22`) or audited PQ hash | `sha256-compact` has only **104-bit classical / ~69.3-bit quantum BHT** `TokenType` collision bound and **~80-bit Grover** hiding ([ZKAT-SNARK Driver](zkatsnark.md)). Full `sha256` avoids truncation at a **~2× prover cost** (`107.9` vs. `210.9 ops/s` `rate=1`). |
| **WHIR Proximity Regime** | `hyperplonk-johnson` ($\delta = 1 - 1.05\sqrt{\rho}$) | `UniqueDecoding` ($\delta = (1-\rho)/2$, proven `[ACFY25]`) | `Johnson` rests on **unreviewed 2025 MCA preprints** (`ePrint 2025/2051`, `2025/2110`). `hyperplonk-capacity` is **refuted in general** (`ePrint 2025/2010`, `2025/2046`, `ECCC 2026/237`) and must remain benchmark-only. |
| **Fiat-Shamir / QROM Bound** | `securityBits = 128` classical RBR (`whir/params.go`) | 128-bit classical RBR (~64-bit unbounded QROM) | Applies to **all** 128-bit RBR WHIR regimes (`UniqueDecoding` and `Johnson` alike): unbounded QROM Fiat-Shamir loses a square root ($T^2\varepsilon \implies$ ~64-bit query bound). Round-0 PoW (`w/2` Grover penalty) is disabled by default and cannot close this gap. |

**Methodological & Statistical Caveats on the Baseline Table:**
1. **Sign-off gate violation (`W=32` Verifier CV):** [Performance Evaluation](zkatsnark-performance-evaluation.md) mandates **`CV < 10%`**. Current `W=32` verifier CV is **12.1–16.8%** (driven by `panurus#3108`'s `9.77 GB/s` GC churn). Single-run `+14%` deltas inside ~14% CV noise must be re-verified after eliminating the GC bottleneck.
2. **Missing tail & `rate=1` verifier columns:** Reporting only `W=1` P50 and `W=32` throughput hides P95/P99 GC pauses and omits `rate=1` verifier throughput/proof-size penalties (`rate=1` doubles Round-0 queries `138 → 298`).
3. **Profile extrapolation:** The `r20` CPU breakdown was profiled on ARM64 `W=1`; a Sapphire Rapids `W=32` `pprof` is needed to quantify exact L3/DRAM, NUMA, and GC shares at saturation.

---

### 2.2 Path to 2× Prover Performance — NIST SHA-256 First (Low `W=1` Latency & `< 5–8%` CV)

**Hard Reality (High Confidence):** On Sapphire Rapids, BN254 SHA-256 proving (`sha256-compact` $\mu=15$, full `sha256` $\mu=16$) is **mathematically floored** on $\mu$ and already near the AVX-512 IFMA52 / 16-way SHA-256 roofline (~85–90% of CPU-seconds). Neither `Twist & Shout` [ST25], `Lasso` [STW23], high-degree custom gates, `BaseFold`, nor `Jagged PCS` breaks this floor. Meanwhile, **prime small-field WHIR (`Goldilocks`/`KoalaBear`) is empirically falsified for SHA-256** (`goldilocks-r2` trails BN254 by **4.4×–5.0×** due to 16-bit spread halves forcing $\mu+1$ and 256-bit $\mathbb{F}_{p^4}$ `[CFW26]` mask `M`), and **Kestrel** is blocked by no HVZK and slower `1t` verify ([Kestrel Feasibility](zkatsnark-kestrel-feasibility.md)).

#### Priority 1 — SHA-256-Preserving Prover Roadmap (Ordered by Horizon)

1. **Near-Term CPU & 2-Socket NUMA Tuning (`+10–25%` `W=32`, `-10–15%` `W=1`, zero protocol change):**
   - **Pruned flat-bytecode solver DAG (`bn254/solver.go`):** Skips ~30k+ eliminated linear intermediates (**-10–15% `W=1`**, `+3–5%` `W=32`).
   - **Fix 3 NUMA gaps on the 2-socket Sapphire Rapids host (`2 × 8C × 2 SMT`) + `MADV_HUGEPAGE` slabs:** Eliminate cross-NUMA pool stealing (`whir/pool.go:199-205`), add NUMA-local `par` worker pools (`par/par.go:111-155`), replicate `pk.committed` per socket (`bn254/hyperplonk.go:552`), and use 2 MiB hugepages (STLB reach `8 MiB → 2 GiB`; note `fr.Element`/`Digest` are already Go `noscan`, so off-heap `mmap` saves ~0% GC scan CPU and helps via STLB + scavenger jitter only). Projected **`+8–18%` `W=32`** and lower CV on 2-socket bare metal (*devil's advocate:* verify VPC VM vCPU pinning via `numactl --hardware` + `W=32` `pprof` first; `LockOSThread` can hurt `W=1..8` load balance if enabled unconditionally; `MADV_HUGEPAGE` compaction can spike P99).
2. **Medium-Term 2×–5× SHA-256 Prover — GPU / APU Offload or Next-Gen CPU Hardware (Zero Protocol/Circuit Change):**
   - **Unified-Memory GPU/APU (GH200/GB200, MI300A, M4 Max) vs. Discrete PCIe CUDA (`whir/internal/cuda`):** Offloading WHIR RS+Merkle (`whir/gpu.go`) eliminates the ~1.5–4 ms PCIe DMA copy tax on unified-memory APUs (or shards 1 GPU/NUMA node on discrete CUDA to keep `W=32` CV `< 5–8%`).
     - *Devil's Advocate (Amdahl & Security):* **WHIR-only offload hits an Amdahl ceiling of ~1.8–2.2×** end-to-end unless PIOP sumcheck/LogUp-GKR is also offloaded (**4×–10×**). Discrete PCIe CUDA risks `W=32` CV > 10–20% without stream pooling & `SetGPUMinDomainSize` tuning (`1<<16 → 1<<20` regressed Metal `W=10` by `-29.5%`), and copies secret witness `W` and mask `M` into VRAM — mandating single-tenant GPU isolation and non-elidable zeroization on every error/panic path. APUs cost $30k–$40k/node.
   - **128-Core EPYC Turin (Zen 5) / Intel Granite Rapids + Horizontal Scaling:** Existing 84 AMD64 AVX-512 IFMA52 + SHA-NI kernels run out-of-the-box at **2.0–4.0× `W=32..128` throughput** (`< 5%` CV) via 2–4× cores + 12-ch DDR5, and prover throughput scales horizontally across stateless clients/nodes — *caveat:* hardware/horizontal scaling gives only `+10–25%` on single-tx `W=1` latency.
3. **Long-Term 5×–15× CPU-Only NIST SHA-256 Prover + Verifier + Proof Size — Binary-Tower `Binius64` / `FRI-Binius` ([DP24]):**
   - 1-bit / 64-bit word-native binary tower (`VPCLMULQDQ`) eliminates prime-field spread/unspread lookups completely and keeps the `GF(2^128)` mask at 16 B/elem. Literature projection: **5×–15× CPU prover**, **~100–250 KiB proofs**, **~0.5–1.5 ms verify**, L2-resident (`< 3%` CV).
   - *Devil's Advocate:* Multi-quarter full rewrite (drops `gnark` `SparseR1CS`); weak on `poseidon2` / prime-field `MigrationCircuit`; requires designing and formally auditing binary-tower HVZK from scratch.

#### Secondary Alternatives (Only If FIPS 180-4 SHA-256 Is Relaxed)

- **In-Circuit `BLAKE3` / RFC 7693 `BLAKE2s` (Non-Algebraic ARX):** 64 B single block eliminates `sha256-compact`'s 208-bit `TokenType` truncation; tightly fits **$\mu=14$** (**~2×** over `sha256-compact`, **~4×** over full `sha256`) using a `k_T <= 11` nibble-XOR table (e.g., `k_T=10`, `~13.4k` lookups + `~2.0k` bools ≈ `15.5k/16,384` rows; *caveat:* `k_T=12` breaks `rate=1` `uniformTail`, and exact fit is **Medium-Low confidence until compiled**). Breaks SHA-256 wire compatibility.
- **Commitment Switch to `poseidon2` ($\mu=12 \to 11$):** **8×–12× `W=32`**, **~10 ms `W=1`**, rock-solid CV, 2×–3× faster verify — *caveat:* non-NIST algebraic hash with active Gröbner-basis/interpolation cryptanalysis risk.

*(Rejected for interactive low-latency 2×: **CCS folding / `HyperNova` [KS23]** destroys `W=1` latency; **linear-time RAA / `Blaze` [BCFZ24]** relies on conjectured proximity gaps and 16 MiB random permutations that thrash L3/DRAM at `W=32`; **`MaskPool`** gives **0%** steady-state `W=32` throughput while holding live secret masks in un-`mlock`ed RAM; **FPGA/ASIC** has $1M–$10M+ NRE and protocol lock-in.)*

---

### 2.3 Path to 2× End-to-End Verifier Performance (`pqidemix`, Idemix, Local `vk`, Pipeline)

#### Priority 1 — SHA-256-Preserving Verifier & Wire-Format Wins (Apply to ALL Identity Modes)

1. **Local Preprocessed `vk` Codeword (`versionV13`, bounded LRU — High Confidence):**
   - `prepared/prepared.go:167-182` **already compiles `ActionCircuit` and runs `pk.commit()`**, computing the exact 4-poly (`Q, C, S, Q2`) RS codeword (`64 MiB`/arity at $\mu=15, \text{rate}=2$; `128 MiB` at $\mu=16, \text{rate}=2$) and **throwing it away**.
   - Retaining it leaf-interleaved (`[nbLeaves][64]fr.Element`, verified once against `vk.Root`) removes `2,048 B/query` of `vk` leaves (`276.0 KiB` at `rate=2`) + `~34.1–38.4 KiB` of `vk` Octopus co-paths: **`-50.8%` proof size & network ingress** (`610 → ~300 KiB` compact, `627 → ~313 KiB` full `sha256`), **`-32.3% to -33.6%` `whir.verifyBatch` SHA-256 blocks**, **`-50%` `DecodeForVerify`**, and **`-48%` `panurus#3108` copy allocs** (`~4.9 GB/s`) → **`+10–14%` end-to-end `W=32` verifier** (`4,665 → ~5,150–5,350 ops/s`) with **zero soundness, HVZK, or `bindStatementV2` transcript loss** (`bindStatementV2` hashes `roots[0] = vk.Root`, not wire leaves).
   - *Devil's Advocate:* Bound cache to `8–16` hot arities (`1–2 GiB` cap) with wire-included `vk` fallback to prevent variable-arity OOM DoS; stateless light clients require full `v12` proofs.
   - *(Note on WHIR $k_0=3$ folding & salts: once Local `vk` is used, $k_0=3$ saves only `46 KiB` while slowing prover `-7–10%` and requiring new `k=3` assembly — skip. Round-0 salt compression/shrinking breaks BCS hiding or saves 0 SHA-256 blocks — keep `SaltSize = 32`.)*
2. **Adaptive `par.Claim` (`Sig || ZK` + Multi-Input `Sig`) & Cost-Ordered Early-Reject (`validator/validator.go:25-39,124-142`):**
   - `parallelTransferVerify` is currently a blunt global `atomic.Bool` (default `false`) with no `par.Enter()`/`par.Claim()` budget. Replacing it with adaptive `par.Claim` cuts **`W=1` latency by `-30–45%`** (`6.56 → ~3.8–4.5 ms` Idemix; `~8.5 → ~3.5–3.8 ms` `pqidemix` Cold when parallelizing `VerifyCold_0 || VerifyCold_1 || ZK` across 3 cores) while staying 100% flat sequential at `W=32` (`0%` regression, `< 8%` CV).
   - Reordering `validateTransferActionShape` + batched `GetState`/commitment checks *before* `TransferSignatureValidate` yields **10–100× DoS rejection speedup**. (*Devil's advocate:* add hysteresis at mid-`W` to prevent bimodal CV cliffs, and disable speculative ZK overlap under high invalid-tx rates.)
3. **Stability (`W=32` CV `< 8%`):** Land **`panurus#3108`** (primary fix: `9.77 → ~2.5 GB/s` allocs, CV `12–17% → < 8%`); use **`GOGC=400` / `GOMEMLIMIT=8GiB`** as an interim RAM-trading mitigation. **Reject cross-tx batch verification** (violates `W=1` latency, creates CV > 30% invalid-tx fallback cliffs / batch-poisoning DoS, and risks anonymity-set correlation).

#### Track A — True Post-Quantum Anonymous Credentials: PR #40 `pqidemix` vs. Legacy `lazer`

| PQ AnonCred Engine (Sapphire Rapids 32 vCPUs unless noted) | `Identity` (`PresGen`) | `Sign` | `VerifyCold` (Fresh Unlinkable) | `VerifyCached` (Cached `pres`) | Per-Input / 2-Input Wire Size |
|---|---:|---:|---:|---:|---:|
| **PR #40 `pqidemix`** (`feat/identity-pqidemix`, pure-Go + AVX-512IFMA, `CGO_ENABLED=0`, `3s` runs) | **12.6–12.9 ms** (`2,284/s` 32w, CV 45%) | **282 µs** (`97,500/s` 32w, CV 80–105%) | **3.14 ms** (`9,662/s` 32w, **CV 6.0–9.9%**) | **68.5 µs** (`453,834/s` 32w, CV 128%) | **`44,346 B`** (`43.3 KiB`) / **`88.7 KB`** |
| **Legacy `lazer`** (`x/token/services/identity/lazer`, CGO, M1 Max scalar HEXL) | 240.16 ms | 40.29 ms | **68.92 ms** *(est. ~14–23 ms amd64 HEXL)* | N/A (no cache) | `53,367 B` (`52.1 KiB`) / `106.7 KB` |

- **End-to-End 2×2 SHA-256 Transfer with PR #40 `pqidemix` (Cold Unlinkable Spends):**
  - **Epistemic Honesty on `presCache` (`68.5 µs`):** Confirmed verbatim in `identity-pqidemix-performance-design.md:39` — **`presCache` has a `0%` cross-transaction hit rate on fresh unlinkable spends**. It only hits on intra-tx same-pseudonym multi-input spends, same-node endorse→commit re-verification, or linkable pseudonym reuse.
  - **Realistic Cold Budget:** `2 × VerifyCold (6.28 ms)` + `bn254.Verify` (`~2.35 ms` `r22`, `~2.00 ms` w/ Local `vk`) + `panurus#3108` residual (`~0.20 ms`) = **`~8.48–8.83 ms`** → **`~3,300–3,700 ops/s` at `W=32`** (`~3,100–3,300 ops/s` before `panurus#3108`, accounting for SMT contention), and **`~3.5–3.8 ms` `W=1`** with 3-core `par.Claim` (`VerifyCold_0 || VerifyCold_1 || ZK`). That is **~4×–8× faster than unoptimized `lazer`** and within ~20% of classical Shor-broken Idemix (`4,665 ops/s`).
  - *Devil's Advocate on PR #40 `pqidemix`:* Parallel benchmarks ran `3s` (re-verify at mandatory `30s` gate); `VerifyCached` (`127.6%` CV) and `DeserializeSigner` (`167.4%` CV) show high 32w tail variance; Cold-`Verify` CPU DoS (`~0.4 ms` attacker work triggers `3.14 ms` `PresVer`); security relies on `~96C/87Q` ($2\beta$ diff) floor with unproven classical-ROM weak SSE and open QROM SSE for `P2`.
- **Legacy `lazer` (if retained):** Fix 4 verified C/Go bugs (`verifierPoolSize = 4` in `lazer/identity.go:21,130-161`, unpooled `SokVerify` in `anoncreds.c:1854-1890`, per-call CRT rebuild of static `14×75` matrix `A` in `anoncreds.c:529-599,1835-1837`, and per-call 53.4 KB `asn1.Marshal` + 5× `C.malloc` in `identity.go:69`, `anoncreds.go:697-711`) for **2×–5× over current `lazer`**, though PR #40 `pqidemix` already delivers **26.7×** over `lazer` with `CGO_ENABLED=0`.
- **Long-Term Path to `8,000–10,000+ ops/s` True PQ Anonymous Verifier:** Even with `pqidemix`, `2 × 3.14 ms = 6.28 ms` of cold lattice verification caps `W=32` at `~3,700 ops/s`. Breaking past `8,000+ ops/s` requires either:
  1. **In-circuit Merkle credential accumulator inside `ActionCircuit`** (`~2.0–2.5 ms` / `~9,000–12,000 ops/s` total verify, `0 B` external sigs, `<1 µs` interactive auditor check) — viable under **future `Binius64`/`FRI-Binius` for NIST SHA-256** (on BN254, pure `sha256` Merkle creds blow up to $\mu=18\text{–}19$, 8×–16× slower; only `poseidon2` fits $\mu=14\text{–}16$ today, with global Merkle path-sync and epoch-revocation trade-offs); OR
  2. **One-time issuer-signed NIST `ML-DSA-44`/`FN-DSA-512` certs** (`~2.8 ms` `W=1`, `~8,500–11,000 ops/s` `W=32`, zero circuit changes) — *only if* the deployment threat model accepts **issuer-linkable, public/validator-unlinkable** privacy (common in regulated CBDCs, weaker than full issuer-blindness).

#### Track B — Classical Idemix + PQ-ZKAT (`r20` `4,083 ops/s` → `r22` `4,665 ops/s`)

Strict Amdahl math over `r20` (`idemix.Signature.ver` 30.8%, `fastBN254NymVerifier` 15.6%, `bn254.Verify` 43.7%, `panurus#3108` 9.8%; $T_{r22} = 0.876\,T_{r20}$):
- Combining `r22` + Local `vk` + `panurus#3108` + fast BN254 `idemix.Signature.ver` (50–65% cut) yields **~6,800–7,900 ops/s** (`1.67×–1.94×` of `r20`, `1.46×–1.69×` of `r22`) — approaching, but still just shy of, a full 2× (`8,165 ops/s` vs. `r20` / `9,330 ops/s` vs. `r22`).
- Clearing `8,165+ ops/s` additionally requires **asymmetric WHIR `rate=2 → rate=3`** (`+12–18%` verify, `-29%` proof size, `~2×` slower prover), **non-Idemix owner auth** (`X.509` / `ML-DSA-44` → `~9,000–11,200 ops/s`, forfeiting unlinkability), or **block-level batched BN254 pairing/MSM verification**.

---

### 2.4 System-Level Network Ingress Wall & Local `vk` Relief

Single-node in-memory CPU benchmarks omit wire ingress. Because `PairedGate=true` commits **4** preprocessed polynomials in `vk.Root` (`bn254/hyperplonk.go:817-821`), each Round-0 query carries `3,136 B` of leaves+salts before Merkle co-paths — **50.1–55.4% of which is eliminated by Local `vk` (`versionV13`)**:

| BN254 SHA-256 Workload (`Johnson`, `PairedGate`, `NativeLookups`) | Queries ($t_0,t_1,t_2,t_3$) | Octopus Proof (`r22`) | Octopus + **Local `vk` (`v13`)** | Raw Ingress @ `4,665 ops/s` (`r22` → **`v13`**) | Raw Ingress @ `8,500 ops/s` (`r22` → **`v13`**) |
|---|---|---:|---:|---:|---:|
| **`sha256-compact` ($\mu=15$), `rate=2`** | `138, 53, 33, 24` | ~610 KiB | **~300 KiB (-50.8%)** | 23.3 Gbps → **11.5 Gbps** | 42.5 Gbps → **20.9 Gbps** |
| **Full `sha256` ($\mu=16$), `rate=2`** | `138, 53, 33, 24` | ~627 KiB | **~313 KiB (-50.1%)** | 24.0 Gbps → **12.0 Gbps** | 43.7 Gbps → **21.8 Gbps** |
| **`sha256-compact` ($\mu=15$), `rate=1`** | `298, 67, 38, 26` | ~1,175 KiB | **~524 KiB (-55.4%)** | 44.9 Gbps → **20.0 Gbps** | 81.8 Gbps → **36.5 Gbps** |
| **Full `sha256` ($\mu=16$), `rate=1`** | `298, 67, 38, 26` | ~1,207 KiB | **~547 KiB (-54.7%)** | 46.1 Gbps → **20.9 Gbps** | 84.1 Gbps → **38.1 Gbps** |
| *Reference: `sha256-compact` ($\mu=15$), `rate=3`* | `90, 44, 29, 22` | *~435 KiB* | ***~225 KiB (-48.3%)*** | *16.6 Gbps → **8.6 Gbps*** | *30.3 Gbps → **15.7 Gbps*** |

Adding 2× `pqidemix` signatures (`+88.7 KB/tx`, or `+106.7 KB/tx` for `lazer`) brings `rate=2` `v13` tx payload to `~396 KB` (`~15.1 Gbps` at `4,665 ops/s`). **Consensus/Proof DA Separation** (ordering ~300 B headers in BFT consensus and streaming heavy proofs out-of-band) removes the consensus leader fanout bottleneck; note cross-tx proof deduplication saves **0%** (salted/randomized proofs), so full validators still require Local `vk` + 25–50 GbE NICs (or sharded validation / future `Binius64` ~100–250 KiB proofs).

---

### 2.5 Epistemic Humility & Devil's-Advocate Decision Matrix (SHA-256 First)

| Priority & Lever | Evidence Basis | `W=1` Latency | `W=32` Throughput | CV / Stability | Confidence | Strongest Devil's-Advocate Objection |
|---|---|---:|---:|---|:---:|---|
| **P1 (SHA): Local `vk` codeword (`versionV13`, LRU)** | Verified code (`prepared.go:167`) + exact wire math | **`-10–15%`** *(verify)* | **`+10–14%`** *(verify)*, **`-50.8%` BW** | **Win** (`-48%` copy allocs) | **High** | `64–128 MiB`/arity RAM requires bounded LRU to stop multi-arity OOM DoS; light clients need full `v12` proofs. |
| **P1 (SHA): Upstream `panurus#3108` zero-copy** | Measured (`r20` alloc profile: 9.8% CPU, 74.2% allocs) | `-5–10%` | **`+15–25%`** *(verify)* | **Major win** (`12–17% → <8%`) | **High** | Requires upstream `panurus` PR (interim: `GOGC=400`/`GOMEMLIMIT=8GiB` trades RAM). |
| **P1 (SHA): Adaptive `par.Claim` (`Sig\|\|ZK` + multi-in `Sig`) + Early-Reject** | Verified code (`validator.go:124`) | **`-30–45%`** (`~3.5–4.5 ms`) | **0% regression**; 10–100× DoS | **Flat `<8%`** at `W=32` | **High** | Bimodal CV cliff at mid-`W` without hysteresis; speculative ZK wastes CPU under sig-spam DoS. |
| **P1 (SHA+PQ): Integrate PR #40 `pqidemix` + `ML-DSA-44` Issuer/Auditor** | Measured Sapphire Rapids (`3s`, `CGO_ENABLED=0`) | `~3.5–3.8 ms` *(3-core)* / `~8.5 ms` *(1t)* | **`~3.3–3.7k ops/s`** *(26.7× vs `lazer`)* | Cold `6–9.9%`; Cached `128%` | **High** *(vs `lazer`)* / **Med** *(32w e2e)* | `presCache` = **0% hit** on fresh unlinkable spends; re-verify at `30s`; `96C/87Q` $2\beta$ diff floor; unproven ROM / open QROM SSE; Cold-`Verify` DoS. |
| **P1 (SHA): Pruned solver DAG + 2-socket NUMA fixes + `MADV_HUGEPAGE`** | Code audit (`solver.go`, `pool.go`, `par.go`) + `2×8×2` host | **`-10–15%`** *(prover)* | **`+10–20%`** *(prover, 2-sock)* | **Lower CV** (fewer TLB/page faults) | **Medium** | Verify VPC vCPU pinning (`numactl`) first; `LockOSThread` can hurt `W=1..8`; THP compaction can spike P99; nowhere near 2×. |
| **P1 (SHA): Unified-Memory GPU/APU (GH200/MI300A) or Multi-GPU CUDA** | M1 Max Metal (`2.7×`) + Amdahl calc | **`-40–65%`** *(prover)* | **`1.8–2.2×`** *(WHIR-only)* / **`4–10×`** *(+PIOP)* | `<5–8%` *(APU/sharded)*; **high risk** *(1 PCIe GPU)* | **High** *(bounds)* / **Med** *(kernels)* | WHIR-only offload caps at `~2×` end-to-end; hurts `W=1` verifier; single-tenant VRAM hygiene mandatory; $30k–$40k APU TCO. |
| **P1 (SHA): 128C EPYC Turin (Zen 5) / Granite Rapids** | 84 AMD64 IFMA52 kernels compatible | `+10–25%` | **`2.0–4.0×`** *(prover & verify)* | **Flat `<5%`** | **High** | Vertical core/memory scaling, not per-core algorithmic speedup; does not cut `W=1` latency by 2×. |
| **P1 (SHA, Long-Term): Binary-tower `Binius64` / `FRI-Binius` ([DP24])** | Theoretical / Literature | **`-75–90%`** (<10 ms) | **`5×–15×`** CPU prover; ~100–250 KiB | **Low** (L2-resident) | **Medium** | Multi-quarter full rewrite (drops `gnark`); weak on `poseidon2`; binary-tower HVZK must be designed & audited from scratch. |
| **P2 (Non-SHA): In-circuit `BLAKE3` / `BLAKE2s` ($\mu=14$, `k_T<=11`)** | First-principles lookup/bool audit | **`-45–50%`** *(prover)* | **`~2×`** *(compact)* / **`~4×`** *(full)* | **Low** (`<3%`) | **Med-Low** *(uncompiled)* | Non-NIST; breaks SHA-256 note wire compat; tight ~900-row margin at $\mu=14$ (`k_T=10` needed for `rate=1`). |
| **P2 (Non-SHA): `poseidon2` ($\mu=12\to 11$) ± In-circuit Merkle creds** | Measured (M1 Max `16 ms`) + exact SCS | **`-75–80%`** (~10–20 ms) | **`8×–12×`** prover; **`~10k ops/s`** verify | **Very Low** (`<6%`) | **High** | Non-NIST algebraic hash (active cryptanalysis); Merkle cred tree adds global root sync & epoch-revocation ops. |
| **Rejected: Prime small-field WHIR (`Goldilocks`/`KoalaBear`), `Kestrel`, Cross-tx batching / `HyperNova`** | **Measured** (`goldilocks-r2`, `2026-3585.pdf`) + arch | **Regression** | **Regression** *(or kills `W=1`)* | **High risk** *(batching >30% CV)* | **High** | `Goldilocks` 4.5–5× slower on SHA-256; `Kestrel` non-ZK + 3–7× slower `1t` verify; batching/folding violates `W=1` latency, CV & anonymity. |

---

### 2.6 Non-Negotiable Security & Privacy Invariants for 2× Work

1. **Zero-Knowledge & Blinding:** Never drop, shrink, or defer `[CFW26]` mask `M` or relax `uniformTail` blinding (`bn254/hyperplonk.go:539-550`); never reuse a `MaskSeed`; keep `MaskPool` disabled by default (`defaultMaskPoolCapacity = 0`) to avoid persistent un-`mlock`ed secret residency.
2. **Soundness:** Never deploy `hyperplonk-capacity` in production or relax `whir.Params.Check()` below 128-bit classical RBR / `w/2` Grover-budgeted PoW.
3. **Honest PQ Claims:** Never claim "128-bit post-quantum security" while using Shor-broken Idemix/ECDSA, `sha256-compact` (104-bit classical / 69.3-bit quantum `TokenType`), 2-row Lazer $\mathbf{A}_{\mathrm{com}}$ (~71-bit quantum core-SVP), or unbounded QROM Fiat-Shamir (~64-bit) without explicit caveats.
4. **Verifier & Cache Safety:** Never skip `RootCache` co-path byte comparisons in `verifyOctopusTree` / `verifyOctopusClimb16`; bind protocol options in `PublicParams` and deprecate legacy proof versions (`v6`–`v11`) once `v12` stabilizes to prevent slow-path DoS amplification; replace `cachedX509Deserializer`'s full `clear()` flush (`driver/deserializer.go:433-435`) with LRU/bounded eviction.
5. **GPU & Memory Hygiene:** Never place secret witness `W` or mask `M` in un-wiped public pools (`putPublicFrSlice`) or multi-tenant GPU VRAM; mandate single-tenant GPU isolation and non-elidable zeroization on every error/panic path for any CUDA backend.
6. **Anonymity Isolation:** Never introduce cross-transaction verifier caching or cross-transaction proof/signature batching without formal anonymity-set preservation and invalid-tx DoS isolation proofs.
7. **Statistical Gate:** Fix `panurus#3108` (and collect a Sapphire Rapids `W=32` `pprof`, `numactl --hardware` NUMA pinning check, and `30s` end-to-end `pqidemix` + `zkatsnark` sweeps) before signing off on further verifier micro-optimizations (`CV < 10%` mandatory).

---

## 3. Hard Walls & Soundness Invariants

- **`sha256-compact` $\mu = 15$ is a hard floor on BN254:** Exact compiled stats: `47,640` SCS (`bool=4,823`, `otherQuad=20`, `linear=42,797`), `16,480` lookup queries, `7,928` table entries (`unspread_even_k6=4,096`, `spread_w11=2,048`, `w10=1,024`, `w9=512`, `w3..w7=248`). $\mu = 14$ ($16{,}384$ rows) is blocked by: (1) `16,480 > 16,384` queries (at most 1 `(Key, Val)` per row in `(a, b, c)`), (2) `k_T <= mu - 2 = 12` ($\le 4{,}096$ entries) + `uniformTail = 0` at $k_T=13$, while shrinking $K=6 \to 5$ pushes queries to `~19k–19.9k`, and (3) lookups saturate all `(a, b)` slots needed by `4,823` bool + `20` quad gates. Doubling columns 4→8 at $\mu=14$ keeps $8\cdot 2^{14} = 2^{17}$ (0× WHIR gain).
- **Full `sha256` $\mu = 16$ is a hard floor on BN254:** 10 SHA-256 blocks require `~31.7k–32.1k` queries even at `K=6` (`k_T=13`), impossible to pack into $\mu = 15$ ($32{,}768$ rows). Exceeding `sha256-compact`'s `210 ops/s` on full `sha256` requires **GPU/APU offload** or **binary-tower `Binius64` / `FRI-Binius`** (prime small-field WHIR `Goldilocks` was empirically falsified on SHA-256 by `goldilocks-r2`).
- **BN254 CPU-only prover cannot double `r20` `sha256-compact`:** ~81% of CPU is already AVX-512 IFMA52 + 16-way AVX-512F SHA-256 RS+Merkle across `W` and `M`. Remaining CPU-only headroom is ~10–25% (solver DAG + 2-socket NUMA). Reaching 2× on NIST SHA-256 requires **GPU/APU offload**, **128C EPYC Turin / Granite Rapids**, or **binary-tower `Binius64` / `FRI-Binius`** (or relaxing FIPS 180-4 SHA-256 to `BLAKE3`/`poseidon2`; CCS folding `HyperNova` [KS23] trades away low `W=1` latency).
- **Verifier Amdahl cap:** `bn254.Verify` is only **~43.7%** of `VerifyTokenRequestFromRaw`; even `0 ms` ZK verify caps speedup at **$1.78\times$** without fixing `idemix.Signature.ver` (~30.8%) and `panurus#3108` (~9.8% CPU, 74.2% allocs).
- **`[CFW26]` ZK mask `M` invariants:** (1) Dropping `M`, shrinking `M` to low degree, or masking only Round 1 ($f_1$) **breaks HVZK or Round-0 folding consistency** ($\text{fold}(W,\alpha) = f_1$). (2) `MaskPool` lowers burst `W=1` latency (-25–35%) but gives **0% steady-state `W=32` throughput** (same cores refill masks).
- **Zero-fork `gnark v0.16.5` / `gnark-crypto v0.22.1` facts:** No fork is ever needed. Upstream already ships `frontend.CompileU32` / `CompileU64W1`, generic `scs.NewBuilder`, `constraint/koalabear.SparseR1CS`, `koalabear/extensions.{E2,E4,E6}` (`E6` = 186-bit clears 128-bit `UniqueDecoding`), and `field/goldilocks/extensions.E2`. Caveat: `scs.NewBuilder[constraint.U64W1]` only implements `mamabear` (49-bit) upstream, and `goldilocks` lacks `E4`, so 128-bit `Johnson` needs either local `koalabear` `E7` (217-bit) or local `goldilocks` `E4` + `U64W1` builder. Keeping the exact single-wire BN254 `ActionCircuit` mathematically fixes the field to $\ge 254$ bits.
- **Other hard invariants / deferred low-ROI items:**
  - `RootCache`-aware Octopus verifier **must** byte-compare every expected wire co-path digest against cached nodes (skipping breaks cache-invariance).
  - Keep `defaultGPUMinDomainSize = 1<<16` (raising to `1<<20` regresses 10-worker Metal `sha256-compact` by -29.5%).
  - Deferred on BN254: Joint `(W, M)` tree (conflicts with `MaskPool`), 3-col permcheck (~15–20% GKR only), high-degree custom gates (0× on 2×2 `poseidon2` due to `minRows`), sparse-selector sumcheck [BDT25] (~1–3%).

---

## 4. Sapphire Rapids Scaling Plots

### `sha256-compact` Evolution (`0a1c9fa` → `r22`)

![Prover rate=1 scaling vs. W across optimization phases](images/zkatsnark-amd64-prover-rate1-w-scaling.png)

![Prover rate=2 scaling vs. W across optimization phases](images/zkatsnark-amd64-prover-rate2-w-scaling.png)

![Verifier rate=2 scaling vs. W across optimization phases](images/zkatsnark-amd64-verifier-rate2-w-scaling.png)

### Full `sha256` (`f5fdbb9` → `r22`) vs. `sha256-compact` (`r20` / `r22`)

![Full sha256 vs sha256-compact prover rate=1 scaling](images/zkatsnark-amd64-sha256-full-prover-rate1-w-scaling.png)

![Full sha256 vs sha256-compact prover rate=2 scaling](images/zkatsnark-amd64-sha256-full-prover-rate2-w-scaling.png)

![Full sha256 vs sha256-compact verifier rate=2 scaling](images/zkatsnark-amd64-sha256-full-verifier-rate2-w-scaling.png)

### Goldilocks $\mathbb{F}_{p^4}$ (`goldilocks-r1` → `goldilocks-r2`, archived at `archive/goldilocks-r2`) vs. BN254 Reference

![Goldilocks vs BN254 prover rate=1 scaling](images/zkatsnark-amd64-goldilocks-prover-rate1-w-scaling.png)

![Goldilocks vs BN254 prover rate=2 scaling](images/zkatsnark-amd64-goldilocks-prover-rate2-w-scaling.png)

![Goldilocks vs BN254 verifier rate=2 scaling](images/zkatsnark-amd64-goldilocks-verifier-rate2-w-scaling.png)

*Regeneration:* `uv run --with matplotlib python3 x/token/core/zkatsnark/scripts/plot_amd64_scaling.py` (see [Performance Evaluation §6](zkatsnark-performance-evaluation.md#6-reproducing-intel-xeon-sapphire-rapids-amd64-benchmarks-regenerating-plots)).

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
| **`r21`** (Full `sha256` $\mu=17\to 16$ `PairedGate`) | Unified native LogUp-GKR SHA-256 on `K=6` (`k_T=13`, `7,928` entries), eliminated redundant 254-bit decompositions (`decomposeFullFieldWords` + cached `TokenType` + constant `v + Δ` prefix + `skipValueRangeCheck`), linear-batched `bindUnusedSpreadLimbs` (`circuit/gadgets/sha256_native_lookup.go`, `hash.go`, `action.go`). | Full `sha256` (`bits=64`): `rate=1` `W=32` **108.62 ops/s** (**2.12×**, `W=1` **63.88 ms**, CV 2.14%); `rate=2` `W=32` **79.03 ops/s** (**2.22×**, `W=1` **68.19 ms**, CV 1.81%); Verifier `W=32` **4,054.24 ops/s** (+8.8%). |
| **`r22`** (16-way AVX-512F `Octopus` + `versionV12` Batched Statement) | 16-way AVX-512F `verifyOctopusClimb16` (`whir/merkle.go`, `whir/sha256_amd64.go`), single-absorb `bindStatementV2` (`whir/whir.go`, `bn254/marshal.go` `versionV12`, `ProofDecoder` reset), `SetHyperPlonkDefaultMaxFinalVars` + `SetHyperPlonkBatchedStatement` + A/B harness flags. | `sha256-compact` (`v12+Octopus`): Verifier `W=32` **4,665.0 ops/s (+14.2%)**, `W=1` **6.56 ms**; Prover `rate=1/2` **208.9 / 159.0 ops/s**. Full `sha256` (`v12+Octopus`): Verifier `W=32` **4,565.3 ops/s (+12.6% vs. `r21`)**, `W=1` **6.67 ms**; Prover `rate=1/2` **107.9 / 79.3 ops/s** (`W=1` **62.9 / 67.6 ms**). |

---

## 6. Bibliography

- **[ACFY25]** Arnon, Chiesa, Fenzi, Yogev. *WHIR: Reed–Solomon Proximity Testing with Super-Fast Verification.* EUROCRYPT 2025 / [ePrint 2024/1586](https://eprint.iacr.org/2024/1586).
- **[BCFZ24]** Brehm, Chen, Fisch, Zeilberger. *Blaze: Fast SNARKs from Interleaved RAA Codes.* [ePrint 2024/1609](https://eprint.iacr.org/2024/1609).
- **[BCS16]** Ben-Sasson, Chiesa, Spooner. *Interactive Oracle Proofs.* TCC 2016 / [ePrint 2016/116](https://eprint.iacr.org/2016/116).
- **[BBHR18]** Ben-Sasson, Bentov, Horesh, Riabzev. *Scalable, Transparent, and Post-Quantum Secure Computational Integrity.* [ePrint 2018/046](https://eprint.iacr.org/2018/046).
- **[BDT25]** Bagad, Domb, Thaler. *Speeding Up Sum-Check Proving.* [ePrint 2025/1117](https://eprint.iacr.org/2025/1117).
- **[CBBZ23]** Chen, Bünz, Boneh, Zhang. *HyperPlonk: Plonk with Linear-Time Prover and High-Degree Custom Gates.* EUROCRYPT 2023 / [ePrint 2022/1355](https://eprint.iacr.org/2022/1355).
- **[CFW26]** Chiesa, Fenzi, Weissenberg. *Zero-Knowledge Polynomial Commitments from Proximity Testing.* [ePrint 2026/391](https://eprint.iacr.org/2026/391).
- **[DP24]** Diamond, Posen. *Polylogarithmic Proofs for Multilinears over Binary Towers (FRI-Binius).* [ePrint 2024/504](https://eprint.iacr.org/2024/504).
- **[KS23]** Kothapalli, Setty. *HyperNova: Recursive Arguments for Customizable Constraint Systems.* CRYPTO 2024 / [ePrint 2023/573](https://eprint.iacr.org/2023/573).
- **[ST25]** Setty, Thaler. *Twist and Shout: Faster Memory Checking Arguments via One-Hot Addressing and Increments.* [ePrint 2025/105](https://eprint.iacr.org/2025/105).
- **[STW23]** Setty, Thaler, Wahby. *Unlocking the Lookup Singularity with Lasso.* EUROCRYPT 2024 / [ePrint 2023/1216](https://eprint.iacr.org/2023/1216).
