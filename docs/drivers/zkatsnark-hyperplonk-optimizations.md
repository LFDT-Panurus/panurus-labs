# ZKAT-SNARK HyperPlonk + WHIR: Performance Optimization Study

> **Scope:** Prover throughput/latency, verifier throughput/latency, CV stability, and proof size for in-tree BN254
> HyperPlonk + WHIR (`x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk`).
> **Mandatory benchmarking protocol:** [ZKAT-SNARK Performance Evaluation](zkatsnark-performance-evaluation.md).
> **Architecture & circuits:** [ZKAT-SNARK Driver](zkatsnark.md).

**Quick Map:**
[Baseline](#baseline) ·
[1. Pending Work](#1-pending-work-priorities) ·
[2. Hard Walls & Invariants](#2-hard-walls-soundness-invariants) ·
[3. Scaling Plots](#3-sapphire-rapids-scaling-plots) ·
[4. Implemented History](#4-implemented-history-0a1c9fa-r20) ·
[5. Bibliography](#5-bibliography)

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

### Empirical `r20` Hotspots (ARM64 `W=1` diagnostic profile; structural split holds on `amd64`)

- **Prover (`rate=2`):** WHIR Round-0 RS+Merkle (`W` + `M` mask) **~81%** · WHIR opening/evals **~11%** · PIOP **~5%** · Witness solver **~2–10%** (~12–15 ms serial on Sapphire Rapids `W=1`).
- **Verifier (`VerifyTokenRequestFromRaw`, `rate=2`):**
  - `TransferSignatureValidate` **~46.5%** = `idemix.Signature.ver` (**~30.8%**) + `fastBN254NymVerifier` (**~15.6%**).
  - `TransferZKValidate` (`bn254.Verify`) **~43.7%** = `whir.verifyBatch` (**~26.0%**: `checkQueriesWithScratch` 47%, `bindStatementWithBuf` 21% / ~2,888 SHA-256 calls, `evalEqPowPrecomp`+`fr.Mul` 21%) + `piop.VerifyWithScratch` (**~12.2%**) + decode/`ActionHash`/`vk.digest` (**~5.5%**).
  - Upstream `VerifyTokenRequestFromRaw` **~9.8%** CPU, **74.2% of heap allocs** (`9.77 GB/s` at `W=32`, 3× request copies — [panurus#3108](https://github.com/LFDT-Panurus/panurus/issues/3108)).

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
- [ ] **Accelerate/replace `idemix.Signature.ver` (~30.8% of total verify)** (`driver/deserializer.go`): zero-alloc BN254 `MultiExp`/`fastsha256` fast path (**+15–25%**, combined **~1.6×–1.8×**), or non-pairing owner identities X.509/Lazer (**+40%**, combined **~1.9×–2.2×** / `7,700–9,000 ops/s`).

### 1C. Remaining BN254 CPU, GPU & Tooling Items

- [ ] **Reclaim $k_Q = 15 \to 14$ on `sha256-compact`** (`circuit/gadgets/sha256_native_lookup.go`): convert `spread_w3` (`355` queries) to `ToBinary(3)` to drop queries `16,480 → 16,125` (below `16,378` cutoff); verify prefix fits `8,188` pairs under `splitSuffix` (**~2–4%** prover/verifier).
- [ ] **Pruned flat-bytecode solver DAG** (`bn254/solver.go`): skip ~30k+ linear intermediates eliminated by `packer.go` (**~10–15%** `W=1` latency, **~3–5%** `W=32`).
- [ ] **CUDA GPU backend** (`whir/internal/cuda`, scaffolded): **2×–5×** `W=32` prover (`W=1` ~15–22 ms) on NVIDIA GPU with zero protocol/circuit change; tune offload threshold across `W=1..NumCPU` to keep CV `< 10%`.
- [ ] **ARM64 fused `sha256TwoLeaves16Asm`** (`whir/sha256_arm64.s`): +15–25% ARM64 CPU leaf hashing.
- [ ] **Adopt upstream benchmark metrics** ([panurus#3100](https://github.com/LFDT-Panurus/panurus/issues/3100)) once merged.

### 1D. Next-Gen Post-Quantum PCS (4×–15× CPU Prover, 2×–3× Verifier — Multi-Month, Zero `gnark` Fork)

| PCS Family | Prover vs. `r20` BN254 | Proof Size | PCS Verifier | `W=32` CV | Trade-Offs |
|---|---:|---:|---:|---|---|
| **Small-field WHIR (`Goldilocks` $\mathbb{F}_p^4$, opt-in `hyperplonk-goldilocks*` — `goldilocks-r2` optimized)** | **Sapphire Rapids (`goldilocks-r2`, `hyperplonk-goldilocks-johnson`, `native_lookups`, `30s`/step):** `sha256-compact` ($\mu=16$, `PairedGate`) `W=1` **`202.3 ms`** / **`219.9 ms`**, `W=32` **`44.85`** / **`35.53 ops/s`** (**16.3× / 12.0×** vs. `r1`); full `sha256` ($\mu=17$, `PairedGate`) `W=1` **`315.2 ms`** / **`350.1 ms`**, `W=32` **`21.84`** / **`16.20 ops/s`** (**24.3× / 17.1×** vs. `r1`). *(All `W=1..32` prover CV `1.9–6.6%`, `44–82 MB/op`, 0% error rate.)* | **~285 KiB** (`poseidon2` 2×2), **~379–413 KiB** (`sha256*`) | **Sapphire Rapids `rate=2`:** `sha256-compact` **`12.32 ms`** (`W=32` **`2,096.7 ops/s`**, 5.8× vs. `r1`, CV `3.1–8.6%` `W=1..24`), full `sha256` **`12.80 ms`** (`W=32` **`2,033.8 ops/s`**, 33.7× vs. `r1`, CV `3.5–7.9%` `W=1..24`) | `W=32` prover CV `2.5–6.6%`; verifier `W=1..24` CV `< 9%` | Implemented opt-in (`Curve = ecc.UNKNOWN`, zero `gnark` fork) with `M2+M3` `PairedGate`, single-`MULQ` `e4_amd64.s`, 8-wide AVX-512F Goldilocks FFT + SoA `E4` `gvec`, 16-way AVX-512F SHA-256 Merkle, grouped col-stride WHIR evals, O(1) codeword shift lookups, parallel AES-256-CTR mask/salt PRNG, GC-surviving slab pools, and flat-arena `UnmarshalProof`. **Key empirical finding on SHA-256:** still behind `r20` BN254 (`210.9`/`158.1` compact, `51.3`/`35.6` full) due to two structural prime-small-field costs: (1) 64-bit Goldilocks cannot sum three 32-bit spread words without overflowing $p$, forcing 16-bit spread halves (1.5× more queries/gates, $\mu=16$ vs. BN254's $\mu=15$), and (2) `[CFW26]` HVZK mask `M` + folded WHIR/PIOP sumchecks must run in 256-bit $\mathbb{F}_{p^4}$ (same 32 B/elem as BN254, 9 base muls per `E4.Mul`). Beating `r20` BN254 by **5×–15×** on SHA-256 requires **binary-tower `FRI-Binius`** (1-bit witness, zero spread lookups). |
| **Binary-tower `FRI-Binius` ([DP24])** *(best for SHA-256)* | **5×–15×** | **~100–200 KiB** | **~0.5–1.2 ms** | **Excellent** (1-bit witness) | Eliminates spread/unspread lookups; weak for algebraic hashes (`poseidon2`/`pedersen`); full PCS + PIOP + circuit rewrite. |
| **Lattice PCS (`Greyhound` / `LaBRADOR` / `Neo`)** | **2×–5×** (NTT, no `M` FFT) | **~30–60 KiB** | **~4–12 ms** ($O(\sqrt{N})$) | **Very good** | Requires bounded-norm small-integer witnesses (no native 254-bit wires); harder norm-soundness / side-channel audit. |
| **Linear-time RAA (`Blaze` [BCFZ24], over BN254)** | **2×–3×** (add-only $O(N)$) | **~200–350 KiB** | **~1.5–3.0 ms** | **Risky** (random perms over 16 MiB) | Keeps BN254 `ActionCircuit`, but relies on conjectured RAA proximity gaps. |

---

## 2. Hard Walls & Soundness Invariants

- **`sha256-compact` $\mu = 15$ is a hard floor on BN254:** Exact compiled stats: `47,640` SCS (`bool=4,823`, `otherQuad=20`, `linear=42,797`), `16,480` lookup queries, `7,928` table entries (`unspread_even_k6=4,096`, `spread_w11=2,048`, `w10=1,024`, `w9=512`, `w3..w7=248`). $\mu = 14$ ($16{,}384$ rows) is blocked by: (1) `16,480 > 16,384` queries (at most 1 `(Key, Val)` per row in `(a, b, c)`), (2) `k_T <= mu - 2 = 12` ($\le 4{,}096$ entries) + `uniformTail = 0` at $k_T=13$, while shrinking $K=6 \to 5$ pushes queries to `~19k–19.9k`, and (3) lookups saturate all `(a, b)` slots needed by `4,823` bool + `20` quad gates. Doubling columns 4→8 at $\mu=14$ keeps $8\cdot 2^{14} = 2^{17}$ (0× WHIR gain).
- **Full `sha256` $\mu = 16$ is a hard floor on BN254:** 10 SHA-256 blocks require `~31.7k–32.1k` queries even at `K=6` (`k_T=13`), impossible to pack into $\mu = 15$ ($32{,}768$ rows). Exceeding `sha256-compact`'s `210 ops/s` on full `sha256` requires **CUDA GPU** or **Small-Field WHIR / `FRI-Binius`**.
- **BN254 CPU-only prover cannot double `r20` `sha256-compact`:** ~81% of CPU is already AVX-512 IFMA52 + 16-way AVX-512F SHA-256 RS+Merkle across `W` and `M`. Remaining CPU-only headroom is ~10–20%. Reaching 2× requires **CUDA**, **`poseidon2`** ($\mu=12\to 11$, 8×–12× faster), **Small-Field WHIR / `FRI-Binius`**, or **CCS folding** (HyperNova [KS23], trades latency for batch throughput).
- **Verifier Amdahl cap:** `bn254.Verify` is only **~43.7%** of `VerifyTokenRequestFromRaw`; even `0 ms` ZK verify caps speedup at **$1.78\times$** without fixing `idemix.Signature.ver` (~30.8%) and `panurus#3108` (~9.8% CPU, 74.2% allocs).
- **`[CFW26]` ZK mask `M` invariants:** (1) Dropping `M`, shrinking `M` to low degree, or masking only Round 1 ($f_1$) **breaks HVZK or Round-0 folding consistency** ($\text{fold}(W,\alpha) = f_1$). (2) `MaskPool` lowers burst `W=1` latency (-25–35%) but gives **0% steady-state `W=32` throughput** (same cores refill masks).
- **Zero-fork `gnark v0.16.5` / `gnark-crypto v0.22.1` facts:** No fork is ever needed. Upstream already ships `frontend.CompileU32` / `CompileU64W1`, generic `scs.NewBuilder`, `constraint/koalabear.SparseR1CS`, `koalabear/extensions.{E2,E4,E6}` (`E6` = 186-bit clears 128-bit `UniqueDecoding`), and `field/goldilocks/extensions.E2`. Caveat: `scs.NewBuilder[constraint.U64W1]` only implements `mamabear` (49-bit) upstream, and `goldilocks` lacks `E4`, so 128-bit `Johnson` needs either local `koalabear` `E7` (217-bit) or local `goldilocks` `E4` + `U64W1` builder. Keeping the exact single-wire BN254 `ActionCircuit` mathematically fixes the field to $\ge 254$ bits.
- **Other hard invariants / deferred low-ROI items:**
  - `RootCache`-aware Octopus verifier **must** byte-compare every expected wire co-path digest against cached nodes (skipping breaks cache-invariance).
  - Keep `defaultGPUMinDomainSize = 1<<16` (raising to `1<<20` regresses 10-worker Metal `sha256-compact` by -29.5%).
  - Deferred on BN254: Joint `(W, M)` tree (conflicts with `MaskPool`), 3-col permcheck (~15–20% GKR only), high-degree custom gates (0× on 2×2 `poseidon2` due to `minRows`), sparse-selector sumcheck [BDT25] (~1–3%).

---

## 3. Sapphire Rapids Scaling Plots

### `sha256-compact` Evolution (`0a1c9fa` → `r22`)

![Prover rate=1 scaling vs. W across optimization phases](images/zkatsnark-amd64-prover-rate1-w-scaling.png)

![Prover rate=2 scaling vs. W across optimization phases](images/zkatsnark-amd64-prover-rate2-w-scaling.png)

![Verifier rate=2 scaling vs. W across optimization phases](images/zkatsnark-amd64-verifier-rate2-w-scaling.png)

### Full `sha256` (`f5fdbb9` → `r22`) vs. `sha256-compact` (`r20` / `r22`)

![Full sha256 vs sha256-compact prover rate=1 scaling](images/zkatsnark-amd64-sha256-full-prover-rate1-w-scaling.png)

![Full sha256 vs sha256-compact prover rate=2 scaling](images/zkatsnark-amd64-sha256-full-prover-rate2-w-scaling.png)

![Full sha256 vs sha256-compact verifier rate=2 scaling](images/zkatsnark-amd64-sha256-full-verifier-rate2-w-scaling.png)

### Goldilocks $\mathbb{F}_{p^4}$ (`goldilocks-r1` → `goldilocks-r2`) vs. BN254 Reference

![Goldilocks vs BN254 prover rate=1 scaling](images/zkatsnark-amd64-goldilocks-prover-rate1-w-scaling.png)

![Goldilocks vs BN254 prover rate=2 scaling](images/zkatsnark-amd64-goldilocks-prover-rate2-w-scaling.png)

![Goldilocks vs BN254 verifier rate=2 scaling](images/zkatsnark-amd64-goldilocks-verifier-rate2-w-scaling.png)

*Regeneration:* `uv run --with matplotlib python3 x/token/core/zkatsnark/scripts/plot_amd64_scaling.py` (see [Performance Evaluation §6](zkatsnark-performance-evaluation.md#6-reproducing-intel-xeon-sapphire-rapids-amd64-benchmarks-regenerating-plots)).

---

## 4. Implemented History (`0a1c9fa` → `r20`)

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

## 5. Bibliography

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
