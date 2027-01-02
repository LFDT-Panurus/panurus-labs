# ZKAT-SNARK Comparison: HyperPlonk+WHIR vs. Binius64+1

!!! warning "Experimental — Both Backends Unaudited"
    Both `hyperplonk*` (`nogh/v1/crypto/internal/hyperplonk`) and `binius64` (`nogh/v1/crypto/internal/binius64`) are
    **experimental, unaudited** pure-Go (`CGO_ENABLED=0`) transparent proof systems in `x/token/core/zkatsnark`.
    Neither is production-ready. Every metric below is explicitly labeled **`Measured`** (grounded in archived
    Sapphire Rapids or Apple M1 Max logs) or **`Not measured`**.

---

## 1. Executive Summary & Decision Guide

`zkatsnark` implements two transparent, post-quantum-candidate proof-system families for its variable-arity
`ActionCircuit`:

- **HyperPlonk + WHIR** (`hyperplonk`, `hyperplonk-johnson`, `hyperplonk-capacity`): prime-field arithmetization over
  the 254-bit BN254 scalar field $\mathbb{F}_r$, supporting 7 commitment schemes (`poseidon2`, `mimc`, `pedersen`,
  `sha256`, `sha256-compact`, `sha3`, `keccak256`) and native LogUp-GKR lookups (`NativeLookups`).
- **Binius64+1** (`binius64`, ePrint 2026/3591 $\Pi^*$): native 64-bit binary-word + $\mathrm{GF}(2^{128})$
  arithmetization (`IMUL=0, BMUL=0`), strictly coupled to full 256-bit Corollary-56 SHA-256 commitments
  (`sha256-binius`).

### Bottom Line (Measured on Intel Xeon Sapphire Rapids, 32 vCPUs / 16 cores, `2×2` Transfer + `pqidemix`, `30s`/step)

| Dimension | HyperPlonk + WHIR (`r24`/`r25 PQ`) | Binius64+1 (`r7`) | Epistemic Verdict |
|---|---|---|---|
| **SHA-256 Prover (`W=32`)** | `213.0 ops/s` (`sha256-compact`, rate `1/2`); `98.3 ops/s` (`sha256` full, rate `1/2`) | **`1,529.8 ops/s`** (rate `1/2`), **`1,153.4 ops/s`** (rate `1/4`), **`759.7 ops/s`** (rate `1/8`) | **Binius64+1 wins decisively:** `15.56×` faster than full `sha256` at rate `1/2`, `7.18×` faster than truncated `sha256-compact`. |
| **SHA-256 Prover (`W=1` P50)** | `47.5 ms` (`sha256-compact`, rate `1/2`); `67.2 ms` (`sha256` full, rate `1/2`) | **`17.8 ms`** (rate `1/2`), **`24.5 ms`** (rate `1/4`), **`37.2 ms`** (rate `1/8`) | **Binius64+1 wins:** `3.77×` lower latency than full `sha256`, `2.66×` lower than `sha256-compact`. |
| **Validator (`W=1` / `W=8` / `W=32`)** | `v13` seq (`rate=1/4`): `7.1 ms` / `1,082.5` / `4,050.9 ops/s`; **`v13 + adaptive` (`rate=1/4`): `4.58 ms` (`217.2 ops/s`) / `1,665.0` / `4,119.3 ops/s`**; `v12` no Local VK: `11.3 ms` / `680.2` / `2,644.5 ops/s` | **`r7` seq (`rate=1/8`): `5.81 ms` (`171.7 ops/s`) / `1,305.4` / `5,054.4 ops/s`** *(no Local VK RAM; `adaptive` **Not measured**)* | **Split verdict:** HyperPlonk `v13 + adaptive` wins `W=1..8` latency (`-21%` P50); **Binius64+1 wins `W=32` throughput** (`+22.7%` vs `v13+adaptive`, `+24.8%` vs `v13` seq, `+91.1%` vs `v12`, `-46%` alloc rate). *(Rate mismatch: `1/8` vs `1/4`; HyperPlonk `1/8` validator **Not measured**.)* |
| **Proof Size (`2×2`)** | `rate=1/4`: `~610 KiB` (`v12`) / `~300 KiB` (`v13` Local VK, `sha256-compact`); `rate=1/8`: `~1,001 KiB` (`UniqueDecoding`), `~407 KiB` (`poseidon2` `johnson`) | **`rate=1/8`: `~200–206 KiB`** *(self-contained; `rate=1/4` & `1/2` **Not measured**)* | **Binius64+1 wins at `rate=1/8`** without needing `128–256 MiB/arity` Local VK RAM at `rate=1/8` (`64–128 MiB/arity` at `rate=1/4`). |
| **Algebraic Hash (`poseidon2`)** | Supported (`16.0 ms` M1 Max `W=1` CPU; Sapphire Rapids **`Not measured`**) | **Not supported** (coupled to `sha256-binius`) | **HyperPlonk only** if `poseidon2` / `mimc` / `pedersen` / `sha3` / `keccak256` is required. |
| **SHA-256 Commitment Security** | `sha256`: ~126.8-bit (reduced mod $r$); `sha256-compact`: **104-bit** `TokenType` collision, ~80-bit Grover hiding | **`sha256-binius`: full 256-bit** raw SHA-256 (128-bit classical / ~85-bit BHT, Corollary-56 safe) | **Binius64+1 wins** on NIST SHA-256 security (no truncation, no mod-$r$ reduction). |
| **Ecosystem & Maturity** | Frozen golden regression vectors, Chaguar integration suite, optional Metal GPU (`-tags metal`) | Bidirectional Rust↔Go wire parity (salted fork) & Chaguar specs `T20`/`T20.1`; **no** frozen regression vectors yet; CPU-only | **HyperPlonk is further integrated** into repo regression tooling. |

### When to Choose Which
- **Choose `binius64` (`sha256-binius`)** when NIST SHA-256 commitments (without truncation), high server-side `amd64`
  proving/validation throughput, self-contained `~200–206 KiB` proofs (at `rate=1/8`), or Rust↔Go cross-language wire
  compatibility (against the salted reference fork) are primary goals.
- **Choose `hyperplonk` (`UniqueDecoding`)** when you need `poseidon2` or non-SHA-256 commitment schemes, a higher
  provable algebraic-folding QROM margin (254-bit $\mathbb{F}_r$ avoids Binius64+1's $\sim 2^{52}\text{–}2^{54}$
  $\mathrm{GF}(2^{128})$ folding cap), optional Apple Silicon Metal GPU offloading, or frozen golden regression coverage.
- **Do not use `hyperplonk-capacity`** in production (general capacity conjecture refuted by `2025/2010`, `2025/2046`).

---

## 2. Cryptographic & Security Comparison

### Field, Arithmetization & Polynomial Commitment

| Property | HyperPlonk + WHIR | Binius64+1 (`binius64`) |
|---|---|---|
| **Base Field** | BN254 prime scalar field $\mathbb{F}_r$ ($\approx 253.60$ bits) | Binary extension field $\mathrm{GF}(2^{128})$ ($x^{128} + x^7 + x^2 + x + 1$) |
| **Arithmetization** | `gnark` `SparseR1CS` on $\{0,1\}^\mu$ + `PairedGate` + native LogUp-GKR lookups (`NativeLookups`) | Native 64-bit binary-word `AND` + `ZERO` constraints (`IMUL=0, BMUL=0`) |
| **PCS & IOP** | HyperPlonk PIOP + `piop/packer.go` + WHIR PCS (256-bit SHA-256 Merkle trees, 32 B salts) | 2-round ZK BaseFold (`q+1` ZK pad, Lemma 30) + Gao–Mateer additive-NTT FRI + IronSpartan outer ZK wrapper |
| **Soundness Regime** | `hyperplonk`: paper-proved `UniqueDecoding` (`2024/1586`); `hyperplonk-johnson`: unreviewed `2025/2051`, `2025/2110`; `hyperplonk-capacity`: **refuted in general** | ePrint 2026/3591 ($\Pi^*$, `UniqueDecoding` $\delta=(1-2^{-\ell_\rho})/2$), 128-bit FRI query target (`g=0`, `q=155` at `rate=1/8`), Panurus salted-Merkle extension + Corollary-56 $L_\Pi^{\text{Panurus}}$ guard |
| **Fiat-Shamir / Merkle Separation** | Standard SHA-256 transcript & Merkle trees (no Merkle position binding) | QROM-hardened `StreamHasherChallenger`, `BiniusCompressIV`, 63-byte `DeriveLeafSalt`, Corollary-56 $L_\Pi$ guard (`AssertCorollary56Safe`) |
| **Commitment Schemes** | 7 schemes: `poseidon2`, `mimc`, `pedersen`, `sha256`, `sha256-compact`, `sha3`, `keccak256` | 1 scheme: `sha256-binius` (97 B note `0x11`, 65 B type `0x12`, raw 256-bit digests) |
| **External Audit** | None (custom PIOP, WHIR, `piop/packer.go`, HVZK are unreviewed research code) | None (pure-Go engine & 43 assembly kernels are unreviewed research code) |

### Classical & Unbounded QROM Security Bounds (Full System)

| Tuple | Classical Soundness / Binding | Unbounded QROM Bound | Key Caveats |
|---|---|---|---|
| **`binius64` + `sha256-binius`** | **~110-bit provable** ROM extraction ($2^{17}/2^{128}$ folding term) + 128-bit FRI query target + 128-bit SHA-256 collision / 256-bit hiding | **~53.2-bit provable** QROM tSE (`ActionCircuit 2×2`, Thm. 50, $\mathrm{GF}(2^{128})$ folding-limited; `51.7–54.2` bits in Table 11); $\le 64$-bit Grover on FRI queries; ~85-bit BHT on 256-bit SHA-256 | Unaudited implementation; Panurus 256-bit salted leaves & `aesCTRRNG` not formally proved in ePrint 2026/3591 Thm. 50; weak statement-level tSE ($x^* \notin Q_S$). |
| **`hyperplonk` (`UniqueDecoding`) + `sha256`/`poseidon2`** | ~128-bit RBR (`227.69`-bit margin on BN254) + ~126.8-bit commitment | ~62.7-bit query ($T^2\varepsilon$, generic RBR estimate—not a proved QROM tSE theorem), ~84.5-bit BHT on 254-bit commitments | `poseidon2` is non-NIST algebraic; `sha256` has `~15.6×` slower `W=32` prover (`2.8×–3.8×` slower `W=1` P50) than `binius64`; custom PIOP+WHIR+`packer.go`+HVZK has no end-to-end QROM tSE proof. |
| **`hyperplonk-johnson` + `sha256-compact`** | ~128-bit RBR (`177.44`-bit margin); **104-bit** `TokenType` collision | ~62.7-bit query (generic RBR estimate); **~69.3-bit BHT** (`TokenType`), **~80-bit** single-target Grover hiding | Unreviewed Johnson preprints (`2025/2051`, `2025/2110`) + truncated `TokenType` (208 b) & randomness (160 b). |
| **Shared bottleneck: `pqidemix` owner identity** | **~96-bit** ($2\beta$ diff) / **~120-bit** ($\text{NTRU-ISIS}^{\mathcal{O}}$) | **~87-bit** ($2\beta$ diff) / **~109-bit** ($\text{NTRU-ISIS}^{\mathcal{O}}$), Falcon-512 Level 1 | Identical across both backends; unproven weak SSE / open QROM SSE for `P2`; `nymRH` revocation unchecked. |
| **Shared gap: X.509 ECDSA Issuer/Auditor** | ~128-bit classical | **Shor-broken** | Identical across both backends until migrated to NIST `ML-DSA-44`. |

---

## 3. Circuit, Memory & TCB Architecture

| Dimension | HyperPlonk + WHIR | Binius64+1 (`binius64`) |
|---|---|---|
| **`2×2` Transfer Circuit Size** | `poseidon2`: $\mu=12$ (`4,096` rows, or $\mu=11$ on Johnson `rate=1/8`); `sha256-compact` + `NativeLookups` + `PairedGate`: $\mu=15$ (`32,768` rows); `sha256` full + `NativeLookups` + `PairedGate`: $\mu=16$ (`65,536` rows) | `nAnd = 7,296` (padded to $2^{13}$), `nZero = 8,361` ($2^{14}$), `nPriv = 15,617`, `nInOut = 45`, `outerMuls = 4,096` ($2^{12}$) across 10 native SHA-256 blocks |
| **Trusted Setup** | None (transparent) | None (transparent) |
| **Validator Local VK RAM** | `v12`: none (larger proofs, slower verify); `v13` Local VK: **`64 MiB`/arity** ($\mu=15$, rate `1/4`) or **`128 MiB`/arity** ($\mu=16$, rate `1/4`) across 8 pinned arities | **None required** (self-contained proofs); `ArityCache` caps at 64 entries (5 pinned canonical arities) |
| **Serialized VK Size** | `81 B` wire VK (`~4.5 MiB` PK at $2^{14}$) | **`Not measured`** (`ZKVerifier` v2 format) |
| **ZKAT-DLOG Migration** | Not supported (BN254-only; migration requires BLS12-381 `plonk`) | Not supported (explicitly fails closed on `migInputs > 0`) |
| **Assembly TCB (`^TEXT` kernels)** | **115 kernels** (`84` `amd64`: ADX/BMI2, AVX-512 IFMA52, SHA-NI, 16-way AVX-512F SHA-256; `31` `arm64`) + optional Metal GPU (`-tags metal`, CGO) | **43 kernels** (`33` `amd64`: `PCLMULQDQ`, AVX-512 `VPCLMULQDQ`, SHA-NI, 16-way AVX-512F+BW+VL SHA-256, SSE2 LUT8, GFNI+AVX-512; `10` `arm64`: `VPMULL`, NEON SHA2); CPU-only (`CGO_ENABLED=0`) |
| **Pure-Go Fallback** | `-tags purego` | `-tags purego` (bit-exact) |
| **Secret Zeroization** | `whir/pool.go` zeros secret `fr.Element` slabs & salts on release | Zero-on-`Put` bounded GC-resilient freelists (`field/pool.go`, `merkle/prover.go`) + `defer clear(...)` across prover/action/salt buffers |
| **Nightly Fuzz Targets** | 22 targets (shared with `plonkfri`/driver) | 4 dedicated targets (`hash`, `merkle`, `cs`, `spartan`) |
| **Cross-Language Parity** | Go-only | Bidirectional **Rust ↔ Go** wire parity verified against the salted Gate-2B Rust reference fork |

---

## 4. Measured Performance Comparison (Intel Xeon Sapphire Rapids, `linux/amd64`)

*All Sapphire Rapids runs were executed on the same host (32 vCPUs / 16 physical cores, 2×8C×2T, `avx512*`,
`vpclmulqdq`, `gfni`, `sha_ni`), full end-to-end `2×2` 64-bit Transfer with `pqidemix` owner signatures, `30s`/step
unprofiled, `0.0000%` error rate.*

### 4.1 Prover Scaling (`TestParallelBenchmarkTransferServiceTransfer`, `W = 1 .. 32`)

| Configuration | `W=1` ops/s (P50, CV) | `W=8` ops/s (P50, CV) | `W=16` ops/s (P50, CV) | `W=24` ops/s (P50, CV) | `W=32` ops/s (P50, CV) |
|---|---:|---:|---:|---:|---:|
| **Binius64+1 `r7` (`sha256-binius`, rate `1/2`)** | **55.7** (17.8 ms, 2.5%) | **423.3** (18.5 ms, 6.6%) | **837.2** (18.6 ms, 6.4%) | **1,236.5** (18.8 ms, 6.7%) | **1,529.8** (19.5 ms, 15.3%) |
| **Binius64+1 `r7` (`sha256-binius`, rate `1/4`)** | **40.6** (24.5 ms, 2.4%) | **312.6** (25.3 ms, 4.6%) | **617.2** (25.6 ms, 3.6%) | **909.2** (25.9 ms, 4.3%) | **1,153.4** (26.5 ms, 12.0%) |
| **Binius64+1 `r7` (`sha256-binius`, rate `1/8` default)** | **26.7** (37.2 ms, 1.8%) | **204.6** (38.8 ms, 3.6%) | **398.5** (39.9 ms, 2.2%) | **589.0** (40.3 ms, 3.4%) | **759.7** (40.9 ms, 9.4%) |
| HyperPlonk `r24 PQ` (`sha256-compact`, rate `1/2`) | 20.9 (47.5 ms, 4.5%) | 127.8 (61.8 ms, 4.5%) | 164.2 (97.3 ms, 2.8%) | 188.4 (126.6 ms, 6.5%) | 213.0 (149.0 ms, 2.7%) |
| HyperPlonk `r24 PQ` (`sha256-compact`, rate `1/4`) | 21.2 (46.7 ms, 3.2%) | 100.7 (79.1 ms, 4.3%) | 131.2 (120.0 ms, 7.1%) | 137.7 (173.7 ms, 8.5%) | 152.3 (208.9 ms, 2.2%) |
| HyperPlonk `r24 PQ` (`sha256` full, rate `1/2`) | 14.8 (67.2 ms, 3.4%) | 70.3 (112.1 ms, 5.7%) | 86.0 (185.6 ms, 4.1%) | 88.7 (267.9 ms, 7.7%) | 98.3 (322.7 ms, 3.7%) |
| HyperPlonk `r24 PQ` (`sha256` full, rate `1/4`) | 14.2 (69.7 ms, 4.0%) | 53.2 (149.4 ms, 5.0%) | 64.5 (242.8 ms, 8.1%) | 66.8 (356.6 ms, 9.4%) | 73.7 (429.9 ms, 3.5%) |
| HyperPlonk `poseidon2` (Sapphire Rapids) | *Not measured* | *Not measured* | *Not measured* | *Not measured* | *Not measured* |

![Binius64+1 vs HyperPlonk+WHIR Prover Scaling on Sapphire Rapids](images/zkatsnark-amd64-binius64-prover-w-scaling.png)

**Why Binius64+1 scales far better with `W` on SHA-256:**
1. **Smaller per-proof working set:** Binius64+1's interleaved `(msg, mask)` Round-0 codeword is `4.0 MiB` at
   `rate=1/8` (`2.0 MiB` at `rate=1/4`, `1.0 MiB` at `rate=1/2`, and `2.0 MiB` for the batched FRI codeword at
   `rate=1/8`—largely L2/L3-resident), so `W=1 → W=32` scales **`28.5×`** (`26.7 → 759.7 ops/s` at `rate=1/8`,
   `27.5×` at `rate=1/2`). HyperPlonk's $\mu=15/16$ BN254 WHIR codewords are tens of MiB and saturate DRAM bandwidth
   above `W=8`, scaling only **`5.2×–10.2×`** from `W=1` to `W=32`.
2. **CV trade-off:** HyperPlonk's `W=32` prover CV (`2.2%–3.7%`) is lower than Binius64+1's (`9.4%–15.3%`) because
   HyperPlonk's slower per-op time amortizes Go GC cycles, whereas Binius64+1 completes `760–1,530 ops/s` and still
   triggers GC preemption spikes at `W=32` SMT saturation.

### 4.2 Validator Scaling (`TestParallelBenchmarkValidatorTransfer`, `W = 1 .. 32`)

*Rate caveat: Binius64+1 `r7` validator was measured at `rate=1/8`, whereas HyperPlonk `r24`/`r25 PQ` validators were
measured at `rate=1/4` (HyperPlonk `rate=1/8` validator is **Not measured** and would likely narrow the `W=32` gap due
to fewer WHIR queries and smaller proofs; Binius64+1 `r6` was nearly rate-invariant between `rate=1/4` `4,673.9 ops/s`
and `rate=1/8` `4,681.2 ops/s`).*

| Configuration | `W=1` ops/s (P50, CV) | `W=8` ops/s (P50, CV) | `W=16` ops/s (P50, CV) | `W=24` ops/s (P50, CV) | `W=32` ops/s (P50, CV) | `W=32` Alloc Rate |
|---|---:|---:|---:|---:|---:|---:|
| **Binius64+1 `r7` (`sha256-binius`, rate `1/8`, seq)** | 171.7 (5.81 ms, 3.2%) | 1,305.4 (6.06 ms, 7.3%) | **2,606.0** (6.06 ms, 7.4%) | **3,878.7** (6.10 ms, 8.2%) | **5,054.4** (6.16 ms, 15.0%) | **2.98 GB/s** |
| **HyperPlonk `r25 PQ` (`sha256-compact`, rate `1/4`, `v13` + `adaptive`)** | **217.2 (4.58 ms, 5.3%)** | **1,665.0 (4.72 ms, 9.6%)** | *Not measured* | *Not measured* | 4,119.3 (7.52 ms, 16.8%) | 5.54 GB/s |
| HyperPlonk `r25 PQ` (`sha256` full, rate `1/4`, `v13` + `adaptive`) | 215.2 (4.62 ms, 6.1%) | 1,636.6 (4.75 ms, 10.1%) | *Not measured* | *Not measured* | 3,907.7 (7.82 ms, 20.2%) | 5.50 GB/s |
| HyperPlonk `r25 PQ` (`sha256-compact`, rate `1/4`, `v13` seq) | 140.2 (7.06 ms, 5.0%) | 1,082.5 (7.33 ms, 5.7%) | 2,115.2 (7.42 ms, 9.4%) | 3,142.5 (7.49 ms, 10.3%) | 4,050.9 (7.68 ms, 15.1%) | 5.46 GB/s |
| HyperPlonk `r25 PQ` (`sha256` full, rate `1/4`, `v13` seq) | 138.4 (7.17 ms, 5.0%) | 1,068.3 (7.43 ms, 5.3%) | 2,100.2 (7.50 ms, 7.8%) | 3,110.9 (7.55 ms, 10.2%) | 3,976.0 (7.68 ms, 19.6%) | 5.60 GB/s |
| HyperPlonk `r24 PQ` (`sha256-compact`, rate `1/4`, `v12` no Local VK) | 87.9 (11.29 ms, 3.3%) | 680.2 (11.65 ms, 5.9%) | 1,358.1 (11.71 ms, 3.8%) | 2,019.7 (11.77 ms, 4.9%) | 2,644.5 (11.91 ms, 8.3%) | 5.91 GB/s |
| Binius64+1 `r7` (`rate=1/4` / `1/2`, or `adaptive_parallel_verify`) | *Not measured* | *Not measured* | *Not measured* | *Not measured* | *Not measured* | *Not measured* |
| HyperPlonk `poseidon2` or `rate=1/8` (Sapphire Rapids) | *Not measured* | *Not measured* | *Not measured* | *Not measured* | *Not measured* | *Not measured* |

![Binius64+1 vs HyperPlonk+WHIR Validator Scaling on Sapphire Rapids](images/zkatsnark-amd64-binius64-verifier-w-scaling.png)

### 4.3 Proof Sizes (`2×2` 64-bit Transfer, `BalanceProof` Only)

*Note: Full transaction payloads add `+88.7 KB` for 2× `pqidemix` owner signatures identically on both backends. Only
proof sizes directly recorded in archived `docs/drivers/` runs are listed as measured.*

| Backend & Configuration | Rate (`log_inv_rate`) | Measured Proof Size | Local VK RAM |
|---|---:|---:|---:|
| **Binius64+1 (`sha256-binius`, `q=155`)** | `1/8` (`3`, default) | **`~200–206 KiB`** *(varies with Merkle dedup)* | **0 MiB** |
| **Binius64+1 (`sha256-binius`)** | `1/4` (`2`), `1/2` (`1`) | **`Not measured`** *(larger than `rate=1/8`)* | **0 MiB** |
| HyperPlonk `johnson` (`sha256-compact`, $\mu=15$) | `1/4` (`2`) | `~610 KiB` (`v12`) / `~300 KiB` (`v13`) | `0` / `64 MiB`/arity |
| HyperPlonk `johnson` (`sha256` full, $\mu=16$) | `1/4` (`2`) | `~627 KiB` (`v12`) / `~313 KiB` (`v13`) | `0` / `128 MiB`/arity |
| HyperPlonk `johnson` (`sha256-compact` / `sha256` full) | `1/8` (`3`), `1/2` (`1`) | **`Not measured`** *(archived runs at `rate=1/4`)* | `128–256` / `32–64 MiB`/arity |
| HyperPlonk `UniqueDecoding` (`hyperplonk`, $2^{14}$) | `1/8` (`3`) | `~1,001 KiB` | `0 MiB` |
| HyperPlonk `poseidon2` (`johnson`, $2^{11}$) | `1/8` (`3`) | `~407 KiB` (`v12`; `v13` *Not measured*) | `0 MiB` |

---

## 5. Epistemic Caveats & Measurement Gaps

To avoid cherry-picking or over-generalizing from Sapphire Rapids SHA-256 benchmarks, keep these five caveats explicit:

1. **Non-equivalent SHA-256 security in `sha256-compact`:** HyperPlonk's `213.0 ops/s` (`sha256-compact`) relies on
   truncated 1-block SHA-256 (`104`-bit `TokenType` collision, `160`-bit randomness) and unreviewed Johnson MCA
   preprints. Against full 256-bit SHA-256 (`sha256`), Binius64+1 is **`15.56×`** faster at `rate=1/2` and **`15.65×`**
   faster at `rate=1/4`.
2. **`poseidon2` & M1 Max apples-to-oranges caveat:** On Apple M1 Max (`arm64`, `W=1`), HyperPlonk `poseidon2`
   (`UniqueDecoding`, $\mu=12$, `rate=1/8`) proves in `16.0 ms`, whereas Binius64+1's only `arm64` figure (`80.1 ms`)
   is an **isolated `ActionCircuit` microbenchmark (`BenchmarkAction2x2Prove`, `r0` baseline, no `pqidemix` or driver
   framing)**. End-to-end `pqidemix` Transfer on M1 Max and Sapphire Rapids `poseidon2` `W=1..32` sweeps are both
   **`Not measured`**.
3. **Heavy AVX-512 / GFNI dependence on `amd64`:** Binius64+1's `r0 → r7` speedup (`4.46×–4.67×`) depends on Sapphire
   Rapids AVX-512 `VPCLMULQDQ`, 16-way AVX-512F+BW+VL SHA-256, and `GFNI`. On CPUs without AVX-512/GFNI (older `amd64`
   servers or `arm64`), the speedup over HyperPlonk will be smaller; post-`r7` `arm64` benchmarks are **`Not measured`**.
   Conversely, HyperPlonk has an opt-in Apple Silicon Metal GPU backend (`-tags metal`), while Binius64+1 is CPU-only.
4. **Shared `pqidemix` & driver framing bottleneck on Validator:** Cold 2-input `pqidemix` verification takes `~3.40 ms`
   (`~48%` of HyperPlonk's `7.06 ms` sequential verify, `~58%` of Binius64+1's `5.81 ms` sequential verify), and both
   validators suffer `W=32` CV spikes (`15.0%` vs `15.1%–20.2%`) largely from upstream Panurus request copying
   (`2.98 GB/s` vs `5.46–5.60 GB/s` allocation rates).
5. **Unmeasured rate & adaptive-verify points:** Binius64+1 `rate=1/4` & `1/2` proof sizes, Binius64+1 `r7`
   `adaptive_parallel_verify` (which overlaps `pqidemix` + ZK at low `W`, where HyperPlonk `v13 + adaptive` currently
   leads `W=1..8`), and HyperPlonk `rate=1/8` validator sweeps are all **`Not measured`**.

---

## 6. Related Documentation

- [ZKAT-SNARK Driver Overview](zkatsnark.md)
- [ZKAT-SNARK Binius64+1 Proof System](zkatsnark-binius64.md)
- [ZKAT-SNARK Binius64+1 Cryptographic Primer (ePrint 2026/3591)](zkatsnark-binius64-crypto-primer.md)
- [ZKAT-SNARK HyperPlonk Optimizations](zkatsnark-hyperplonk-optimizations.md)
- [ZKAT-SNARK Performance Evaluation](zkatsnark-performance-evaluation.md)
