# ZKAT-SNARK HyperPlonk + WHIR: Theoretical Performance Optimization Study

!!! note "Scope & Purpose"
    This document records a theoretical and empirical investigation—validated by an independent cryptographic and
    codebase audit—into unapplied results that can improve **prover latency**, **verifier latency**, and **proof size**
    for the in-tree **HyperPlonk + WHIR** transparent proof system family (`hyperplonk`, `hyperplonk-johnson`) in
    `x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk`.
    See [ZKAT-SNARK Driver](zkatsnark.md) for the current architecture, circuits, and already-implemented optimizations.

---

## Executive Summary

Profiling the current BN254 HyperPlonk + WHIR backend at $\mu = 16$ ($2^{16}$ rows, $m = \mu + 2 = 18$,
`UniqueDecoding`, $\log_2(1/\rho_0) = 3$, $k = 4$, Apple M1 Max) shows that **WHIR—not the HyperPlonk PIOP—dominates
every metric**:

- **Prover (~199 ms wall-clock):** ~75%+ of worker CPU is spent in WHIR Round-0 Reed–Solomon encoding (`difFFTLazy`,
  ~67%) and SHA-256 Merkle leaf hashing (~11%) across **two** full-size $2^{21}$ codewords (`W` and the ZK mask `M`).
  The HyperPlonk PIOP accounts for ~8–15%.
- **Verifier (~2.70 ms wall-clock):** 86.7% is `whir.verifyBatch` (69% of that in `checkQueriesWithScratch`: SHA-256
  Merkle paths, leaf hashing, and `foldLeafInPlace`); only 13.3% is `piop.VerifyWithScratch`.
- **Proof size (~1 MiB+):** Dominated by Round-0 WHIR queries ($t_0 = 155$ in `UniqueDecoding`, $t_0 = 90$ in
  `Johnson`) with zero Proof-of-Work grinding, three separate Merkle trees (`vk.Root`, `W`, `M`), sparse preprocessed
  polynomials in `vk.Root`, un-deduplicated Merkle paths on the wire, redundant `u32` wire prefixes, and an
  uneconomical final folding round (`FinalVars < 4`).

The highest-ROI, **zero-new-assumption** wins on the existing BN254 stack are:

1. **Early-stopping `FinalVars` ($6$ at $m=18$, up to $8$ at $m=16$):** Saves **118.9–220 KiB** of proof size and
   eliminates 1–2 WHIR folding rounds with zero soundness trade-off.
2. **Octopus Merkle multi-proofs + wire deduplication (`marshal.go`):** Saves **~180–195 KiB** across Rounds 0–2 at
   $m = 18$ `UniqueDecoding` (including duplicate query-index leaf/salt deduplication and fixed-length `u32` prefix
   removal), requiring a `RootCache`-aware verifier.
3. **Preprocessed `vk.Root` column-packing (`C` + `luQ` + `luT`) — Implemented:** Eliminates 2 full $4n$ polynomials
   under `NativeLookups` (verified savings: **-155.7 KiB** in `UniqueDecoding`, **-90.7 KiB** in `Johnson`,
   **-44.7 KiB** in `Capacity`, plus 2 fewer `Setup` FFTs and 16 fewer SHA-256 blocks/query in the verifier).
   Completely additive with #1 and #2.
4. **Joint `(W, M)` salted Merkle tree:** Cryptographically sound and HVZK under [CFW26], saving **~48 KiB**
   (post-Octopus) and **~20–25%** of verifier SHA-256—*provided* a dedicated 2-polynomial HW-SHA256 / Metal leaf-hashing
   path is implemented and benchmarked against the lost `M`-vs-PIOP concurrency overlap.

Longer-term theoretical directions (Round-0 PoW grinding, 3-column permcheck / GKR refinements, small-value sumcheck,
custom gates, small-field WHIR, linear-time/binary-field PCS, and CCS folding) are analyzed below along with their
exact trade-offs and constraints in `zkatsnark`.

---

## Baseline & Already-Implemented Optimizations

### Empirical CPU Profile (`BenchmarkProve16` / `BenchmarkVerify16`)

Measured on Apple M1 Max (`arm64`, 10 cores, `UniqueDecoding`, $\mu = 16$, $m = 18$, $\log_2(1/\rho_0) = 3$, $k = 4$,
BN254):

| Component | Wall-Clock / Share | Hot Functions |
|---|---|---|
| **Prove16** | **~199 ms/op** (~8.3s worker CPU) | `whir.difFFTLazy` (~67% worker CPU), `whir.hashBitRevBlock` / `sha256TwoBlocksAsm` (~11%), `piop.ProveWiresInPlaceWithCommitments` (~8–15%) |
| **Verify16** | **~2.70 ms/op** | `whir.verifyBatch` (86.7%: `checkQueriesWithScratch` 69% of WHIR, SHA-256 + `foldLeafInPlace`), `piop.VerifyWithScratch` (13.3%) |

### Already Implemented (Excluded from Recommendations)

- **Gruen's trick** ([Gru24]) in gate, grand-product, and LogUp-GKR sumchecks (`piop/protocol.go`, `piop/lookup.go`).
- **Protocol-level Native LogUp-GKR** ([Pap23]) via zero-gate `SparseR1CS` sidecar (`internal/logupgkr`, `piop/lookup.go`).
- **CBIP** ([FPR26]) one-time-pad ZK sumcheck embedded in column 3 of `W` (`internal/cbip`).
- **CFW26 ZK-WHIR masking** ([CFW26]) via full-size mask `M` + zero-knowledge encoding of `W` (`whir/whir.go`).
- **WHIR `Johnson` proximity regime** ([Crit25a], [Crit25b]) and configurable initial code rate `WHIRLogInvRate`
  $\in \{1, 2, 3\}$ (`whir/params.go`).
- **Harvey lazy radix-4 DIF FFT**, 30 ARM64 assembly kernels, and opt-in Apple Silicon Metal GPU offloading.

---

## Tier 1 — Immediate, Zero-Assumption BN254 WHIR Wins

These directly target the measured bottlenecks (~75% prover CPU, ~87% verifier time, ~90% proof size) without changing
the circuit field, commitment schemes, or soundness assumptions.

### 1.1 Early-Stopping `FinalVars`

- **Current state:** `whir/params.go` (`NewParams`) hardcodes a uniform folding factor $k_i = 4$ and loops while
  `remaining >= folding`, stopping only at `FinalVars < 4` ($\le 8$ elements).
- **Exact inefficiency of the final round(s)** ($\log_2(1/\rho_0) = 3, k = 4, \lambda = 128$, 0 PoW):

| $m = \mu+2$ | Regime | Eliminated Round(s) | Eliminated Opening Cost | Clear `Final` Cost | Net Proof-Size Savings |
|---:|---|---|---:|---:|---:|
| $16$ ($\mu=14$) | `UniqueDecoding` | Round 3 ($m_3 = 4, t_3 = 129, D = 12$) | 112.9 KiB | 0.50 KiB ($2^4$ elems) | **112.4 KiB** |
| $16$ ($\mu=14$) | `UniqueDecoding` | Rounds 2–3 (`FinalVars = 8`, $t_2 = 129$) | ~228 KiB | 8.00 KiB ($2^8$ elems) | **~220 KiB** |
| $16$ ($\mu=14$) | `Johnson` | Round 3 ($m_3 = 4, t_3 = 22, D = 12$) | 19.2 KiB | 0.50 KiB | **18.8 KiB** |
| $18$ ($\mu=16$) | `UniqueDecoding` | Round 3 ($m_3 = 6, t_3 = 129, D = 14$) | 120.9 KiB | 2.00 KiB ($2^6$ elems) | **118.9 KiB** |
| $18$ ($\mu=16$) | `Johnson` | Round 3 ($m_3 = 6, t_3 = 22, D = 14$) | 20.6 KiB | 2.00 KiB | **18.6 KiB** |

- **Implementation notes:**
  - `whir.Params.Check()`, `marshal.go` (`maxFinal = 256`), and `finalUnivarBuf [64]` already support `FinalVars = 6`
    cleanly (`FinalVars = 8` benefits from evaluating `Final` at $t$ query points via a small FFT instead of $129 \times
    256$ Horner multiplications).
  - **VK binding required:** `VerifyingKey.digest()` (`bn254/hyperplonk.go`) currently hashes only `folding = 4`, not
    `FinalVars` or a per-round schedule. Bump the VK/proof format version and bind the stopping threshold / schedule
    into `vk.digest()`.
- **Note on asymmetric folding schedules $k_i$ in `Johnson`:**
  In `whir/params.go`, transitioning from round $i$ to $i+1$ increases `logInvRate` by $+(k_i - 1)$ (so the final
  round's $k_{M-1}$ does not feed a subsequent round). Verified against `logMCA` at $m_0 = 19, \log_2(1/\rho_0) = 3$:
  - `(5, 4, 3, 2)` yields the exact same `fold[3, 1]` overhead (76.16 bits, 204.16-bit floor) as `(4, 4, 4, 4)` while
    **doubling** Round-0 leaf size and `minRows` blinding leakage $t_0 2^{k_0}$.
  - `(4, 4, 3, 2)` gives a 202.66-bit floor—*worse* than simply early-stopping `(4, 4, 4)` at `FinalVars = 7`
    (201.66 bits).
  - Even uniform $k = 2$ cannot lower `Johnson` below Round-0 `batch` ($s = 16$, 202.57 bits).
  Therefore, **early stopping (`FinalVars = 6..8`) is strictly superior to asymmetric $k_i$**.

### 1.2 Octopus Batched Merkle Multi-Proofs & Wire Deduplication

- **Current state:** `whir/whir.go` (`openQueriesInto`) and `bn254/marshal.go` serialize all $t_i \times D$
  authentication-path digests independently per query, serialize duplicate query indices (leaves + salts) repeatedly when
  `queryIndices` samples with replacement, and emit redundant `u32` length prefixes for every query/tree/leaf/path/salt
  even though every length is fixed by `VerifyingKey`.
- **Theoretical result (Octopus / Merkle multi-proofs, [BDL17]):**
  For $t$ i.i.d. queries in a binary Merkle tree of depth $D$ ($N = 2^D$ leaves), a sibling pair at level
  $\ell \in [0, D)$ requires a co-path digest on the wire **if and only if** exactly one of its two subtrees is hit:
  $$\mathbb{E}[\#\text{digests}] = \sum_{\ell=0}^{D-1} 2^{D - 1 - \ell} \cdot 2\left[\left(1 - \frac{2^\ell}{N}\right)^t - \left(1 - \frac{2^{\ell+1}}{N}\right)^t\right].$$
- **Exact Round-0 co-path savings across 3 trees (`vk.Root`, `W`, `M`, 0 PoW):**

| $m = \mu+2$ | Regime | $t_0$ | Depth $D_0$ | Naive Round-0 Paths | Octopus Multi-Proof | Round-0 Savings |
|---:|---|---:|---:|---:|---:|---:|
| $16$ ($\mu=14$) | `UniqueDecoding` | 155 | 15 | 218.0 KiB | 99.5 KiB | **118.5 KiB (54.4%)** |
| $16$ ($\mu=14$) | `Johnson` | 90 | 15 | 126.6 KiB | 64.4 KiB | **62.2 KiB (49.1%)** |
| $18$ ($\mu=16$) | `UniqueDecoding` | 155 | 17 | 247.0 KiB | 128.5 KiB | **118.6 KiB (48.0%)** |
| $18$ ($\mu=16$) | `Johnson` | 90 | 17 | 143.4 KiB | 81.2 KiB | **62.2 KiB (43.4%)** |

  Across Rounds 0–2 at $m = 18$ `UniqueDecoding`, Octopus + deduplicating repeated query indices + removing fixed
  `u32` length prefixes (~10–15 KiB) saves **~180–195 KiB** with **zero cryptographic trade-off**.
- **Critical engineering requirement (`RootCache`):** `whir/merkle.go` caches verified upper-tree nodes of `vk.Root`
  across proofs (`maxRootCacheShift = 15`). The Octopus verifier **must** be `RootCache`-aware (checking cached nodes
  as it walks upward and short-circuiting verified subtrees) so `vk.Root` verification latency does not regress.

### 1.3 Preprocessed `vk.Root` Column-Packing (`C` + `luQ` + `luT`) — Implemented (`NativeLookups`)

- **Implemented for `NativeLookups` (`bn254/hyperplonk.go`):** Packs `QC` (col 0), `QLuSel` (col 1), `QLuTID` (col 2),
  and `TableID || TableKey || TableVal` (three aligned $2^{k_T}$ blocks in col 3, valid since $k_T \le \mu - 2$) into
  `polyC`, reducing `vk.Root` from 5 polynomials to **3** (`q`, `qc`, `rotate(Sigma)`), with `sparseCol0Mask = 0` when
  `LookupTableVars > 0` and `vk.digest()` bumped to `v10`.
  - **Verified savings** (`LogInvRate = 3`, native-lookup circuit): **-155.7 KiB (-15.0%)** in `UniqueDecoding`,
    **-90.7 KiB (-17.0%)** in `Johnson`, and **-44.7 KiB (-15.9%)** in `Capacity`, with faster verification across all
    three regimes and full-rank HVZK verified by `TestNativeLookupHVZKRank` and `TestJointRank`.
- **Remaining (without lookups):** Packing `C` into `S`'s unused column 3 (if 3-column permcheck, §2.1, is implemented)
  would eliminate 1 full $4n$ polynomial when lookups are disabled (**-77.5 KiB** `UniqueDecoding` / **-45 KiB**
  `Johnson`).

### 1.4 Joint `(W, M)` Salted Merkle Tree & ZK-WHIR Masking Analysis

- **Current state:** `bn254/hyperplonk.go` commits `W` (`WCommit`) before the PIOP and commits the full-size random
  mask `M` (`MaskRoot`, [CFW26] Construction 7.2) in a **second, separate** salted Merkle tree. Every Round-0 query
  opens the **exact same** leaf index `i` in both trees.
- **Soundness & HVZK verdict:** Committing `(W, M)` together in **one** salted Merkle tree before the PIOP is
  **cryptographically sound and preserves HVZK**:
  - Unopened leaves remain hidden by the 32-byte leaf salt in the ROM ([BCS16] §7.4).
  - Opened Round-0 leaves already reveal both `W` and `M` at identical query indices; `WOOD` is already accounted for in
    `blindingSlack`; `MaskValues` and `MaskOOD` still bind `M` before the batching challenge $\gamma$ (in fact, `M` is
    bound strictly *earlier* than in [CFW26] Construction 7.2).
  - Leaf hashing drops from $2 \times 9 = 18$ SHA-256 blocks to **17 blocks** (1057 B), eliminates $2^{17} - 1$ internal
    SHA-256 nodes in the prover, saves **~48 KiB** on the wire (post-Octopus: 43 KiB co-path + 5 KiB salts; ~87 KiB
    naive), and cuts verifier SHA-256 work by **~20–25%**.
- **Two critical engineering caveats (must be addressed before landing):**
  1. **Hardware fast-path bypass:** `whir.commit()` (`whir/whir.go`) only invokes the ARM64 2-way HW SHA-256 fast path
     (`hashBitRevBlock` + `packStdLeaf16Fast`) and the Metal GPU zero-copy fused FFT+hash path
     (`gpuEncodeBitRevAndHashZeroCopy`) when `len(tables) == 1`. Passing 2 tables `(W, M)` falls back to scalar Go
     `sha256.Sum256` and disables Metal unless a dedicated **2-polynomial fused leaf-hasher** is implemented.
  2. **Lost `M`-vs-PIOP concurrency overlap:** `bn254/hyperplonk.go` currently overlaps `SampleMask + M.Commit` with
     `spr.Solve + WiresInto + W.Commit + PIOP`. Committing `(W, M)` together before the PIOP forces `M`'s FFT to finish
     before `Root(W, M)` is absorbed and before the PIOP starts. Prover wall-clock must be benchmarked against this
     trade-off.
- **Security caveat — Why a naive low-degree mask `M` is NOT sound for WHIR:**
  Shrinking `M` to a low-degree polynomial of degree $d_{\text{mask}} \approx t_0 2^{k_0} \ll 2^m$ is **insecure** in
  WHIR. WHIR folds $h = \sum \gamma^j f_j + \gamma^s M$ across the low variables $X_1, \dots, X_{k_0}$ into
  $h_1, \dots, h_M$ and sends `Final` ($h_M$) in clear; a low-degree univariate `M` has zero coefficients for the
  higher variables (`whir/rs.go`) and fails to mask $W$'s columns $0, 1, 2$ in the folded rounds. Eliminating `M`'s
  full-size FFT soundly would require replacing [CFW26] Construction 7.2 with a new **CBIP-masked WHIR** protocol and
  full HVZK proof.

### 1.5 Round-0 Asymmetric Proof-of-Work (PoW) Grinding

- **Theory ([BCS16]; [ACFY25] §6.1):** Prepending a $w$-bit PoW nonce before sampling query indices reduces query
  soundness error by $2^{-w}$ (classical ROM) or $2^{-w/2}$ (against quantum Grover adversaries).
- **Important caveats for `zkatsnark`:**
  - **Post-quantum security budget:** Because `hyperplonk` is positioned as a post-quantum-friendly transparent backend,
    claiming 128-bit PQ soundness means $w = 16\text{–}20$ bits only yields **8–10 bits** of PQ grinding (**~6.5–7.7%**
    query reduction, not 13–16%; using the classical $2^{-w}$ formula would drop PQ query soundness to 118–120 bits).
  - **Grinding cost:** Applying $w = 20$ to all 4 rounds costs $4 \times 2^{20} \approx 4.2\text{M}$ SHA-256 hashes
    (~10–20 ms on M1 Max, 50–200 ms on non-SHA2 CPUs). **Asymmetric PoW** ($w_0 = 16\text{–}20$ on Round 0 only, where
    each query is ~4 KiB across 3 trees, and $w_{i>0} = 0\text{–}12$) is strictly better.

---

## Tier 2 — HyperPlonk PIOP & Arithmetization Optimizations (Lower Immediate ROI on BN254)

Because WHIR currently accounts for ~75% of prover CPU and ~87% of verifier time on BN254, PIOP-only optimizations have
smaller end-to-end impact until WHIR is accelerated.

### 2.1 3-Column Leaf-Product Compression & Hybrid Fan-In 4/2 GKR

- **3-column leaf-product compression (`permcheck` / `grandprod`):**
  Column 3 of `Sigma` is always 100% fixed points ($\sigma(x) = x$, `piop/index.go`), even with `NativeLookups` (which
  wires lookup keys/values into columns 0 and 1). Defining the leaves of a **depth-$\mu$** (size-$n$) product tree as
  $$L_{\text{num}}(x) = \prod_{j=0}^{2} \big(\gamma + j \cdot n + x + \beta w_j(x)\big), \qquad
    L_{\text{den}}(x) = \prod_{j=0}^{2} \big(\gamma + \sigma_j(x) + \beta w_j(x)\big)$$
  is **mathematically sound** and requires only $+1$ random row (`MinRandomRows`: $1 \to 2$, or $3 \to 4$ with
  `NativeLookups`). However, after subtracting the cost of the replacement $\mu$-round degree-3 Gruen leaf sumcheck
  ($\sim 24n$ muls vs $30n$ muls for the two eliminated degree-2 layers) and leaf-product construction ($6n-2$ vs
  $8n-2$ muls), **net GKR prover work drops by ~15–20%** (modest end-to-end, though it also unlocks packing `C` into
  `S`'s column 3 when lookups are disabled, §1.3).
- **Hybrid fan-in 4/2 GKR:**
  Fan-in 4 is a degree-4 gate $\implies$ degree-5 sumcheck (5 masked values/round vs 3) and requires 3 binary
  multiplications per tree per layer (6 mults/layer vs 2). At $\mu = 16$, combining 3-col leaves with fan-in 4 on upper
  layers actually **increases** CBIP linearizations (`36 -> 46`, +28%) and reduces `total_wiring_pad` by only **14.2%**
  (`604 -> 518`). **Not recommended** on its own.

### 2.2 High-Degree Custom Gates ([CBBZ23] §4)

- **Caveat (`minRows` floor):** In `bn254/hyperplonk.go`, `minRows` floors $\mu$ at **$\mu = 12$ ($4{,}096$ rows)** for
  `UniqueDecoding` and **$\mu = 11$ ($2{,}048$ rows)** for `Johnson`. A standard 2×2 `poseidon2` `ActionCircuit`
  (~2,000 rows) is **already below `minRows`**, so custom degree-5 Poseidon2 S-box gates yield **0× speedup** for
  standard 2×2 transfers (and do not apply to `sha256-compact` at $\mu = 16$).
- **When it helps:** Only for **large-arity `poseidon2` actions** (e.g., 8×8+ transfers or batching) where row counts
  substantially exceed `minRows`; even then, `api.ToBinary` range checks (~25% of rows) do not shrink and degree-5
  gates raise `gateTimesEq` from degree 4 to 7.

### 2.3 Small-Value & Sparse-Selector Sumcheck ([BDT25])

- Delaying table folding for the first $c \in \{2, 3, 4\}$ rounds of `proveGateGruen` for **public preprocessed
  selectors** (`QL, QR, QM, QO, QC, QLuSel, QLuTID` $\in \{0, \pm 1\}$) is side-channel-safe (never branching on secret
  witness values). However, because `proveGateGruen` is only ~3–5% of total prover time on BN254 and witness columns
  `A, B, C` are 254-bit elements, end-to-end prover speedup is **~1–3%**.

---

## Tier 3 — Long-Term / Paradigm-Shift Directions

### 3.1 Small-Field WHIR (`KoalaBear` $\mathbb{F}_p^5 / \mathbb{F}_p^7$ or `Goldilocks` $\mathbb{F}_p^4$)

- **Potential:** Moving Round-0 RS FFTs and Merkle leaves to a 31-bit (`KoalaBear`) or 64-bit (`Goldilocks`) base
  field while keeping challenges and WHIR rounds $i \ge 1$ in $\mathbb{F}_{p^e}$ gives **5–15× faster Round-0 FFTs**
  and **~2.1× smaller Round-0 proofs** (naive; **~3.4×** post-Octopus + Joint `(W, M)`, since SHA-256 Merkle paths and
  salts do not shrink, and Rounds $1\dots M-1$ live in $\mathbb{F}_{p^e}$). Per
  [ZKAT-SNARK Driver — Field Audit](zkatsnark.md#whir-small-field-128-bit-soundness-uniquedecoding-vs-johnson),
  `KoalaBear` $\mathbb{F}_p^5$ passes proven 128-bit `UniqueDecoding` and `KoalaBear` $\mathbb{F}_p^7$ / `Goldilocks`
  $\mathbb{F}_p^4$ passes proven 128-bit `Johnson`.
- **Critical soundness & architectural blockers (requires a full circuit & PIOP redesign):**
  1. **64-bit value conservation breaks:** `ActionCircuit` enforces $\sum v_{\text{in}} + \sum v_{\text{mig}} +
     \Delta_{\text{pub}} = \sum v_{\text{out}} \pmod{r}$ in one wire assuming $r \gg 2^{64}$. Both `KoalaBear`
     ($p < 2^{31}$) and `Goldilocks` ($p < 2^{64}$) wrap 64-bit values modulo $p$, enabling **trivial inflation
     attacks** unless `ActionCircuit` is rewritten with multi-limb arithmetic and explicit carry checks.
  2. **Other breaking assumptions:** `TokenType` (248 bits), `ActionHashHi/Lo` (128 bits), bit-251 domain packing, and
     gnark's `frontend.Compile` (no KoalaBear/Goldilocks frontend) all require replacement.
  3. **CBIP & HVZK overhead:** Embedding $\mathbb{F}_{p^e}$ CBIP pad elements into a base-field $\mathbb{F}_p$ column
     3 of `W` requires $e$ base-field slots per pad element (multiplying `PadSize` and `MinRandomRows` by $5\times$–$7\times$).

### 3.2 Other Paradigm Shifts

| Result / Paper | Core Mechanism | Applicability & Trade-Off for `zkatsnark` |
|---|---|---|
| **Capacity-regime WHIR** ([BCIKS20] Conj. 8.4; [ACFY25] §6.2) | **Implemented (`hyperplonk-capacity`):** Sets $\delta = 1 - 1.05\rho$ ($\eta = \rho/20$, $\ell = 20/\rho$), cutting Round-0 queries from 155 / 90 to **44** (**~2×** smaller proofs than `Johnson`, **~4×** smaller than `UniqueDecoding`). | Relies on conjectured RS list-decoding capacity (2025/2026 caveats apply mainly to small-field structured domains; BN254 is cleaner). Opt-in 3rd regime, key-bound and rejected across regimes. |
| **Linear-Time PCS: Blaze** ([BCFZ24]) / **FRI-Binius** ([DP24]) | **Blaze** replaces RS FFT ($O(N \log N)$) with linear-time foldable codes; **FRI-Binius** uses binary-tower additive NTTs. | **Blaze** removes the FFT wall at $\mu \ge 20$; **FRI-Binius** is optimal if bit-oriented commitments (`sha256`/`sha3`/`keccak256`) become primary. Major backend rewrite. |
| **Decomposable / One-Hot Lookups: Lasso** ([STW23]) & **Shout** ([ST25]) | **Lasso** decomposes $2^{32}/2^{64}$ bitwise tables into verifier-evaluable sub-tables; **Shout** uses one-hot tensor sumchecks. | Under BN254 WHIR, Shout's extra one-hot witness commitments add expensive RS FFTs, so Native LogUp-GKR still wins today; Shout only wins if paired with a small-field or linear-time PCS. |
| **CCS Folding: HyperNova** ([KS23]) / **ProtoGalaxy** / **Neo** | Folds $N$ CCS instances via one sumcheck with **zero per-instance WHIR FFTs**, emitting one decider proof. | Ideal for multi-action `TokenRequest`s, multi-input `MigrationCircuit`s, or block-level aggregation ($N\times$ on-chain proof size reduction). |

---

## Prioritized Implementation Roadmap

| Priority | Optimization | Primary Target | Verified Gain ($\mu=16$ `UniqueDecoding`) | New Crypto Assumptions | Effort |
|---:|---|---|---|---|---|
| **1** | Early-stopping `FinalVars = 6` (`8` at $m=16$) + VK schedule binding | Proof size, Prover, Verifier | **119–220 KiB smaller**, 1–2 fewer WHIR rounds | None | Low |
| **2** | Octopus Merkle multi-proofs (`RootCache`-aware) + duplicate query & `u32` wire cleanup | Proof size, Verifier | **~180–195 KiB smaller** across Rounds 0–2 | None | Low–Med |
| **3** | ~~Preprocessed `vk.Root` column-packing (`C` + `luQ` + `luT`)~~ **Implemented** | Proof size, Verifier, Setup | **Verified:** **-155.7 KiB** (`UniqueDecoding`), **-90.7 KiB** (`Johnson`), **-44.7 KiB** (`Capacity`) | None | Done |
| **4** | Joint `(W, M)` salted Merkle tree (**with 2-poly HW-SHA256 + Metal kernel**) | Proof size, Verifier | **~48 KiB smaller** (post-Octopus), **~20–25% faster verifier** *(benchmark prover vs lost `M`-PIOP overlap)* | None (preserves [CFW26]) | Medium |
| **5** | Round-0-only asymmetric PoW grinding (PQ-budgeted) | Proof size, Verifier | **~6.5–7.7%** PQ-sound (**~13–15%** classical) Round-0 query reduction | ROM (already used by BCS) | Low |
| **Defer** | 3-col permcheck / BDT25 / Poseidon2 custom gates / Small-field WHIR | PIOP or full rewrite | Low end-to-end ROI on BN254 (`minRows` / 1–3% / 15–20% GKR), or full multi-limb circuit + frontend rewrite | None (multi-limb soundness critical for small fields) | Med–Very High |

---

## Bibliography

- **[ACFY25]** Gal Arnon, Alessandro Chiesa, Giacomo Fenzi, and Eylon Yogev. *WHIR: Reed–Solomon Proximity Testing with Super-Fast Verification.* EUROCRYPT 2025 / [IACR ePrint 2024/1586](https://eprint.iacr.org/2024/1586).
- **[BCFZ24]** Martijn Brehm, Binyi Chen, Ben Fisch, and Hadas Zeilberger. *Blaze: Fast SNARKs from Interleaved RAA Codes.* [IACR ePrint 2024/1609](https://eprint.iacr.org/2024/1609).
- **[BCIKS20]** Eli Ben-Sasson, Dan Carmon, Yuval Ishai, Swastik Kopparty, and Shubhangi Saraf. *Proximity Gaps for Reed–Solomon Codes.* FOCS 2020 / [IACR ePrint 2020/654](https://eprint.iacr.org/2020/654).
- **[BCS16]** Eli Ben-Sasson, Alessandro Chiesa, and Nicholas Spooner. *Interactive Oracle Proofs.* TCC 2016 / [IACR ePrint 2016/116](https://eprint.iacr.org/2016/116).
- **[BDL17]** Eli Ben-Sasson, Iddo Bentov, Yinon Horesh, and Michael Riabzev (and batched Merkle multi-proof / Octopus constructions). *Scalable, Transparent, and Post-Quantum Secure Computational Integrity.* [IACR ePrint 2018/046](https://eprint.iacr.org/2018/046).
- **[BDT25]** Suyash Bagad, Yuval Domb, and Justin Thaler. *Speeding Up Sum-Check Proving.* [IACR ePrint 2025/1117](https://eprint.iacr.org/2025/1117).
- **[CBBZ23]** Binyi Chen, Benedikt Bünz, Dan Boneh, and Zhenfei Zhang. *HyperPlonk: Plonk with Linear-Time Prover and High-Degree Custom Gates.* EUROCRYPT 2023 / [IACR ePrint 2022/1355](https://eprint.iacr.org/2022/1355).
- **[CFW26]** Alessandro Chiesa, Giacomo Fenzi, and Zijing Weissenberg. *Zero-Knowledge Polynomial Commitments from Proximity Testing.* [IACR ePrint 2026/391](https://eprint.iacr.org/2026/391).
- **[Crit25a]** *Mutual Correlated Agreement up to the Johnson Bound.* [IACR ePrint 2025/2051](https://eprint.iacr.org/2025/2051).
- **[Crit25b]** *Improved Correlated Agreement Bounds for $s=2$.* [IACR ePrint 2025/2110](https://eprint.iacr.org/2025/2110).
- **[DP24]** Benjamin E. Diamond and Jim Posen. *Polylogarithmic Proofs for Multilinears over Binary Towers (FRI-Binius).* [IACR ePrint 2024/504](https://eprint.iacr.org/2024/504).
- **[FPR26]** Thibauld Feneuil, Matthieu Provin, and Matthieu Rivain. *Commit, Blindly Interact, Prove (CBIP).* [IACR ePrint 2026/2880](https://eprint.iacr.org/2026/2880).
- **[Gru24]** Angus Gruen. *Some Improvements for the PIOP for ZeroCheck.* [IACR ePrint 2024/108](https://eprint.iacr.org/2024/108).
- **[KS23]** Abhiram Kothapalli and Srinath Setty. *HyperNova: Recursive Arguments for Customizable Constraint Systems.* CRYPTO 2024 / [IACR ePrint 2023/573](https://eprint.iacr.org/2023/573).
- **[Pap23]** Shahar Papini and Ulrich Haböck. *Improving Logarithmic Derivative Lookups using GKR (LogUp-GKR).* [IACR ePrint 2023/1284](https://eprint.iacr.org/2023/1284).
- **[SL20]** Srinath Setty and Jonathan Lee. *Quarks: Quadruple-Efficient Transparent zkSNARKs.* [IACR ePrint 2020/1275](https://eprint.iacr.org/2020/1275).
- **[ST25]** Srinath Setty and Justin Thaler. *Twist and Shout: Faster Memory Checking Arguments via One-Hot Addressing and Increments.* [IACR ePrint 2025/105](https://eprint.iacr.org/2025/105).
- **[STW23]** Srinath Setty, Justin Thaler, and Riad Wahby. *Unlocking the Lookup Singularity with Lasso.* EUROCRYPT 2024 / [IACR ePrint 2023/1216](https://eprint.iacr.org/2023/1216).
- **[Tha22]** Justin Thaler. *Proofs, Arguments, and Zero-Knowledge.* Foundations and Trends in Privacy and Security, 2022.
