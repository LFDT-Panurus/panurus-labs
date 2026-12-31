# Feasibility Analysis: Integrating Kestrel (`2026-3585.pdf`) into ZKAT-SNARK HyperPlonk

> **Paper Analyzed:** *Birds of a Feather Fold Together* — Prashanth Ramakrishna (Strobe Labs), December 25, 2026 (`2026-3585.pdf`).  
> **Target Codebase:** `x/token/core/zkatsnark` (`nogh/v1` HyperPlonk + WHIR over BN254 and Goldilocks $\mathbb{F}_{p^4}$).  
> **Date:** December 27, 2026.

---

## Executive Summary

**Verdict: Do not integrate Kestrel into `x/token/core/zkatsnark`'s HyperPlonk `ActionCircuit` today.**

1. **Hard Cryptographic Blocker — No Zero-Knowledge (HVZK):** `zkatsnark` requires honest-verifier zero-knowledge to protect private token amounts, types, and blinding factors. Kestrel as published is a **non-ZK** polynomial commitment scheme that leaks witness information across five protocol messages (`u_1`, `Z_k`, `y_i`, $\Pi_{\text{sc}}^{(i)}$, and `w_leaf`). Adding HVZK is a research-level redesign (smudging overflows $q = 2^{64}-59$ and $\bar{q} = 2^{32}-527$; rejection sampling requires discrete Gaussians, MLWE hiding, masked projections, masked sumchecks, and new soundness/ZK proofs).
2. **Algebraic Incompatibility with Both Existing Backends:** Neither BN254 ($r \approx 2^{254}$, $r \equiv 1 \pmod{2^{28}}$) nor Goldilocks ($p_{\text{GL}} = 2^{64}-2^{32}+1 \equiv 1 \pmod{2^{32}}$) can instantiate Kestrel's ring $R_q = \mathbb{Z}_q[Y]/(Y^{128}+1)$, because complete splitting into 128 linear factors destroys Lyubashevsky–Seiler challenge-difference invertibility. Integration requires a **new 64-bit backend over $q = 2^{64}-59$** with 4–8× limb-splitting for full $\mathbb{F}_q$ wires and an extension field $\ge \mathbb{F}_{q^3}$/$\mathbb{F}_{q^4}$ if strict 128-bit round-by-round PIOP soundness is preserved.
3. **Mixed Performance at `zkatsnark` Scale ($M \approx 2^{17}\text{–}2^{21}$):** Kestrel's headline 38× prover speedup and 19.6× RAM advantage over WHIR occur at $M = 2^{28}$ (25.5 GiB WHIR codewords). At `zkatsnark`'s actual circuit sizes ($\mu = 12\text{–}17$), WHIR codewords fit in L3 cache and `zkatsnark`'s assembly kernels already deliver **45.6 ms** `W=1` / **210.9 ops/s** `W=32` proving and **~2.9 ms** `1t` ZK verification (**4,665 ops/s** full tx sweep / 4,679 ops/s isolated A/B, opt-in `r22`). Kestrel would cut proof sizes by **4×–12×** (~70–110 KiB under provable MSIS vs. ~435–627 KiB `Johnson` / ~1,001 KiB `UniqueDecoding` under WHIR), but at the cost of **3×–7× slower single-thread verification** (8.7–21.6 ms PCS-only) and **lower concurrent prover throughput**.
4. **Where `2026-3585.pdf` *Is* Applicable:**
   - **Future large-scale ($M \ge 2^{24}$), non-ZK aggregation layers** (e.g., batching thousands of token proofs or post-quantum signature aggregation via Peregrine).
   - **Standalone modular projection theorems (§3):** Directly applicable to lattice proofs in `x/token/services/identity/lazer` if they rely on heuristic dense $\mathrm{Bin}_1$ projections (note `2026-3585.pdf` Tables 5 & 7 benchmark `lazer-crypto` directly).

---

## 1. Summary of Kestrel (`2026-3585.pdf`)

Kestrel is a transparent, non-recursive multilinear polynomial commitment scheme built strictly from **standard unstructured Module-SIS** and `SHAKE256` (with outer matrix tiles expanded via `SHAKE256`-keyed `AES-128-CTR`), implemented in pure Rust (`Talon`).

### 1.1 Algebraic Structures

| Component | Structure | Parameters / Properties |
|---|---|---|
| **Outer commitment ring** | $R_q = \mathbb{Z}_q[Y]/(Y^{128} + 1)$ | $q = 2^{64} - 59 \equiv 5 \pmod 8$; splits into only 2 irreducible degree-64 factors, guaranteeing invertibility of all nonzero $\Delta c \in C_{128} - C_{128}$ ($\|\Delta c\|_\infty \le 2 < q^{1/2}/\sqrt{2} \approx 2^{31.4}$). |
| **Outer sumcheck field** | $\mathbb{F}_{q^2} = \mathbb{F}_q[u]/(u^2 - 2)$ | 128-bit field ($(2/q) = -1$). |
| **Outer challenges** | $C_{128} \subset \{-1, 0, 1\}^{128}$ | Weight 32, $\|M(c)\|_{\text{op}} \le 12$, $|C_{128}| > 2^{131}$. |
| **Compact tail ring (`Kestrel-Tucked`)** | $\bar{R}_{\bar{q}} = \mathbb{Z}_{\bar{q}}[X]/(X^{64} + 1)$ | $\bar{q} = 2^{32} - 527 \equiv 17 \pmod{32}$; splits into 8 degree-8 CRT slots aligned via Galois monomial twist to $K_0 \cong \mathbb{F}_{\bar{q}^8}$ (256-bit); challenges $C_{64}$ with $|C_{64}| > 2^{128.5}$, $T = 14.5$. |
| **Binary-field outer ring (`Kestrel`$_{F_2}$)** | $R^{(3)} \hookrightarrow S_{648} = \mathbb{Z}[Y]/(Y^{648}-Y^{324}+1)$ | 4-lane packing of $\mathbb{F}_{2^{162}}$ over 15-bit RNS primes $p_\ell \in \{9721, 17497, 19441\}$. |

### 1.2 Core Technical Contributions

1. **Exact, CLT-Free Modular Random Projections (§3, Lean 4 verified):**
   - Proves a 79-bit sparse-comb break against Orthus v1's $\ell_\infty$ Gaussian heuristic (Proposition 3.1) and an impossibility barrier for 256-row dense $\mathrm{Bin}_1$ $\ell_\infty$ checks at $\gamma \ge 1/2$ (Theorem 3.2).
   - Replaces Gaussian/Berry–Esseen heuristics with a shift-uniform **Fejér small-ball lemma directly on $\mathbb{Z}_q$** (Lemma 3.4), proving exact $2^{-128}$ modular soundness for dense $\mathrm{Bin}_1$ (256 rows, slack $<2.25\times$, headroom $q/1024$), block-sparse Kane–Nelson $\mathrm{KN}(32, 32)$ (1024 rows, 32 nonzeros/col, slack $<4.92\times$, headroom $q/56{,}000$), and Kronecker-composed chains $\mathrm{KN}^{(\ell)}$ / $\mathrm{Bin}_1^{(2)}$ for $O(\sqrt{M})$ projection verification.
   - Mechanized in 16.9k lines of Lean 4 (`talon-lean`) with zero `sorry`s and zero custom axioms.
2. **Non-Circular Denominator Reset ($\Pi_{\text{reset}}$, §4.2):**
   - Without resets, rewinding $k$ linear folding layers cross-multiplies relaxed denominators $\Delta c_i$, growing the extracted collision norm as $2^{k+1}(2T)^{2^{k+1}-k-2}\beta_{\text{leaf}}$ and overflowing 64-bit $q$ by $k = 3$ (Proposition 4.3).
   - Kestrel commits to $u_{i+1}$ *before* sampling projection $J_{i+1}$ and running the folding sumcheck $\Pi_{\text{sc}}^{(i)}$. Relaxed MSIS binding on $u_{i+1}$ uniquely pins the centered lift $W_{i+1}^\star = \Delta c_{i+1}^{-1} \bar{W}_{i+1} \bmod q$ independently of $J_{i+1}$, allowing Theorem 3.8 to certify $\|W_{i+1}^\star\|_2 < 5\beta_{i+1}$ and reset the denominator to $1$ at every layer (Lemma 4.4).
3. **Linear-MSIS Proof-Size Floor & Decoupled Opening Tails (§4.3):**
   - Double AM–GM proves that any non-recursive linear-folding MSIS scheme hits a witness fixed point $M^\star = 4\alpha\gamma$ and proof-size floor $kC + 4\sqrt{\alpha\gamma UW}$: ~90–115 KiB over 64-bit $R_q$ and ~35–41 KiB over 32-bit $\bar{R}_{\bar{q}}$ (Proposition 4.7).
   - Because the 3–5 KiB outer commitment $u_1 \in R_q^{\kappa_0}$ encodes no opening schedule, the prover chooses at opening time between **Kestrel-Fanned** (direct 64-bit tail, faster verification, ~82–95 KiB) and **Kestrel-Tucked** (limb-bridged 32-bit tail, ~51–65 KiB).
4. **Streaming & Applications (§4.4, §5):**
   - $O(1)$-working-memory committing and $O(\sqrt{M})$-RAM opening via seed-streamed flat matrices (`vaes` `AES-128-CTR`) with 0-byte stored keys.
   - Demonstrated on standalone prime-field PCS ($M = 2^{26}, 2^{28}$), Modular Lattice Jolt (14 RISC-V guests), Falcon-512 signature aggregation (`Peregrine`, 32,768 sigs), and binary fields (`Kestrel`$_{F_2}$, 2.72B bits).

---

## 2. Target Architecture: `x/token/core/zkatsnark` HyperPlonk

`x/token/core/zkatsnark` currently supports two transparent, post-quantum HyperPlonk + WHIR backends behind `crypto/backend.ProofSystemBackend`:

1. **BN254 HyperPlonk + WHIR** (`nogh/v1/crypto/internal/hyperplonk/bn254`):
   - Field: BN254 scalar field $\mathbb{F}_r$ ($\log_2 r \approx 253.60$ bits).
   - Regimes: `UniqueDecoding`, `Johnson`, `Capacity`; configurable `WHIRLogInvRate` $\in \{1,2,3\}$; optional `NativeLookups` (LogUp-GKR) and `PairedGate` (M2+M3 packing).
   - 115 assembly kernels across AMD64 (AVX-512 IFMA52, ADX/BMI2, 16-way AVX-512F SHA-256, SHA-NI) and ARM64 + optional Apple Silicon Metal GPU.
   - Typical 2×2 64-bit transfer sizes: `poseidon2` ($\mu = 12$), `sha256-compact` + `NativeLookups` ($\mu = 15$, $2^{17}$ wire entries), full `sha256` + `NativeLookups` ($\mu = 16$, $2^{18}$ wire entries).
2. **Goldilocks HyperPlonk + WHIR** (`nogh/v1/crypto/internal/hyperplonk/goldilocks`):
   - Base field: Goldilocks $p_{\text{GL}} = 2^{64} - 2^{32} + 1$; extension field: $\mathbb{F}_{p^4}$ (256-bit, required for strict $\le 2^{-128}$ round-by-round soundness in `Johnson`).
   - Compiled without a `gnark` fork via `frontend.CompileGeneric[constraint.U64W1]`.
   - Typical 2×2 64-bit transfer sizes: `sha256-compact` + `NativeLookups` ($\mu = 16$, 79,961 SCS constraints), full `sha256` + `NativeLookups` ($\mu = 17$, 159,418 SCS constraints).

### What HyperPlonk's PIOP Requires from Its PCS

From `bn254/hyperplonk.go` and `goldilocks/hyperplonk.go`:
1. **Deterministic Setup Commitment:** Commit to 3–5 preprocessed base-field multilinear polynomials (`Q, C, S`, plus `L` for native lookups and `Q2` for `PairedGate`) into a compact verifying key root.
2. **HVZK Witness Commitment:** Commit to the prover's wire table `W` ($4 \cdot 2^\mu$ elements) with statistical/computational hiding.
3. **Multi-Polynomial, Multi-Point & Sparse Linear-Form Opening:** Open all committed polynomials at ~8–14 distinct multilinear evaluation points *plus* one sparse `AtIndex` linear form (`padForm`) enforcing the CBIP HVZK pad constraints.
4. **Honest-Verifier Zero-Knowledge (HVZK):** Opening proof must not leak `W` beyond the public inputs and claimed evaluations (currently achieved via CBIP pad + uniform random blinding tail in col 3 of `W` + `[CFW26]` Round-0 ZK mask `M`).

---

## 3. Detailed Feasibility Analysis (6 Dimensions)

### 3.1 Dimension 1: Zero-Knowledge (HVZK) — **Hard Blocker**

Kestrel (`2026-3585.pdf`) is a **non-ZK succinct argument of knowledge**. A full-text audit of all 83 pages confirms there is no hiding proof, no simulator, and no blinding mechanism. Specifically, Protocol 1 (p. 33) leaks witness information at five points:

| Protocol Message | What Is Sent in Kestrel Protocol 1 | Leakage |
|---|---|---|
| Outer commitment $u_1$ | $u_1 = B_1 \operatorname{vec}(T_1^b) \bmod q$ (deterministic) | Not hiding; identical witnesses produce identical $u_1$. |
| Pre-challenge evals $u_{z,i}$ and leaf $Z_k$ | $Z_k$ sent in the clear at leaf | Reveals linear combinations of folded witness columns. |
| Random projections $y_{i+1}, y_{w,i}$ | $y_{i+1} = J_{i+1} W_{i+1}$ sent in the clear | Directly leaks 256–1024 linear projections of $W_{i+1}$ over $\mathbb{Z}$. |
| Folding sumchecks $\Pi_{\text{sc}}^{(i)}$ | Unmasked degree-2 univariate round polynomials | Reveals partial sums of witness entries. |
| Leaf opening $w_{\text{leaf}}, T_k^b$ | $w_{\text{leaf}} = W_k c_k$ sent in the clear | Directly reveals folded witness coordinates over $\mathbb{Z}$. |

**Why adding HVZK is a research-level redesign (not an engineering task):**
- **Flooding / smudging fails mathematically:** Statistically hiding $w_{\text{leaf}}$ or $y_i$ via wide additive masks requires $\ge 40\text{–}128$ bits of noise headroom above $\beta_{\text{ext}}$. Kestrel's extracted collision norm already reaches $\log_2 \beta_{\text{ext}} \approx 27\text{–}30$ bits inside a 64-bit modulus $q = 2^{64}-59$, and projection soundness requires $\theta \le q/56{,}000$ (KN) or $q/1024$ ($\mathrm{Bin}_1$). Smudging overflows $q$ and completely breaks the 32-bit `Kestrel-Tucked` tail ($\bar{q} = 2^{32}-527$).
- **Rejection sampling (Lyubashevsky / LaBRADOR-ZK style) requires redesigning every layer:**
  - Must add MLWE hiding randomness to $u_1, u_i, u_{z,i}$ (introducing a new hardness assumption alongside MSIS).
  - Must mask $w_{\text{leaf}}$ and every projection $y_{i+1}$ with discrete Gaussians + abort-and-retry rejection sampling, inflating norms by $\sim 12\times$ (+3.6 bits) per layer, increasing MSIS rank $\kappa$, and introducing non-trivial constant-time discrete Gaussian sampling requirements.
  - Masking $y_{i+1} = J_{i+1} W_{i+1} + r_{y}$ breaks Kestrel's direct $\ell_2$ norm check on $J_{i+1} W_{i+1}$ unless $\|r_y\|_2$ is independently bounded without creating a circularity in Lemma 4.4.
  - All $k-1$ inner folding sumchecks $\Pi_{\text{sc}}^{(i)}$ must also be ZK-masked (e.g., via CBIP or Libra masking polynomials).

### 3.2 Dimension 2: Field & Ring Compatibility — **Incompatible with Existing Backends**

#### BN254 (`hyperplonk/bn254`)
- **Evaluation field mismatch:** Kestrel proves evaluations over $\mathbb{F}_{q^2}$ ($q = 2^{64}-59$), not BN254 $\mathbb{F}_r$.
- **Challenge invertibility breaks over $\mathbb{F}_r$:** Since $r - 1$ is divisible by $2^{28}$, $Y^{128} + 1$ splits completely into $t = 128$ linear factors over $\mathbb{F}_r$. By [LS18, Cor. 1.2], invertibility requires $\|\Delta c\|_\infty < r^{1/t}/\sqrt{t} \approx 2^{253.6/128}/\sqrt{128} \approx 0.35 < 1$, giving **zero invertibility guarantee** for ternary challenges.
- **254-bit witness norms:** Even with a different ring degree, 254-bit elements would require ~16–32 limbs each, blowing up witness length by 16×–32×.

#### Goldilocks (`hyperplonk/goldilocks`)
- **Challenge invertibility breaks over $p_{\text{GL}}$:** Since $p_{\text{GL}} - 1 = 2^{32}(2^{32}-1)$, $Y^{128} + 1$ splits completely into 128 linear factors over $\mathbb{F}_{p_{\text{GL}}}$ ($p_{\text{GL}}^{1/128} \approx 1.41 < 2$). Kestrel **cannot** run directly over Goldilocks.

#### Hypothetical New Backend Over $q = 2^{64} - 59$ (`hyperplonk-kestrel`)
Switching the small-field backend's prime from $p_{\text{GL}}$ to $q = 2^{64} - 59$ is algebraically possible:
- **Zero-fork `gnark` compilation:** `frontend.CompileGeneric[constraint.U64W1]` (as in `goldilocks/internal/scs`) does not require 2-adicity for HyperPlonk's multilinear PIOP; only WHIR required 2-adicity for RS FFTs.
- **Circuits:** `sha256` and `sha256-compact` circuits work unchanged over $q = 2^{64}-59$ (same 16-bit spread lookup tables as Goldilocks). `poseidon2` requires new round constants and MDS matrices for $q$ (both $x^3$ and $x^5$ are valid S-boxes since $\gcd(3, q-1) = \gcd(5, q-1) = 1$).
- **Full $\mathbb{F}_q$ witness limb-splitting:** HyperPlonk wires (especially Poseidon2 states, permutation `Sigma`, and uniform random CBIP pads) are full 64-bit elements of $\mathbb{F}_q$, not narrow 32-bit integers. Kestrel handles full $\mathbb{F}_q$ via **streaming 8-bit limb-splitting** (Appendix B.1, p. 67) or 16-bit limbs, multiplying effective witness size $M$ by **4×–8×**.
- **Soundness gap ($\mathbb{F}_{q^2}$ vs. strict 128-bit RBR):** Kestrel's native $\mathbb{F}_{q^2}$ is 128-bit, giving ~116–120 bits of interactive PIOP + RoK soundness (sumcheck error $\mu D / |\mathbb{F}|$, GKR error $O(\mu^2 / |\mathbb{F}|)$, and Kestrel's $(m_i+1)(2\mu_{i+1}+1)/|\mathbb{F}|$). Matching `zkatsnark`'s strict $\le 2^{-128}$ round-by-round soundness policy (which motivated $\mathbb{F}_{p^4}$ in `goldilocks`) requires running the PIOP over $\mathbb{F}_{q^3}$ (192-bit) or $\mathbb{F}_{q^4}$ (256-bit) and widening Kestrel's extension gadget $G_F$.

### 3.3 Dimension 3: HyperPlonk PIOP Interface — **Compatible**

Assuming the HVZK and field hurdles were solved, Kestrel maps cleanly onto HyperPlonk's PIOP interface:
- **Preprocessed + witness commitments:** Pack preprocessed tables `(Q, C, S, [L], [Q2])` into a deterministic setup root $u_{\text{pre}} \in R_q^{\kappa_0}$ (3–5 KiB VK) and the prover's witness `W` into $u_W \in R_q^{\kappa_0}$, then open `(u_pre, u_W)` jointly using **Split-Root Kestrel** (Definition 4.10).
- **Multi-point + `padForm` batching:** Replace WHIR's native multi-form opening with one standard $m$-round degree-2 batched evaluation sumcheck:
  $$\sum_{x \in \{0,1\}^m} W(x) \cdot \left(\sum_{k=1}^{K} \alpha^{k-1}\,\widetilde{\mathrm{eq}}(r_k, x) + \alpha^K a_{\text{pad}}(x)\right) = \sum_{k=1}^{K} \alpha^{k-1} v_k + \alpha^K v_{\text{pad}},$$
  reducing all $K \approx 10\text{–}14$ evaluation claims plus the sparse `padForm` ($O(\mu)$ nonzeros) to a **single** multilinear evaluation claim $\widetilde{W}(r^\star) = v^\star$ passed to Kestrel (~0.5–1 ms prover, <0.1 ms verifier, ~1.5 KiB proof).

### 3.4 Dimension 4: Quantitative Performance at `zkatsnark`'s Scale

For a 2×2 64-bit `sha256-compact` transfer:
- BN254 `ActionCircuit` ($\mu = 15$, `PairedGate`): $4 \cdot 2^{15} = 2^{17}$ elements.
- 64-bit prime `ActionCircuit` ($\mu = 16$, `PairedGate`): $4 \cdot 2^{16} = 2^{18}$ elements $\implies M_{\text{eff}} \approx 2^{20}\text{–}2^{21}$ after 4–8× limb-splitting (plus preprocessed tables).

Comparing measured `zkatsnark` results (`docs/drivers/zkatsnark-hyperplonk-optimizations.md`, Sapphire Rapids 16 cores) against Kestrel's measured $M = 2^{20}$ benchmarks (`2026-3585.pdf` Table 20, AMD Zen 5 16 cores):

| Metric | `zkatsnark` BN254 WHIR (`Johnson`, `r20`/`r22`) | `zkatsnark` Goldilocks WHIR (`Johnson`, `r2`) | Kestrel at $M = 2^{20}$ (Table 20, **non-ZK, PCS only**) |
|---|---|---|---|
| **Proof Size** | ~610 KiB (`rate=2`) / ~435 KiB (`rate=3`, `Johnson` opt-in `r22`), ~1,001 KiB (`UniqueDecoding`) | ~379–413 KiB (`sha256*`), ~285 KiB (`poseidon2`) | **50.7 KiB** (`Tucked`) / **81.7 KiB** (`Fanned`) *(est. ~70–110 KiB w/ PIOP + ZK)* |
| **Prover Latency (`W=1`, 16t)** | **45.6 ms** (`rate=1`) / **46.6 ms** (`rate=2`) *(full e2e + ZK)* | 202.3 ms / 219.9 ms | **38.0 ms** (`Fanned`) / **45.4 ms** (`Tucked`) *(PCS only, no PIOP/solver/ZK)* |
| **Prover Throughput (`W=32`)** | **210.9 ops/s** (`4.74 ms/op`, `rate=1`) / **158.1 ops/s** (`rate=2`) | 44.9 ops/s / 35.5 ops/s | `1t` PCS: 96.8 ms (`Fanned`) / 159.6 ms (`Tucked`) $\implies$ **$\le$100–165 ops/s PCS-only** (lower after PIOP, solver, ZK) |
| **Verifier Latency (`1t`)** | **~2.9 ms** (`bn254.Verify`; 6.56 ms full tx, **4,665 ops/s** sweep / 4,679 A/B at `W=32`) | 12.32 ms (`2,097 ops/s` at `W=32`) | **8.72 ms** (`Fanned`) / **21.61 ms** (`Tucked`) *(PCS only — **3×–7× slower**)* |
| **Verifier Latency (`16t`)** | N/A (validators run 1t/tx concurrently) | N/A | 3.46 ms (`Fanned`) / 5.86 ms (`Tucked`) |
| **Prover RAM** | 44–82 MB/op | 44–82 MB/op | Tens of MiB (Kestrel's 19.6× RAM advantage only matters at $M \ge 2^{25}$) |
| **Security Basis** | SHA-256 + Johnson preprint (or proven `UniqueDecoding`) | SHA-256 + Johnson preprint (or proven `UniqueDecoding`) | **Provable unstructured MSIS** (no proximity conjectures) + `SHAKE256` + `AES-128-CTR` |
| **Zero-Knowledge** | Yes (HVZK) | Yes (HVZK) | **No** |

**Key takeaway from the numbers:**
- **Proof size is Kestrel's decisive win:** ~4×–12× smaller than WHIR, with provable MSIS security instead of Johnson/Capacity proximity bounds.
- **Latency/throughput favor WHIR at $\mu = 12\text{–}17$:** At `zkatsnark` scale, WHIR's codeword fits in L3 cache, whereas Kestrel's fixed 3-layer folding + projection + tail floor (~38–45 ms `16t`, ~97–160 ms `1t`) and $O(\sqrt{M})$ algebraic verifier contraction (8.7–21.6 ms `1t`) cannot beat `zkatsnark`'s AVX-512 WHIR prover or Merkle verifier.

### 3.5 Dimension 5: Binary-Field `Kestrel`$_{F_2}$ (§5.3)

`docs/drivers/zkatsnark-hyperplonk-optimizations.md` notes that beating BN254 by 5×–15× on SHA-256 requires a binary-tower PCS (e.g., `FRI-Binius`). Could `Kestrel`$_{F_2}$ fill that role?
- **No, for three reasons:**
  1. Still lacks **HVZK**.
  2. Incompatible with `gnark`'s prime-field `SparseR1CS` (requires a full binary-field PIOP + circuit rewrite, same as Binius).
  3. At small binary witness sizes (a 2×2 SHA-256 transfer is ~100K–500K bits vs. 170M–2.72B bits in Table 23), `Kestrel`$_{F_2}$'s fixed opening floor (~60–100 ms `16t`, ~35 ms `1t` verify) is much slower than hash-based binary PCSs like `FRI-Binius` (~0.5–1.2 ms verify).

### 3.6 Dimension 6: Implementation, Language & Maturity

- **Language & build constraints:** `x/token/core/zkatsnark` is pure Go (+ Plan 9 assembly), zero CGO by default. `Talon` is pure Rust. Integration requires either a multi-month **Go + AVX-512 IFMA/VAES rewrite** or introducing a **Rust CGO/FFI toolchain dependency**.
- **Audit & formal-verification boundary (Table 18, p. 79):** While the modular projection bounds and AM–GM proof-size floor are impressively verified in Lean 4, the interactive Kestrel RoK ($\Pi_{\text{layer}}, \Pi_{\text{reset}}$, limb bridge, split-root), ring arithmetic, and Rust implementation are paper-proved / test-covered only, and the paper is brand new (Dec 25, 2026) with no external audit.

---

## 4. Integration Scenarios & Recommendations

| Scenario | Feasibility | Recommendation |
|---|---|---|
| **1. Drop-in PCS swap in BN254 or Goldilocks HyperPlonk** | **Infeasible** (field/splitting incompatibility + no HVZK) | **Reject.** |
| **2. New `hyperplonk-kestrel` backend over $q = 2^{64}-59$ for `ActionCircuit`** | **Research-grade** (must invent/prove HVZK, rewrite backend in Go or FFI Rust, accept 3×–7× slower `1t` verify) | **Defer.** Revisit only if a proven HVZK Kestrel variant is published *and* proof size (~70–110 KiB under provable MSIS) outweighs validator TPS. |
| **3. Large-scale ($M \ge 2^{24}$) non-ZK aggregation / rollup / PQ sig aggregation (`Peregrine`)** | **High** (matches Kestrel's exact sweet spot: 58–65 KiB proofs, <1.3 GiB RAM, provable MSIS) | **Strong candidate** if Panurus adds a batch-aggregation or PQ signature-aggregation layer outside individual ZKAT transactions. |
| **4. Adopting §3 CLT-free modular projections in `x/token/services/identity/lazer`** | **High** (drop-in theory/kernel for lattice proofs; Tables 5 & 7 benchmark `lazer-crypto`) | **Worth evaluating independently** of HyperPlonk if `lazer` uses heuristic dense $\mathrm{Bin}_1$ norm checks. |
