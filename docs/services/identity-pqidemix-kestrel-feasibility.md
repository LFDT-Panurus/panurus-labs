# Feasibility Analysis: Integrating Kestrel (`2026-3585.pdf`) into `pqidemix`

> **Paper Analyzed:** *Birds of a Feather Fold Together* — Prashanth Ramakrishna (Strobe Labs), December 25, 2026 (`2026-3585.pdf`).  
> **Target Module:** `x/token/services/identity/pqidemix` (pure-Go + Go-Asm `CGO_ENABLED=0` post-quantum Idemix anonymous credentials built on blind Falcon-512 + LNP-tbox + ML-DSA-65).  
> **Related Documentation:** [Few-Millisecond, High-Security Post-Quantum Anonymous Credentials for Panurus](identity-pqidemix-performance-design.md).  
> **Date:** December 27, 2026.

---

## Executive Summary

**Verdict: Do NOT replace `pqidemix`'s `P2` presentation proof with Kestrel / Peregrine, and do NOT replace `pqidemix`'s 256-row dense $\mathrm{Bin}_1$ projections (`z3`/`z4`) with Kane–Nelson `KN(32, 32)`.**

1. **Replacing `P2` (LNP-tbox) with Kestrel / Peregrine is strictly worse on every axis:**
   - **Hard Blocker — No Zero-Knowledge (HVZK):** `pqidemix` is an anonymous credential scheme where hiding `(usk, EID, RH, s1, s2, tau, rho_eid, rho_rh)` is the entire security goal. Kestrel and Peregrine (`2026-3585.pdf` §4–5.2) provide **zero hiding / zero-knowledge** (sending commitments, projections, sumchecks, and folded leaf witnesses in the clear).
   - **Scale mismatch (4,288 integers vs. millions):** `P2`'s entire witness is only `M1 = 67` degree-64 polynomials (**4,288 small integers**). Sending `P2`'s masked 1-round ABDLOP/LNP-tbox opening directly (**37.8 KiB** with full HVZK; **70.7 ms** `Identity` / **16.2 ms** `VerifyCold` on M1 Max, ~18–35 ms / ~9–15 ms on Sapphire Rapids AVX-512) is **smaller and faster** than Kestrel's multi-layer folding floor (**48–78 KiB**, **115.8 ms** prove / **20.5 ms** `1t` verify for `Peregrine-Tucked` at $N = 256$, *without* ZK).
2. **Replacing `z3`/`z4`'s dense $\mathrm{Bin}_1$ projections with `KN(32, 32)` regresses speed, proof size, and norm bounds:**
   - `pqidemix`'s projected witnesses `s3` (4,864 ints ≈ 38 KiB) and `s4` (896 ints ≈ 7 KiB) sit entirely in L1/L2 cache. By `2026-3585.pdf`'s own **Projection Duality** (§3.5, Table 5), `KN(1)` is **27% slower (`0.73×`)** than dense $\mathrm{Bin}_1$ even at 13× larger witnesses (`len = 256` × 256 = 65,536 coeffs) and only wins past L2 cache (>1M coeffs).
   - Quadrupling rows from `256` (`loff3 = 4`) to `1,024` (`16` polys) would bloat `tB` and `z3` by **~7+ KiB**, double `LExt` (`12 → 24`), and worsen extraction slack (`<2.25×` → `<4.92×`).
3. **Two concrete wins `pqidemix` *can* take from `2026-3585.pdf`:**
   - **Stage B formal security proof (zero code/wire change):** Theorem 3.5 & Table 4 give a **Lean 4–verified, CLT-free exact modular soundness theorem** for 256-row dense $\mathrm{Bin}_1$ over any $q \ge 2$ (strengthening `z3`'s formal proof), and our audit against Theorem 3.2 confirms `pqidemix`'s `z4` $\ell_\infty$ check is **not** vulnerable to the Orthus v1 sparse-comb bug.
   - **Optional `arm64` / scalar micro-optimization (Appendix B.3):** Talon's L1-resident 4-byte lookup-table strategy for dense 256-row $\mathrm{Bin}_1$ transposes can accelerate `szAcc4RowsFromBitsGeneric` on `arm64` / non-AVX-512 targets.

---

## 1. Current `pqidemix` Architecture & Measured Baselines

From `x/token/services/identity/pqidemix/internal/lnp/params.go`, `prove.go`, `verify.go`, and live `BenchmarkPQIdemix` measurements (`CGO_ENABLED=0`, Apple M1 Max):

| Property | Value in `pqidemix` (`Profile128`) |
|---|---|
| **Ring & Modulus** | $R_q = \mathbb{Z}_q[X]/(X^{64}+1)$, $q = 1{,}125{,}899{,}906{,}843{,}189 \approx 2^{50}$ (51-bit), 3 × 50-bit NTT primes (`ModuliP`) |
| **Statement Ring** | $R_p = \mathbb{Z}_{12289}[X]/(X^{64}+1)$ (Falcon-512 + 2 Ajtai nyms `nymEID`, `nymRH`) |
| **Witness Dimensions** | `M1 = 67` polys (**4,288 ints**), `M1Ext = 76`, `M2 = 76`, `KMSIS = 25`, `NBin = 8` (512-bit $\tau$), `Z = 9` $\ell_2$-norm groups |
| **JL Projections** | `z3`: 256-row dense $\mathrm{Bin}_1$ on `s3` (`nex * D = 4,864` ints), $\ell_2$ check `||z3||_2^2 <= Bz3sqr` (`1.137e14`)<br>`z4`: 256-row dense $\mathrm{Bin}_1$ on `s4` (`NPrime * D = 896` ints), $\ell_\infty$ check `||z4||_inf <= Bz4` (`1.331e10`) |
| **Proof / Sig Size** | `P2` proof: **38,722 B (~37.8 KiB)**; total signature w/ ML-DSA-65 + `nymRH` + DER: **~43.3 KiB** (`44,344 B`) |
| **Measured (M1 Max, `CGO_ENABLED=0`, pre-Stage-C3 baseline)** | `Identity`: **70.7 ms** · `Sign`: **0.178 ms** · `VerifyCold`: **16.2 ms** · `VerifyCached`: **0.184 ms** · `MatchIdentityCold`: **17.2 ms** *(subsequent Stage C3–C5 Single-Use measurements are much faster—**9.26 ms** `Identity`, **0.437 ms** `Sign`, **1.70 ms** cold `Verify` on Sapphire Rapids—further strengthening this verdict; see [Performance Evaluation](identity-pqidemix-performance-evaluation.md))* |
| **Projected (Sapphire Rapids AVX-512, pre-Stage-C3)** | `Identity`: **~18–35 ms** · `Sign`: **0.256 ms** · `VerifyCold`: **~9–15 ms** · `VerifyCached`: **0.038 ms** *(superseded by Single-Use measurements above)* |
| **Zero-Knowledge** | Full HVZK (MLWE-hiding ABDLOP commitments + bimodal Gaussian rejection sampling on `z1, z2, z3, z4`) |

---

## 2. Detailed Evaluation of Integration Paths

### 2.1 Path 1: Replacing `P2` (LNP-tbox) with Kestrel / Peregrine

**Verdict: Strictly infeasible / counterproductive.**

1. **Zero-Knowledge is missing:** Kestrel (`2026-3585.pdf` Protocol 1, p. 33) and Peregrine (§5.2) are non-ZK arguments of knowledge. They transmit deterministic outer commitments $u_1$, unmasked projections $y_i = J_i W_i$, unmasked sumchecks $\Pi_{\text{sc}}^{(i)}$, and unmasked leaf openings $w_{\text{leaf}} = W_k c_k$ in the clear. Adding HVZK to Kestrel is a research-level redesign (smudging overflows $q = 2^{64}-59$ and $\bar{q} = 2^{32}-527$; rejection sampling requires MLWE hiding, masked projections, masked inner sumchecks, and new soundness/ZK proofs).
2. **Proof-size regression (Linear-MSIS floor):** By Proposition 4.7 of `2026-3585.pdf`, any non-recursive linearly folded unstructured MSIS scheme hits a proof-size floor of ~35–41 KiB (32-bit `Tucked` ring) / ~90–115 KiB (64-bit `Fanned` ring) regardless of witness smallness. In Table 22, even `Peregrine-Tucked` at its smallest batch size ($N = 256$ Falcon-512 signatures, *non-ZK*) produces **48.2 KiB** proofs (`Fanned`: **77.6 KiB**), which is **larger** than `pqidemix`'s **37.8 KiB** full-HVZK `P2` proof.
3. **Latency regression:** At $N = 256$ (Table 22, Zen 5 `1t`, *non-ZK*), `Peregrine-Tucked` takes **115.8 ms prove / 20.5 ms verify** (`Fanned`: **53.9 ms prove / 6.27 ms verify**), whereas `pqidemix` already proves and verifies with full HVZK in **~18–35 ms / ~9–15 ms** on Sapphire Rapids (and **70.7 ms / 16.2 ms** on M1 Max in pure Go).
4. **Why LNP-tbox wins here:** For a single anonymous credential ($M = 4{,}288$ coefficients), a 1-round non-succinct lattice Sigma/ABDLOP proof avoids folding overhead, projection resets, and sumcheck rounds altogether. (This is the exact same reason LaBRADOR was ruled out in `identity-pqidemix-performance-design.md` Appendix.)

---

### 2.2 Path 2: Replacing `pqidemix`'s Dense $\mathrm{Bin}_1$ Projections (`z3`, `z4`) with `KN(32, 32)`

**Verdict: Do NOT switch `Bin1` → `KN(32, 32)`; DO adopt Theorem 3.5 for Stage B formal proofs.**

#### Why `KN(32, 32)` loses inside `pqidemix`
1. **Cache-regime inversion (Projection Duality, §3.5 & Table 5):**
   - `2026-3585.pdf` Table 5 benchmarks AVX-512 `Bin1` (256 rows) vs. `KN(1)` (1,024 rows) inside `lazer-crypto`:
     - At `len = 256` (65,536 coeffs — **13× larger** than `pqidemix`'s `s3` and **73× larger** than `s4`), `KN(1)` is **0.73× (27% slower)** than dense $\mathrm{Bin}_1$.
     - `KN(1)` only pulls ahead (`1.23×`) at `len = 4096` (>1,000,000 coeffs) once witnesses spill L2 cache.
   - `pqidemix`'s `s3` (38 KiB) and `s4` (7 KiB) stay completely L1/L2-resident.
2. **Proof-size & parameter blowup:**
   - Switching `z3` from 256 rows (`loff3 = 4` polys) to 1,024 rows (`16` polys) adds **+12 polynomials to `tB`** (~4.9 KiB) and **+12 polynomials to `z3`** (~2.4 KiB), doubles `LExt` (`12 → 24`), and increases extraction slack from `<2.25×` ($\mathrm{Bin}_1$) to `<4.92×` (`KN(1)`), inflating `Stdev3`, `BPrime * s21`, and `KMSIS`.

#### Security Audit: Is `pqidemix`'s `z4` $\ell_\infty$ Check Vulnerable to the Orthus v1 Bug (§3.1)?
**No.**
- In `2026-3585.pdf` Proposition 3.1 & Theorem 3.2, 256-row dense $\mathrm{Bin}_1$ $\ell_\infty$ checks break when used to bound an **$\ell_2$ norm** ($\|w\|_2 \ge \theta$) at threshold $\gamma \ge 1/2$ (Orthus v1 used $\gamma = 0.74$, leaking 79 bits on 2-sparse combs).
- In `pqidemix`, `z4` (`PolyLInf(&z4[i]) <= Bz4`) enforces an **$\ell_\infty$ soundness target** ($\|s_4\|_\infty < q/p$, proving $A s_1 - t \equiv 0 \pmod{12289}$ via $s_4 = p^{-1}(A s_1 - t) \bmod q$).
- Checking the exact constants in `internal/lnp/params.go`:
  $$\frac{q}{p} = \frac{1{,}125{,}899{,}906{,}843{,}189}{12{,}289} \approx 9.16 \times 10^{10}, \qquad B_{z_4} = 13{,}314{,}398{,}617 \approx 1.33 \times 10^{10},$$
  $$\frac{2 B_{z_4}}{q/p} \approx 0.291 < \frac{1}{2}.$$
- Any nonzero mod-$p$ residual in $A s_1 - t$ forces at least one coordinate $|s_{4, j_0}| \ge q/p > 2 B_{z_4}$. Conditioning on all other coordinates $j \neq j_0$, at most $\chi_{j_0} = 0$ (probability $1/2$) can land inside $[-B_{z_4}, B_{z_4}]$, giving exact 256-row soundness $\le 2^{-256}$ (matching the "Peaked" regime of Theorem 3.5).

#### Direct Value for Stage B Formal Verification
- **Theorem 3.5 & Table 4 (`talon-lean`):** Provide a Lean 4–mechanized, CLT-free exact modular soundness proof for 256-row dense $\mathrm{Bin}_1$ over every integer modulus $q \ge 2$ (eliminating Berry–Esseen / Gaussian heuristics). `pqidemix` can cite this directly in its Stage B formal proof for `z3` with **zero changes to parameters, wire format, or code**.

---

### 2.3 Path 3: Future Extensions (`Peregrine`, Revocation, and Kernel Tricks)

1. **`Peregrine` (§5.2) Falcon-512 Aggregation:**
   - Although `pqidemix`'s Issuer CA uses the exact same Falcon-512 ring ($p = 12289$, $d = 512$), `Peregrine` **cannot** aggregate `pqidemix` user presentations across transactions because each user's Falcon-512 signature `(s1, s2)` is *secret* inside `P2`.
   - `Peregrine` is only relevant if Panurus later aggregates **public** Falcon-512 signatures (e.g., validator/endorser/consensus attestations).
2. **Verifier-Side Anonymous Revocation ([Performance Design §5.2 #1](identity-pqidemix-performance-design.md#52-post-stage-c-backlog)):**
   - Proving non-revocation in a large Merkle tree / accumulator still requires **HVZK** (to keep Alice's revocation handle hidden). Until a proven HVZK variant of Kestrel exists, Kestrel cannot be used for anonymous revocation proofs.
3. **ARM64 / Non-AVX-512 Kernel Micro-Optimization (Appendix B.3, p. 77):**
   - `pqidemix` already has AVX-512 assembly for `szAcc4RowsFromBits` and `dotFromBits` on `amd64` (`internal/lnp/asm_dispatch_amd64.go`), while `arm64` falls back to `szAcc4RowsFromBitsGeneric` (`internal/lnp/asm_dispatch_arm64.go`).
   - Talon's L1-resident **4-byte half-pass lookup table** for 256-row dense $\mathrm{Bin}_1$ transposes (Appendix B.3, p. 77) is a clean, self-contained optimization candidate if speeding up `pqidemix`'s `arm64` / scalar `VerifyCold` path becomes a priority.

---

## 3. Summary Decision Matrix

| Target in `pqidemix` | Technique from `2026-3585.pdf` | Feasible? | Rationale |
|---|---|:-:|---|
| Replace `P2` (LNP-tbox) | Kestrel / Peregrine PCS (§4, §5.2) | **No** | No HVZK; 4,288-int witness is too small (Kestrel is larger: 48–78 KiB vs. 37.8 KiB, and slower). |
| Replace `z3`/`z4` $\mathrm{Bin}_1$ | Kane–Nelson `KN(32, 32)` (§3.3) | **No** | `s3`/`s4` are L1/L2-resident; §3.5 proves $\mathrm{Bin}_1$ beats `KN` on speed, proof size, and norm. |
| Stage B formal proof (`z3`/`z4`) | Theorem 3.5 & Table 4 (Fejér CLT-free $\mathrm{Bin}_1$) | **Yes** | Drop-in Lean 4–verified soundness for `z3`; audit confirms `z4` $\ell_\infty$ is safe ($2B_{z_4}/(q/p) \approx 0.29$). |
| `arm64` / scalar `VerifyCold` | 4-byte L1 LUT $\mathrm{Bin}_1$ transpose (App. B.3) | **Yes** | Optional micro-optimization for `szAcc4RowsFromBitsGeneric` on `arm64` / non-AVX-512 CPUs. |
| Public Falcon-512 sig aggregation | Peregrine (§5.2) | **Separate scope** | Applicable only to *public* Falcon-512 validator/endorser signatures, not anonymous credentials. |
