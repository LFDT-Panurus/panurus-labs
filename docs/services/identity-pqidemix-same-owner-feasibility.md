# Feasibility & Design Analysis: Same-Owner Signature for `pqidemix`

> **Target Feature:** [Same-Owner Signature (`same-owner-signature.md`)](https://github.com/LFDT-Panurus/panurus/blob/1fa558f4f093abca6a0a57139ce04f3636cc8783/docs/drivers/same-owner-signature.md) (implemented for `idemixnym` in core Panurus's `zkatdlognogh` driver).  
> **Target Module:** `x/token/services/identity/pqidemix` (pure-Go + Go-Asm `CGO_ENABLED=0` post-quantum anonymous credentials built on blind Falcon-512 + LNP-tbox + ML-DSA-65).  
> **Related Documentation:** [Few-Millisecond, High-Security Post-Quantum Anonymous Credentials for Panurus](identity-pqidemix-performance-design.md), [PQIdemix Performance Evaluation & Experiment Directives](identity-pqidemix-performance-evaluation.md).  
> **Related Upstream Issue:** [LFDT-Panurus/panurus#3113](https://github.com/LFDT-Panurus/panurus/issues/3113) (*`ttx`: `EndorseView` derives same-owner signers twice per signature request*).  
> **Date:** December 30, 2026.

**Epistemic Labels:** Every claim in this document is explicitly tagged:
- `[VERIFIED IN CODE]` — verified directly against `panurus-labs` and `LFDT-Panurus/panurus` source code.
- `[EXACT MATH]` — derived analytically from exact ring, norm, and dimension equations.
- `[ESTIMATE / HEURISTIC]` — projected from measured Sapphire Rapids Stage C3 baselines or root-Hermite-factor heuristics.
- `[OPEN QUESTION / UNVERIFIED]` — requires empirical tooling (LaZer's `lin-codegen.py` + Lattice Estimator) before implementation.

---

## 1. Executive Summary

> **Short answer:**
> 1. **Exact algebraic replication** of `idemixnym`'s random linear combination $C = \sum \lambda_i N_i$ with unchanged `pqidemix` `P2` (`Profile128`) is **cryptographically impossible** (`[EXACT MATH]`).
> 2. **Functional replication** (1 owner signature / 1 presentation for $n$ same-owner `pqidemix` inputs, integrating with Panurus's `token/driver/sameowner` contracts) **is feasible** via a PQ-native **Block-Sparse Multi-Commitment `P2_B`** proof (Option B), with **zero security degradation**, **unchanged 337 B `nymEID` format**, **~12.0× smaller wire size** (`1,419 KB → ~117.8 KB` at $n=32$), and **~6.5× faster cold validation** (`54.1 ms → ~7.5–9.0 ms` at $n=32$).
> 3. **Crucial trade-off vs. `idemixnym`:** Because normal `pqidemix` precomputes `P2` off-path (`RecipientDataCache`), same-owner signing moves lattice proving **onto the signing path** (`0.56 ms → ~11.5 ms` at $n=2$; `8.99 ms → ~33–40 ms` at $n=32$). Consequently, same-owner for `pqidemix` is a **net win primarily for multi-input / consolidation transfers ($n \ge 4$)**, not small 2-input transfers.
> 4. **Panurus-labs compatibility:** Core Panurus's `ttx` and `identity` plumbing for `sameowner` is **already identity-type-agnostic** (`[VERIFIED IN CODE]`). Core `zkatdlognogh` hardcodes `idemixnym`, whereas `panurus-labs`'s own `x/token/core/zkatsnark` already integrates `pqidemix` and can implement the full `sameowner` flow **without modifying core Panurus** once `go.mod` is bumped to a Panurus commit containing `token/driver/sameowner`.

---

## 2. Why Direct Replication ($C = \sum \lambda_i N_i$) Is Impossible

In `idemixnym` (`token/services/identity/idemixnym/combined.go` in core Panurus), an owner identity is a Pedersen commitment $N_i = H_{\text{eid}}^{\text{eid}} \cdot H_{\text{rand}}^{r_i}$ in a prime-order group $\mathbb{G}_1$ where $r_i \in \mathbb{Z}_q$ has **no norm bound**. Thus $C = \sum \lambda_i N_i$ ($\sum \lambda_i = 1$) is a valid Pedersen commitment to $\text{eid}$ with opening $R = \sum \lambda_i r_i \bmod q$, verifiable by the exact same single-input verifier.

In `pqidemix` (`Profile128`), an owner identity `nymEID` (337 B) is a **hardened Ajtai lattice commitment** over $R_p = \mathbb{Z}_p[X]/(X^d + 1)$ with $d = 64$, $p = 12289$ (`x/token/services/identity/pqidemix/internal/lnp/params.go`, `prover/commit.go`):

$$N_i = \mathbf{a}_0 \cdot a_i + A'_{\text{com}} \cdot \boldsymbol{\rho}_i \pmod{12289}, \qquad A_{\text{com}} = [\mathbf{a}_0 \mid A'_{\text{com}}] \in R_p^{3 \times 12}$$

where $a_i = \text{EncAttrs}(\text{SHA-256}(\text{domain} \parallel \texttt{0x02} \parallel \text{EID})) \in R_p$ has 64 base-16 centered coefficients in $[-7, 8]$ ($\|a_i\|_2 \le 64$, `internal/lnp/poly.go`), and $\boldsymbol{\rho}_i \in R_p^{11}$ is **strictly short**: $\|\boldsymbol{\rho}_i\|_2^2 \le 41^2 = 1681$ (`L2Bsq[7] = 1681`, `internal/lnp/params.go`).

Attempting $C = \sum_{i=0}^{n-1} \lambda_i N_i \bmod 12289$ fails on **three independent grounds** (`[EXACT MATH]`):

### 2.1 Completeness Failure (Norm Explosion)

Since $\mathbb{E}[\|\boldsymbol{\rho}_i\|_2^2] = 11 \cdot 64 \cdot \mathrm{Var}(U([-2,2])) = 1408$ ($\|\boldsymbol{\rho}_i\|_2 \approx 37.5$):
- For uniform $\lambda_i \in \mathbb{Z}_{12289}$ (or $R_{12289}$), $\boldsymbol{\rho}^* = \sum \lambda_i \boldsymbol{\rho}_i \bmod 12289$ wraps mod $12289$ and has $\mathbb{E}[\|\boldsymbol{\rho}^*\|_2] \approx \mathbf{94{,}120} \gg 41$.
- Even for the smallest non-trivial integer weights at $n=2$ ($\lambda_1 = -1, \lambda_0 = 2$), $\mathbb{E}[\|\boldsymbol{\rho}^*\|_2] \approx \mathbf{83.9} > 41$.

An honest prover cannot satisfy `P2`'s hardwired `L2Bsq[7] = 1681`.

### 2.2 Soundness Failure ($R_{12289}$ Splits Completely)

Because $12289 - 1 = 12288 = 3 \cdot 2^{12}$ is divisible by $2d = 128$, $X^{64} + 1$ splits completely into 64 linear factors over $\mathbb{Z}_{12289}$:

$$R_{12289} \cong \mathbb{Z}_{12289}^{64}.$$

- **Scalar weights $\lambda_i \in \mathbb{Z}_{12289}$:** $|\mathbb{Z}_{12289}| = 12289$, so a single combination has soundness error $1/12289 \approx 2^{-13.58}$.
- **Ring weights $\lambda_i \in R_{12289}$:** Because $R_{12289}$ has zero divisors, a malformed commitment $N_1$ whose attribute differs from $a_0$ in a single NTT slot cancels whenever $\lambda_1$ is zero in that slot — still occurring with probability $1/12289 \approx 2^{-13.58}$.
- Achieving $2^{-128}$ soundness over $R_{12289}$ requires $\ge 10$ independent combinations (or $\kappa = 128$ combinations for binary weights $\lambda_i \in \{0,1\}$, which is worse than $n$ individual proofs for all $n < 128$).

### 2.3 M-SIS Binding Collapse of `Acom` Under Relaxed Norm Bounds

Even if `P2` relaxed $\|\boldsymbol{\rho}^*\|_2 \le B_{\rho^*}$, `Acom` ($K = 3 \cdot 64 = 192$ mod-$p$ equations, $M = 12 \cdot 64 = 768$ variables, $K \ln p \approx 1807.96$) has Gaussian heuristic $\mathrm{GH}(\Lambda_p^\perp) \approx 70.6$ and Minkowski bound $\le 291.8$. Using the Micciancio–Regev BKZ root Hermite factor $\ln \delta = (\ln \beta_{\text{SIS}})^2 / (4 K \ln p)$ with $\beta_{\text{SIS}} = \sqrt{128^2 + (2B_{\rho^*})^2}$ (since `P2` enforces $\|a^*\|_2 \le 64$, giving $\|a^* - a_{\text{honest}}\|_2 \le 128$ by the triangle inequality; `[EXACT MATH]` for $\beta, \delta$; `[ESTIMATE / HEURISTIC]` for bit-security anchored to `Profile128`'s documented `1.00350 → ~141C/128Q`):

| Relaxed $\|\boldsymbol{\rho}^*\|_2 \le B_{\rho^*}$ | $\beta_{\text{SIS}}$ `[EXACT MATH]` | Root Hermite Factor $\delta$ `[EXACT MATH]` | Approx. Binding Security `[ESTIMATE / HEURISTIC]` |
|---:|---:|---:|---|
| **41 (current `Profile128`)** | 152.0 | **1.00350** | **~141C / 128Q** *(design doc §4)* |
| **82** ($\Delta\boldsymbol{\rho}_i = \boldsymbol{\rho}_i - \boldsymbol{\rho}_0$) | 208.0 | **1.00395** | **~118–122C / 108–111Q** *(below 128Q target)* |
| **200** | 420.0 | **1.00506** | **~85–90C / <80Q** *(below NIST L1)* |
| **500** | 1,008 | **1.00663** | **~60C** *(broken)* |
| **1,000** | 2,004 | **1.00802** | **~40C** *(broken in seconds)* |
| **$\ge 6{,}144$** (mod $p$ wrap) | $> p$ | trivial | **0 bits** *(linear algebra over $\mathbb{Z}_{12289}$, $192 < 704$)* |

---

## 3. Alternatives Evaluated & Recommended Architecture

```mermaid
flowchart LR
    A["Goal: 1 Signature for n pqidemix Inputs"] --> B["Option A: Linear Combo C = sum(lambda_i N_i)"]
    A --> C["Option B: Block-Sparse Multi-Commitment P2_B"]
    A --> D["Option C: P2(N_0) + Standalone LNP_eq"]
    A --> E["Option D: Presentation Reuse / Batch Verify"]
    B --> B1["REJECTED: Completeness, Soundness & M-SIS Failure"]
    C --> C1["RECOMMENDED: Zero Security Loss, 1 Proof System, 1.42 MB RAM"]
    D --> D1["DROPPED: -20C/-18Q M-SIS Drop & Recovery/Multi-Device Failure"]
    E --> E1["NOT APPLICABLE: Unlinkable nyms Prevent Reuse & Keep Wire Size O(n)"]
```

### 3.1 Why Alternatives A, C, and D Were Ruled Out

- **Option A (Tweaked linear combination / larger modulus $p'$):** Changing `Acom` to a larger modulus $p' \approx 2^{50}$ breaks the 337 B `nymEID` format (inflating every on-ledger owner to $\ge 1.6\text{–}2.5$ KB) and requires cross-modulus proving against Falcon-512's $p = 12289$.
- **Option C (Decoupled `P2` on $N_0$ + standalone `LNP_eq` on $\Delta\boldsymbol{\rho}_i = \boldsymbol{\rho}_i - \boldsymbol{\rho}_0$):** Eliminated on three decisive grounds (`[VERIFIED IN CODE]` + `[EXACT MATH]`):
  1. Proving $\|\Delta\boldsymbol{\rho}_i\|_2 \le 82$ drops `Acom` M-SIS binding by ~20C / ~18Q bits (`141C/128Q → ~120C/109Q`, a permanent bottleneck if the CA upgrades to Falcon-1024). Fixing it by proving exact $\|\boldsymbol{\rho}_i\|_2 \le 41$ pushes `LNP_eq` to ~85% of `P2_B`'s dimensions while still paying ~20 KB fixed second-proof overhead.
  2. Reusing $N_0$'s precomputed `SignerInfo` fails under Option 1 key recovery (`IdentityStore` lacks $N_0$'s `SignerInfo` or `siKey` changed), multi-device credentials, and revocation-handle / `EphemAlgID` rotation.
  3. Forces maintaining two separate LNP-tbox proof systems for no security or complexity advantage.
- **Option D (Presentation reuse / batch verification):** Under Panurus's unlinkable model, each input has a distinct `nymEID` hashed into `ctx_P2`, so presentations cannot be reused across inputs, and verifier-side batch verification does not reduce signature count or wire size.

### 3.2 Recommended Design: Block-Sparse Multi-Commitment `P2_B` (Option B)

#### 3.2.1 Intuition & Proof-Size Anatomy: Why Amortizing *Inside* LNP-tbox Works

Classical `idemixnym` folds $n$ commitments **before** proving because Pedersen randomness $r_i \in \mathbb{Z}_q$ is unbounded. In `pqidemix`, Ajtai commitments cannot be folded outside the proof (§2), so Option B instead proves all $n$ commitments **simultaneously inside one ABDLOP / LNP-tbox proof (`P2_B`)**.

This works remarkably well because a single `Profile128` `P2` proof (`ProofLen = 38,722 B`, `internal/lnp/params.go`) is dominated by **fixed cryptographic overhead** (the Falcon-512 credential preimage, BDLOP commitments, quadratic Schwartz–Zippel checks, and 256-dimensional JL projections) that stays constant as the bucket size $B$ grows (`decProofP2`, `internal/lnp/verify.go`, `[VERIFIED IN CODE]` + `[EXACT MATH]`):

| Proof Component (`decProofP2`) | Size at $B=1$ | Scaling with Bucket Size $B$ | Role in LNP-tbox (`internal/lnp/verify.go`) |
|---|---:|---|---|
| `tB` (`L + LExt = 12` polys, 51 b/coeff) | `4,896 B` | **Constant** (`LExt = 12`) | BDLOP commitments to `y3(4), y4(4), beta(1), g(2), g_quad(1)` |
| `h` (`Lambda/2 = 2` polys, 51 b/coeff) | `816 B` | **Constant** | Garbled Schwartz–Zippel quadratic equation outputs |
| `tA1` (`KMSIS` polys, 35 b/coeff) | `7,000 B` (`KMSIS=25`) | **+560 B** (`KMSIS: 25→27` at $B=32$) | High bits of ABDLOP commitment `A1*s1 + A2'*s21 + s22` |
| `c` (`40 B`) + `hint` (`KMSIS` polys) | `~1.8–2.1 KB` | **+~160 B** (`KMSIS: 25→27`) | Challenge poly (`64×5` b) + `Ghint3`-coded `DCompress` hint |
| `z21` (`M2 - KMSIS = 51` polys, `Log2Stdev2=14`) | `~6,732 B` | **Constant** (`m2Prime = 51`) | BDLOP opening randomness response |
| `z3` (`4` polys, `Log2Stdev3=18`) | `~656 B` | **Constant** (256 JL coords) | JL projection of $\mathbf{s}_3$ (exact $\ell_2$ non-wraparound) |
| `z4` (`4` polys, `Log2Stdev4=29`) | `~1,008 B` | **Constant** (256 JL coords) | JL projection of $\mathbf{s}_4$ (mod-$p$ quotient lift) |
| **`z1` (`M1Ext = 12B + 64` polys, `Log2Stdev1=23`)** | **`~15.5 KB`** *(76 polys)* | **Linear: `+12` polys/input (`~2.45 KB`)** | Witness response `y1 + c * s1` (`11` for `rho_i` + `1` for `upsilon_i`) |
| **Total `P2_B` proof** | **`38,722 B`** (`~37.8 KiB`) | **`~38.7 KB + 2.45(B-1) KB`** | **`~115.3–117.8 KB` at $B=32$** *(vs. `1,419 KB` for 32 independent sigs)* |

#### 3.2.2 Exact Statement Over $R_p = \mathbb{Z}_{12289}[X]/(X^{64}+1)$

Matching the exact sign conventions and column layout in `prover/user.go` and `verifier/verifier.go` (`[VERIFIED IN CODE]` + `[EXACT MATH]`), for bucket size $B \in \{4, 8, 16, 32\}$:

- **Dimensions:** $N' = 8 + 3(B + 1) = 3B + 11$ rows, $M_1 = 45 + 11(B + 1) = 11B + 56$ witness polynomials, $Z = 7 + (B + 1) = B + 8$ Euclidean norm groups, $M_{1,\text{ext}} = M_1 + Z = 12B + 64$, and $N_{\text{bin}} = 8$ binary polynomials (`Ps = [16..23]`).
- **Linear relation $A_B \mathbf{w} + \mathbf{u} \equiv \mathbf{0} \pmod{12289}$:**

$$A_B = \begin{pmatrix}
\underbrace{A_R}_{8 \times 16} & \underbrace{A_\tau}_{8 \times 8} & \underbrace{-I_8}_{8 \times 8} & \underbrace{-B_2}_{8 \times 8} & \underbrace{A_M}_{8 \times 5} & \mathbf{0} & \mathbf{0} & \cdots & \mathbf{0} \\
\mathbf{0} & \mathbf{0} & \mathbf{0} & \mathbf{0} & \mathbf{e}_{\text{RH}} \otimes \mathbf{a}_0 & A'_{\text{com}} & \mathbf{0} & \cdots & \mathbf{0} \\
\mathbf{0} & \mathbf{0} & \mathbf{0} & \mathbf{0} & \mathbf{e}_{\text{EID}} \otimes \mathbf{a}_0 & \mathbf{0} & A'_{\text{com}} & \cdots & \mathbf{0} \\
\vdots & \vdots & \vdots & \vdots & \vdots & \vdots & \vdots & \ddots & \vdots \\
\mathbf{0} & \mathbf{0} & \mathbf{0} & \mathbf{0} & \mathbf{e}_{\text{EID}} \otimes \mathbf{a}_0 & \mathbf{0} & \mathbf{0} & \cdots & A'_{\text{com}}
\end{pmatrix}, \quad
\mathbf{w} = \begin{pmatrix} \mathbf{r} \text{ (0..15)} \\ \boldsymbol{\tau} \text{ (16..23)} \\ \mathbf{s}_1 \text{ (24..31)} \\ \mathbf{s}_2 \text{ (32..39)} \\ \mathbf{m} \text{ (40..44)} \\ \boldsymbol{\rho}_{\text{RH}} \text{ (45..55)} \\ \boldsymbol{\rho}_0 \text{ (56..66)} \\ \vdots \\ \boldsymbol{\rho}_{B-1} \end{pmatrix}, \quad
\mathbf{u} = \begin{pmatrix} \mathbf{c}_0 \\ -\mathbf{N}_{\text{RH}} \\ -\mathbf{N}_0 \\ \vdots \\ -\mathbf{N}_{B-1} \end{pmatrix}$$

where $\mathbf{e}_{\text{RH}}$ selects column `43` (`IdxRH = 3`) and $\mathbf{e}_{\text{EID}}$ selects **the single shared column `42` (`IdxEID = 2`) across all $B$ `nymEID` rows**.

- **Norm & binary constraints (`Es`, `NVec`, `L2Bsq`, `Ps`):**
  - Binary (`Ps = 16..23`): $\boldsymbol{\tau} \in \{0, 1\}^{8 \times 64}$.
  - Group 0 (`0..15`): $\|\mathbf{r}\|_2^2 \le 109^2 = 11{,}881$.
  - Group 1 (`24..39`): $\|\mathbf{s}_1, \mathbf{s}_2\|_2^2 \le 34{,}034{,}726$.
  - Groups 2..6 (`40..44`): $\|m_j\|_2^2 \le 64^2 = 4{,}096$ each.
  - Group 7 (`45..55`): $\|\boldsymbol{\rho}_{\text{RH}}\|_2^2 \le 41^2 = 1{,}681$.
  - Groups $8+i$ (`56+11i .. 66+11i`, $i = 0 \dots B-1$): $\|\boldsymbol{\rho}_i\|_2^2 \le 41^2 = 1{,}681$ each.
- **Code-level implementation notes (`[VERIFIED IN CODE]`):** (1) Single-input `P2` orders `coms = [comEID, comRH]` (`km.go`), whereas `P2_B` places `nymRH` first (rows `8..10`) ahead of the contiguous `nymEID_0..B-1` block for clean block-sparse indexing. (2) Both `prover/user.go` and `verifier/verifier.go` (`comValid`) currently reject `len(idxCom) > 2` and duplicate attribute indices, so `P2_B` uses dedicated `PresGenSameOwner` / `PresVerSameOwner` entry points.

#### 3.2.3 LNP-tbox Lifting from $R_p$ to $R_q$ ($q = 2^{50} + 565$) & Parameter Survival

Verified directly against `internal/lnp/prove.go` and `internal/lnp/verify.go` (`[VERIFIED IN CODE]` + `[EXACT MATH]`):

1. **Exact $\ell_2$ norm proofs via binary slack `upsilon`:** The ABDLOP witness is $\mathbf{s}_1 = (\mathbf{w}, \boldsymbol{\upsilon}) \in R_q^{M_{1,\text{ext}}}$. For each norm group $g \in \{0, \dots, Z-1\}$, the prover encodes the non-negative slack $\Delta_g = B_g^2 - \|\mathbf{w}_g\|_2^2$ in binary into $\upsilon_g(X) = \sum_b ((\Delta_g \gg b) \bmod 2) X^b \in \{0,1\}^{64}$ (at most 11 non-zero bits per commitment group, so $\|\upsilon_g\|_2^2 \le 11$). `szAccumulateUpsilon` enforces $\upsilon_g[c]\,(\upsilon_g[c]-1) = 0$, and `szAccumulateL2` enforces $\sum_{k \in E_g} \langle \mathbf{w}_k, \mathbf{w}_k \rangle + \langle \upsilon_g, \mathrm{powB}_g \rangle \equiv B_g^2 \pmod q$ using the cyclotomic automorphism $\sigma_{-1}$ (`PolyAuto`).
2. **Exact mod-$p$ linear equation lift via $p^{-1} \bmod q$ and `z4`:** Prover and verifier lift $(A_B, \mathbf{u})$ to $R_q$ via `PInv` $= p^{-1} \bmod q = 60{,}834{,}692{,}663{,}673$: $D_s = \mathrm{red}_q(p^{-1} A_B)$, $\tilde{\mathbf{u}} = \mathrm{red}_q(p^{-1} \mathbf{u})$. If $A_B \mathbf{w} + \mathbf{u} = p \cdot \mathbf{k}$ over $\mathbb{Z}[X]/(X^d+1)$, then $\mathbf{s}_4 := D_s \mathbf{w} + \tilde{\mathbf{u}} \equiv \mathbf{k} \pmod q$. Proving $\mathbf{s}_4$ is short via the 256-coordinate JL projection $\mathbf{z}_4 = \mathbf{y}_4 + \beta_4 R_4 \mathbf{s}_4$ and the **$\ell_\infty$ check $\|\mathbf{z}_4\|_\infty \le B_{z_4}$** (`verify.go`, `prove.go`) ensures $p \cdot \|\mathbf{s}_4\|_\infty < q/2$, so $p \cdot \mathbf{s}_4 = A_B \mathbf{w} + \mathbf{u}$ holds over $\mathbb{Z}$ without wraparound mod $q$, hence $A_B \mathbf{w} + \mathbf{u} \equiv \mathbf{0} \pmod p$.
3. **Non-wraparound of exact $\ell_2$ sums via `z3`:** Every polynomial of $\mathbf{s}_1 = (\mathbf{w}, \boldsymbol{\upsilon})$ appears **exactly once** in $\mathbf{s}_3$ (`Nex = M1Ext`, `prove.go`), so $\|\mathbf{s}_3\|_2 \equiv \|\mathbf{s}_1\|_2$ identically. The JL projection $\mathbf{z}_3 = \mathbf{y}_3 + \beta_3 R_3 \mathbf{s}_3$ is checked in $\ell_2^2$ (`||z3||_2^2 <= Bz3sqr`). All binary, $\ell_2$, `z3`, and `z4` equations are batched via `Lambda = 4` Schwartz–Zippel challenges into `h[0], h[1]` and verified in `quadManyVerify`.
4. **Why `Log2Stdev1/3/4` and $Q = 2^{50} + 565$ survive up to $B=32$:**
   - **Witness & `s3` norm:** Base $\|\mathbf{w}_{\text{base}}\|_2^2 = 34{,}069{,}280$ ($\|\mathbf{w}\|_2 = 5{,}836.89$, dominated by Falcon-512's $34{,}034{,}726$). Adding $B-1 = 31$ commitments adds $31(41^2 + 11) = 52{,}452$ (**+0.15% to $\|\mathbf{s}_1\|_2^2$, +0.077% to $\|\mathbf{s}_1\|_2 = \|\mathbf{s}_3\|_2$**). Thus **`Log2Stdev1 = 23`, `Log2Stdev3 = 18`, and `Bz3sqr` are unchanged**.
   - **Quotient `s4` norm:** The 8 Falcon rows contribute $\propto 8 \cdot 5{,}834^2 = 2.72 \times 10^8$, while 99 commitment rows contribute $\propto 99 \cdot (64^2 + 41^2) = 5.72 \times 10^5$ (**+0.21% to $\|\mathbf{s}_4\|_2^2$, +0.11% to $\|\mathbf{s}_4\|_2$**). Thus **`Log2Stdev4 = 29` and `Bz4` are unchanged**.
   - **ABDLOP $\beta_{\text{MSIS}}$ & $Q$:** $B_{z_1} \propto \sqrt{M_{1,\text{ext}}} \cdot \sigma_1$ grows by $\sqrt{448/76} = \mathbf{2.428\times}$ (+1.28 bits) to $1.96 \times 10^9$, giving $\beta_{\text{MSIS}} \approx 4\eta\sqrt{B_{z_1}^2 + B_{z_{21}}^2} \approx 1.10 \times 10^{12} \approx \mathbf{2^{40.00}} \ll Q = 2^{50} + 565$ (**10 bits of headroom**, preserving division-free `remPosQ` and 52-bit AVX-512IFMA kernels!). Keeping $Q$ fixed, $(\ln \beta_{\text{MSIS}})^2$ increases by $+6.7\%$, bumping **`KMSIS: 25 → 27`** and **`M2: 76 → 78`** (`m2Prime = 51` unchanged). *(Exact parameters require running `lin-codegen.py` `[OPEN QUESTION / UNVERIFIED]`.)*

#### 3.2.4 Block-Sparse `StmtCache`, `szAccumulateZ4`, and CRT/IFMA Guards

1. **Shared Block-Sparse `StmtCache` (`1.42 MB` total across all 4 buckets):** Current dense `[NPrime][M1]` `StmtCache` (`internal/lnp/verify.go`) would consume **156.5 MB** (verifier) / **223.5 MB** (prover) per IPK at $B=32$ and degrade `VerifyCold` to `15–25 ms` (`[VERIFIED IN CODE]`). Exploiting that rows `0..7` touch only cols `0..44` (`360` polys) and all $B+1$ commitment blocks share the **exact same scheme-global `Acom[3][12]`** (`36` polys), we store only `Cred[8][45]` + `Com[3][12]` + one `208 B` `HStateDs` SHAKE128 snapshot per bucket: **`1.42 MB` verifier / `2.03 MB` prover per IPK shared across all four buckets `{4, 8, 16, 32}`** (**110× smaller** than a single dense $B=32$ cache) (`[EXACT MATH]`).
2. **Factorized `szAccumulateZ4` (`1,455` CRT muls vs. `43,656`):** Computing `oDsAZ1[row] = sum_col ODs[row][col] * auto(z1[col])` (`internal/lnp/verify.go`) takes `360` muls (`Cred`) + `36` (`nymRH`) + `3` muls once for the shared `a0z42[j] = oDs_Com[j][0] * autoZ1[42]` + `33B` (`rho_i`) = **`399 + 33B` = `1,455` CRT poly muls** at $B=32$ (**30× reduction**; `1,548` without factoring `a0z42`) (`[EXACT MATH]`).
3. **2-Prime Garner CRT Survival & Mandatory `crtPolyDotIFMA` Chunking Guard:**
   - Exact 2-prime Garner CRT limit is $(p_0 p_1 - p_0)/2 \approx \mathbf{2^{98.9}}$ (`[EXACT MATH]`). Sparse `oDsAZ1` (max 45 cols) has $|T(k)| \le 2^{86.1}$; worst-case Cauchy–Schwarz on `A1*z1` and `tZ3` (length `M1Ext = 448`) is $\le 2^{87.3}\text{–}2^{88.94} \ll 2^{98.9}$ (**~10–11.7 bits headroom**).
   - **Mandatory IFMA guard (`[VERIFIED IN CODE]`):** `crtPolyDotIFMA` uses 1 lazy Montgomery reduction per **$\le 252$ terms**. At $B=16$ (`M1Ext=256`) and $B=32$ (`M1Ext=448`), dot products **must chunk into blocks of $\le 252$ terms** (2 chunks) to prevent 104-bit accumulator overflow.

#### 3.2.5 Security Proof Sketch, Bucket Padding & Direct-SoK Wire Contract

- **Completeness (`[EXACT MATH]`):** For $n \le B$ valid openings $(\boldsymbol{\rho}_0, \dots, \boldsymbol{\rho}_{n-1})$ to the credential's `a = EncAttrs(H(EID))`, deterministically padding slots $n \dots B-1$ with $(N_0, \boldsymbol{\rho}_0)$ satisfies every row of $A_B \mathbf{w} + \mathbf{u} \equiv \mathbf{0} \pmod{12289}$ and every binary/$\ell_2$ bound in `L2Bsq`.
- **Knowledge Soundness & $n$-Independent M-SIS Binding (`[EXACT MATH]`):** Under LNP-tbox knowledge soundness *(classical-ROM weak SSE assumed; QROM open — same caveat as `Profile128` `P2`)*, any valid `P2_B` proof extracts a Falcon-512 credential preimage for `a*` (`||a*||_2 <= 64`) and openings $\boldsymbol{\rho}^*_i$ (`||rho*_i||_2 <= 41`) for every $i \in \{0, \dots, n-1\}$. If any input $N_j$ was honestly created by Bob for $a_{\text{Bob}} \ne a^*$ with $\|\boldsymbol{\rho}_{\text{Bob}}\|_2 \le 41$, subtracting the two openings yields a non-zero $\text{M-SIS}_{3, 12, 12289, \beta}$ solution for `Acom`:

  $$\mathbf{a}_0 (a^* - a_{\text{Bob}}) + A'_{\text{com}} (\boldsymbol{\rho}^*_j - \boldsymbol{\rho}_{\text{Bob}}) \equiv \mathbf{0} \pmod{12289}$$

  with $\beta_{\text{SIS}} \le \sqrt{(64 + 64)^2 + (41 + 41)^2} = \sqrt{23{,}108} \approx \mathbf{152.01}$ ($\delta \approx 1.00350$, **~141C / 128Q**) — **strictly independent of $n$ and $B$**. If $a^* = a_{\text{Bob}}$, the adversary broke SHA-256 on `HashAttr(IdxEID, EID)` or forged a Falcon-512 credential *(subject to the Falcon-512 CA security floor in [identity-pqidemix-performance-design.md](identity-pqidemix-performance-design.md) §5)*.
- **Zero-Knowledge & Safety of `(N_0, rho_0)` Padding (`[EXACT MATH]`):** LNP-tbox rejection-sampled Gaussian responses (`z1, z21, z3, z4`) are statistically independent of $\mathbf{w}$ even when $\boldsymbol{\rho}_n = \dots = \boldsymbol{\rho}_{B-1} = \boldsymbol{\rho}_0$, because `y1` and `R3` use independent masks/columns for every slot and the padding pattern is deterministic from the public input count $n$.
- **Lazy `DeriveSigner` + Direct-SoK `P2_B` (No Ephemeral `ML-DSA-65`) (`[VERIFIED IN CODE]`):**
  - Because `ttx`'s `EndorseView` (`token/services/ttx/endorse.go` in core Panurus; see [LFDT-Panurus/panurus#3113](https://github.com/LFDT-Panurus/panurus/issues/3113)) currently calls `DeriveSigner` **twice** (once to probe ownership and discard, once to sign), `pqidemix.KeyManager.DeriveSigner` validates cheaply (`EID`, `ProfileID`, `C_pq`, $n$ `OpeningVerify` calls — `< 0.4 ms` at $n=32$) and returns a lazy `Signer` that proves `P2_B` only inside `Sign(msg)`.
  - Binding `SHA-256(msg)` directly into `ctx_P2_so = "panurus/pqidemix/so/v1" || byte(profileID) || byte(B) || SHA-256(ipk) || C_pq || len32(nymRH) || nymRH || SHA-256(msg)` drops ephemeral `ML-DSA-65` (`-5,261 B` wire, `-0.281 ms` sign, `-0.038 ms` verify) with no new DoS class (attackers can already mint `(esk_evil, epk_evil)` in `0.4 ms`).
  - The same-owner signature uses a dedicated 4-field DER schema `{profileID, bucketB, nymRH, pres}` (vs. 6 fields for single-input `Signature`), ensuring single-input `Verifier.Verify` and `CombinedVerifier.Verify` mutually **fail closed**.
- **Power-of-2 Buckets $B \in \{4, 8, 16, 32\}$ & Threshold $n \ge 4$:** Defaulting to per-input signing for $n < 4$ avoids an ~18× signing-path latency regression at $n=2$ (`0.56 ms → ~11.5 ms`); for $n > 32$, chunk into $\lceil n/32 \rceil$ `P2_32` proofs.

---

## 4. Quantitative Cost Comparison (Sapphire Rapids AVX-512IFMA, 1 Thread)

Baseline numbers are `[VERIFIED IN CODE / MEASURED]` from [identity-pqidemix-performance-evaluation.md](identity-pqidemix-performance-evaluation.md) (`Identity = 8.89 ms`, `Sign = 0.281 ms`, `VerifyCold = 1.69 ms`, sig `= 44.35 KB`). Option B numbers are `[ESTIMATE / HEURISTIC]` assuming block-sparse `StmtCache` and Direct-SoK `P2_B` (no ephemeral `ML-DSA-65`).

| $n$ | Bucket $B$ | Baseline Wire | **Option B Wire** | Baseline Sign Path* | **Option B Sign Path** *(lazy)* | Baseline VerifyCold** | **Option B VerifyCold** *(sparse)* |
|---:|---:|---:|---:|---:|---:|---:|---:|
| **2** | *(fallback)* | 88.7 KB | *~46.6 KB (1.9×)* | **0.56 ms** | ~11.5 ms | 3.38 ms | ~2.3–2.5 ms *(1.4×)* |
| **4** | **4** | 177.4 KB | **~46.6 KB** *(3.8×)* | **1.12 ms** | ~11.5 ms | 6.76 ms | **~2.3–2.5 ms** *(2.8×)* |
| **8** | **8** | 354.8 KB | **~56.6 KB** *(6.3×)* | **2.25 ms** | ~14.5 ms | 13.5 ms | **~3.0–3.5 ms** *(4.2×)* |
| **16** | **16** | 709.6 KB | **~76.6 KB** *(9.3×)* | **4.50 ms** | ~21.0 ms | 27.0 ms | **~4.5–5.5 ms** *(5.4×)* |
| **32** | **32** | 1,419 KB | **~117.8 KB** *(12.0×)* | **8.99 ms** | ~33–40 ms | 54.1 ms | **~7.5–9.0 ms** *(6.5×)* |

*\*Baseline Sign Path assumes `P2` precomputation in `RecipientDataCache` (total amortized CPU including off-path `Identity()` is $n \times 9.17\text{ ms}$, i.e., `293.5 ms` at $n=32$). Note also `P2_B` inherits LNP-tbox's ~44% single-lane rejection-sampling CV unless paired with speculative parallel `quad` lanes.*  
*\*\*Baseline `VerifyCold` is embarrassingly parallel across validator CPU cores (e.g., `~3.4 ms` wall-clock on 16 cores at $n=32$), whereas Option B reduces **total validator CPU-ms** by ~6.5× under high TPS.*

---

## 5. Panurus Integration, Wire Contracts & Trust Boundaries `[VERIFIED IN CODE]`

### 5.1 Audited Panurus Callsites & Combined Identity `C_pq`

Every callsite of `OwnerSigners` across core Panurus (`token/driver/request.go`, `token/metadata.go`, `token/request.go`, `token/services/ttx/endorse.go`, `token/core/zkatdlog/nogh/v1/validator/validator_transfer.go`, `token/services/auditor/auditor.go`) was audited: **zero callsites pass `C` to `DeserializeVerifier`, `GetOwnerVerifier`, or `AuditInfoDeserializer`**.
- **Combined Identity `C_pq` (33 B):** `0x02 || SHA-256("panurus/pqidemix/sameowner/v1" || uint32(n) || N_0 || ... || N_{n-1} || len32(bind) || bind)`, wrapped in `TypedIdentity{Type: pqidemix.IdentityType}`. Because `len(raw) == 33 != 337`, `checkIdentity` and `DeserializeVerifier` fail closed if misused.
- **`CombinedAuditInfo`:** Canonical JSON `{version: 1, kind: "same_owner", profile_id, eid, rh, bind, nym_eids, opening_eids, nym_rh, opening_rh}` (omitting `Pres`, which `DeriveSigner` does not need). At $n=32$, size is **`~69.2 KB`**, fitting comfortably under `maxAuditInfoLen = 128 KiB`.

### 5.2 Driver Plumbing (`panurus-labs` Without Editing Core Panurus)

- **Dependency bump:** Both `pqidemix/go.mod` and `zkatsnark/go.mod` currently pin `panurus v0.28.1-0.20261204154123-22ea89e5bc8c`, which predates `token/driver/sameowner`. Running `make update-dep` to Panurus `main` brings in `sameowner` with zero core Panurus edits.
- **`x/token/core/zkatsnark` changes needed:** Currently has zero `sameowner` plumbing (`[VERIFIED IN CODE]`). Requires: (1) `same_owner_signature` bool in `TransferAction` proto + `IsSameOwnerSigned()`, (2) `OwnerSignersResolver` + `addSameOwnerSignature` in `nogh/v1/transfer.go`, (3) `CombineOwners` + `GetCombinedOwnerVerifier` in `nogh/v1/driver/deserializer.go`, and (4) `verifyTransferSameOwnerSignature` in `nogh/v1/validator`. *(Note: `zkatsnark` itself is experimental; enabling `pqidemix` same-owner in core `zkatdlognogh` would require an upstream Panurus PR.)*

### 5.3 Recovery, Revocation & Privacy

- **Option 1 key recovery & `nymRH`:** Because `P2_B` commits to ONE `nymRH` from the signing wallet's **current** credential (`km.go`), a re-enrolled credential (`RH_new`) can consolidate tokens received under both `RH_old` and `RH_new` (more flexible than `idemixnym`, which requires `RH_0`). The existing Option 1 trust-boundary caveat ([identity-pqidemix-performance-design.md](identity-pqidemix-performance-design.md) §3.2 — Auditor must bind `sig.NymRH == auditInfo.NymRH`, or verifier-side revocation must be added) applies unchanged.
- **Zero-core-change Auditor `NymRH` binding (`[VERIFIED IN CODE]`):** In core Panurus `token/services/ttx/collectendorsements.go`, `ttx` already collects owner spend signatures **before** calling `requestAudit`, and `token/core/common/auditor.go` already accepts custom `transferValidators []ValidateTransferAuditFunc` with full access to `ctx.TokenRequest.Signatures`. Thus `zkatsnark` can verify `sig.NymRH` against `AuditInfo` (after verifying the `P2_B` signature against `MarshalToSign()`) **without any upstream Panurus changes**.
- **Privacy:** Identical to `same-owner-signature.md` — opt-in via `token.WithSameOwnerSignature()`, disclosing on-ledger that all $n$ inputs share one EID.

### 5.4 Upstream Panurus Changes: What Would (and Would Not) Simplify This Plan `[VERIFIED IN CODE]`

**Headline:** Once `panurus-labs` runs `make update-dep` to pick up `token/driver/sameowner`, **zero upstream Panurus changes are strictly required** to implement Option B for `pqidemix` + `x/token/core/zkatsnark`.

#### Worthwhile Small Upstream PRs (Optional, Low-Risk, Backwards-Compatible)

1. **Cache derived `driver.Signer` locally in `EndorseView.handleSignatureRequests`** (`token/services/ttx/endorse.go`, ~10 LOC; tracked in [LFDT-Panurus/panurus#3113](https://github.com/LFDT-Panurus/panurus/issues/3113)):
   - Eliminates the double `DeriveSigner` call (`extractDerivedSigners` discarding the signer, then `handleSignatureRequestFor` calling `deriveOwnerSigner` again).
   - Keep the cache map strictly local to `handleSignatureRequests`, `defer clear(derivedCache)` on return, and evict `derivedCache[uid]` when `pending[uid] == 0` (handling cross-phase signers safely without violating the no-cached-private-keys rule).
   - *Benefit:* Immediately cuts `idemixnym` derivation work in half; for `pqidemix` Direct-SoK, proving still runs lazily inside `Sign(msg)` (since `DeriveSigner` does not receive `msg`), so it avoids only `<0.4 ms` of duplicate `OpeningVerify`.
2. **Reserve an experimental/extension `IdentityType` range (or `7`)** in core Panurus `token/driver/wallet.go` (currently `0..6` are taken; `pqidemix` uses unreserved `7` with a collision warning).

#### Upstream Changes Evaluated & Ruled Out / Deferred

- **Exporting `sameowner.SignerDeriver` / unifying `signerDeriver` interfaces:** Already exported in `token/driver/sameowner/sameowner.go`; the unexported `typedSignerDeriver` in `deserializer/signer.go` takes an extra `typ` parameter and cannot be naively unified.
- **Auditor `SpendSignatureAuditor` hook:** Unnecessary — `common.NewAuditor`'s `transferValidators` already exposes `ctx.TokenRequest.Signatures`.
- **Pluggable `TypedOwnerCombinerMultiplex` & shared `token/core/common` same-owner helpers:** Deferred as premature abstraction while `zkatsnark` is experimental in `panurus-labs` (only warranted if/when `pqidemix` same-owner is integrated into core `zkatdlognogh` or a second core driver adopts `sameowner`).

#### Deployment Configuration Note (No Core Code Change): `token.validation.limits`

- Core Panurus `DefaultResourceLimits()` (`token/token/limits.go`) sets `MaxSignatureBytes = 8 KiB` and `MaxRequestBytes = 256 KiB` (enforced in `token/core/common/limits.go`).
- Both single-input `pqidemix` (`~44 KB`) and `P2_B` (`~46.6–117.8 KB` for $B=4..32$) require configuring `token.validation.limits` (`maxSignatureBytes >= 128 KiB`, `maxRequestBytes >= 512 KiB`) identically across all validating peers/chaincode validators via `config.NewResourceLimitsProvider` (consensus-relevant).
- `CombinedAuditInfo` (`~69.2 KB` at $n=32$) lives in off-chain `TransferMetadata.OwnerSigners[i].AuditInfo` and is **not** subject to `MaxMetadataValueBytes = 4 KiB` (which applies only to on-chain `TransferAction.Metadata`).

---

## 6. Phase 0 Gate & Open Questions `[OPEN QUESTION / UNVERIFIED]`

Before writing Go implementation code, one quantitative gate must be executed:
1. **Run LaZer's `lin-codegen.py` + Lattice Estimator** for `P2_B` at $B \in \{4, 8, 16, 32\}$ (`NPrime = 3B+11`, `M1 = 11B+56`, `Z = B+8`, `DELTA = 1.0036`) to obtain exact `Q`, `KMSIS`, `M2`, `Log2Stdev1..4`, `DCompD`, `Gamma`, `ProofLen`, expected rejection restarts, and verified core-SVP security.
2. **Confirm target driver:** Decide whether to target `x/token/core/zkatsnark` in `panurus-labs` (experimental, zero core Panurus edits) or pursue upstream pluggable `sameowner` support in core Panurus `zkatdlognogh`.
3. **Confirm minimum input threshold:** Decide whether `pqidemix` same-owner should default to `n >= 4` (recommended to avoid the ~18× signing-path latency regression at `n = 2`) or `n >= 2` to match `idemixnym` strictly.
