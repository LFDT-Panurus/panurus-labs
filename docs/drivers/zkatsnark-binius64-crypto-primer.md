# Binius64+1 Cryptographic Primer: ePrint 2026/3591 ($\Pi^*$) & Panurus's ZKAT-SNARK Variant

!!! info "Audience & Epistemic Scope"
    This document is a graduate-level technical guide for cryptography PhD students and protocol researchers.
    It explains the mathematical construction, ROM/QROM security proofs, model boundaries, confirmed minor errata,
    and open research questions of **Binius64+1** (V. Botta & E. Ragnoli, *ePrint 2026/3591*, 113 pp.), alongside
    the exact protocol deviations in Panurus Labs' pure-Go `zkatsnark` implementation (`binius64`). Every claim
    explicitly distinguishes what is **proved**, what is **heuristic/conjectured**, and what is **unproved**.

---

## 1. Motivation: Why Generic BCS / spBCS Theorems Fail for Binius64

Post-quantum wallet-authentication proposals such as ZKPoSP (`ePrint 2026/1508`) and Project Eleven use a NIZK to
prove knowledge of a pre-quantum seed or hardened BIP-32 key derivation once discrete logarithms break. The security
reduction for signing/authentication with a NIZK has two coupled steps:

1. Replace real proofs observed by the adversary with simulated proofs (requiring **statistical zero knowledge**, Def. 2).
2. Extract a witness from the adversary's forgery on a fresh statement $x^* \notin Q_S$ while the adversary continues
   to receive simulated proofs (requiring **straight-line true-simulation extractability (tSE)**, Def. 3, **with the
   same simulator** $\mathrm{Sim} = (\mathrm{Sim}_\rho, \mathrm{Sim}_P)$ in the QROM, Def. 4).

Standard hash-based NIZK compilation theorems—BCS (`[BCS16]`), QROM BCS (`[CMS19a]`, `[CDHZ26]`), UC BCS (`[CF24]`),
and series-parallel BCS (`spBCS`, `[SG26]`)—do **not** apply to upstream Binius64 (revision `487127b4`) for three
concrete structural reasons (§1, pp. 2–3):

1. **Unsalted Merkle leaves + $q$-coordinate pad:** Upstream Binius64 salts nothing and reserves $q$ uniform pad
   coordinates in each ZK round oracle for $q$ FRI queries. This suffices for IOP HVZK (the $q$ opened symbols are
   uniform), but a compiled proof also reveals **unopened sibling leaf hashes** in Merkle authentication paths. With
   only $q$ pad coordinates, $q$ opened evaluations can uniquely determine the degree-$<q$ pad polynomial, leaving no
   provable min-entropy in unopened leaves against a distinguisher who knows the witness $w$.
2. **32-byte iterated transcript extension:** When a round requires $> 32$ bytes of challenges, upstream repeatedly
   hashes the 32-byte digest (`H(d)`, `H(H(d))`, ...) and starts the next transcript point with the last extension
   digest. Those 32-byte extension inputs collide in length with 32-byte round-oracle Merkle leaves, and in the QROM
   compressed oracle an extension chain enters the database one query at a time—breaking single-query instability
   bounds (Remark 49, p. 72).
3. **Unbound constraint system & parameters:** Upstream absorbs public inputs and an optional prefix, not the
   constraint system or FRI parameters, preventing multi-relation composition under one random oracle.

---

## 2. Binius64 Itself: Arithmetization, Inner IOP & Outer ZK Wrapper (§3, pp. 13–18)

Before examining the modifications of Binius64+1 ($\Pi^*$), it helps to understand **upstream Binius64** (revision
`487127b4`) as a two-layer interactive oracle proof compiled with a running-hash Fiat–Shamir transcript.

```mermaid
flowchart LR
    CS["Inner Constraint System C<br/>64-bit words: AND, IMUL, BMUL, ZERO<br/>(shifted-word XOR operands)"]
    IN["Inner IOP (Steps S2–S4)<br/>IntMul (logUp*) → BinMul → BitAnd → Zero<br/>→ Shift → Public Eval → Ring Switching"]
    OTP["OTP Encryption<br/>Prover sends m_j + k_j<br/>(keys k in Round-0 precommit P)"]
    OUT["Outer R1CS C_out (Steps S5–S6)<br/>Symbolic inner verifier over GF(2^128)<br/>+ 2 dummy muls/segment + Libra masked MLE-check"]
    BF["Combined Opening (Steps S7–S8)<br/>Batched G_r = (1-γ)M_r + γω_r<br/>BaseFold sumcheck + Additive-NTT FRI + q queries"]
    CS --> IN --> OTP --> OUT --> BF
```

### 2.1 Constraint System & Binary-Field Packing
A Binius64 constraint system $\mathcal{C}$ operates natively on 64-bit binary words $w_0, \dots, w_{N-1} \in \{0,1\}^{64}$
($n_{\mathrm{io}}$ public words, plus hidden witness words packed two per $\mathbb{K} = \mathrm{GF}(2^{128})$
element in the trace $W$). Constraints come in four families—`AND` (bitwise $O_A \land O_B = O_C$), `MUL`/`IntMul`
($64\times 64 \to 128$-bit unsigned integer multiplication), `BinMul` (**128-bit** multiplication in
$\mathbb{K} = \mathrm{GF}(2^{128})$ over 6 word operands $\llbracket O_8, O_9 \rrbracket \cdot
\llbracket O_{10}, O_{11} \rrbracket = \llbracket O_{12}, O_{13} \rrbracket$, §5.2 p. 37), and `ZERO` (linear
equality)—where every operand is a XOR of shifted witness/public words (`SLL`, `SLR`/`SRL`, `SAR`/`SRA`, `ROTR`, and
32-bit lane variants `SLL32`, `SRL32`, `SRA32`, `ROTR32`; Go `cs/system.go` uses `SLR`/`SAR` for 64-bit).

Because SHA-256 and bitwise operations map directly to 64-bit `AND`/`ZERO` constraints (requiring **no** prime-field
bit-decomposition or lookup tables), Binius64 achieves dramatic circuit-size reductions on hash-heavy statements.

**Why Additive NTT & Novel Polynomial Basis?** Because $|\mathbb{K}^\times| = 2^{128} - 1$ is odd, $\mathbb{K}$ has
no $2^k$-th roots of unity and cannot use standard multiplicative FFTs. Instead, Binius64 evaluates Reed–Solomon codes
over an $\mathbb{F}_2$-linear subspace $D_0 \subseteq \mathbb{K}$ via the **Gao–Mateer / Lin–Chung–Han additive NTT**
(`[LCH14]`) in the **novel polynomial basis** $(X_i)$ ($\deg X_i = i$). Crucially, BaseFold couples multilinear
sumcheck and FRI via the additive-NTT folding identity $\mathrm{fold}(\mathrm{Enc}_i(t), \beta) =
\mathrm{Enc}_{i+1}(t(\beta, \cdot))$ (Imported Result I6(c), p. 30), so each challenge $\eta_i$ simultaneously binds
one sumcheck variable and folds the Reed–Solomon codeword by half.

### 2.2 Round-Oracle Zero-Knowledge Commitment (§3.1, p. 14)
Every committed oracle (precommit keys $P$, trace $W$, `logUp*` pushforwards, outer private witness $Z$, Libra mask
$G_{\mathrm{Libra}}$) is treated as witness-dependent and committed as a **zero-knowledge round oracle**
$M_r \in \mathbb{K}^{2^{\ell_r}}$:

1. **Pad:** Fill the top $q_{\mathrm{pad}}$ entries of $M_r$ with uniform elements of $\mathbb{K}$ (no constituent
   reaches the pad).
2. **Order reversal (bitwise complement):** Commit the reversed table $\widetilde{M}_r[i] = M_r[i \oplus (2^{\ell_r} - 1)]$
   (index reversal $(2^{\ell_r}-1)-i$, *not* bit-reversal; §3.4 D3 p. 20 explicitly contrasts this with the Blueprint's
   bit-reversed indexing) so the pad occupies coefficients $0, \dots, q_{\mathrm{pad}} - 1$ in the novel polynomial
   basis $(X_i)$. *(Following §3.3 p. 14, Sections 4–7 below write $M_r$ for this reversed committed table.)*
3. **Interleaved mask & RS encoding:** Sample a uniform mask $\omega_r \in \mathbb{K}^{2^{\ell_r}}$ and encode
   $(\widetilde{M}_r, \omega_r)$ via the additive NTT into a Reed–Solomon codeword of rate $2^{-\ell_\rho}$
   (domain size $2^{\ell_r + \ell_\rho}$).
4. **Merkle commitment & lifting:** Hash each 32-byte pair $(\mathrm{Enc}(\widetilde{M}_r)[y], \mathrm{Enc}(\omega_r)[y])$
   into a binary Merkle tree (unsalted in upstream Binius64). Smaller round oracles are lifted to the largest dimension
   $2^{\ell_{\max}}$ by $l_r := \ell_{\max} - \ell_r$: position $y$ of the batched codeword reads position $y \gg l_r$.

### 2.3 Outer R1CS Setup & The Eight-Step Protocol (`S1–S8`, pp. 13–16)
Because the inner Binius64 IOP sends witness-dependent sumcheck scalars in the clear, upstream Binius64 achieves zero
knowledge via a **Spartan-style outer R1CS** $\mathcal{C}^{\mathrm{out}}$ over $\mathbb{K}$ (where $+$ and $-$
coincide in characteristic 2):

- **Setup:** Symbolically execute the inner verifier and record every arithmetic check as an R1CS constraint over
  $\mathbb{K}$ ($\mathcal{C}_0^{\mathrm{out}}$). Every scalar $m_j$ sent by the inner prover is represented as
  $c_j - k_j = c_j + k_j$ (public ciphertext plus precommit key). Append **two dummy constraints** $a_i b_i = c_i$
  (6 dummy wires) to each committed segment (precommit $P$ and private $Z$) for mulcheck blinding, and pad to a power
  of two $2^{\ell_M}$ with $1 \cdot 1 = 1$.
- **Upstream baseline parameters:** Revision `487127b4` fixes a 96-bit FRI query target ($q = 116$ at $\ell_\rho = 3$,
  $q_{\mathrm{pad}} = q$), uses $\omega = 16$-bit limbs with a committed pushforward oracle for `IntMul`, ring-switches
  the public segment inside $\mathcal{C}_0^{\mathrm{out}}$, and computes private ring-switching transposition via a
  bit-decomposition gadget of $3n^2 - 2n = 48{,}896$ multiplication constraints (vs. $2{,}441$ contraction / $3{,}228$
  total muls in $\Pi^*$, Table 1 p. 24).
- **Interaction in transcript order:**
  - **S1 (Statement):** Absorb prefix $p$ ($\ell_p \in \{0, 32\}$ bytes) and $n_{\mathrm{io}}$ public words $u$
    (8-byte little-endian).
  - **S2 (Round 0):** Sample uniform OTP keys $k \in \mathbb{K}^{n_k}$, form $P = (k, \text{6 dummy wires})$, and
    commit $(P, W)$ in Round Oracle 0 before any challenge is sampled (fixing all inner messages once ciphertexts are
    sent, property `(P2)`).
  - **S3 (Inner reductions):** Run `IntMul` (if present, committing `logUp*` pushforward oracles in new rounds),
    `BinMul`, `BitAnd` (with the first $\min(3, \log_2 n_\wedge)$ zerocheck coordinates fixed to
    $(\mathtt{0x2}, \mathtt{0x4}, \mathtt{0x10}) \in \mathrm{GF}(2^8)$, whose 8 evaluation weights have full rank 8
    over $\mathrm{GF}(2)$, property `(P3)`), `Zero`, `Shift`, public-segment evaluation, and ring switching—sending
    every inner prover scalar $m_j$ encrypted as $m_j + k_j$ (only the public shift-wiring evaluation is sent in the
    clear and checked natively outside $\mathcal{C}_0^{\mathrm{out}}$).
  - **S4 (Inner opening claim):** Ring switching reduces the trace claim to $\langle W, T_W \rangle = s$; the prover
    sends $c = s + k_j$ and the verifier queues $\langle W, T_W \rangle + \langle P, e_j \rangle = c$ (and similarly
    for any `logUp*` pushforward oracles).
  - **S5 (Outer witness & Libra mask):** The prover replays the inner verifier on the decrypted transcript to obtain
    the outer private witness $Z$ (plus 6 dummy wires), samples a Libra sumcheck mask $G_{\mathrm{Libra}}$ (sum of
    univariate degree-2 polynomials, one per variable), and commits $(Z, G_{\mathrm{Libra}})$ in a round oracle.
  - **S6 (Outer mulcheck):** Sample $\xi \in \mathbb{K}^{\ell_M}$, run a Libra-masked degree-2 MLE-check on
    $\mathrm{eq}(\xi, X)(A(X)B(X) - C_{\mathrm{out}}(X))$ ending at $r_x$, reveal
    $G_{\mathrm{Libra}}(r_x), A(r_x), B(r_x), C_{\mathrm{out}}(r_x)$ and the precommit share of
    $A + \chi_M B + \chi_M^2 C_{\mathrm{out}}$ at $r_x$, and queue three linear evaluation claims on $P$, $Z$, and
    $G_{\mathrm{Libra}}$.
  - **S7 (Combined BaseFold opening):** Batch all queued relations with $\mu$, reveal mask inner product
    $s' = \sum_r \langle \omega_r, T_r \rangle$, sample $\gamma$, and define the per-round masked table
    $M_r^\gamma := (1 - \gamma)\widetilde{M}_r + \gamma \omega_r$. Run one **BaseFold** sumcheck on the inner product
    $\langle G_{\mathrm{batch}}, T \rangle$ where $G_{\mathrm{batch}} = \sum_r (M_r^\gamma)^\uparrow \cdot \mathrm{eq}(r, \cdot)$
    and $T = \sum_r T_r^\uparrow \cdot \mathrm{eq}(r, \cdot)$, with target $(1-\gamma)s + \gamma s'$. After binding
    the $\kappa = \lceil \log_2 R \rceil$ oracle-index variables with $\zeta$, commit the batched codeword $g_0$
    (cosets of $2^{a_1}$ symbols per leaf), interleave FRI fold oracles $g_1, \dots, g_{L-1}$ with sumcheck rounds,
    and commit the terminal codeword $g_L$ of dimension $2^{d_{\mathrm{fin}}}$.
  - **S8 (FRI queries):** Sample $q$ query indices (4 bytes each, masked to $\ell_{\max} + \ell_\rho$ bits), open all
    round oracles at $y \gg l_r$ and the corresponding cosets in $g_0$ and each fold oracle, and **send the terminal
    codeword $g_L$ in full** (verifier checks its root). The verifier recomputes $g_0[y]$ from the opened
    round-oracle leaves and checks consistency through every fold.

### 2.4 Running-Hash Fiat–Shamir Transcript (§3.2)
Upstream Binius64 maintains a single running SHA-256 digest initialized at $d_0 = H(\varepsilon)$. Each transition
from observing prover messages to sampling challenges computes $d' = H(d \| \langle n_{\mathrm{read}} \rangle_8 \| \mathrm{msg})$,
where $\langle n_{\mathrm{read}} \rangle_8$ is an 8-byte little-endian byte counter (in upstream's iterated extension,
the next unread byte index inside the *last* digest computed, p. 17; in $\Pi^*$'s stream extension, the total bytes
read from $\mathrm{str}(d)$, p. 21). In upstream Binius64, when more than 32 bytes of challenge are needed, it uses
the **iterated extension** $H(d), H(H(d)), \dots$—which is precisely what blocks QROM straight-line extraction and
motivates $\Pi^*$.

---

## 3. Security Model & Definitions (§2, pp. 8–12)

### 3.1 The Two-Oracle Heuristic $\rho = (H, f)$
Binius64 invokes SHA-256 in two modes:
- $H : \{0,1\}^* \to \{0,1\}^{256}$: standard Merkle–Damgård SHA-256 (standard IV, length padding) for Fiat–Shamir
  transcript points, stream extensions, and Merkle leaves.
- $f : \{0,1\}^{512} \to \{0,1\}^{256}$: unpadded SHA-256 compression $c(\mathrm{IV}', a \| b)$ with
  $\mathrm{IV}' = \mathrm{SHA256}(\text{"BINIUS SHA-256 COMPRESS"})$ for internal Merkle nodes.

ePrint 2026/3591 models $H$ and $f$ as **two independent random oracles** (finite input length bound $L_{\mathrm{in}}$
in QROM; bounds are independent of $L_{\mathrm{in}}$).

!!! note "Epistemic Caveat (§2.1, p. 9, fn. 1)"
    $(H, f)$ is **not indifferentiable** from two independent ROs: $H$ admits Merkle–Damgård length extension, and
    $H(\text{"BINIUS SHA-256 COMPRESS"} \| \mathrm{pad}_{23} \| a \| b) = c(f(a,b), \mathrm{pad}_{128})$ links $H$
    and $f$ at a 128-byte input. Neither yields an attack on $\Pi^*$ standalone, and the authors explicitly flag
    independent $(H, f)$ as a heuristic.

### 3.2 Weak Statement-Level True-Simulation Extractability (Def. 3)
Let $S(x, w)$ return $\perp$ if $(x, w) \notin R_C$, else $\mathrm{Sim}_P(x)$. $\Pi$ is tSE with respect to
$\mathrm{Sim}$ if a non-rewinding extractor $\mathrm{Ext}$ (sharing state with $\mathrm{Sim}_P$, answering $\rho$
identically to $\mathrm{Sim}_\rho$) outputs $w^*$ from its own state such that:

$$\Pr\!\left[\mathrm{Verify}^{\mathrm{Ext}}(x^*, \pi^*) = 1 \;\wedge\; x^* \notin Q_S \;\wedge\; (x^*, w^*) \notin R_C\right] \le \varepsilon_{\mathrm{ext}}(Q, q_P).$$

Notice two deliberate weakenings relative to full strong SE:
- **True-simulation only:** $S$ checks $(x, w) \in R_C$. Because Defs. 2–4 are statistical (computationally unbounded
  adversaries), a reduction needing simulated proofs for true statements without knowing $w$ still works—but tSE does
  not cover simulating *false* statements.
- **Weak (statement-level) freshness ($x^* \notin Q_S$):** Does **not** forbid malleating $\pi \to \pi'$ for an
  already-queried statement $x^* \in Q_S$.

---

## 4. Protocol $\Pi^*$: Security Fixes & Algebraic Optimizations (§4, pp. 19–28)

Let $\mathbb{K} = \mathrm{GF}(2^{128})$ ($n = 128 = 2^7$), Frobenius $\varphi(z) = z^2$, and absolute trace
$\mathrm{Tr}(z) = \sum_{k=0}^{n-1} z^{2^k}$.

### 4.1 The Four Security Changes (§4.1, §4.4)
1. **$q + 1$ pad coordinates:** Every ZK round oracle reserves $q_{\mathrm{pad}} \ge q + 1$ coordinates in the novel
   polynomial basis $X_0, \dots, X_{q_{\mathrm{pad}}-1}$ ($\deg X_c = c$), leaving at least one uniform degree of
   freedom after $q$ FRI openings (Lemma 30).
2. **Stream extension (33 bytes):** Challenge blocks beyond the first 32 bytes are $H(d \| \langle j \rangle_1)$ for
   $j = 1, 2, \dots, 255$, and the next transcript point starts with $d$ itself (fixing the entire challenge stream as
   soon as $d$ is created).
3. **Relation tag $\tau$:** A 32-byte digest of the constraint system and parameters absorbed at fixed bytes $40..71$
   of the first transcript point $z_0$, enabling multi-relation composition $\Pi^*_{[m]}$ (Corollary 51).
4. **Length separation (Def. 7) via $8 \bmod 16$ padding:** Every transcript point is zero-padded to byte length
   $L \ge 40$, $L \equiv 8 \pmod{16}$. Every Merkle leaf has byte length $16 \cdot 2^a \equiv 0 \pmod{16}$, empty
   string has length $0$, and stream-extension inputs have length $33$. The four input classes of $H$ are **strictly
   disjoint by byte length**.

**Corollary 56 (Auxiliary Oracle, pp. 89–90):** Any auxiliary function $h_Z$ queried on inputs outside
$L_\Pi = \{0, 33\} \cup \{16\cdot 2^a : a \ge 0\} \cup \{L \ge 40 : L \equiv 8 \pmod{16}\} \cup \{\text{tag lengths}\}$
remains independent of $\Pi^*$. In the QROM, the proof swaps the output register with $|+\rangle^{\otimes 256}$ on
branches $|x| \notin L_\Pi$ so the XOR oracle acts as the identity with zero phase kickback. *(Caveat, p. 90: Cor. 56
does not automatically prove that an in-circuit SHA-256 boolean gadget behaves as an independent RO $H_Z$.)*

### 4.2 Key Algebraic & Encoding Innovations (§4.2–4.3)
- **Frobenius / Trace-Dual Ring-Switching Contraction (Prop. 8, Lemma 9, Prop. 10, pp. 23–24):**
  Instead of bit-decomposing $\mathbb{K}$-elements inside the outer circuit, expand $\mathrm{Tr}(d_j s_i) =
  \sum_{k=0}^{n-1} d_j^{2^k} s_i^{2^k}$ to rewrite the inner-product contraction as
  $S = \sum_{k \in [n]} (A_k B_k)^{2^k}$, evaluated via Horner squaring $\alpha_{n-1} = A_{n-1} B_{n-1}$,
  $\alpha_k = \alpha_{k+1}^2 + A_k B_k$. Because $n = 2^7$ is a power of two, $(X+1)^n = X^n + 1$ over $\mathrm{GF}(2)$,
  so any $\beta \in \mathbb{K}$ with $\mathrm{Tr}(\beta) = 1$ generates a **normal basis** $\{\beta^{2^j}\}$ (Lemma 9).
  Expressing $A_k, B_k$ in this normal basis turns both into length-128 circular convolutions (Prop. 10), computed in
  $3^7 - 1 + 128 + 127 = 2{,}441$ field constraints using Karatsuba.
- **Characteristic-2 `logUp*` & IMUL Exponent Identity (Lemmas 22–23, pp. 38–42):**
  Integer multiplication $ab = c$ over 64-bit words is checked via $g^{ab} = g^c$ in $\mathbb{K}^\times$ (order
  $2^{128} - 1$) plus LSB parity $\mathrm{Par}(x) = a_0 b_0 + c_{\mathrm{lo},0} = 0$ to rule out the unique wraparound
  $(ab = 0, c = 2^{128}-1)$ (Lemma 22). Exponent lookups use 8-bit limbs and Soukhanov's `logUp*`: rather than integer
  multiplicities (which would wrap $\bmod 2$ in $\mathrm{char}(\mathbb{K}) = 2$), the pushforward
  $Y^\psi(v) = \sum_{j < 3L_\omega} \psi^j \sum_{x : I_j(x) = v} \mathrm{eq}(q_j, x)$ is a field-weighted sum in
  $\mathbb{K}$, checked via a division-free fraction tree whose denominator vanishes only on $\upsilon \in \iota(\mathbb{B}_\omega)$
  (the injective embedding $\iota : \{0,1\}^\omega \hookrightarrow \mathbb{K}$; total error $(2^{\omega+1} - 1)/|\mathbb{K}|$, Lemma 23).
- **Encoding Maps `Pack` / `Unpack` (Lemmas 11–12, 34–36):**
  Canonical Merkle multiproofs sort and deduplicate the query set $I$ (preventing equivocation on duplicate FRI
  indices), and the terminal codeword is sent via its first $K_{\mathrm{fin}} = 2^{d_{\mathrm{fin}}}$ information-set
  coordinates (bijection on $\mathrm{RS}(D_{\mathrm{fin}}, K_{\mathrm{fin}})$). Crucially, `Pack` only recomputes $I$
  from the transcript and prunes existing paths—it makes **zero leaf-length queries to $H$**, keeping it completely
  disjoint from the unopened-leaf hiding event in ZK.

---

## 5. Round-by-Round Knowledge Soundness in Unique Decoding (§5.1–5.3, Lemmas 13–25)

A standout design choice of ePrint 2026/3591 is working strictly inside the **unique-decoding radius**
$\delta = (1 - 2^{-\ell_\rho})/2$ ($e_i = \lfloor (d_i - 1)/2 \rfloor$), avoiding all unproved list-decoding / capacity
conjectures. The BaseFold/FRI opening proof (Lemma 18) decomposes into four elementary lemmas:

1. **Folding rows (Lemma 14):** Commutativity of additive-NTT row folding with multilinear folding $\Phi_{i,j}$.
2. **Interleaved line gap (Lemma 15):** For $m$ rows and $e \le e_j$, if the correlated distance exceeds $e$, at most
   $|D_j|$ values of $\beta \in \mathbb{K}$ bring $(1-\beta)A + \beta B$ within distance $e$ of $\mathcal{C}_j^m$—**independent
   of $m$** (Case 1 invokes `[BCI+20b]` Thm. 4.1 on a single far row; Case 2 counts cancellations across unique decodings).
3. **Lifting (Lemma 16):** Handles round oracles of differing lengths lifted via $\mathrm{Dup}_{l_r}(u)$ onto the
   largest domain $D_0$: if $\mathrm{Dup}_{l_r}(u)$ is within $e_0$ of $\mathcal{C}_0$, then $u$ is within $e_{l_r}$ of
   $\mathcal{C}_{l_r}$ and its decoding lifts identically.
4. **Cancellation (Lemma 17):** Preserves disagreement sets through each fold except on at most $|\Delta| \le |D_j|$
   challenges.

Combined with the algebraic sumcheck/shift/ring-switching/outer-Spartan reductions (Lemmas 20–25), Lemma 13 yields:

$$\varepsilon^*_{\mathrm{rbr}} = \max\!\left(\frac{\max(d^*, d_L)}{|\mathbb{K}|},\; \frac{2^{\ell_{\max} + \ell_\rho}}{|\mathbb{K}|},\; 2^{-g}\!\left(\frac{1 + 2^{-\ell_\rho}}{2}\right)^q\right) \quad (1 \le g \le 32),$$

and when $g = 0$ and the cumulative fold arity $A_L < \ell := \ell_{\max}$ (so a terminal fold round remains), the
final fold challenge $\eta_\ell$ and query indices share one round, replacing the last two arguments with their sum
$\frac{2^{\ell_{\max} + \ell_\rho}}{|\mathbb{K}|} + \left(\frac{1 + 2^{-\ell_\rho}}{2}\right)^q$ (Lemma 13(i)).

**The structural cost of unique decoding over $\mathrm{GF}(2^{128})$:** Because $|\mathbb{K}| = 2^{128}$ and
$|D_0| = 2^{\ell_{\max} + \ell_\rho}$, the folding term $2^{\ell_{\max} + \ell_\rho}/2^{128}$ is typically
$2^{-108}\text{–}2^{-113}$—strictly larger than the $2^{-128}$ query term—and dominates both ROM and QROM extraction
bounds.

---

## 6. Zero Knowledge in the ROM and QROM (§5.4–5.5, §6.1–6.2, App. B)

### 6.1 Why $q + 1$ Pad Gives Full Leaf Min-Entropy (Lemma 30, p. 52)
In a round oracle $M_r$ (reversed table, with uniform pad $\pi_r$ in coordinates $0, \dots, q_{\mathrm{pad}} - 1$)
masked by $\omega_r$, each leaf holds a single position pair
$(\mathrm{Enc}(M_r)[e], \mathrm{Enc}(\omega_r)[e]) \in \mathbb{K}^2$ (32 bytes). The verifier's view (for verifier
randomness $v$) includes $M_r^\gamma = (1 - \gamma) M_r + \gamma \omega_r$, the batched target $s'$, all fold oracles,
BaseFold sumcheck polynomials, terminal codeword, and $q$ opened leaf pairs. Why does an unopened leaf
$e \notin \{e_1, \dots, e_m\}$ ($m \le q$) retain $\log_2 |\mathbb{K}| = 128$ bits of min-entropy?

1. All fold oracles, BaseFold sumcheck polynomials, and the terminal codeword are **deterministic functions** of
   $(M_{r'}^\gamma)_{r'}$, $v$, and public messages (Def. 5), so conditioning on $(M_{r'}^\gamma)_{r'}$ already
   accounts for them.
2. For $\gamma \ne 0$, $(\pi_{r'}, \omega_{r'}) \mapsto (\pi_{r'}, M_{r'}^\gamma)$ is a bijection on masks, so
   $(M_{r'}^\gamma)_{r'}$ and $s'$ (since queued operands vanish on the pad) are **independent of the pads** $(\pi_{r'})$.
3. Given $M_r^\gamma$, $\mathrm{Enc}(\omega_r)[e_i]$ is determined by $\mathrm{Enc}(M_r)[e_i]$. Because
   $|\{e_1, \dots, e_m, e\}| = m + 1 \le q + 1 \le q_{\mathrm{pad}}$, Lagrange interpolation on the degree-$<q_{\mathrm{pad}}$
   pad (Lemma 26) makes $\mathrm{Enc}(M_r)[e]$ uniform on $\mathbb{K}$.
4. Distinct unopened leaves $e \ne e'$ are **correlated**, not independent—so the proof carefully uses a **union bound**
   over all $N_L$ unopened leaves ($\Pr[\gamma \ne 0, x \in U_j] \le N_L 2^{-128}$) rather than assuming independence.

### 6.2 Custom Adaptive Multi-Query QROM Reprogramming (Lemma 39, pp. 64–65, 107–108)
`[GHHM20]` reprograms one point per request at a fresh position, whereas a single Binius64 proof queries $N_P$
**adaptively dependent** inputs (Merkle leaves $\to$ internal nodes $\to$ roots $\to$ transcript points). The authors
prove Lemma 39 via the `[AMRS23]` superposition oracle:
- Dilate each classical reprogramming as a SWAP with a fresh register in $|\phi_0\rangle$ (never touched again).
- In the inner hybrid $\mathbf{H}_{r, j-1} \to \mathbf{H}_{r, j}$ over the $m \le N_P$ distinct inputs $x_1, \dots, x_m$
  of request $r$, earlier swaps on $x_1, \dots, x_{j-1} \ne x_j$ commute with the projector $\Pi_{x_j}$, and measuring
  product $|\phi_0\rangle$ registers yields fresh uniform outcomes independent of the distinguisher's state
  $|\gamma_0\rangle$.
- Thus $(x_1, \dots, x_j)$ has the exact distribution of $\Gamma^{O'}$ for an independent uniform $O'$, with
  $\sum_{j=1}^m \Pr[x_j = x] = \Pr[x \in S(\Gamma, O')] \le P$. Cauchy–Schwarz + Jensen give trace distance
  $\le \sqrt{m q_r P} + \frac{1}{2} q_r P + k_r P$ per request $r$ (summed over $r = 1, \dots, q_P$, where $q_r$ and
  $k_r$ are the quantum and classical query counts before request $r$).

### 6.3 O2H Leaf Hiding & The Concrete QROM ZK Bottleneck (Theorem 40, pp. 66–67, 109–110)
Replacing unopened round-oracle leaf hashes with uniform 32-byte strings uses `[AHU18]` Thm. 3 (O2H) over $q_P$ hybrids,
contributing $2 q_P (Q + q_P) \sqrt{N_L 2^{-128}} = 2 q_P (Q + q_P) \sqrt{N_L} \cdot 2^{-64}$.
- **Tightness anatomy:** Unsalted 128-bit leaf min-entropy fundamentally caps single-proof multi-target Grover at
  $\sim 64 - \frac{1}{2}\log_2 N_L \approx 54$ bits (and $q_P = 2^{20}$ proofs at $\sim 44$ bits). The further drop to
  $31.8$ bits at $q_P = 2^{20}$ in Table 11 is a **proof artifact** of the $q_P$-step hybrid ($q_P Q\sqrt{N_L}$ instead
  of $Q\sqrt{q_P N_L}$), and the vacuous Table 12 entries at error $2^{-64}$ stem from the reprogramming term
  $3 q_P \sqrt{N_P^g Q P}$ (where $N_P^g := N_P + T_g$ includes the $T_g$ grinding trials).

---

## 7. Straight-Line QROM True-Simulation Extractability (§6.3–6.4, Lemmas 42–46, Theorems 47 & 50)

The QROM extraction proof extends `[CMS19a/b]`'s compressed-oracle framework to adaptive, straight-line tSE with
three clean technical moves:

1. **Disjoint-domain oracle factorization $(O, h_E, h_>)$ (§6.3, p. 68):**
   Partition $H$'s domain into $X$ (lengths $\le L_{\max}$ excluding 33 bytes, plus $\{0,1\}^{512}$ for $f$), $E$
   (33-byte stream-extension inputs), and $> L_{\max}$. Because `Ext` never measures the compressed oracles of $h_E$
   or $h_>$, sampling $h_E, h_>$ up front as **fixed classical functions** produces the exact same joint output
   distribution. Consequently, when a digest $y$ enters the compressed-oracle database $D$ of $O$, its entire challenge
   stream $\mathrm{str}(y)$ is already fixed.
2. **Concentration over $h_E$ (Lemma 45) & Instability (Lemma 46):**
   For each doomed partial transcript $\tau$ (of bit-length at most $\Lambda$), the indicators
   $I_y = [\mathrm{str}(y)[0, n) \in \mathrm{Al}(\tau)]$ are **independent** across $y \in \{0,1\}^{256}$ (disjoint
   33-byte inputs $y \| \langle j \rangle_1$)—non-i.i.d. across $y$ since $y$ fixes the first 32 bytes of
   $\mathrm{str}(y)$ (including the grinding bits when $g \ge 1$), which Bernstein's inequality handles directly—proving
   that with probability $\ge 1 - 2^{\Lambda - 2^{65}}$ over $h_E$ ($\ge 1 - 2^{-2^{64}}$ for $\Lambda \le 2^{64}$),
   every doomed $\tau$ has at most $2^{256}(2\varepsilon^*_{\mathrm{rbr}} + 2^{-190})$ winning digests. Combined with
   `Ref(D)` collision/preimage bounds (where $k_L := \lfloor L_{\max}/8 \rfloor$ counts 8-byte-aligned 32-byte windows
   per input and $t$ is the total query count to $O$), one quantum query to $O$ turns a database without an alive
   transcript into one with an alive transcript with instability $\le 2\varepsilon^*_{\mathrm{rbr}} + 2^{-190}
   + (k_L + 1) t 2^{-256}$, yielding the quadratic compressed-oracle bound **$12 t^2 \varepsilon^*_{\mathrm{rbr}}$**
   (which correctly captures Grover's $O(2^{g/2})$ speedup on $g$-bit grinding via $t^2 \cdot 2^{-g}$).
3. **Simulating without corrupting the compressed oracle (Theorem 47, App. B pp. 111–113):**
   `Ext` **never reprograms $D$**. The simulated transcript-point table $T$ lives in the purified workspace outside $D$;
   a patched query zeroes the phase register on $x \in T$, runs standard unpatched `CPhO` on $O$, and restores/applies
   $T(x)$ in workspace. Thus `[CMS19b]`'s database transition lemma applies verbatim. Semi-classical O2H (`[AHU18]` Thm. 1)
   bounds the event `BAD` that `Verify` on $x^* \notin Q_S$ ever hits $T$, and `Ref(D)` closes Remark 48 (an adversary
   reusing a simulated Merkle tree on $x^* \notin Q_S$ cannot later inject a preimage for an unopened simulated leaf
   without colliding with the parent inner node already in $D$).

---

## 8. Internal Peer-Review Findings: Confirmed Minor Errata

An internal two-round adversarial review of ePrint 2026/3591
found **no fatal or substantive flaws** in any main theorem, and confirmed **one minor fixable omission** plus **five
minor errata**:

1. **Grinding failure-event coupling `(Z2)` (pp. 55–56, 63, 67, 74):** When all $T_g = \lceil 89 \cdot 2^g \rceil$
   grinding nonces fail (event $E$, prob $\le 2^{-128}$ per proof), `G_1` has already run $\Gamma_{x,w}$ through all
   earlier proof queries and **reprograms $O$** before returning $\perp$, whereas `G_1'` returns $\perp$ in step (1)
   **without reprogramming $O$**. If $D$ continues after $\perp$, `G_1` and `G_1'` diverge on $\neg\mathsf{HC} \wedge E$.
   **Fix:** add $+q_P 2^{-128}$ to $|\Pr[G_1'] - \Pr[G_1]|$ (propagating into Thm. 37(2) and Thm. 50(1); numerically
   negligible next to $q_P N_L 2^{-128}$).
2. **Lemma 46 statement wording (p. 70):** States the slightly loose bound $I(P_{\mathrm{bad}} \mid \bar{P}_{\mathrm{col}}, t)$
   with $s := k_L + 1$ instead of $k_L$; the proof on pp. 70–71 actually establishes the tighter $k_L t 2^{-256}$, which
   combines with $I(P_{\mathrm{col}}, t) \le t 2^{-256}$ to give Theorem 47's exact $(k_L + 1) t 2^{-256}$.
3. **Lemma 45 partial-transcript count (p. 70):** Uses $2^\Lambda$ instead of $2^{\Lambda+1} - 1$ for variable-length
   bitstrings of length $\le \Lambda$ (negligible: $\Lambda \le 2^{29.1} \ll 2^{65}$).
4. **Lemma 30 wording for $\gamma = 1$ (p. 52):** Says the second leaf component is an injective function of the first
   (constant at $\gamma = 1$); the *pair* is injective for all $\gamma \ne 0$, so the lemma holds unchanged.
5. **Corollary 51 proof slip (p. 75):** Claims relation-tag inputs reside in $D$ from the start; for large circuits
   ($|\mathrm{input}_i| > L_{\max}$), they lie in $h_>$ (irrelevant to the theorem, which only needs pairwise distinct
   fixed $\tau_i$).
6. **Minor unstated preconditions / LaTeX refs:** Lemma 16 implicitly uses $\ell_r \ge 1$ (always true for ZK round
   oracles); Lemma 24 implicitly uses $\omega \ge 2$; cosmetic `\ref` `"Sections 5.2 to 5.2"` (p. 45).

---

## 9. Panurus's ZKAT-SNARK Variant (`binius64`) & Open Research Directions

Panurus's pure-Go `zkatsnark` backend implements $\Pi^*$ with `IMUL = 0, BMUL = 0`, `g = 0` (`q ∈ {309, 189, 155}` for
`WHIRLogInvRate ∈ {1, 2, 3}` at $\lambda = 128$), and **two deliberate deviations** from ePrint 2026/3591:

1. **Per-leaf 256-bit salted Merkle trees (`merkle/salt.go`):** Each tree draws a fresh 32-byte `seed` and computes
   $\mathrm{salt}_i = \mathrm{SHA256}(\text{"binius64+1/leaf-salt/v1"} \| \mathrm{seed} \| \mathrm{LE64}(i))$
   (63 bytes) and $\mathrm{leaf}_i = \mathrm{SHA256}(\mathrm{salt}_i \| \mathrm{payload}_i)$ ($32 + 16\cdot 2^a$ bytes).
   For the terminal tree only, `seed` is revealed alongside the $K_{\mathrm{fin}}$ information-set symbols.
2. **Per-proof AES-256-CTR CSPRNG (`spartan/prover.go`):** Seeded once from 48 bytes of `crypto/rand.Reader` (downgrading
   statistical ZK to computational ZK, bounded by AES-256 IND-CPA / $O(2^{128})$ quantum key recovery).

### Concrete Open Problems for Researchers / PhD Students

1. **Formalizing Panurus's salted-Merkle QROM ZK bound:** Because all leaf salts in a tree derive from one 256-bit
   `seed` via the 63-byte KDF domain (disjoint from $L_\Pi$), formalizing QROM ZK requires an additional O2H hop on
   the 63-byte domain over the $R$ round-oracle trees (costing $O(q_P(Q+q_P)\sqrt{R}\cdot 2^{-128})$, i.e.
   $O(Q \sqrt{R} \cdot 2^{-128})$ per proof to guess any round-oracle `seed`), after which unopened round-oracle leaves
   have 256 bits of independent salt min-entropy *plus* 128 bits of Lemma 30 pad min-entropy—reducing the leaf-hiding
   O2H term from $O(q_P(Q+q_P)\sqrt{N_L}\cdot 2^{-64})$ to $O(q_P(Q+q_P)\sqrt{N_L}\cdot 2^{-128})$ from salt alone (or
   $O(q_P(Q+q_P)\sqrt{N_L}\cdot 2^{-192})$ combined). Once leaf hiding is lifted past $2^{-128}$, **Lemma 39's
   reprogramming term** $q_P \sqrt{N_P Q P}$ (with $P \ge (k_R + \ell_{\max} + 1) 2^{-128}$ and a larger $N_P$ from
   `DeriveLeafSalt`) becomes the new binding cap (around $Q \lesssim 2^{101}$ for $q_P = 1$, lower for larger $q_P$).
   *(Note: fold-oracle and terminal trees are deterministic from $(M_r^\gamma)$ and $v$ per Def. 5, so revealing `seed`
   for the **terminal** tree does not affect ZK.)*
2. **Breaking the $\sim 2^{54}$ QROM extraction ceiling:** Over $\mathrm{GF}(2^{128})$, $12 t^2 \cdot
   2^{\ell_{\max}+\ell_\rho}/2^{128}$ caps provable QROM extraction at $\sim 52\text{–}54$ bits, and Grover on a
   classical $\lambda = 128$ FRI query phase caps *realistic* quantum security at $\le 64$ bits. Reaching provable
   $\ge 100$-bit QROM extraction requires either (a) a larger extension field (e.g. $\mathrm{GF}(2^{256})$ or repeated
   $\mathrm{GF}(2^{128})$ folding challenges) plus $\lambda \ge 200$, or (b) tighter QROM proximity-gap / multi-round
   compressed-oracle bounds.
3. **Removing the $q_P$-hybrid loss in QROM ZK:** Tightening Theorem 40's $q_P$-step O2H hybrid from
   $q_P Q\sqrt{N_L 2^{-128}}$ to $Q\sqrt{q_P N_L 2^{-128}}$ (a $10$-bit gain at $q_P = 2^{20}$).
4. **Replacing the independent-$(H, f)$ heuristic:** Proving Fiat–Shamir + Merkle compilation directly in the
   ideal-compression-function model for SHA-256 without ignoring Merkle–Damgård length extension.
5. **Upgrading weak tSE to strong SE:** Determining minimal transcript/encoding changes needed to prove
   $(x^*, \pi^*) \notin Q_S$ non-malleability in the QROM.

---

## 10. Related Documentation

- [ZKAT-SNARK Binius64+1 Proof System](zkatsnark-binius64.md)
- [ZKAT-SNARK HyperPlonk vs. Binius64+1](zkatsnark-hyperplonk-vs-binius64.md)
- [ZKAT-SNARK Driver Overview](zkatsnark.md)
