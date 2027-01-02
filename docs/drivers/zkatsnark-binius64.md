# ZKAT-SNARK Binius64+1 Proof System (`binius64`)

!!! warning "Experimental — Not Audited"
    The pure-Go Binius64+1 proof system (`ProofSystem = "binius64"`, `CommitmentScheme = "sha256-binius"`) lives in
    [Panurus Labs](../README.md) under `x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/` (public facade
    `x/token/core/zkatsnark/nogh/v1/crypto/binius64`). It is **experimental, unaudited, and not production-ready**.
    It is supported **additively** alongside `plonk`, `plonkfri`, and `hyperplonk*` without changing any existing
    proof system, circuit, or protobuf wire schema.

---

## 1. Overview & Motivation

`binius64` implements the zero-knowledge Binius64+1 proof system ($\Pi^*$, ePrint 2026/3591) natively in pure Go
(`CGO_ENABLED=0`) for ZKAT-SNARK's monolithic variable-arity `ActionCircuit`.

Unlike pairing-based or prime-field SNARKs (`plonk`, `plonkfri`, `hyperplonk*`), which emulate 32-bit bitwise SHA-256
operations inside 254-bit prime fields via large lookup tables, Binius64+1 operates natively over 64-bit binary words
and $\mathrm{GF}(2^{128})$ (`IMUL=0, BMUL=0`). As a result:

- **SHA-256 is native:** Each SHA-256 compression block costs ~664 binary-word `AND` constraints (`SLL32` carry
  propagation + 1-AND `Ch`/`Maj`), so a full 2×2 transfer with 10 SHA-256 blocks compiles to **7,296 `AND`
  constraints** (padded to $2^{13}$) instead of hundreds of thousands of prime-field gates.
- **Post-quantum & transparent:** Relies solely on SHA-256, Reed-Solomon codes over $\mathrm{GF}(2^{128})$, and
  256-bit salted binary Merkle trees (a Panurus extension over unsalted $\Pi^*$; see Section 3)—no trusted setup, no
  elliptic curves, and no CGo/Rust runtime dependency.
- **Strictly additive:** Enabled only when `PublicParams.ProofSystem == "binius64"` and
  `PublicParams.CommitmentScheme == "sha256-binius"`. All existing proof systems remain untouched.

---

## 2. Architecture

```mermaid
flowchart TB
    subgraph Public["Public Integration Layer (nogh/v1/)"]
        PP["pp.PublicParams<br/>ProofSystem='binius64'<br/>CommitmentScheme='sha256-binius'"]
        HASH["crypto/hash<br/>sha256BiniusSuite (97B / 65B)"]
        FACADE["crypto/binius64<br/>ArityCache + Bundle facade"]
        PREP["prepared.Params<br/>BiniusBundle(snarkIn, out)"]
        PROV["prover/binius64.go<br/>ProveBinius64"]
        VAL["validator/binding.go<br/>verifyActionProof"]
        PP --> PREP --> PROV & VAL
        FACADE --> PREP
        HASH --> PROV & VAL
    end

    subgraph Internal["Pure-Go Binius64+1 Engine (crypto/internal/binius64/)"]
        ACT["action/<br/>ActionCircuit + bounded ArityCache"]
        CS["cs/<br/>IMUL=0 Builder (IAdd32/64, SHA256Fixed)<br/>ZKVerifier v2 / CS v10 wire codec"]
        SP["spartan/<br/>Outer IronSpartan ZK Wrapper<br/>(C_0^out + OTP precommit + Libra mulcheck)"]
        IN["inner/<br/>Inner Binius64+1 IOP<br/>(AND univariate skip, factored shift sumcheck,<br/>Prop. 8–10 Frobenius ring-switching)"]
        BF["basefold/ + fri/ + merkle/ + ntt/<br/>ZK BaseFold + Additive Gao–Mateer NTT<br/>+ 256b Salted SHA-256 Merkle Multiproofs"]
        PRIM["field/ + hash/<br/>GF(2^128) (VPMULL / PCLMULQDQ / AVX-512 VPCLMULQDQ / purego)<br/>SHA-256 (NEON / SHA-NI / 16-way AVX-512F+BW+VL / purego)"]
        ACT --> CS & SP
        SP --> IN & BF
        IN --> BF & PRIM
        BF --> PRIM
    end

    FACADE --> ACT
```

### Package Layout

| Package (`nogh/v1/crypto/...`) | Responsibility |
|---|---|
| `binius64/` | Public facade re-exporting `ArityCache`, `Bundle`, `PublicInputs`, `Witness`, `NoteCommitmentBytes`, `TypeCommitmentBytes`. |
| `internal/binius64/field/` | `GF(2^128)` (`B128`, polynomial $x^{128} + x^7 + x^2 + x + 1$) with `arm64` `VPMULL` and `amd64` `PCLMULQDQ` + 4-wide AVX-512 `VPCLMULQDQ` Plan 9 `.s` kernels (NTT butterfly, fused bottom-2-layer NTT, `FoldSlice`, `InnerProd`, `MulAddSliceScalar`, `SumcheckDeg2`/`Deg3Rerand`, `EqIndStep`, `FRIFoldLayer`), cache-line-padded bounded GC-resilient zero-on-`Put` freelists (`field/pool.go`), and `-tags purego` fallback. |
| `internal/binius64/hash/` | SHA-256 2-to-1 compression and block hashing (`arm64` 2-lane interleaved NEON `SHA256H`/`SHA256H2`, `amd64` `CPUID`-guarded SHA-NI + 16-way AVX-512F+BW+VL SHA-256 & fused SoA transpose kernels, portable Go fallback), `StreamHasherChallenger`, single flat-tape `ProverTranscript`/`VerifierTranscript`. |
| `internal/binius64/ntt/` | Precomputed Gao–Mateer additive NTT domain and forward/inverse transforms (with register-fused bottom-2-layers AVX-512 forward NTT). |
| `internal/binius64/merkle/` | 256-bit per-leaf salted binary Merkle tree (`DeriveLeafSalt`, 16-way AVX-512 leaf hashing & fused transpose, bounded GC-resilient zero-on-`Put` `merkleNodeFreelists`, batched 16-way AVX-512 `VerifyCanonicalMultiproof`). |
| `internal/binius64/fri/` | Reed-Solomon masked ZK encoding (`EncodeMasked`), folding prover/verifier, optimal fold-arity scheduler (`OptimalForBatch`). |
| `internal/binius64/basefold/` | 2-round ZK BaseFold layout (`q + 1` ZK pad per Lemma 30, bitwise-complement `zk_commit_index`), batched degree-2 sumcheck + FRI opening. |
| `internal/binius64/cs/` | `ConstraintSystem` v10 and `ZKVerifier` v2 wire codecs, witness evaluator, and lightweight `IMUL=0, BMUL=0` circuit builder (`IAdd32`, `IAdd64`, `AddU64ToU128`, `AssertNonZero`, `AssertRangeBits`, `SHA256Fixed`). |
| `internal/binius64/inner/` | Inner Binius64+1 IOP prover & verifier (`GF(2^8)` GFNI+AVX-512 univariate skip & SSE2 `evalWordsLUT8Asm`, degree-3 rerand sumcheck, sparse two-stage 512×64 shift sumcheck, Setup-time grouped `wiringPlan` / `evalWiringPlan`, Prop. 8–10 Frobenius/Karatsuba ring-switching with Step-3 native fast-path). |
| `internal/binius64/spartan/` | Symbolic `C_0^out` builder + `(*BuilderChannel).Compile` wire-elimination pass, `ZKWrappedProverChannel` / `ZKWrappedVerifierChannel`, outer Libra degree-2 ZK mulcheck, CSR segment tables (`segCSR`), and `ZKProver` / `ZKVerifier`. |
| `internal/binius64/action/` | Variable-arity `ActionCircuit(snarkIn, out, maxBits)` and panic-safe, bounded `ArityCache` (cap 64, pinned canonical hot arities). |

---

## 3. Cryptographic Specification & Security Invariants

### Corollary-56 Commitments (`sha256-binius`) & Salted-Merkle Extension

Binius64+1 (ePrint 2026/3591 Corollary 56, p. 89) requires auxiliary application SHA-256 preimages to have byte lengths
strictly outside the protocol's forbidden transcript/Merkle length set. For unsalted $\Pi^*_{[m]}$ (Corollary 51), that
set is $\{0, 33\} \cup \{16 \cdot 2^a : a \ge 0\} \cup \{n \ge 40 : n \equiv 8 \pmod{16}\}$ together with the byte
lengths of the $m$ relation-tag preimages.

Panurus's `binius64` **extends $\Pi^*$** with 256-bit per-leaf Merkle salts (`DeriveLeafSalt` on a 63-byte KDF input
from a fresh per-tree 256-bit seed, and `HashSaltedLeaf` on $32 + 16 \cdot 2^a$ bytes) in addition to the Lemma 30
$q + 1$ pad. This preserves Definition 7 length separation and expands the forbidden length set enforced by
`action.AssertCorollary56Safe` to:

$$L_\Pi^{\text{Panurus}} = \underbrace{\{0, 33\} \cup \{16 \cdot 2^a : a \ge 0\} \cup \{n \ge 40 : n \equiv 8 \pmod{16}\}}_{\text{ePrint 2026/3591 Cor. 56 (unsalted }\Pi^*\text{)}} \cup \underbrace{\{63\} \cup \{32 + 16 \cdot 2^a : a \ge 0\}}_{\text{Panurus salted-Merkle extension}}$$

*(Relation-tag preimages for `ActionCircuit` are tens of KiB—$58 + |\mathrm{csBytes}| + 8|\mathrm{FoldArities}|$—so they
cannot collide with 65 B or 97 B, though `AssertCorollary56Safe` does not check arbitrary tag preimage lengths.)*

- **NoteCommitment (97 bytes, 2 SHA-256 blocks, $97 \equiv 1 \pmod{16} \notin L_\Pi^{\text{Panurus}}$):**
  $$\mathrm{SHA256}\!\left((v + \Delta_{\mathrm{NC}})_{\text{32B BE}} \parallel \mathrm{tokenType}_{\text{32B}} \parallel r_{\text{32B}} \parallel \mathtt{0x11}\right)$$
  where $\Delta_{\mathrm{NC}} = 2^{251} + 2 \cdot 2^{64}$.
- **TypeCommitment (65 bytes, 2 SHA-256 blocks, $65 \equiv 1 \pmod{16} \notin L_\Pi^{\text{Panurus}}$):**
  $$\mathrm{SHA256}\!\left(\mathrm{tokenType}_{\text{32B}} \parallel r_{\text{type, 32B}} \parallel \mathtt{0x12}\right)$$
- **Raw 32-byte digests:** Digests are unreduced 256-bit SHA-256 outputs (never reduced mod $F_r$). `validator/decode.go`
  relaxes `< Fr` **only** when `params.IsRaw32CommitmentScheme(scheme)` is true (`sha256-binius`), preserving canonical
  `< Fr` checks for all other hash schemes.
- **In-circuit SHA-256 caveat:** Per ePrint 2026/3591 p. 90, Corollary 56 does not automatically justify modeling an
  *in-circuit* SHA-256 boolean gadget as an independent random oracle; commitment binding relies on standard-model
  SHA-256 collision resistance.

### Proven Security Bounds, Parameters & Model Boundaries

- **FRI query target vs. proven QROM security:** `binius64` hardcodes grinding $g = 0$ (Lemma 13(i) combined
  final-fold and query round) with a **128-bit FRI query-phase target** ($\lambda = 128$), yielding exact query counts
  $q = 309$ (`WHIRLogInvRate = 1`, rate $1/2$), $q = 189$ (`WHIRLogInvRate = 2`, rate $1/4$), and $q = 155$
  (`WHIRLogInvRate = 3`, rate $1/8$). As ePrint 2026/3591 §8.3 (Tables 11–12) emphasizes, $\lambda = 128$ is a query-phase
  parameter and **not** a 128-bit provable post-quantum security level: over $\mathrm{GF}(2^{128})$, the unique-decoding
  folding term $2^{\ell_{\max} + \ell_\rho} / 2^{128}$ dominates $\varepsilon^*_{\mathrm{rbr}}$ (e.g. $\sim 2^{-111}$
  for `ActionCircuit 2x2` at `LogLen = 14`, $\ell_\rho = 3$), capping Theorem 50's provable QROM extraction bound at
  $\approx 2^{52}\text{–}2^{54}$ quantum queries (at error $1/2$), and unsalted QROM ZK at $2^{31.8}\text{–}2^{54.3}$
  (vacuous at error $2^{-64}$).
- **Salted-Merkle & CSPRNG deviations:** Per-leaf salting (derived via 63-byte SHA-256 from a per-tree 256-bit seed)
  plausibly strengthens QROM leaf hiding beyond the paper's 128-bit pad min-entropy if formalized via an additional O2H
  hop on the KDF, and the per-proof AES-256-CTR CSPRNG (`aesCTRRNG`) downgrades statistical ZK to computational ZK.
  Neither deviation is proved in ePrint 2026/3591 Theorem 50, and salting breaks wire compatibility with unsalted
  upstream $\Pi^*$.
- **Random-oracle & extraction model:** Following ePrint 2026/3591 §2.1 (fn. 1), modeling full SHA-256 ($H$) and
  custom-IV unpadded compression ($f$) as independent random oracles is a heuristic. Theorem 50 proves statement-level
  *weak* true-simulation extractability ($x^* \notin Q_S$), which is sufficient for ZKAT-SNARK value conservation and
  `ActionHash` binding (any modified action produces a fresh statement), but does not formally prove proof-byte
  non-malleability for an identical statement $x$.

### Practical Security Assessment in ZKAT-SNARK

Whether `binius64` is "secure" as used in `zkatsnark` depends on the threat model and deployment stage:

| Dimension | Verdict | Effective Level & Rationale |
|---|---|---|
| **Paper math (ePrint 2026/3591)** | **Sound** *(internal review of unreviewed preprint; minor negligible errata only)* | Core IOP soundness, HVZK, $q+1$ leaf entropy, QROM reprogramming, and QROM tSE proofs hold under stated model. |
| **Classical security (ROM)** | **Strong** | **~110-bit provable** ROM extraction (folding-dominated $2^{17}/2^{128} = 2^{-111}$ for `2×2` at `rate=1/8`), **128-bit** FRI query phase, and 256-bit salted SHA-256 commitments/leaves. |
| **Post-quantum soundness (QROM)** | **Moderate — NOT 128-bit PQ** | **~53.2-bit provable** for `ActionCircuit 2×2` at `rate=1/8` (Theorem 50, $12 t^2 \cdot 2^{-111} = 1/2$; `51.7–54.2` bits across Table 11). Even ignoring folding-bound looseness, **Grover's algorithm on the Fiat–Shamir FRI query round** ($\lambda = 128, g = 0$) gives a real $O(2^{64})$ quantum hash-evaluation attack (and $\sim 2^{55.5}$ if a prover can saturate $2^{-111}$ folding error). |
| **Post-quantum ZK (with Panurus salts)** | **Strong heuristically, unproved formally** | Unsalted $\Pi^*$ has a weak provable QROM ZK bound ($2^{31.8}\text{–}2^{54.3}$); Panurus's 256-bit per-tree salted leaves plausibly lift leaf hiding to **~128-bit quantum** (matching `aesCTRRNG`), pending a formal KDF O2H proof (where Lemma 39 reprogramming becomes the new cap). |
| **ZKAT-SNARK circuit & binding** | **Sound by inspection & negative tests (unaudited)** | Exact 128-bit adders, range/non-zero checks, and `ActionHash` absorbed into $z_0$ prevent inflation and output redirection under weak tSE. Upper ledger layers must not rely on raw `BalanceProof.Proof` byte hashes for uniqueness unless covered by owner signatures. |
| **Production readiness today** | **Not ready (Unaudited)** | Implementation risk dominates: pure-Go engine + 43 custom Plan 9 `arm64`/`amd64` assembly kernels + salted-Merkle deviation have no independent external audit. |

Achieving **$\ge 100$-bit post-quantum soundness** (beyond ~64-bit Grover resistance) would require a larger extension
field (or repeated/batched $\mathrm{GF}(2^{128})$ challenges) and a higher classical FRI query target
($\lambda \approx 200\text{–}256$). For a deep mathematical walkthrough of ePrint 2026/3591 and Panurus's variant
(aimed at cryptography researchers and PhD students), see
[Binius64+1 Cryptographic Primer](zkatsnark-binius64-crypto-primer.md).

### ActionCircuit Soundness & Parameter Coupling

- **Exact 128-bit unsigned value conservation:** `sumIn = (∑ InValues) + PublicValueDelta` and `sumOut = ∑ OutValues`
  computed with carry-propagating 64→128-bit adders (`AddU64ToU128`); eliminates $\bmod 2^{64}$ wraparound attacks.
- **Output non-zero:** Every output enforces `OutValues[j] != 0` via `IAdd64(v, ^uint64(0)).carryOut == 1`.
- **Range bounds (`MaxBits < 64`):** Enforces `v >> MaxBits == 0` on every `InValues[i]`, `OutValues[j]`, and
  `PublicValueDelta`.
- **ActionHash binding:** 256-bit canonical `ActionHash` packed as 4×`uint64` public input words, absorbed into the
  Fiat-Shamir transcript alongside the 32-byte `relation_tag` $\tau$.
- **Strict parameter coupling (`pp.PublicParams.Validate()`):**
  - `ProofSystem == "binius64"` **requires** `CommitmentScheme == "sha256-binius"`, `UseLookups == false`,
    `NativeLookups == false`, and empty `PlonkSRS` / `PKMigration` / `VKMigration` / `LegacyDLogPublicParams`.
  - `CommitmentScheme == "sha256-binius"` **requires** `ProofSystem == "binius64"`.
  - `WHIRLogInvRate` supports `0` (default `3`, rate $1/8$) or `{1, 2, 3}` with canonical wire omission of `3`.
- **Zero-knowledge & secret hygiene:** All 7 blinding/randomness sources (OTP keys, precommit/private dummy blinding
  constraints, Libra mask, BaseFold `q+1` ZK pad, BaseFold mask table, Merkle leaf salt seeds) draw from a per-proof
  AES-256-CTR CSPRNG (`aesCTRRNG`) seeded once from `crypto/rand.Reader` (with immediate seed wipe) and are wiped via
  `defer clear(...)` / `Wipe()` / zero-on-`Put` freelists before `Prove()` returns.

---

## 4. Verification & Measured Baseline Performance

### Bidirectional Cross-Language Parity (Rust ↔ Go)

Wire compatibility was verified bidirectionally against the salted Gate-2B Rust Binius64+1 reference fork at
production parameters (`log_inv_rate = 3`, `security_bits = 128`, `g = 0`):

- **Rust proves → Pure-Go verifies:** `compact-2x2`, `full-2x2`, `full-4x4` real Rust proofs verify end-to-end in pure
  Go with bit-identical `outer_mc_sha256`, `relation_tag` $\tau$, and `fold_arities`.
- **Pure-Go proves → Gate-2B Rust verifies:** Pure-Go `ActionCircuit 2x2` (`nAnd = 7,296`, `nZero = 8,361`,
  `nPriv = 15,617`, `nInOut = 45`, `outerMuls = 4,096`, proof `~200–206 KiB`, varying slightly per proof with
  canonical Merkle multiproof deduplication across random FRI queries) verifies cleanly under Rust's
  `ZKVerifier::verify` (`RUST VERIFIED GO PROOF OK`).

### Measured Apple M1 Max Baseline (`CGO_ENABLED=0`, `arm64` Plan 9 Asm, `r0`)

*Measured on Apple M1 Max (10 cores), `ActionCircuit 2x2` (`sha256-binius`), `log_inv_rate = 3` (rate $1/8$), `128`-bit
FRI query security (`q = 155`):*

| Metric | Measured Result |
|---|---:|
| Proof size (canonical deduplicated multiproofs) | **~200–206 KiB** *(sample run: 208,400 B)* |
| Single-threaded Prove (`BenchmarkAction2x2Prove`) | **80.1 ms/op** (`13.30 proofs/s` at `W=1`) |
| Single-threaded Verify (`BenchmarkAction2x2Verify`) | **5.11 ms/op** |
| Concurrent Proving Sweep (`W = 2`) | **25.45 proofs/s** |
| Concurrent Proving Sweep (`W = 4`) | **49.78 proofs/s** |
| Concurrent Proving Sweep (`W = 8`) | **89.80 proofs/s** (`6.75×` scaling) |

### Measured Intel Xeon Sapphire Rapids (`linux/amd64`) Scaling (`r0 → r7`, Unprofiled 30s/step)

*Measured on Intel Xeon Sapphire Rapids (32 vCPUs / 16 physical cores, `pclmulqdq`, `vpclmulqdq`, `sha_ni`, `gfni`, `avx512*`),
full end-to-end 2×2 transfer with `pqidemix` owner signatures (`TestParallelBenchmarkTransferServiceTransfer` and
`TestParallelBenchmarkValidatorTransfer`), `duration = 30s/step`, unprofiled.*

- **Wave 1 (`r1`):** Zero-escape direct SHA-NI `DeriveLeafSalt`/`HashSaltedLeaf`, contiguous flat Merkle allocation,
  4-wide AVX-512 `VPCLMULQDQ` field slice kernels (with `VZEROUPPER`), and precomputed 512-entry shift tables.
- **Wave 2 (`r2`):** Register-resident 16-way AVX-512F SHA-256 (`sha256Blocks16AVX512`, `Compress2To1Batch16`,
  `hashSaltedLeaves16`), 4-wide AVX-512 `VPCLMULQDQ` `EqIndStep` & contiguous `FRIFoldLayer`, zero-on-`Put` `sync.Pool`
  scratch recycling (`field.GetB128Buf`/`PutB128Buf`, superseded in `r6` by `merkleNodeFreelists`), semantic factored
  wiring evaluation (superseded in `r3`/`r5` by `evalWiringPlan`), and zero-map `spartan.ZKVerifier.Verify`.
- **Wave 3 (`r3`):** Fused AVX-512F+BW+VL 16×16 SoA transpose + SHA-256 (`compress2To1Slice16AVX512`,
  `storeDigest16BEAVX512`), 4-wide AVX-512 `VPCLMULQDQ` `SumcheckDeg2Interleaved` & `FoldInterleaved` for
  `basefold.ProveSumcheckBaseFold`, Setup-time pre-grouped `(x, termID, y)` `wiringPlan`, factored `spartan.Verify`
  inner sums, and zero-on-`Put` pooling for `basefold` & `inner.Prove` scratch buffers.
- **Wave 4 (`r4`):** 4-wide AVX-512 `VPCLMULQDQ` `SumcheckDeg3Rerand`, Setup-time pre-grouped `accumulateWiringPlanHY`,
  `wZero` cache in `addInTerms`, SSE2 batch `evalWordsLUT8Asm`, precomputed `sha256ConstBlock16AVX512` + hoisted
  `saltedLeafScratch`, per-proof AES-256-CTR CSPRNG (`1 getrandom` syscall/proof), and `fri.EqIndPartialEvalPooled` +
  zero-on-`Put` pooling across `spartan.Verify`, `inner/wiring.go`, `inner/prover.go`, and `basefold.BuildZKRoundTables`.
- **Wave 5 (`r5`):** 6-stage SWAR 64×64 `transposeTensor`, `(termID, x, y)` `wiringPlan` with 4-wide AVX-512
  `VPCLMULQDQ` `field.InnerProd` (verifier) and `field.MulAddSliceScalar` (prover), char-2 `xorMask` pre-accumulation
  in `addOutTerms`/`addInTerms`, balanced depth-3 XOR-tree `evalWordsLUT8Asm`, and vectorized `spartan.proveOuterMulcheck`.
- **Wave 6 (`r6`):** `ContractRingSwitch` Step-3 native fast-path (`field.InnerProd` + `Square` for pruned derived wires),
  zero-alloc stack-arena `karatsubaConst` + verifier `privateSkipDelta` fast-skip, precomputed `spartan.ZKProver.constMap`,
  pre-sized `ProverTranscript`, pooled `ZKProver.Prove` scratch + in-place `rawTrans` bit-complement, cache-line-padded
  bounded GC-resilient zero-on-`Put` freelists (`field/pool.go`, `merkle/prover.go`), batched 16-way AVX-512
  `VerifyCanonicalMultiproof`, precomputed CSR segment tables (`segCSR`), and `recordSigResult` CAS guard.
- **Wave 7 (`r7`):** Subfield `GF(2^8)` GFNI+AVX-512 univariate skip (`VGF2P8AFFINEQB` + `VGF2P8MULB` + bit-sliced
  `VPMOVB2M`/masked `VPXORQ` accumulators), sparse `fOut`/`fIn` shift reduction + factored `addInTermsSparse`, fused
  16-lane AVX-512 leaf transpose (`TransposeBlock16BE`/`TransposeHalfBlock16BE`), and fused bottom-2-layers AVX-512 NTT
  (`nttForwardLast2AVX512`).

#### Prover Scaling (`W = 1 .. 32`)

| Configuration | `W=1` ops/s (P50, CV) | `W=8` ops/s (P50, CV) | `W=16` ops/s (P50, CV) | `W=24` ops/s (P50, CV) | `W=32` ops/s (P50, CV) |
|---|---:|---:|---:|---:|---:|
| **Binius64+1 `r7` (`sha256-binius`, rate `1/2`)** | **55.7 (17.8 ms, 2.5%)** | **423.3 (18.5 ms, 6.6%)** | **837.2 (18.6 ms, 6.4%)** | **1236.5 (18.8 ms, 6.7%)** | **1529.8 (19.5 ms, 15.3%)** |
| **Binius64+1 `r7` (`sha256-binius`, rate `1/4`)** | **40.6 (24.5 ms, 2.4%)** | **312.6 (25.3 ms, 4.6%)** | **617.2 (25.6 ms, 3.6%)** | **909.2 (25.9 ms, 4.3%)** | **1153.4 (26.5 ms, 12.0%)** |
| **Binius64+1 `r7` (`sha256-binius`, rate `1/8` default)** | **26.7 (37.2 ms, 1.8%)** | **204.6 (38.8 ms, 3.6%)** | **398.5 (39.9 ms, 2.2%)** | **589.0 (40.3 ms, 3.4%)** | **759.7 (40.9 ms, 9.4%)** |
| Binius64+1 `r6` (`sha256-binius`, rate `1/2`) | 43.8 (22.7 ms, 2.9%) | 338.6 (23.3 ms, 4.7%) | 667.6 (23.5 ms, 5.8%) | 989.6 (23.6 ms, 5.6%) | 1239.9 (24.3 ms, 13.6%) |
| Binius64+1 `r0` (`sha256-binius`, rate `1/2` baseline) | 13.8 (72.0 ms, 2.0%) | 105.2 (75.5 ms, 2.9%) | 203.9 (77.8 ms, 3.2%) | 295.5 (80.5 ms, 3.3%) | 342.8 (92.1 ms, 8.9%) |
| Binius64+1 `r0` (`sha256-binius`, rate `1/8` baseline) | 7.2 (138.8 ms, 1.8%) | 53.9 (147.2 ms, 2.9%) | 103.1 (153.9 ms, 3.1%) | 147.9 (160.6 ms, 3.4%) | 168.2 (187.7 ms, 8.9%) |
| HyperPlonk `r24 PQ` (`sha256-compact`, rate `1/2`) | 20.9 (47.5 ms, 4.5%) | 127.8 (61.8 ms, 4.5%) | 164.2 (97.3 ms, 2.8%) | 188.4 (126.6 ms, 6.5%) | 213.0 (149.0 ms, 2.7%) |
| HyperPlonk `r24 PQ` (`sha256-compact`, rate `1/4`) | 21.2 (46.7 ms, 3.2%) | 100.7 (79.1 ms, 4.3%) | 131.2 (120.0 ms, 7.1%) | 137.7 (173.7 ms, 8.5%) | 152.3 (208.9 ms, 2.2%) |
| HyperPlonk `r24 PQ` (`sha256-full`, rate `1/2`) | 14.8 (67.2 ms, 3.4%) | 70.3 (112.1 ms, 5.7%) | 86.0 (185.6 ms, 4.1%) | 88.7 (267.9 ms, 7.7%) | 98.3 (322.7 ms, 3.7%) |
| HyperPlonk `r24 PQ` (`sha256-full`, rate `1/4`) | 14.2 (69.7 ms, 4.0%) | 53.2 (149.4 ms, 5.0%) | 64.5 (242.8 ms, 8.1%) | 66.8 (356.6 ms, 9.4%) | 73.7 (429.9 ms, 3.5%) |

![Binius64+1 vs HyperPlonk+WHIR Prover Scaling on Sapphire Rapids](images/zkatsnark-amd64-binius64-prover-w-scaling.png)

#### Validator Scaling (`W = 1 .. 32`)

| Configuration | `W=1` ops/s (P50, CV) | `W=8` ops/s (P50, CV) | `W=16` ops/s (P50, CV) | `W=24` ops/s (P50, CV) | `W=32` ops/s (P50, CV) |
|---|---:|---:|---:|---:|---:|
| **Binius64+1 `r7` (`sha256-binius`, rate `1/8` default)** | **171.7 (5.8 ms, 3.2%)** | **1305.4 (6.1 ms, 7.3%)** | **2606.0 (6.1 ms, 7.4%)** | **3878.7 (6.1 ms, 8.2%)** | **5054.4 (6.2 ms, 15.0%)** |
| Binius64+1 `r6` (`sha256-binius`, rate `1/8`) | 163.8 (6.1 ms, 4.0%) | 1256.6 (6.3 ms, 4.5%) | 2480.9 (6.4 ms, 6.6%) | 3662.4 (6.4 ms, 8.6%) | 4681.2 (6.6 ms, 16.4%) |
| Binius64+1 `r5` (`sha256-binius`, rate `1/8`) | 136.4 (7.3 ms, 3.5%) | 1044.1 (7.5 ms, 7.0%) | 2014.1 (7.6 ms, 10.4%) | 2921.8 (7.7 ms, 12.7%) | 3449.7 (8.1 ms, 27.5%) |
| Binius64+1 `r0` (`sha256-binius`, rate `1/8` baseline) | 57.4 (17.4 ms, 3.5%) | 405.5 (19.8 ms, 7.1%) | 749.5 (21.3 ms, 7.7%) | 1055.5 (22.8 ms, 8.9%) | 1278.6 (24.5 ms, 14.7%) |
| HyperPlonk `r25 PQ` (`sha256-compact`, rate `1/4`) | 140.2 (7.1 ms, 5.0%) | 1082.5 (7.3 ms, 5.7%) | 2115.2 (7.4 ms, 9.4%) | 3142.5 (7.5 ms, 10.3%) | 4050.9 (7.7 ms, 15.1%) |

![Binius64+1 vs HyperPlonk+WHIR Validator Scaling on Sapphire Rapids](images/zkatsnark-amd64-binius64-verifier-w-scaling.png)

#### Summary of `r0 → r7` Gains (Measured on Sapphire Rapids)

- **Prover `rate=1/2`:** `W=1` **`72.0 ms → 17.8 ms`** (`4.04×`), `W=32` **`342.8 → 1,529.8 ops/s`** (`0.65 ms/tx`,
  **`4.46×`** `r0`, **`1.41×`** `r5`, **`7.18×`** HyperPlonk `sha256-compact`, **`15.56×`** HyperPlonk `sha256-full`).
- **Prover `rate=1/4`:** `W=1` **`96.0 ms → 24.5 ms`** (`3.92×`), `W=32` **`247.1 → 1,153.4 ops/s`** (`0.87 ms/tx`,
  **`4.67×`** `r0`, **`1.31×`** `r5`, **`7.57×`** HyperPlonk `sha256-compact`, **`15.65×`** HyperPlonk `sha256-full`).
- **Prover `rate=1/8` (default, `~200–206 KiB` proof):** `W=1` **`138.8 ms → 37.2 ms`** (`3.73×`), `W=32`
  **`168.2 → 759.7 ops/s`** (`1.32 ms/tx`, **`4.52×`** `r0`, **`1.21×`** `r5`, `CV 9.4%`).
- **Validator `rate=1/8` (default):** `W=1` **`17.4 ms → 5.8 ms`** (`3.00×`, `1.3 ms` faster than HyperPlonk `r25 PQ`
  `7.1 ms`), `W=32` **`1,278.6 → 5,054.4 ops/s`** (**`3.95×`** `r0`, **`1.47×`** `r5`, **`1.25×`** HyperPlonk `r25 PQ`
  `4,050.9 ops/s`, with `W=32` CV cut from `27.5% → 15.0%`).

### Nightly Fuzz Targets

All 4 untrusted-input parsers/verifiers have native Go fuzz tests wired into `.github/workflows/nightly-fuzz.yml`:

- `FuzzStreamChallengerNoPanic` (`./nogh/v1/crypto/internal/binius64/hash`)
- `FuzzVerifyCanonicalMultiproofNoPanic` (`./nogh/v1/crypto/internal/binius64/merkle`)
- `FuzzUnmarshalZKVerifierV2NoPanic` (`./nogh/v1/crypto/internal/binius64/cs`)
- `FuzzZKVerifierVerifyNoPanic` (`./nogh/v1/crypto/internal/binius64/spartan`)

---

## 5. What Is Left to Do (Remaining Roadmap)

The pure-Go Binius64+1 prover, verifier, `ActionCircuit`, additive `zkatsnark` wiring, 43 `amd64`/`arm64` Plan 9
assembly kernels (`r0 → r7`), 4 nightly fuzz targets, and Sapphire Rapids `30s`/step scaling sweeps are complete.
The following items remain before considering `binius64` production-ready:

1. **Circuit & `pqidemix` Next-Wave Optimizations (Tier B):**
   - `SHA256Fixed2x32` 2×32-bit lane-packed SHA-256 + linear-op inlining + constant folding in `ActionCircuit`
     (preserves the Binius64+1 protocol, 128-bit FRI query target, and verifier engine while dropping `LogAnd`
     $13 \to 12$, `LogZero` $14 \to 12$, and Round-0 `Layouts[0].LogLen` $14 \to 13$).
   - `pqidemix/lnp` verifier optimization and zero-copy driver framing to push `W=32` end-to-end validator throughput
     further beyond `5,054 ops/s` (where cold 2-input `pqidemix` accounts for `~58%` of `W=1` sequential verify time).
2. **Golden Regression Vectors:**
   - Add a `binius64` frozen regression vector directory under `nogh/v1/regression/testdata/` (`tokengen` CLI flags
     `--proof-system binius64`, `--commitment-scheme sha256-binius`, `--whir-log-inv-rate`, NWO PP/topology wiring,
     and Chaguar integration specs `T20`/`T20.1` are implemented and wired into `.github/workflows/integration-tests.yml`).
3. **Per-Rate Proof-Size Table & Updated `arm64` `r7` Measurements:**
   - Document measured proof-size distributions across `WHIRLogInvRate ∈ {1, 2, 3}` and re-measure Apple Silicon
     `arm64` post-`r7` latencies alongside the Sapphire Rapids `amd64` tables.
4. **External Cryptographic Audit:**
   - Conduct an independent third-party audit of `crypto/internal/binius64/`, its 43 Plan 9 `arm64`/`amd64` assembly
     kernels, its Fiat-Shamir transcript / Corollary-56 bindings, and a formal QROM proof extension covering Panurus's
     per-leaf salted Merkle trees (`DeriveLeafSalt`/`HashSaltedLeaf`) and `aesCTRRNG` prior to any production
     deployment.
