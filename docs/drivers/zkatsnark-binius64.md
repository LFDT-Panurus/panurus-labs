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
  256-bit salted binary Merkle trees—no trusted setup, no elliptic curves, and no CGo/Rust runtime dependency.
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
        PRIM["field/ + hash/<br/>GF(2^128) (VPMULL / PCLMULQDQ / purego)<br/>4-lane SHA-256 (NEON / SHA-NI / purego)"]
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
| `internal/binius64/field/` | `GF(2^128)` (`B128`, polynomial $x^{128} + x^7 + x^2 + x + 1$) with `arm64` `VPMULL` and `amd64` `PCLMULQDQ` Plan 9 `.s` kernels (including batched NTT butterfly, `FoldSlice`, `InnerProd`, `MulAddSliceScalar`) + 5-bit-spaced overflow-free `-tags purego` fallback. |
| `internal/binius64/hash/` | 4-lane SHA-256 2-to-1 compression (`arm64` 2-lane interleaved NEON `SHA256H`/`SHA256H2`, `amd64` `CPUID`-guarded SHA-NI, portable Go fallback), `StreamHasherChallenger`, single flat-tape `ProverTranscript`/`VerifierTranscript`. |
| `internal/binius64/ntt/` | Precomputed Gao–Mateer additive NTT domain and forward/inverse transforms. |
| `internal/binius64/merkle/` | 256-bit per-leaf salted binary Merkle tree (`DeriveLeafSalt` + canonical deduplicated multiproofs). |
| `internal/binius64/fri/` | Reed-Solomon masked ZK encoding (`EncodeMasked`), folding prover/verifier, optimal fold-arity scheduler (`OptimalForBatch`). |
| `internal/binius64/basefold/` | 2-round ZK BaseFold layout (`q + 1` ZK pad per Lemma 30, bitwise-complement `zk_commit_index`), batched degree-2 sumcheck + FRI opening. |
| `internal/binius64/cs/` | `ConstraintSystem` v10 and `ZKVerifier` v2 wire codecs, witness evaluator, and lightweight `IMUL=0, BMUL=0` circuit builder (`IAdd32`, `IAdd64`, `AddU64ToU128`, `AssertNonZero`, `AssertRangeBits`, `SHA256Fixed`). |
| `internal/binius64/inner/` | Inner Binius64+1 IOP prover & verifier (AND univariate skip + degree-3 rerand sumcheck, two-stage 512×64 factored shift sumcheck, 3-way factored sparse wiring MLE, Prop. 8–10 Frobenius/Karatsuba ring-switching). |
| `internal/binius64/spartan/` | Symbolic `C_0^out` builder + `WireEliminationPass`, `ZKWrappedProverChannel` / `ZKWrappedVerifierChannel`, outer Libra degree-2 ZK mulcheck, and `ZKProver` / `ZKVerifier`. |
| `internal/binius64/action/` | Variable-arity `ActionCircuit(snarkIn, out, maxBits)` and panic-safe, bounded `ArityCache` (cap 64, pinned canonical hot arities). |

---

## 3. Cryptographic Specification & Security Invariants

### Corollary-56 Commitments (`sha256-binius`)

Binius64+1 (ePrint 2026/3591 Corollary 56) requires all application SHA-256 preimages to have byte lengths strictly
outside the protocol's forbidden transcript/Merkle length set:

$$L_\Pi = \{0, 33, 63\} \cup \{16 \cdot 2^a : a \ge 0\} \cup \{32 + 16 \cdot 2^a : a \ge 0\} \cup \{n \ge 40 : n \equiv 8 \pmod{16}\}$$

`sha256-binius` enforces this at circuit construction time via `action.AssertCorollary56Safe`:

- **NoteCommitment (97 bytes, 2 SHA-256 blocks, $97 \equiv 1 \pmod{16} \notin L_\Pi$):**
  $$\mathrm{SHA256}\!\left((v + \Delta_{\mathrm{NC}})_{\text{32B BE}} \parallel \mathrm{tokenType}_{\text{32B}} \parallel r_{\text{32B}} \parallel \mathtt{0x11}\right)$$
  where $\Delta_{\mathrm{NC}} = 2^{251} + 2 \cdot 2^{64}$.
- **TypeCommitment (65 bytes, 2 SHA-256 blocks, $65 \equiv 1 \pmod{16} \notin L_\Pi$):**
  $$\mathrm{SHA256}\!\left(\mathrm{tokenType}_{\text{32B}} \parallel r_{\text{type, 32B}} \parallel \mathtt{0x12}\right)$$
- **Raw 32-byte digests:** Digests are unreduced 256-bit SHA-256 outputs (never reduced mod $F_r$). `validator/decode.go`
  relaxes `< Fr` **only** when `params.IsRaw32CommitmentScheme(scheme)` is true (`sha256-binius`), preserving canonical
  `< Fr` checks for all other hash schemes.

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
  constraints, Libra mask, BaseFold `q+1` ZK pad, BaseFold mask table, Merkle leaf salt seeds) draw from `crypto/rand`
  and are wiped via `defer clear(...)` / `Wipe()` before `Prove()` returns.

---

## 4. Verification & Measured Baseline Performance

### Bidirectional Cross-Language Parity (Rust ↔ Go)

Wire compatibility was verified bidirectionally against our audited Gate-2B Rust Binius64+1 implementation at
production parameters (`log_inv_rate = 3`, `security_bits = 128`):

- **Rust proves → Pure-Go verifies:** `compact-2x2`, `full-2x2`, `full-4x4` real Rust proofs verify end-to-end in pure
  Go with bit-identical `outer_mc_sha256`, `relation_tag` $\tau$, and `fold_arities`.
- **Pure-Go proves → Gate-2B Rust verifies:** Pure-Go `ActionCircuit 2x2` (`nAnd = 7,296`, `nZero = 8,361`,
  `nPriv = 15,617`, `nInOut = 45`, `outerMuls = 4,096`, proof `208,400 B`) verifies cleanly under Rust's
  `ZKVerifier::verify` (`RUST VERIFIED GO PROOF OK`).

### Measured Apple M1 Max Baseline (`CGO_ENABLED=0`, `arm64` Plan 9 Asm)

*Measured on Apple M1 Max (10 cores), `ActionCircuit 2x2` (`sha256-binius`), `log_inv_rate = 3` (rate $1/8$), `128`-bit
FRI query security (`q = 155`):*

| Metric | Measured Result |
|---|---:|
| Proof size | **208,400 B (203.5 KiB)** |
| Single-threaded Prove (`BenchmarkAction2x2Prove`) | **80.1 ms/op** (`13.30 proofs/s` at `W=1`) |
| Single-threaded Verify (`BenchmarkAction2x2Verify`) | **5.11 ms/op** |
| Concurrent Proving Sweep (`W = 2`) | **25.45 proofs/s** |
| Concurrent Proving Sweep (`W = 4`) | **49.78 proofs/s** |
| Concurrent Proving Sweep (`W = 8`) | **89.80 proofs/s** (`6.75×` scaling) |

### Nightly Fuzz Targets

All 4 untrusted-input parsers/verifiers have native Go fuzz tests wired into `.github/workflows/nightly-fuzz.yml`:

- `FuzzStreamChallengerNoPanic` (`./nogh/v1/crypto/internal/binius64/hash`)
- `FuzzVerifyCanonicalMultiproofNoPanic` (`./nogh/v1/crypto/internal/binius64/merkle`)
- `FuzzUnmarshalZKVerifierV2NoPanic` (`./nogh/v1/crypto/internal/binius64/cs`)
- `FuzzZKVerifierVerifyNoPanic` (`./nogh/v1/crypto/internal/binius64/spartan`)

---

## 5. What Is Left to Do (Remaining Roadmap)

The core pure-Go Binius64+1 prover, verifier, `ActionCircuit`, additive `zkatsnark` wiring, fuzz targets, and unit/E2E
tests are complete. The following items remain before considering `binius64` production-ready:

1. **Native `linux/amd64` Silicon Verification & Performance Evaluation (Next Immediate Step):**
   - Execute the full `-race` and `-tags purego` test suites on `amd64` silicon (`PCLMULQDQ` + SHA-NI; currently verified
     via `GOOS=linux GOARCH=amd64 CGO_ENABLED=0` cross-build + `go vet`).
   - Run the authoritative 30s/step sequential `W = 1..32` prover & verifier scaling sweeps on the Intel Xeon Sapphire
     Rapids benchmark machine (`TestParallelBenchmarkTransferServiceTransfer` and
     `TestParallelBenchmarkValidatorTransfer`) at `log_inv_rate ∈ {1, 2, 3}`, generate comparison plots against
     `hyperplonk-johnson` (`sha256-compact` and full `sha256`), and archive raw logs.
2. **Prover Profiling & Optimization (`pprof`):**
   - Profile the pure-Go prover (`80.1 ms` on M1 Max, plus `amd64` baseline) across NTT, 4-lane SHA-256 Merkle tree
     building, inner AND/shift sumchecks, and outer Spartan/BaseFold folding.
   - Explore buffer pooling (`sync.Pool` for NTT/codeword/sumcheck scratch slices) to cut GC pressure at high `W`,
     AVX-512 / VPCLMULQDQ 4-wide `GF(2^128)` kernels on Sapphire Rapids, and SHA-NI multi-block pipelining.
3. **CLI, Service & Integration Test Wiring:**
   - Expose `--proof-system=binius64 --commitment-scheme=sha256-binius` in `tokengen` CLI / deployment helpers if not
     already accepted automatically via `setup.ParseProofSystem` / `setup.ParseCommitmentScheme`.
   - Add a `binius64` scenario to the Fabric/Chaguar integration test suite (`integration-tests-chaguar-zkatsnark`).
4. **Rate & Security Configuration Ergonomics:**
   - Benchmark and document proof-size vs. latency trade-offs across `WHIRLogInvRate = 1` (rate $1/2$), `2` (rate $1/4$),
     and `3` (rate $1/8$, default) on both `arm64` and `amd64`.
5. **External Cryptographic Audit:**
   - Conduct an independent third-party audit of `crypto/internal/binius64/`, its Plan 9 `arm64`/`amd64` assembly
     kernels, and its Fiat-Shamir transcript / Corollary-56 bindings prior to any production deployment.
