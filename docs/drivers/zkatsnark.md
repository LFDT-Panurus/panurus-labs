# ZKAT-SNARK Driver

!!! warning "Experimental — Not Audited"
    The `zkatsnark` driver lives in [Panurus Labs](../README.md) (`x/token/core/zkatsnark`, driver identifier
    `zkatsnark.v1`). It is **experimental, unaudited, and not production-ready**. APIs, circuits, and wire formats
    may change without notice. See [Labs Notes & Testing](#labs-notes-and-testing) for known limits, name collisions
    with upstream Panurus, and how to run the test and fuzz suites.

---

## Executive Summary

**ZKAT-SNARK** (*Zero-Knowledge Auditable Tokens via SNARKs*) is a privacy-preserving UTXO token driver for
[Panurus](https://github.com/LFDT-Panurus/panurus) implemented in `x/token/core/zkatsnark/nogh/v1`. Whereas
Panurus's `fabtoken` driver records token values and types in cleartext and its `zkatdlog` driver relies on
discrete-logarithm Pedersen commitments with Bulletproof-style range proofs, `zkatsnark` expresses token
issuance, transfer, redemption, and legacy migration as **arithmetic circuits** proven with modern SNARKs via
[gnark](https://github.com/consensys/gnark) and in-tree transparent polynomial-IOP backends.

Key architectural properties of the current implementation:

1. **Unified Monolithic `ActionCircuit`:** Every issuance, transfer, or redeem emits **one single variable-arity SNARK proof** (`BalanceProof`) covering input note openings, output note openings, value range checks in $[1, 2^{\text{MaxBits}})$, exact value conservation, type homogeneity via a shared `TokenType` wire, and direct public-input binding to a canonical 256-bit `ActionHash`. Ledger outputs (`OutputDescription`) store only a commitment and a recipient identity—no per-output proofs and no separate value commitments or binding signatures.
2. **Pluggable Proof Systems:** A single proof-system abstraction supports pairing-based **`plonk`** (universal KZG SRS over BLS12-381 or BN254, ~520 B proofs) alongside five **transparent, post-quantum-friendly (hash-based) backends**: **`plonkfri`** (PLONK + FRI), **`hyperplonk`** (HyperPlonk + WHIR in the unique-decoding regime), **`hyperplonk-johnson`** (HyperPlonk + WHIR in the Johnson list-decoding regime), **`hyperplonk-capacity`** (HyperPlonk + WHIR in the conjectured list-decoding capacity regime), and pure-Go **`binius64`** (Binius64+1 over $\mathrm{GF}(2^{128})$ with BaseFold + salted SHA-256 FRI and Plan 9 `arm64`/`amd64` assembly + `-tags purego` fallback).
3. **Configurable Commitments & Lookup Acceleration:** Setup-time selection across eight commitment schemes—algebraic (`poseidon2` default, `mimc`), embedded twisted Edwards (`pedersen` on Jubjub / Baby Jubjub), and bit-oriented (`sha256`, `sha256-compact`, `sha256-binius`, `sha3`, `keccak256`)—with opt-in, mutually exclusive LogUp lookup modes (`UseLookups` via BSB22 `api.Commit`, or `NativeLookups` via protocol-level LogUp-GKR inside HyperPlonk).
4. **Separation of Cryptographic Verification and Auditing:** On-chain validators verify zero-knowledge proofs and owner/issuer signatures without seeing cleartext amounts or types. Designated auditors hold cleartext note metadata and verify off-chain that metadata matches on-chain commitments, identities, and conservation rules before endorsing.
5. **Post-Quantum Identities & Seamless Legacy Upgrades:** Owner wallets natively use pure-Go lattice-based post-quantum [PQIdemix](../services/identity-pqidemix-performance-design.md) credentials (type `7`, `CGO_ENABLED=0`) alongside X.509 and composite escrow identities. Legacy `fabtoken` and BLS12-381 `zkatdlog` tokens can be upgraded either **in place** during an ordinary transfer or via **issuer burn-and-re-issue**, bridged by an optimized `MigrationCircuit` (~130.8k SCS constraints at 64 bits), with legacy classical `idemix`/`idemixnym` support derived strictly from `LegacyDLogPublicParams`.

---

## Index

1. [System Architecture & Trust Model](#system-architecture-and-trust-model)
   - [Participants & Threat Model](#participants-and-threat-model)
   - [End-to-End Architecture](#end-to-end-architecture)
   - [On-Demand Compilation & Caching (`prepared`)](#on-demand-compilation-and-caching-prepared)
2. [Cryptographic Model & Wire Format](#cryptographic-model-and-wire-format)
   - [Notes, Commitments, and Domain Separation](#notes-commitments-and-domain-separation)
   - [Commitment Schemes](#commitment-schemes)
   - [Action Hash & Transcript Binding](#action-hash-and-transcript-binding)
   - [Protobuf Wire Format](#protobuf-wire-format)
3. [Arithmetic Circuits](#arithmetic-circuits)
   - [Unified Variable-Arity `ActionCircuit`](#unified-variable-arity-actioncircuit)
   - [`PedersenActionCircuit` Specialization](#pedersenactioncircuit-specialization)
   - [Lookup Acceleration (`UseLookups` vs. `NativeLookups`)](#lookup-acceleration-uselookups-vs-nativelookups)
   - [Zero-Fork `SparseR1CS` Extension (Native Lookups and BSB22 Commitments)](#zero-fork-sparser1cs-extension-native-lookups-and-bsb22-commitments)
   - [`MigrationCircuit` & `PedersenMigrationCircuit`](#migrationcircuit-and-pedersenmigrationcircuit)
4. [Proof System Backends](#proof-system-backends)
   - [Comparison Matrix](#comparison-matrix)
   - [`plonk` (Universal KZG SRS)](#plonk-universal-kzg-srs)
   - [`plonkfri` (Transparent PLONK with FRI)](#plonkfri-transparent-plonk-with-fri)
   - [`hyperplonk`, `hyperplonk-johnson`, and `hyperplonk-capacity` (Transparent HyperPlonk with WHIR)](#hyperplonk-hyperplonk-johnson-and-hyperplonk-capacity-transparent-hyperplonk-with-whir)
   - [`binius64` (Transparent Pure-Go Binius64+1)](#binius64-transparent-pure-go-binius641)
   - [HyperPlonk and WHIR Engineering Optimizations](#hyperplonk-and-whir-engineering-optimizations)
   - [Hardware Acceleration](#hardware-acceleration)
   - [WHIR Small-Field 128-Bit Soundness (`UniqueDecoding` vs. `Johnson`)](#whir-small-field-128-bit-soundness-uniquedecoding-vs-johnson)
   - [Decoding Hardening & Parameter Bounds](#decoding-hardening-and-parameter-bounds)
5. [Validation, Auditing & Driver Wiring](#validation-auditing-and-driver-wiring)
   - [Validator Pipeline](#validator-pipeline)
   - [Auditing (`AuditorService` & `audit`)](#auditing-auditorservice-and-audit)
   - [Ownership Authorization & PQIdemix Post-Quantum Owners](#ownership-authorization-and-pqidemix-post-quantum-owners)
   - [Driver Wiring & Resource Limits](#driver-wiring-and-resource-limits)
6. [Legacy Token Upgrades](#legacy-token-upgrades)
   - [Upgrade Path Matrix](#upgrade-path-matrix)
   - [Upgrading Fabtoken Outputs](#upgrading-fabtoken-outputs)
   - [Upgrading ZKAT-DLOG Outputs](#upgrading-zkat-dlog-outputs)
7. [Public Parameters & CLI (`tokengen`)](#public-parameters)
   - [Parameter Schema & Canonical Wire Encoding](#parameter-schema-and-canonical-wire-encoding)
   - [Generating & Updating Parameters](#generating-and-updating-parameters)
   - [Deployment Checks](#deployment-checks)
8. [Regression Vectors](#regression-vectors)
9. [Labs Notes & Testing](#labs-notes-and-testing)
10. [Bibliography](#bibliography)

---

## System Architecture and Trust Model

### Participants and Threat Model

A Panurus deployment running `zkatsnark.v1` involves four logical roles:

- **Owner / Prover (Client Wallet):** Holds private token notes $\{v, t, r\}$ and signing keys (PQIdemix, X.509, or composite escrow identities such as HTLC, multisig, and `boolpolicy`; legacy Idemix only when upgrading embedded `LegacyDLogPublicParams`). Constructs actions, generates SNARK proofs via `prover.Orchestrator`, signs spend authorizations, and shares cleartext note metadata privately with recipients and auditors.
- **Issuer:** Authorized by `PublicParams.IssuerIdentities` (or any identity in open-policy mode) to mint new tokens and co-sign redemptions. Also orchestrates off-chain consent verification for burn-and-re-issue legacy upgrades.
- **Auditor:** Receives the full token request *plus* cleartext `TokenRequestMetadata` before endorsement. Verifies that cleartext notes open on-chain commitments, identities match their audit info, and values/types are conserved—without re-verifying SNARK proofs.
- **Validator (Ledger / Endorser):** Sees only the public `TokenRequest` and ledger UTXO state. Enforces structural limits, owner/issuer signatures, HTLC/script rules, and zero-knowledge proofs. Never learns token values or (except on issuance and ZKAT-DLOG migration) token types.

!!! note "Why is it as it is? — Separating Auditing from Proof Verification"
    You might wonder why the auditor does not verify SNARK proofs, and why the validator does not inspect cleartext
    metadata. Separating the two keeps the **trust boundaries orthogonal**:

    - The **validator** enforces *ledger soundness* (no inflation, no unauthorized spends, no type mixing) purely
      from public data and cryptographic proofs. Even a compromised or absent auditor cannot mint money.
    - The **auditor** enforces *metadata honesty* (the cleartext ledger it records for compliance actually opens the
      opaque commitments on chain). Because the auditor already holds the openings $(v, t, r)$, re-hashing a
      commitment takes microseconds, whereas verifying a transparent FRI/WHIR proof adds milliseconds of redundant
      work that the validator will perform anyway.

### End-to-End Architecture

```mermaid
flowchart LR
    subgraph Client["Owner / Issuer Node"]
        W["Wallet & Vault<br/>(Notes {v, t, r})"]
        O["prover.Orchestrator"]
        PP_P["prepared.Prover<br/>(arity cache + SRS)"]
        W --> O
        PP_P --> O
    end

    subgraph AuditorNode["Auditor Node (Optional)"]
        AS["AuditorService.AuditorCheck"]
        AQ["Audit Token Store<br/>(QueryEngine)"]
        AQ --> AS
    end

    subgraph LedgerNode["Validator / Committer"]
        V["validator.Validator<br/>(common.Validator)"]
        PP_V["prepared.Verifier<br/>(arity cache + SRS)"]
        L["Ledger UTXO State"]
        PP_V --> V
        L <--> V
    end

    O -->|"TokenRequest +<br/>Cleartext Metadata"| AS
    AS -->|"Auditor Signature"| O
    O -->|"Signed TokenRequest<br/>(Public Only)"| V
```

### On-Demand Compilation and Caching (`prepared`)

In earlier fixed-circuit designs, a driver compiled separate circuits for spends, outputs, and balances and shipped
fixed proving/verifying keys in `PublicParams`. With the unified variable-arity `ActionCircuit(snarkIn, migIn, out)`,
the circuit shape depends on the exact number of SNARK inputs, ZKAT-DLOG migration inputs, and outputs of each action.

Package `nogh/v1/prepared` solves the resulting key-management problem:

- **`prepared.Params`** holds the role-independent state: `*pp.PublicParams`, the instantiated
  `backend.ProofSystemBackend`, and—when `ProofSystem == "plonk"`—the deserialized universal KZG SRS (`*backend.UniversalSRS`).
- **`prepared.Prover`** wraps `Params` with a concurrency-safe per-arity cache (`actionProverCache`, keyed by
  `{snarkIn, migIn, out}` with `sync.Once` per entry). Calling `ActionCircuitAndKey(snarkIn, migIn, out)` compiles
  `ActionCircuit` on first sight, derives `(cs, pk)` deterministically from `PlonkSRS` (or transparently for
  `plonkfri`/`hyperplonk`), and caches both for all subsequent actions of that shape.
- **`prepared.Verifier`** mirrors this with `ActionVerifyingKey(snarkIn, migIn, out)` and optionally loads
  `VKMigration` when ZKAT-DLOG migration is enabled.

!!! tip "Engineering Tip — Cold-Start Latency vs. Parameter Size"
    The first action of a new `(snarkIn, migIn, out)` arity incurs one-time circuit compilation and key indexing
    (tens to hundreds of milliseconds depending on commitment scheme and proof system). Subsequent actions of the
    same arity hit the in-memory `sync.Once` cache in nanoseconds. Meanwhile, `PublicParams` carries **zero**
    action-circuit keys for transparent backends and only one universal SRS for `plonk`.

---

## Cryptographic Model and Wire Format

### Notes, Commitments, and Domain Separation

A ZKAT-SNARK **note** (`snarknote.proto`) is the private tuple $(v, t, r, \text{issuer})$ where:

- $v \in [1, 2^{\text{MaxBits}}) \subseteq \mathbb{Z}_{2^{64}}$ is the token denomination (`uint64`),
- $t \in \{0,1\}^*$ is the logical token type string (e.g., `"USD"`),
- $r \in \mathbb{F}_r$ is fresh commitment randomness sampled uniformly from the outer curve's scalar field $\mathbb{F}_r$,
- $\text{issuer}$ is optional issuer identity metadata (not bound into the commitment; checked by the auditor).

#### Token-Type Encoding

Every commitment scheme maps the arbitrary-length string $t$ to a canonical scalar-field element via
`poseidon2.TokenTypeBytes(t)`:

$$\text{enc}(t) = \text{SHA-256}(\texttt{"zkatsnark/token-type/v1"} \parallel t)[0..31] \in [0, 2^{248}) \subset \mathbb{F}_r.$$

Because both supported scalar fields satisfy $r > 2^{253}$ (BN254: $\log_2 r \approx 253.60$; BLS12-381:
$\log_2 r \approx 254.86$), a 31-byte (248-bit) integer is **always canonical** without modular reduction, and
$\text{enc}(\cdot)$ is injective up to 248-bit SHA-256 collisions.

#### Bit-251 Domain Separation (Zero Extra Constraints)

For all hash-based commitment schemes (except `sha256-compact`, which uses explicit byte-prefix tags), three
distinct commitment domains are needed: **note commitments**, **type commitments**, and **migration value hashes**.
Rather than absorbing an extra domain-tag field element (which would add an extra permutation or compression block),
`crypto/poseidon2/curve.go` packs the domain tag into the unused upper bits of the 64-bit value $v < 2^{64}$:

$$\Delta_{\text{VH}} = 2^{251} + 2^{64}, \qquad \Delta_{\text{NC}} = 2^{251} + 2 \cdot 2^{64}.$$

For the default `poseidon2` scheme (width-2 and width-3 Davies-Meyer feed-forward compression,
$r_F = 8, r_P = 56$, S-box $x^5$, per [GKS23](#bibliography) Table 1 & Section 4.1):

- **Note commitment** (1 width-3 permutation):
  $$\text{cm} = \text{NoteCompress}\!\left(v + \Delta_{\text{NC}},\; \text{enc}(t),\; r\right) = \Pi_3\!\left([v + \Delta_{\text{NC}},\, \text{enc}(t),\, r]\right)[2] + r.$$
- **Salted value hash** (1 width-2 permutation, used for ZKAT-DLOG migration):
  $$\text{vh} = \text{Compress}\!\left(v + \Delta_{\text{VH}},\; s\right) = \Pi_2\!\left([v + \Delta_{\text{VH}},\, s]\right)[1] + s.$$
- **Type commitment** (1 width-2 permutation, shared across an entire action):
  $$\text{tc} = \text{Compress}\!\left(\text{enc}(t),\; r_t\right) = \Pi_2\!\left([\text{enc}(t),\, r_t]\right)[1] + r_t.$$

!!! note "Why is it as it is? — Bit-251 Domain Packing"
    Since $\text{enc}(t) < 2^{248}$ has bit 251 equal to `0`, whereas $v + \Delta_{\text{VH}}$ and
    $v + \Delta_{\text{NC}}$ both have bit 251 equal to `1` (and differ in bits 64–65 while $v < 2^{64}$), the first
    input coordinate of `TypeCommitment`, `ValueHash`, and `NoteCommitment` occupies **strictly disjoint intervals**
    in $[0, r)$! Adding a compile-time constant $\Delta$ to a wire $v$ in PLONK/SparseR1CS is absorbed into the
    linear combination of the next gate, costing **0 extra constraints**.

### Commitment Schemes

`PublicParams.CommitmentScheme` (`snarkpp.proto` field 18; omitted on the wire when set to the default `poseidon2`)
selects how `NoteCommitment`, `TypeCommitment`, and `ValueHash` are computed identically in native Go
(`crypto/hash`) and in-circuit (`circuit/gadgets`):

| `CommitmentScheme` | Construction | Wire Size | Default PLONK SRS Domain | Remarks |
|---|---|---:|---:|---|
| `poseidon2` *(default)* | Width-3 / width-2 Poseidon2 Davies-Meyer compression with bit-251 domain packing | 32 B | $2^{15}$ | Fewest constraints; supports up to ~35 total I/O in $2^{15}$ domain. |
| `mimc` | gnark MiMC sponge over $\mathbb{F}_r$ with bit-251 domain packing | 32 B | $2^{15}$ | Algebraic SNARK-friendly alternative. |
| `pedersen` | Embedded twisted Edwards Pedersen (Jubjub on BLS12-381, Baby Jubjub on BN254): $\text{cm} = vV + \text{enc}(t)T + rR$, $\text{tc} = \text{enc}(t)T + r_t R$, $\text{vc} = vV + sR$ | 64 B (`X \|\| Y`) | $2^{17}$ | Fixed-base 2-bit windowed scalar-mul; shares $\text{enc}(t) \cdot T$ once per action (~21k SCS constraints for 2×2 64-bit transfer). Generators $V, T, R$ are deterministically derived from code (`crypto/edwards/curves.go`). |
| `sha256` | SHA-256 over canonical 32-byte BE field elements, digest reduced mod $r$ | 32 B | $2^{21}$ | Standard hash, ~250k–300k SCS constraints/commitment without lookups; accelerated by `UseLookups` or `NativeLookups`. |
| `sha256-compact` | 1-block ($\le 55$ B) domain-separated SHA-256: `0x01 \|\| v(8B) \|\| t_low26(26B) \|\| r_low20(20B)` (note, 55 B); `0x02 \|\| t_low26 \|\| r_low20` (type, 47 B); `0x03 \|\| v(8B) \|\| s_low20` (value hash, 29 B) | 32 B | $2^{21}$ | Halves SHA-256 compression calls. With `NativeLookups = true` ($K=6, k_T=14$), a 2×2 transfer fits in $\mu = 16$ ($2^{16} = 65,536$ rows) on HyperPlonk even at `WHIRLogInvRate = 1`. |
| `sha3` | SHA3-256 over canonical 32-byte BE field elements, digest reduced mod $r$ | 32 B | $2^{21}$ | Standard Keccak-f[1600] sponge with NIST padding. |
| `keccak256` | Legacy Keccak-256 over canonical 32-byte BE field elements, digest reduced mod $r$ | 32 B | $2^{21}$ | Ethereum-compatible Keccak-256 padding. |
| `sha256-binius` | Corollary-56 domain-separated SHA-256: 97 B note (`(v+Δ_NC) \|\| t \|\| r \|\| 0x11`), 65 B type (`t \|\| r_t \|\| 0x12`), strictly outside $L_\Pi$ | 32 B | N/A *(transparent)* | Strictly coupled with `ProofSystem = "binius64"`; native 64-bit binary-word SHA-256 in `ActionCircuit`. |

!!! warning "Security Trade-off — `sha256-compact` Token-Type Truncation"
    To fit a note commitment into a single 55-byte SHA-256 block, `sha256-compact` hashes the low 26 bytes (208 bits)
    of `TokenType` and the low 20 bytes (160 bits) of randomness/salt. While 160-bit randomness easily exceeds 128-bit
    hiding, truncating `TokenType` to 208 bits yields a **104-bit birthday collision bound** (below 128 bits) and
    ignores the upper 46 bits of the field element. Within an `ActionCircuit`, the single shared `TokenType` wire
    still binds all inputs, outputs, and `TypeCommitment` together, and the 8-byte `value` encoding implicitly
    enforces the 64-bit value range check without a separate `api.ToBinary(v, maxBits)` call.

### Action Hash and Transcript Binding

To prevent **proof replay, output-recipient substitution, or cross-action splicing** (taking a valid proof from
action $A$ and attaching it to different recipients or action types in action $B$), prover and validator compute the
same canonical 32-byte SHA-256 digest (`prover.ComputeActionHash`, domain separator `"zkatsnark-action-v3"`):

```text
ActionHash = SHA-256(
    "zkatsnark-action-v3"
    || len(actionType) || actionType        // "transfer" | "issue" | "issue-migration"
    || typeCommitment                       // 32 B (or 64 B for pedersen)
    || uint64_BE(publicValueDelta)          // TotalValue for issue; 0 for transfer / DLog upgrade
    || uint64_BE(len(inputs))
    || for each r in sort(inputs):
           len(r.Commitment) || r.Commitment || len(r.ValueHash) || r.ValueHash
    || uint64_BE(len(outputs))
    || for each r in sort(outputs):
           len(r.Commitment) || r.Commitment || len(r.Recipient) || r.Recipient
)
```

The 32-byte digest is split into two 128-bit big-endian integers (`prover.SplitActionHash`):

$$\text{ActionHashHi} = \text{int}(\text{ActionHash}[0..16]), \qquad \text{ActionHashLo} = \text{int}(\text{ActionHash}[16..32]),$$

which are passed as **public inputs** of `ActionCircuit`.

!!! info "Cryptographic Remark — Why Split `ActionHash` into Two 128-Bit Public Inputs?"
    1. **Zero modular-reduction bias:** Reducing a 256-bit SHA-256 output modulo a ~254-bit scalar field $r$ would
       lose ~2 bits of entropy and introduce non-uniformity. Two 128-bit halves each sit strictly below $2^{128} \ll r$,
       preserving full 256-bit collision resistance.
    2. **Zero in-circuit constraints:** Although `ActionHashHi` and `ActionHashLo` do not appear in any arithmetic
       gate inside `ActionCircuit.Define`, in PLONK, PLONK-FRI, and HyperPlonk every public input is absorbed into
       the public-input polynomial $\text{PI}(X)$ (or multilinear public-input table) and the Fiat-Shamir transcript.
       Modifying a single bit of any recipient identity, action type, or commitment changes the verifier's public
       witness and causes proof verification to fail—**without** hashing anything inside the circuit.
    3. **Canonical sorting:** Sorting `inputs` and `outputs` lexicographically before hashing makes `ActionHash`
       invariant to benign reordering while still binding the exact multiset of commitments and recipients.

### Protobuf Wire Format

Defined in `x/token/core/zkatsnark/nogh/protos/v1/snarkactions.proto`:

```protobuf
message OutputDescription {
  bytes commitment_out = 1;           // 32 B hash commitment (or 64 B Pedersen X||Y)
  bytes recipient      = 2;           // owner identity (empty => redeem output)
}

message SpendDescription {
  bytes                commitment_in      = 1; // 32 B (or 64 B); empty if migration is set
  bytes                upgrade_randomness = 2; // set iff spending a legacy fabtoken in place
  MigrationDescription migration          = 3; // set iff spending a legacy ZKAT-DLOG token in place
}

message MigrationDescription {
  bytes value_hash_in   = 1;          // 32 B salted ValueHash (or 64 B Jubjub Pedersen vc)
  bytes migration_proof = 2;          // MigrationCircuit / PedersenMigrationCircuit SNARK proof
}

message BalanceProof {
  bytes balance_proof = 1;            // single monolithic ActionCircuit SNARK proof
}

message IssueAction {
  bytes                      issuer          = 1;
  string                     token_type      = 2; // cleartext for issuer policy checks
  bytes                      type_commitment = 3;
  repeated OutputDescription outputs         = 4;
  BalanceProof               balance_proof   = 5;
  bytes                      total_value     = 6; // 32 B BE uint64 (0 for ZKAT-DLOG upgrade)
  map<string, bytes>         metadata        = 7;
  repeated IssueActionInput  inputs          = 8; // non-empty iff burn-and-re-issue upgrade
  bytes                      type_randomness = 9; // set iff inputs is non-empty
}

message TransferAction {
  bytes                      type_commitment = 1;
  repeated TokenID           input_ids       = 2;
  repeated bytes             input_tokens    = 3; // verbatim ledger bytes of spent tokens
  repeated SpendDescription  inputs          = 4;
  repeated OutputDescription outputs         = 5;
  BalanceProof               balance_proof   = 6;
  bytes                      issuer          = 7; // optional; required on redeem if PP.Issuers != ∅
  map<string, bytes>         metadata        = 8;
  string                     token_type      = 9;  // set iff >= 1 input has migration
  bytes                      type_randomness = 10; // set iff >= 1 input has migration
}
```

!!! note "Why is it as it is? — Lean UTXOs"
    Because `OutputDescription` contains **only** `commitment_out` and `recipient` (no output proof, no auxiliary value
    commitment), the ledger UTXO state stays as compact as possible—just 32 bytes (or 64 bytes for Pedersen) plus the
    recipient identity per unspent token. All proof bytes live exclusively in the transaction's single `BalanceProof`
    (and, during ZKAT-DLOG migration, in `MigrationDescription`).

---

## Arithmetic Circuits

All circuits are written in gnark's `frontend.API` and compiled to **SparseR1CS** (`scs.NewBuilder`), the native
PLONKish gate representation shared by `plonk`, `plonkfri`, `hyperplonk`, `hyperplonk-johnson`, and `hyperplonk-capacity`.

### Unified Variable-Arity `ActionCircuit`

`circuit.ActionCircuit` (`nogh/v1/circuit/action.go`) is parameterized at compile time by the arity triple
$(n_{\text{snark}}, n_{\text{mig}}, n_{\text{out}})$, `MaxBits`, `CommitmentScheme`, and lookup options. It handles
**all seven action modes** with one circuit definition:

| Action Mode | $n_{\text{snark}}$ | $n_{\text{mig}}$ | $n_{\text{out}}$ | `PublicValueDelta` | `actionType` |
|---|---:|---:|---:|---|---|
| Plain issue | $0$ | $0$ | $\ge 1$ | `TotalValue` | `"issue"` |
| Fabtoken burn-and-re-issue | $0$ | $0$ | $\ge 1$ | `TotalValue` ($= \sum v_{\text{fab}}$) | `"issue"` |
| ZKAT-DLOG burn-and-re-issue | $0$ | $\ge 1$ | $\ge 1$ | $0$ | `"issue-migration"` |
| Plain transfer / redeem | $\ge 1$ | $0$ | $\ge 1$ | $0$ | `"transfer"` |
| Fabtoken in-place transfer | $\ge 1$ | $0$ | $\ge 1$ | $0$ | `"transfer"` |
| Mixed ZKAT-DLOG in-place transfer | $\ge 0$ | $\ge 1$ | $\ge 1$ | $0$ | `"transfer"` |

#### Formal Relation

Given public inputs
$\big(\{\text{cm}^{\text{in}}_i\}_{i=0}^{n_{\text{snark}}-1},\; \{\text{vh}^{\text{in}}_k\}_{k=0}^{n_{\text{mig}}-1},\; \{\text{cm}^{\text{out}}_j\}_{j=0}^{n_{\text{out}}-1},\; \text{tc},\; \Delta_{\text{pub}},\; H_{\text{hi}},\; H_{\text{lo}}\big)$
and private witness
$\big(\{(v^{\text{in}}_i, r^{\text{in}}_i)\},\; \{(v^{\text{mig}}_k, s_k)\},\; \{(v^{\text{out}}_j, r^{\text{out}}_j)\},\; t_{\text{enc}},\; r_t\big)$,
`ActionCircuit` enforces:

1. **SNARK input openings & range checks** ($\forall i \in [0, n_{\text{snark}})$):
   $$\text{NoteCommitment}(v^{\text{in}}_i, t_{\text{enc}}, r^{\text{in}}_i) = \text{cm}^{\text{in}}_i, \qquad v^{\text{in}}_i \in [0, 2^{\text{MaxBits}}).$$
2. **Migration input value hashes** ($\forall k \in [0, n_{\text{mig}})$):
   $$\text{ValueHash}(v^{\text{mig}}_k, s_k) = \text{vh}^{\text{in}}_k \quad \big(v^{\text{mig}}_k \in [1, 2^{\text{MaxBits}}) \text{ is enforced by the paired } \texttt{MigrationCircuit}\big).$$
3. **Output openings, range checks & non-zero guard** ($\forall j \in [0, n_{\text{out}})$):
   $$\text{NoteCommitment}(v^{\text{out}}_j, t_{\text{enc}}, r^{\text{out}}_j) = \text{cm}^{\text{out}}_j, \qquad v^{\text{out}}_j \in [1, 2^{\text{MaxBits}}).$$
4. **Value conservation over $\mathbb{F}_r$:**
   $$\sum_{i=0}^{n_{\text{snark}}-1} v^{\text{in}}_i + \sum_{k=0}^{n_{\text{mig}}-1} v^{\text{mig}}_k + \Delta_{\text{pub}} = \sum_{j=0}^{n_{\text{out}}-1} v^{\text{out}}_j \pmod{r}.$$
5. **Type homogeneity via single shared `TokenType` wire:**
   $$\text{TypeCommitment}(t_{\text{enc}}, r_t) = \text{tc}.$$
6. **Action-hash transcript binding:** $(H_{\text{hi}}, H_{\text{lo}})$ are public inputs absorbed into $\text{PI}(X)$ and Fiat-Shamir.

```mermaid
flowchart TB
    subgraph Priv["Private Witness"]
        TT["TokenType (shared wire t_enc)"]
        TR["TypeRandomness r_t"]
        IN_W["SNARK Inputs:<br/>(v_in[i], r_in[i])"]
        MIG_W["Migration Inputs:<br/>(v_mig[k], salt[k])"]
        OUT_W["Outputs:<br/>(v_out[j], r_out[j])"]
    end

    subgraph Gates["ActionCircuit Constraints (SparseR1CS)"]
        C_IN["NoteCommitment +<br/>ToBinary(MaxBits)"]
        C_MIG["ValueHash"]
        C_OUT["NoteCommitment +<br/>ToBinary(MaxBits) + v != 0"]
        C_TC["TypeCommitment"]
        C_BAL["Conservation:<br/>sum(v_in) + sum(v_mig) + Delta == sum(v_out)"]
    end

    subgraph Pub["Public Inputs (bound to PI(X) & Fiat-Shamir)"]
        P_IN["CommitmentsIn[i]"]
        P_MIG["MigValueHashIn[k]"]
        P_OUT["CommitmentsOut[j]"]
        P_TC["TypeCommitment"]
        P_DELTA["PublicValueDelta"]
        P_HASH["ActionHashHi, ActionHashLo<br/>(256-bit SHA-256 transcript)"]
    end

    TT --> C_IN & C_OUT & C_TC
    TR --> C_TC
    IN_W --> C_IN & C_BAL
    MIG_W --> C_MIG & C_BAL
    OUT_W --> C_OUT & C_BAL
    P_DELTA --> C_BAL

    C_IN --> P_IN
    C_MIG --> P_MIG
    C_OUT --> P_OUT
    C_TC --> P_TC
```

!!! info "Cryptographic Remark — Why `MaxBits <= 64` Prevents Field Wrap-Around"
    Value conservation is checked modulo $r$ ($\approx 2^{253.6}$ on BN254, $\approx 2^{254.8}$ on BLS12-381).
    Because every input value, output value, and `PublicValueDelta` is strictly bounded below $2^{64}$ (and
    `ResourceLimits` caps input/output counts far below $2^{189}$), neither side of the conservation equation can
    ever reach $r$. Therefore, **equality in $\mathbb{F}_r$ implies exact equality in $\mathbb{Z}$**, ruling out
    overflow-based inflation attacks.

### `PedersenActionCircuit` Specialization

When `CommitmentScheme == "pedersen"`, `setup.CompileActionCircuit` selects `circuit.PedersenActionCircuit`
(`nogh/v1/circuit/action_pedersen.go`). It enforces the exact same semantics over the embedded twisted Edwards curve
(Jubjub on BLS12-381, Baby Jubjub on BN254), with two algebraic optimizations:

1. **Shared type point:** $T_{\text{pt}} = t_{\text{enc}} \cdot T$ is computed **once** per action and added to every
   input note, output note, and `TypeCommitment`, eliminating $(n_{\text{snark}} + n_{\text{out}})$ full 254-bit
   scalar multiplications.
2. **Bit-decomposition reuse:** Each note's `MaxBits`-bit range-check decomposition `vBits := api.ToBinary(v, maxBits)`
   is fed directly into the 2-bit windowed fixed-base scalar multiplication $v \cdot V + r \cdot R$, avoiding double
   bit-unpacking.

### Lookup Acceleration (`UseLookups` vs. `NativeLookups`)

Bit-oriented hash functions (`sha256`, `sha256-compact`) spend most of their constraints on 32-bit bitwise operations
($\text{XOR}$, $\text{AND}$, rotations $\Sigma_0, \Sigma_1, \sigma_0, \sigma_1$). The driver offers two opt-in,
mutually exclusive lookup modes to accelerate them (both default to `false` for plain-gate compatibility):

- **`PublicParams.UseLookups = true`** (`snarkpp.proto` field 19): Enables gnark's in-circuit LogUp lookup tables
  (`circuit/gadgets/sha256_lookup.go`, built on BSB22 `api.Commit`). Supported by `plonk`, `hyperplonk`,
  `hyperplonk-johnson`, and `hyperplonk-capacity`; rejected by `plonkfri` (which has no `api.Commit` support).
- **`PublicParams.NativeLookups = true`** (`snarkpp.proto` field 20): Enables **protocol-level native LogUp-GKR**
  (`circuit/gadgets/nativelookup`, `sha256_native_lookup.go`, `crypto/internal/hyperplonk/internal/logupgkr` and
  `piop/lookup.go`) directly inside the HyperPlonk PIOP, with zero overhead when disabled. Supported only by
  `hyperplonk`, `hyperplonk-johnson`, and `hyperplonk-capacity`.

!!! tip "Engineering Tip — Why Native LogUp-GKR Beats BSB22 Lookups on HyperPlonk"
    In-circuit `api.Commit` lookups still add witness columns and SparseR1CS constraints for every lookup multiplicity
    and inverse. Native LogUp-GKR ([Pap23](#bibliography)) moves the fractional-sum check out of the constraint system
    into a layered GKR sumcheck over the multilinear witness columns, dramatically shrinking the hypercube dimension
    $\mu$ (e.g., fitting a 2×2 `sha256-compact` transfer into $\mu = 16$ rows).

### Zero-Fork `SparseR1CS` Extension (Native Lookups and BSB22 Commitments)

Upstream `gnark`'s `SparseR1CS` defines only standard PLONKish arithmetic gates
($q_L a + q_R b + q_M ab + q_O c + q_C + \text{PI} = 0$) and optional BSB22 `PlonkCommitments`—it has no native
lookup-table gate type. Rather than maintaining a gnark fork, `zkatsnark` extends `SparseR1CS` cleanly via a sidecar
specification (`circuit/gadgets/nativelookup`) and an extended `piop.Index` trace layout
(`crypto/internal/hyperplonk/internal/piop/index.go`):

```mermaid
flowchart LR
    subgraph Compile["Compile Time (gnark frontend.Compile)"]
        G["Circuit / SHA-256 Gadget"] -->|"AttachToAPI / FromAPI<br/>(compiler KV-store)"| COL["nativelookup.Collector<br/>(Tables + Queries)"]
        G -->|"NewHint(NativeLookupHintPlaceholder)"| SCS["gnark SparseR1CS<br/>(0 lookup gates added)"]
    end

    COL -->|"Spec() (seals Collector)"| WRAP["nativelookup.ConstraintSystem<br/>{ConstraintSystem, *Spec}"]
    SCS --> WRAP

    subgraph Backend["HyperPlonk Setup & Prove"]
        WRAP -->|"nativelookup.Unwrap"| IDX["piop.NewIndexWithLookups<br/>• Public + SCS rows<br/>• Appended Lookup rows (q_* = 0)<br/>• Shared permutation sigma<br/>• QLuSel, QLuTID + Flat Table (2^k_T)"]
        WRAP -->|"solver.OverrideHint<br/>(MakeSolverHint)"| SOLVE["gnark SCS Solver<br/>(populates KeyVID & ValVID)"]
    end
```

1. **Compiler KV-store `Collector` (`nativelookup/collector.go`):** Attaches a single-use `Collector` to gnark's
   `frontend.Compiler` via structural typing on `SetKeyValue`/`GetKeyValue`. Gadgets register static 1D tables
   (`RegisterTable`) and emit lookup queries (`TableHandle.Lookup`).
2. **Zero-gate hint allocation (`nativelookup/spec.go`):**
   - `Lookup(api, key)` allocates the output wire via `NativeLookupHintPlaceholder` and records
     `(TableID, KeyVID, ValVID)` with **0 SparseR1CS constraints** (materializing 1 unit-coefficient wire via
     `EvaluatePlonkExpression` only when `key` has a non-unit coefficient, and folding compile-time constants to 0
     constraints and 0 queries).
   - `NativeLookupHintPlaceholder` **fails closed** with an error if executed on any non-native-lookup backend
     (`plonk`, `plonkfri`). The HyperPlonk prover overrides it at solve time with `MakeSolverHint(spec)`.
3. **Sidecar `ConstraintSystem` wrapper (`setup.CompileActionCircuit`):** Seals the `Collector` into an immutable,
   validated `*nativelookup.Spec` and wraps the compiled `constraint.ConstraintSystem` in
   `*nativelookup.ConstraintSystem{ConstraintSystem, Spec}` so `ProofSystemBackend.Setup` and `Prove` receive both
   via `nativelookup.Unwrap` without changing `ProofSystemBackend` or upstream gnark.
4. **Extended `piop.Index` $2^\mu$-row trace (`piop/index.go`):**
   - **Native LogUp-GKR rows:** `NewIndexWithLookups` appends `NbLookupQueries` dedicated rows directly after the
     public-input and SCS constraint rows (before the HVZK random rows), with all arithmetic selectors
     (`QL`, `QR`, `QM`, `QO`, `QC`) set to `0`. Each query's `KeyVID` is placed in column $a$ and `ValVID` in column
     $b$ (`LookupSrc`) and wired into the **existing permutation polynomial $\sigma$ (`Sigma`)**, so the grand-product
     wiring check enforces equality between arithmetic gate wires and lookup query wires with no extra copy
     constraints. Preprocessed selectors `QLuSel` / `QLuTID` ($2^\mu$) and a unified flat table
     `TableID` / `TableKey` / `TableVal` ($2^{k_T}$) are **column-packed into columns 1–3 of `polyC`**
     (`QC` in col 0, `QLuSel` in col 1, `QLuTID` in col 2, and `TableID`/`TableKey`/`TableVal` in three aligned
     $2^{k_T}$ blocks of col 3, keeping `vk.Root` at 3 preprocessed polynomials instead of 5) and proved via
     CBIP-masked LogUp-GKR binary trees (`piop/lookup.go`, `bn254/hyperplonk.go`).
   - **BSB22 `PlonkCommitments` support:** Mutually exclusively with native lookups (`ErrLookupsAndCommitmentsUnsupported`),
     `piop.Index` also supports up to `MaxCommitments = 5` gnark `api.Commit` commitments via preprocessed `Qcp`
     selector polynomials and `CommitmentIndexes`.

!!! note "Why is it as it is? — Soundness Guard on Zero-Gate Lookup Wires"
    Because `TableHandle.Lookup` emits **zero** arithmetic constraints in `SparseR1CS`, passing an unwrapped
    `ConstraintSystem` to a backend unaware of `Spec` would leave every lookup output wire unconstrained against a
    malicious prover. Two safeguards prevent accidental misuse: (1) `NativeLookupHintPlaceholder` always returns an
    error unless explicitly overridden by HyperPlonk's solver, and (2) `hyperPlonkBackend.Prove` verifies that the
    constraint system's native-lookup presence matches `ProvingKey.Vk.LookupTableVars > 0`.

### `MigrationCircuit` and `PedersenMigrationCircuit`

Upgrading a legacy BLS12-381 ZKAT-DLOG token requires proving knowledge of $(v, \text{bf})$ such that the on-ledger
BLS12-381 G1 Pedersen commitment opens to the public type scalar $t_{\text{ped}} = \text{SHA-256}(t) \bmod r$ and to
the same value $v$ committed in `ValueHashIn`:

$$C = t_{\text{ped}} \cdot G_0 + v \cdot G_1 + \text{bf} \cdot G_2 \in \mathbb{G}_1(\text{BLS12-381}).$$

Proving a BLS12-381 G1 multi-scalar multiplication inside a BLS12-381 $\mathbb{F}_r$ SNARK requires **emulated
non-native $\mathbb{F}_p$ arithmetic** (381-bit base field). A naive double-and-add circuit would exceed $2^{18}$
constraints. `circuit.MigrationCircuit` (`nogh/v1/circuit/migration.go`) brings `MaxBits = 64` down to **130,832 SCS
constraints** (130,845 including public inputs), fitting cleanly inside PLONK FFT domain $2^{17} = 131,072$ via five
engineering techniques:

1. **Out-of-circuit precomputation & shift:** Because $C$, $t_{\text{ped}}$, $G_0$, and $G_1$ are public, both prover
   and validator precompute natively in BLS12-381 $\mathbb{G}_1$ (`legacy.AdjustPedersenCommitmentShifted`):
   $$C_{\text{adj}} = C - t_{\text{ped}} \cdot G_0 + 2^{\text{MaxBits}} \cdot G_1.$$
   The circuit only proves $C_{\text{adj}} = (v + 2^{\text{MaxBits}}) \cdot G_1 + \text{bf} \cdot G_2$, eliminating
   $t_{\text{ped}} \cdot G_0$ from the circuit entirely.
2. **Signed-digit recoding & $+2^{\text{MaxBits}}$ shift:** Recoding $(v + 2^{\text{MaxBits}})$ and native $\mathbb{F}_r$
   scalar $\text{bf}$ into non-zero odd signed digits with window width $w = 8$ (`migrationCombWindow = 8`) guarantees
   every comb window selects a non-identity point, avoiding zero-point branches.
3. **3-limb 192-bit packed antisymmetric tables:** Each window table stores only the $2^{w-1}$ positive multiples;
   the MSB selects the sign and negates $Y$ in packed 192-bit native $\mathbb{F}_r$ form (`p - y`) *before* unpacking
   into six 64-bit emulated $\mathbb{F}_p$ limbs (`migCombSelectSignedPacked`).
4. **Implicit-$y$ incomplete chord chains (`migChainImplicit`):** Accumulating window points keeps the running
   accumulator's $y$-coordinate implicit ($y_{\text{acc}} = \lambda_{\text{prev}}(x_{T,\text{prev}} - x_{\text{acc}}) - y_{T,\text{prev}}$),
   saving one emulated multiplication per point addition, using `AddUnified` only on the top window(s) where scalar
   wrap-around could collide.
5. **Explicit final chord guard:** Handles $\text{bf} = 0$ safely via `Select` and enforces `dxEnd != 0` on the final
   chord addition between $(v + 2^{\text{MaxBits}}) G_1$ and $\text{bf} \cdot G_2$.

When `CommitmentScheme == "pedersen"`, `circuit.PedersenMigrationCircuit` reuses the exact same
`defineLegacyPedersenOpening` gadget and binds `vBits` to a Jubjub Pedersen commitment `ValueCommitIn = v·V + s·R`.

---

## Proof System Backends

All proving and verification calls route through `crypto/backend.ProofSystemBackend` (`Setup`, `NewProvingKey`,
`NewVerifyingKey`, `Prove`, `Verify`), selected at runtime by `PublicParams.ProofSystem` and `PublicParams.Curve`.

```mermaid
flowchart LR
    PP["PublicParams<br/>(ProofSystem, Curve,<br/>CommitmentScheme,<br/>Lookups, WHIRLogInvRate)"]
    PP --> B{"ProofSystemBackend"}

    B -->|"plonk"| P1["gnark PLONK (KZG)<br/>BLS12-381 / BN254<br/>Universal SRS"]
    B -->|"plonkfri"| P2["in-tree PLONK-FRI<br/>BN254 only<br/>Transparent"]
    B -->|"hyperplonk"| P3["in-tree HyperPlonk + WHIR<br/>BN254, UniqueDecoding<br/>Transparent"]
    B -->|"hyperplonk-johnson"| P4["in-tree HyperPlonk + WHIR<br/>BN254, Johnson Regime<br/>Transparent"]
    B -->|"hyperplonk-capacity"| P5["in-tree HyperPlonk + WHIR<br/>BN254, Capacity Regime<br/>Transparent (Conjectured)"]
    B -->|"binius64"| P6["in-tree Binius64+1 (GF(2^128))<br/>BaseFold + Salted SHA-256 FRI<br/>Transparent, CGO_ENABLED=0"]

    P3 & P4 & P5 --> HW["Optional Acceleration:<br/>ARM64 asm (default on arm64)<br/>Metal GPU (-tags metal)"]
```

### Comparison Matrix

| `ProofSystem` | Curves | Arithmetization | Polynomial Commitment | Trusted Setup | BSB22 (`UseLookups`) | Native LogUp-GKR (`NativeLookups`) | Typical Proof Size (2×2 BN254) | ZKAT-DLOG Migration |
|---|---|---|---|---|:-:|:-:|---:|:-:|
| `plonk` | BLS12-381, BN254 | SparseR1CS | KZG | Universal KZG SRS | Yes | No | ~520 B | Yes (BLS12-381) |
| `plonkfri` | BN254 only | SparseR1CS | FRI (Reed-Solomon) | None (transparent) | No | No | ~790–850 KiB | No |
| `hyperplonk` | BN254 only | SparseR1CS | WHIR (UniqueDecoding) | None (transparent) | Yes | Yes | ~1001 KiB | No |
| `hyperplonk-johnson` | BN254 only | SparseR1CS | WHIR (Johnson) | None (transparent) | Yes | Yes | ~407 KiB (2¹¹) | No |
| `hyperplonk-capacity` | BN254 only | SparseR1CS | WHIR (Capacity, conjectured) | None (transparent) | Yes | Yes | ~208 KiB (2¹¹) | No |
| `binius64` | Curve-agnostic (`GF(2^128)`) | Binary-word (`AND`/`ZERO`, `IMUL=0`) | BaseFold + FRI (256b salted SHA-256) | None (transparent) | No | No | ~203.5 KiB (`sha256-binius`) | No |

### `plonk` (Universal KZG SRS)

Uses upstream `github.com/consensys/gnark/backend/plonk` (gnark v0.16.5) with KZG polynomial commitments
([GWC19](#bibliography), [KZG10](#bibliography)). `SetupAll` populates `PublicParams.PlonkSRS` (default domain
$2^{15}$ for `poseidon2`/`mimc`, $2^{17}$ for `pedersen`, $2^{21}$ for bit-oriented hashes). `prepared.Prover` and
`prepared.Verifier` index variable-arity `ActionCircuit` keys on demand from `PlonkSRS` via `backend.SetupWithSRS`.

!!! warning "Development SRS Only"
    `setup.SetupAll` and `tokengen gen` generate `PlonkSRS` locally with gnark's `unsafekzg` (the toxic waste $\tau$
    is generated in-process). For any non-development deployment, `PublicParams.PlonkSRS` must be populated from a
    multi-party Powers-of-Tau ceremony before calling `SetupAll`.

### `plonkfri` (Transparent PLONK with FRI)

Replaces KZG with FRI ([BBHR18](#bibliography)) over BN254. `Setup` is deterministic and transparent—no SRS is stored
in `PublicParams`.

- **Provenance:** Vendored in `nogh/v1/crypto/internal/plonkfri` (`bn254` prover/verifier, `nativefri` FRI commitment
  scheme), ported from `github.com/dewindtk/gnark-fork` / `github.com/adecaro/gnark` (`ccc2c555...`) onto upstream
  gnark v0.16.5 without a `replace` directive. See `bn254/doc.go` for differences from upstream.
- **Constraints:**
  - **BN254 only** (`pp.Validate` rejects BLS12-381; ZKAT-DLOG migration is unavailable).
  - **Plain PLONK gates only:** No `api.Commit` / BSB22 support (`UseLookups` is rejected).
  - **Proof size & limits:** ~720–850 KiB per action proof. Operators must raise `maxRequestBytes` and
    `maxActionBytes` under `token.validation.limits` above the 256 KiB default.
  - **Domain size cap:** Decoding a `plonkfri` verifying key builds the FRI evaluation domain (~16 points per circuit
    row); the decoder rejects circuits above $2^{17}$ rows (capping allocation at ~0.4 GB).

```go
p := pp.DefaultPublicParams()
p.ProofSystem = "plonkfri"
p.Curve = ecc.BN254
p, err := setup.SetupAll(p)
```

### `hyperplonk`, `hyperplonk-johnson`, and `hyperplonk-capacity` (Transparent HyperPlonk with WHIR)

Implements **HyperPlonk** ([CBBZ23](#bibliography)) with **WHIR** ([ACFY25](#bibliography)) as the multilinear
polynomial commitment scheme over BN254 (`nogh/v1/crypto/internal/hyperplonk`, ported from
`github.com/dewindtk/gnark-fork`, branch `hyperplonk-whir-zk2`, commit `27918738d9d2`). Instead of univariate quotient
polynomials and large constraint-domain FFTs, HyperPlonk checks gate and permutation constraints over the Boolean
hypercube $\{0,1\}^\mu$ using **multilinear sumcheck** and **zerocheck**, achieving linear-time prover complexity in
the PIOP and honest-verifier zero-knowledge (HVZK).

- **`hyperplonk`:** Runs WHIR in the **unique-decoding** regime ($\delta = (1 - \rho)/2$), proven sound in the
  original WHIR paper.
- **`hyperplonk-johnson`:** Runs WHIR in the **Johnson** list-decoding proximity regime ($\delta = 1 - 1.05\sqrt{\rho}$)
  for smaller proofs and faster verification, relying additionally on unreviewed preprints ([ePrint 2025/2051](#bibliography)
  and [ePrint 2025/2110](#bibliography)). Keys are bound to their regime and rejected across backends.
- **`hyperplonk-capacity`:** Runs WHIR in the **conjectured list-decoding capacity** proximity regime
  ($\delta = 1 - 1.05\rho$, $\eta = \rho/20$, $\ell = 20/\rho$, linear MCA error $\frac{(s-1)\cdot 20 \cdot n}{\rho |\mathbb{F}|}$,
  per BCIKS20 Conj. 8.4 / [ACFY25](#bibliography) §6.2) for the smallest proofs (~2× smaller than `hyperplonk-johnson`,
  ~4× smaller than `hyperplonk`) and fastest verification, relying on an unproven coding-theory conjecture. Keys are
  bound to their regime and rejected across backends.
- **Configurable WHIR rate (`PublicParams.WHIRLogInvRate`):** Sets $\log_2(1/\rho) \in \{1, 2, 3\}$ (default `0`
  means `3`, i.e., $\rho = 1/8$, omitted on the wire for backwards compatibility). Lowering `WHIRLogInvRate` to `1`
  ($\rho = 1/2$) or `2` ($\rho = 1/4$) trades larger proofs for smaller Reed-Solomon encoding and Merkle commitment
  domains while preserving 128-bit round-by-round soundness (`whir.Params.Check()`) and full HVZK. Keys are bound to
  their `LogInvRate`.
- **Benchmarked comparison** (10.75k constraints, $2^{14}$ rows, BN254, laptop):

  | Backend | Proof Size | Prove | Verify | Verifying Key | Proving Key |
  |---|---:|---:|---:|---:|---:|
  | `plonkfri` | 841 KiB | 536 ms | 4.1 ms | 172 B | ~2.9 MiB |
  | `hyperplonk` | 1001 KiB | 149 ms | 5.3 ms | 81 B | ~4.5 MiB |

  Proving is ~3.6× faster than `plonkfri`; verification is ~1.3× slower and proofs ~20% larger.

```go
p := pp.DefaultPublicParams()
p.ProofSystem = "hyperplonk"
p.Curve = ecc.BN254
p, err := setup.SetupAll(p)
```

### `binius64` (Transparent Pure-Go Binius64+1)

Implements the zero-knowledge Binius64+1 proof system ($\Pi^*$, ePrint 2026/3591) natively in pure Go
(`CGO_ENABLED=0`) under `nogh/v1/crypto/internal/binius64/` (public facade `nogh/v1/crypto/binius64`), supported
additively alongside `plonk`, `plonkfri`, and `hyperplonk*`. See the dedicated
[ZKAT-SNARK Binius64+1 Proof System](zkatsnark-binius64.md) guide for full architecture, security invariants,
benchmark results, and remaining roadmap.

- **Binary-word arithmetization & Corollary-56 commitments (`sha256-binius`):** `ProofSystem = "binius64"` is
  strictly coupled with `CommitmentScheme = "sha256-binius"` in `PublicParams.Validate()`. Note commitments use a
  97-byte domain-separated SHA-256 preimage (`0x11` tag) and type commitments use a 65-byte preimage (`0x12` tag),
  both strictly outside the protocol's forbidden transcript/Merkle length set $L_\Pi$ (ePrint 2026/3591 Cor. 56).
  `ActionCircuit` enforces 128-bit carry-propagating unsigned value conservation (`IAdd64` + `PublicValueDelta`),
  strict output non-zero (`OutValues[j] != 0`), `MaxBits` range checks, and 256-bit `ActionHash` binding.
- **Hardware acceleration & pure-Go fallback:** Uses 43 Go Plan 9 assembly kernels (33 `amd64`, 10 `arm64`) for
  `GF(2^128)` (`PCLMULQDQ` + 4-wide AVX-512 `VPCLMULQDQ` on `amd64`, `VPMULL` on `arm64`), SHA-256 (`CPUID`-guarded
  SHA-NI + 16-way AVX-512F+BW+VL SHA-256 & fused SoA transpose on `amd64`, 2-lane interleaved NEON `SHA256H`/`SHA256H2`
  on `arm64`), and `GF(2^8)` GFNI+AVX-512 univariate skip (`amd64`), with bit-exact portable Go fallbacks via
  `-tags purego`.
- **Measured performance (`CGO_ENABLED=0`, 2×2 transfer, 128-bit FRI query security):**
  - Proof size (rate $1/8$ default, canonical deduplicated multiproofs): **~200–206 KiB**
  - **Sapphire Rapids (`linux/amd64`, `r7`, 32 vCPUs / 16 cores, 30s/step unprofiled, end-to-end with `pqidemix`):**
    - Prover `rate=1/2`: `W=1` **17.8 ms**, `W=32` **1,529.8 ops/s** (`0.65 ms/tx`)
    - Prover `rate=1/8` (default): `W=1` **37.2 ms**, `W=32` **759.7 ops/s** (`1.32 ms/tx`, CV `9.4%`)
    - Validator `rate=1/8` (default): `W=1` **5.8 ms**, `W=32` **5,054.4 ops/s** (CV `15.0%`)
  - **Apple M1 Max (`darwin/arm64`, `r0` baseline, rate $1/8$):** `80.1 ms` prove, `5.11 ms` verify (`89.80 proofs/s` at `W=8`).
- **Cross-language wire parity:** Byte-for-byte compatible with the reference Gate-2B Rust `binius64` implementation
  (verified bidirectionally: Rust proves → Go verifies, and Go proves → Rust verifies).

```go
p, err := setup.GeneratePublicParams(setup.GenerateOptions{
    ProofSystem:              setup.ProofSystemBinius64,
    CommitmentScheme:         setup.CommitmentSHA256Binius,
    WHIRLogInvRate:           3, // rate 1/8, 128-bit FRI query security
    MaxBits:                  64,
    PQIdemixIssuerPublicKeys: pqKeys,
})
```

### HyperPlonk and WHIR Engineering Optimizations

Beyond the baseline HyperPlonk + WHIR construction, the in-tree backend (`nogh/v1/crypto/internal/hyperplonk` and
`nogh/v1/crypto/backend/hyperplonk.go`) incorporates six layers of prover and verifier optimizations:

1. **Protocol & Circuit-Level Optimizations:**
   - **Johnson & Capacity proximity regimes (`hyperplonk-johnson`, `hyperplonk-capacity`):** Adds WHIR's Johnson
     list-decoding regime ($\delta = 1 - 1.05\sqrt{\rho}$) and conjectured list-decoding capacity regime
     ($\delta = 1 - 1.05\rho$) alongside `UniqueDecoding` for smaller proofs and fewer queries (`whir/params.go`).
   - **Configurable WHIR code rate (`WHIRLogInvRate`):** Supports $\log_2(1/\rho) \in \{1, 2, 3\}$
     ($\rho \in \{1/2, 1/4, 1/8\}$), trading slightly larger proofs for $2\times\text{–}4\times$ smaller RS encoding
     and Merkle commitment domains while preserving 128-bit RBR soundness.
   - **Protocol-level native LogUp-GKR lookups (`NativeLookups`) & `vk.Root` column-packing:** Moves bit-oriented
     lookup arguments out of SparseR1CS constraints into a native LogUp-GKR layered sumcheck inside the HyperPlonk PIOP
     (`internal/logupgkr`, `piop/lookup.go`, `circuit/gadgets/sha256_native_lookup.go`) with zero overhead when
     disabled. Packing `QLuSel`, `QLuTID`, and `TableID`/`TableKey`/`TableVal` into columns 1–3 of `polyC` eliminates
     2 full $4n$ preprocessed polynomials from `vk.Root`, reducing native-lookup proof sizes by **155.7 KiB**
     (`UniqueDecoding`), **90.7 KiB** (`Johnson`), and **44.7 KiB** (`Capacity`) (`bn254/hyperplonk.go`).
   - **1-block `sha256-compact` commitment scheme:** Packs note/type/value-hash preimages into $\le 55$ bytes (1 SHA-256
     block); paired with `NativeLookups`, a 2×2 transfer fits in $\mu = 16$ ($2^{16}$ rows).

2. **PIOP, Sumcheck, Grand-Product & CBIP Optimizations:**
   - **Gruen's trick (`gateGruenEval`, `layerGruenEval`, `logUpLayerGruenEval`):** Eliminates the linear `eq` factor
     from inner sumcheck products and evaluates at $\{1, 2, \infty\}$ / $\{1, \infty\}$ in fused single-pass vector
     kernels (`piop/protocol.go`, `internal/frvec`).
   - **In-place CBIP verification & sparse arena accumulation:** `cbip.VerifyRounds` updates the running sumcheck
     claim in place, and `cbip.Combination` / `Tape.Combination` combines affine maps sparsely from a tape arena
     without per-term heap allocations (`internal/cbip/cbip.go`, `linearize.go`).
   - **Slab-backed grand-product trees & fused scaled splitting:** `grandprod.TreeInto`, `HalvesInto`, and
     `HalvesScaledInto` build product trees and split/scale layers in parallel into pre-allocated slabs
     (`internal/grandprod/grandprod.go`).
   - **Allocation-free sumcheck verification:** `sumcheck.VerifyRoundsInto` writes verifier challenges directly into a
     caller-supplied slice (`internal/sumcheck/sumcheck.go`).
   - **Fused strided column & `eq`-table kernels:** `innerProdStrided4`, `addScaledStrided4`, `eqLevel`,
     `eqLevelSplit`, `addEqLastLevel`, `wiringLeaves`, `logUpCombineLayer`, and `logUpBuildLeaves` avoid temporary
     transposes and intermediate buffers (`internal/frvec`).

3. **WHIR Reed–Solomon Encoding, FFT & Merkle Tree Optimizations:**
   - **Harvey lazy radix-4/2 DIF FFT (`difFFTLazy`):** Operates on redundant $[0, 2q)$ limbs with fused radix-4 stages
     (`difStageRadix4LazyRange`, `difStageRadix4LazyBlocks`), specialized 4-point and final 2-stage reduction kernels
     (`difStage4Lazy`, `difLastTwoStagesReduce`), and `subBottom3Stages` for the hypercube transform (`whir/rs.go`,
     `whir/fft_arm64.go`).
   - **Cached subgroup generators & inverses:** Precomputes and caches WHIR subgroup generators and their inverses so
     `foldLeaf` requires **no field inversion** during verification (`whir/rs.go`).
   - **Bit-reversed codeword layout & fused leaf hashing:** `newMerkleTreeFromBitRevCodewords` and `hashBitRevBlock`
     hash leaves directly from bit-reversed codewords in standard form (batched `fromMontLazy` + `packStdLeaf16`) into
     a single contiguous `Digest` slab (`buildMerkleLevelsFromSlab`, `whir/merkle.go`).
   - **Per-proof and cross-proof Merkle verification caches:** `merkleCache` deduplicates shared ancestor hashes across
     queries within one proof, and `RootCache` provides a lock-free, concurrency-safe cache of cryptographically
     verified upper-tree nodes bound to `VerifyingKey.Root` across proofs (`whir/merkle.go`).

4. **Hardware Acceleration:**
   - 30 ARM64 assembly kernels (`frvec_arm64.s`, `fft_arm64.s`, `sha256_arm64.s`), opt-in Apple Silicon Metal GPU
     offloading (`-tags metal`, zero-copy unified memory), and prepared AMD64/CUDA dispatch scaffolds (see
     [Hardware Acceleration](#hardware-acceleration) below).

5. **Memory Management, Serialization & Concurrency:**
   - **Size-bucketed prover buffer pools:** Bounded free-lists (`frFreeList`, `digestFreeList`, `saltFreeList`,
     `proofArena`) reuse large temporary codeword, Merkle slab, and salt buffers across proofs via `proof.Release()`
     (`whir/pool.go`).
   - **Arena-backed pooled `ProofDecoder`:** `hyperPlonkBackend` pools `hyperplonk.ProofDecoder` instances (capped at
     4 MiB retained capacity) and calls `DecodeForVerify`, reusing backing slices and decoding standard-form elements
     directly (`setBytesCanonicalStd`, `elemsIntoStd`) without extra Montgomery round-trips (`bn254/marshal.go`,
     `backend/hyperplonk.go`).
   - **Adaptive proof-serialization buffer sizing:** Tracks `lastProofSize` atomically to pre-grow `bytes.Buffer` once
     and avoid reallocations during `WriteTo` (`backend/hyperplonk.go`).
   - **Persistent worker pool with `GOMAXPROCS` budget accounting:** `par.Range` uses a persistent worker pool with
     `Enter`/`Leave`/`Suspend`/`Resume`/`Claim`/`Release` so nested parallel loops and GPU waits never oversubscribe
     CPU cores (`internal/par/par.go`).

6. **Randomness & Fiat–Shamir Transcript:**
   - **AES-CTR + rejection-sampling bulk field randomness:** `rnd.Fill` seeds a per-call AES-CTR CSPRNG from
     `crypto/rand` and samples uniform `fr.Element` values directly in Montgomery form (exploiting the bijection
     $x \mapsto xR \bmod r$ on $[0, r)$) with pooled byte buffers and allocation-free 48-byte reduction (`reduce48`,
     `internal/rnd/rnd.go`).
   - **Reusable, zero-allocation Fiat–Shamir transcript:** `Transcript.Reset`, fast-path `appendOne`, `Challenge`, and
     allocation-free `reduce32` reuse internal SHA-256 state and scratch buffers across rounds
     (`internal/transcript/transcript.go`).

### Hardware Acceleration

The in-tree `hyperplonk` + `whir` prover includes architecture-specific assembly and optional GPU offloading:

| Target | Build Constraint / Tag | Status | Scope |
|---|---|---|---|
| **ARM64 assembly** | `arm64 && !purego` *(default on `arm64`)* | **Implemented** | 31 ARM64 assembly kernels: 19 `bn254/fr` vector kernels (`internal/frvec/frvec_arm64.s`), 10 Harvey lazy DIF FFT & vector kernels (`internal/whir/fft_arm64.s`), and 2 SHA-256 / leaf-packing kernels (`internal/whir/sha256_arm64.s`, 2-way HW SHA-256 gated on `cpu.ARM64.HasSHA2`). Use `-tags purego` to force pure-Go fallback. |
| **Apple Silicon Metal GPU** | `darwin && arm64 && metal && cgo` (`-tags metal`) | **Implemented** *(opt-in)* | Offloads WHIR Reed-Solomon encoding (hypercube transform, bit-reversal, `FromMont`, pruned expansion, radix-4/2/TG512 DIF FFT) and SHA-256 Merkle leaf hashing via `internal/whir/internal/metal`. |
| **AMD64 assembly** | `amd64 && !purego` *(default on `amd64`)* | **Implemented** | 84 AMD64 assembly kernels across 8 files: 19 ADX/BMI2 `frvec` + 24 AVX-512 IFMA52 `frvec` kernels, 12 ADX/BMI2 + 18 AVX-512 IFMA52 FFT/fold kernels, 4 SHA-NI + 3 AVX-512F 16-way SHA-256 Merkle kernels, 1 `PAUSE` spin-wait kernel, and 3 SHA-NI kernels in `nogh/v1/internal/fastsha256/sha256_amd64.s` (115 total `^TEXT` kernels across AMD64 + ARM64). Use `-tags purego` to force pure-Go fallback. |
| **CUDA GPU** | `cuda && cgo` (`-tags cuda`) | **Prepared** *(CPU fallback)* | Unified GPU dispatch (`internal/whir/gpu.go`) and CUDA backend scaffold (`internal/whir/internal/cuda`) matching the Metal ABI; `cuda.Available()` returns `false` until `.cu` kernels are added. |

### WHIR Small-Field 128-Bit Soundness (`UniqueDecoding` vs. `Johnson`)

The in-tree WHIR parameter checker (`nogh/v1/crypto/internal/hyperplonk/internal/whir/params.go`) enforces
**128-bit round-by-round (RBR) soundness** ($\lambda = 128$) directly against **mutual correlated agreement
(MCA)** bounds—with Round-0 proof-of-work grinding opt-in (`round0PoWBits = 0` by default in `hyperplonk/bn254`). Every error term evaluated by
`Params.Errors(nbClaims=64, nbPolys=16)` must satisfy $\log_2(\text{err}) \le -\lambda$.

This imposes strict lower bounds on the extension-field size $\log_2|\mathbb{F}|$ if HyperPlonk + WHIR is ever ported
from BN254 $\mathbb{F}_r$ ($253.60$ bits) to small-field extensions (BabyBear, KoalaBear, Goldilocks).

#### Exact MCA Formulas (`params.go`)

For an RS code $C = \mathrm{RS}[\mathbb{F}, L', m']$ of rate $\rho_i = 2^{-\text{logInvRate}_i}$ and domain size
$n = |L'| = 2^{m' + \text{logInvRate}_i}$ combining $s$ words:

- **`UniqueDecoding`** ($\delta = (1 - \rho)/2$, list size $\ell = 1$, WHIR Cor. 4.11):
  $$\mathrm{err}^*(C, s, \delta) = \frac{(s - 1) \cdot 2^{m'}}{\rho \cdot |\mathbb{F}|}, \qquad \log_2 \mathrm{err}^* = \log_2(s - 1) + m' + \log_2(1/\rho) - \log_2|\mathbb{F}|.$$

- **`Johnson`** ($\delta = 1 - 1.05\sqrt{\rho}$, $\eta = \sqrt{\rho}/20$, list size $\ell = 10/\rho$, multiplicity $10$; ePrint 2025/2051 Def. 9.1 / Thm 9.2, ePrint 2025/2110 Thm 2 for $s=2$):
  $$\mathrm{err}^*(C, s, \delta) = \frac{1}{|\mathbb{F}|} \cdot \frac{10.5^7}{3 \cdot \rho^{3/2}} \cdot (s - 1) \cdot n^2,$$
  $$\log_2 \mathrm{err}^* \approx 22.16 + 1.5\log_2(1/\rho) + \log_2(s - 1) + 2\log_2(n) - \log_2|\mathbb{F}|.$$

- **`Capacity`** ($\delta = 1 - 1.05\rho$, $\eta = \rho/20$, conjectured list size $\ell = 1/\eta = 20/\rho$; [BCIKS20](#bibliography) Conj. 8.4 / [ACFY25](#bibliography) §6.2 — **benchmark-only**: the general capacity conjecture was refuted in ePrint 2025/2010 and 2025/2046, and `params.go`'s exact `Capacity` formula is unverified even under large-characteristic partial bounds in ePrint 2026/2056):
  $$\mathrm{err}^*(C, s, \delta) = \frac{(s - 1) \cdot 20 \cdot n}{\rho \cdot |\mathbb{F}|} = \frac{(s - 1) \cdot 20 \cdot 2^{m'}}{\rho^2 \cdot |\mathbb{F}|},$$
  $$\log_2 \mathrm{err}^* = \log_2(s - 1) + \log_2(20) + m' + 2\log_2(1/\rho) - \log_2|\mathbb{F}|.$$

#### Per-Round $+2.5$-Bit Growth in `Johnson`

In WHIR's folding schedule (`NewParams`), each iteration $i \to i+1$ squares the evaluation domain
($L_{i+1} = L_i^2$, so $\log_2|L_i|$ decreases by $1$) while folding $k$ variables ($\text{logInvRate}_i$ increases
by $k - 1$):

- In **`UniqueDecoding`**, $\log_2 \mathrm{err}^*$ decreases by $1$ bit per round as $|L_i|$ shrinks, so the round-0
  batching term `batch` ($s = 16$) dominates.
- In **`Johnson`**, the $2\log_2(n)$ term drops by $-2$ bits/round, while $1.5\log_2(1/\rho_i)$ grows by
  $+1.5(k - 1)$ bits/round. For $k = 4$, $\text{logInvRate}_i$ grows by $+3$/round, yielding a net
  **$+4.5 - 2 = +2.5$ bits/round** growth on `fold[i, 1]`:
  - `fold[0, 1]` ($m_0 = 19, \text{logInvRate}_0 = 3$): $68.66$ bits overhead ($\log_2|\mathbb{F}| \ge 196.66$)
  - `fold[1, 1]` ($m_1 = 15, \text{logInvRate}_1 = 6$): $71.16$ bits overhead ($\log_2|\mathbb{F}| \ge 199.16$)
  - `fold[2, 1]` ($m_2 = 11, \text{logInvRate}_2 = 9$): $73.66$ bits overhead ($\log_2|\mathbb{F}| \ge 201.66$)
  - `fold[3, 1]` ($m_3 = 7,\; \text{logInvRate}_3 = 12$): $76.16$ bits overhead ($\log_2|\mathbb{F}| \ge 204.16$)

Thus, unlike `UniqueDecoding`, the **final** folding round (`fold[3, 1]`)—not round 0 (`batch`, $74.57$ bits)—sets
the field-size floor in `Johnson`.

#### Field Audit ($m = 19, \text{logInvRate} = 3, \text{folding} = 4, \lambda = 128, \text{nbPolys} = 16$)

`UniqueDecoding` requires $\log_2|\mathbb{F}| \ge 153.91$ bits ($25.91$-bit overhead at `batch`); `Johnson` requires
$\log_2|\mathbb{F}| \ge 204.16$ bits ($76.16$-bit overhead at `fold[3, 1]`):

| Field | $\log_2|\mathbb{F}|$ | `UniqueDecoding` RBR Security | `Johnson` RBR Security | Verdict |
|---|---:|---|---|---|
| `BabyBear` $\mathbb{F}_p^4$ ($p = 2^{31} - 2^{27} + 1$) | 123.63 | 97.72 bits (FAIL) | 47.47 bits (FAIL) | Common in 100-bit conjectured stacks |
| `KoalaBear` $\mathbb{F}_p^4$ ($p = 2^{31} - 2^{24} + 1$) | 123.95 | 98.05 bits (FAIL) | 47.79 bits (FAIL) | Fails both regimes at $\lambda = 128$ |
| `Goldilocks` $\mathbb{F}_p^2$ ($p = 2^{64} - 2^{32} + 1$) | 128.00 | 102.09 bits (FAIL) | 51.84 bits (FAIL) | Fails both regimes at $\lambda = 128$ |
| `KoalaBear` $\mathbb{F}_p^5$ | 154.94 | **129.04 bits (PASS)** | 78.78 bits (FAIL) | **Minimum small field for `UniqueDecoding`** |
| `KoalaBear` $\mathbb{F}_p^6$ | 185.93 | 160.03 bits (PASS) | 109.77 bits (FAIL) | Still 18.23 bits short for `Johnson` |
| `Goldilocks` $\mathbb{F}_p^3$ | 192.00 | 166.09 bits (PASS) | 115.84 bits (FAIL) | Still 12.16 bits short for `Johnson` |
| `KoalaBear` $\mathbb{F}_p^7$ | 216.92 | 191.01 bits (PASS) | **140.76 bits (PASS)** | **Minimum 31-bit extension for `Johnson`** |
| `Goldilocks` $\mathbb{F}_p^4$ | 256.00 | 230.09 bits (PASS) | **179.84 bits (PASS)** | **Minimum 64-bit extension for `Johnson`** |
| **BN254 $\mathbb{F}_r$ (current driver)** | **253.60** | **227.69 bits (PASS)** | **177.44 bits (PASS)** | Large margin in both regimes |

!!! info "Cryptographic Remark — Why External Stacks Use $\text{BabyBear }\mathbb{F}_p^4$ and Why PoW Grinding Cannot Rescue `Johnson`"
    External FRI/WHIR systems using `BabyBear` $\mathbb{F}_p^4$ or `Goldilocks` $\mathbb{F}_p^2$ typically target
    **100-bit** security and/or assume **conjectured list-decoding capacity** ($\delta = 1 - \rho - \varepsilon$ with
    linear MCA error $O(n/|\mathbb{F}|)$ rather than the proven Johnson $O(n^2/(\rho^{3/2}|\mathbb{F}|))$ bound).
    Proof-of-work grinding of $w$ bits reduces a round's error by $2^{-w}$ at a cost of $2^w$ prover hashes, making
    budgets above $16\text{–}24$ bits impractical—far short of the $49\text{–}80$-bit deficit in `Johnson`.
    (`params.go` supports opt-in Round-0 PoW grinding up to 24 bits via `NewParamsWithOptions`, but `hyperplonk/bn254` passes `round0PoWBits = 0` by default.)

### Decoding Hardening and Parameter Bounds

Because validators parse untrusted bytes from the network, every backend and deserializer enforces strict hardening:

- **Trailing bytes rejected (`backend.ErrTrailingBytes`):** gnark's `ReadFrom` stops at the end of an object and
  ignores trailing bytes, which would make proof/key encodings malleable. `readFromExact` (and HyperPlonk's
  `ProofDecoder.DecodeForVerify`) rejects any unread bytes.
- **Canonical field elements & bounded allocations:** `plonkfri` and `hyperplonk` decoders validate magic bytes,
  format versions, canonical field representations, and pre-allocation length bounds; keys above $2^{17}$ rows
  (`MaxLogSize`) are rejected. `ProvingKey.ReadFrom` recomputes the key commitment and rejects mismatches with its
  embedded verifying key.
- **`TotalValue` 64-bit check (`validator.parseTotalValue`):** Rejects any canonical field element above $2^{64}-1$
  rather than silently truncating via `Uint64()`.
- **Public parameter envelope hardening:** `pp.DeserializePublicParams` bounds-checks curve IDs before casting,
  enforces canonical omission of default `WHIRLogInvRate = 3`, runs `p.Validate()`, and checks `container.Identifier`.
- **Fuzz coverage:** 26 Go native `FuzzXxx` targets (22 covering `plonkfri`/`hyperplonk` decoders, action
  deserialization including zero-copy transfer decoding, validator limits, legacy parsers, and auditor checks, plus 4
  covering `binius64` transcript, Merkle multiproof, VK v2 codec, and verifier) run nightly in
  `.github/workflows/nightly-fuzz.yml`.

### Assumption & TCB Ledger

The table below summarizes the current verification tier, classical/QROM bounds, and trusted computing base (TCB) for each configuration (all transparent backends currently target **Profile P1**: $\lambda = 128$ RBR, 256-bit SHA-256 digests, no Merkle position binding):

| Tuple (`ProofSystem`, `Curve`, `Commitment`, `Identity`) | Classical Soundness | Unbounded QROM Bound | Epistemic Status & Key Caveats |
|---|---|---|---|
| `binius64`, `sha256-binius` ($\mathrm{GF}(2^{128})$ + BaseFold + IronSpartan) | ~128-bit FRI query (`q=155` at rate 1/8) + Corollary-56 SHA-256 binding | ~62.7-bit query ($T^2\varepsilon$), ~85-bit BHT on 256-bit SHA-256 commitments; QROM-hardened `StreamHasherChallenger` | Pure-Go (`CGO_ENABLED=0`) implementation of ePrint 2026/3591 ($\Pi^*$); 256-bit salted Merkle trees + `BiniusCompressIV`; experimental, no external audit. |
| `hyperplonk` (`UniqueDecoding`), BN254, `poseidon2`/`sha256`, Idemix/X.509 | ~128-bit RBR | ~62.7-bit query ($T^2\varepsilon$), ~84.5-bit BHT on 254-bit commitments | WHIR unique-decoding MCA is paper-proved (`2024/1586`); custom HyperPlonk PIOP + `piop/packer.go` + HVZK are unreviewed research code. |
| `hyperplonk-johnson`, BN254, `poseidon2`/`sha256`/`sha256-compact` | ~128-bit RBR (`sha256-compact`: 104-bit `TokenType` collision) | ~62.7-bit query (`sha256-compact`: ~69.3-bit BHT, ~80-bit Grover hiding) | Relies on unreviewed Johnson MCA preprints (`2025/2051`, `2025/2110`). |
| `hyperplonk-capacity`, BN254 | **Unproved / benchmark-only** | **Unproved / benchmark-only** | General capacity conjecture refuted (`2025/2010`, `2025/2046`). Do not use in production. |
| `plonkfri`, BN254 | ~128-bit (no Merkle leaf/node prefixes) | ~62.7-bit query | In-tree FRI Merkle tree currently omits leaf/node prefixes and BCS leaf salting (`nativefri/{batch,fri}.go`). |
| `plonk`, BLS12-381 / BN254, `pedersen` | ~128-bit (pairing + KZG SRS) | **Shor-broken** (pairing & Pedersen binding) | Classical-only; trusted SRS. |
| Any backend + **PQIdemix** identity (`Profile128`, `k=3`, ML-DSA-65) | **~96-bit** ($2\beta$ diff) / **~120-bit** ($\text{NTRU-ISIS}^{\mathcal{O}}$); ~141-bit Ajtai `k=3` | **~87-bit** ($2\beta$ diff) / **~109-bit** ($\text{NTRU-ISIS}^{\mathcal{O}}$), Falcon-512 (Level 1) | Pure-Go (`CGO_ENABLED=0`); unproven classical-ROM weak SSE / open QROM SSE for `P2`; `nymRH` revocation list unchecked. |

**TCB & Zeroization Boundaries:** TCB comprises `gnark`/`gnark-crypto`, in-tree PIOP/WHIR/`piop/packer.go` (115 AMD64/ARM64 assembly kernels), in-tree `binius64` (43 AMD64/ARM64 assembly kernels, zero-on-`Put` secret freelists and `defer clear(...)` wiping across prover/action/salt buffers), optional Metal GPU kernels, and pure-Go `pqidemix` (including its Go-Asm NTT/AES kernels). All assembly kernels are guarded by `-tags purego` CI. Secret `fr.Element` slabs in `whir/pool.go` (`putFrSlice`) and salts (`putSaltBuf`) are zeroized on release, whereas public pools (`putPublicFrSlice`, `putDigestSlab`) are not; `crypto/subtle` is not currently used in `zkatsnark`.

---

## Validation, Auditing, and Driver Wiring

### Validator Pipeline

`validator.NewValidator` (`nogh/v1/validator/validator.go`) plugs `zkatsnark`-specific callbacks into Panurus's
generic `common.Validator`:

```mermaid
flowchart TD
    REQ["Incoming TokenRequest"] --> DESER["ActionDeserializer<br/>(ResourceLimits enforced)"]

    DESER -->|"TransferAction"| T1["1. TransferSignatureValidate<br/>• Load ledger tokens by InputIDs<br/>• Bind CommitmentIn / UpgradeRandomness / DLog raw bytes<br/>• Verify owner signatures (+ issuer sig on redeem)"]
    T1 --> T2["2. TransferZKValidate<br/>• Structural shape & canonical decoding<br/>• If DLog spends: check TypeCommitment opening +<br/>  verify MigrationCircuit proofs in parallel<br/>• Recompute ActionHash, verify ActionCircuit proof"]
    T2 --> T3["3. TransferHTLCValidate<br/>• HTLC hashlock/timelock rules"]
    T3 --> T4["4. TransferApplicationDataValidate"]

    DESER -->|"IssueAction"| I1["1. IssueZKValidate<br/>• Structural shape & canonical decoding<br/>• If DLog upgrade: verify MigrationCircuit proofs<br/>  + TotalValue == 0<br/>• Recompute ActionHash, verify ActionCircuit proof"]
    I1 --> I2["2. IssueSignatureValidate<br/>• Check issuer in PP.Issuers() (if non-empty)<br/>• Verify issuer signature"]
    I2 --> I3["3. IssueUpgradeInputsValidate<br/>• No-op on plain issue; reject open-policy upgrades<br/>• Check TypeCommitment == Commit(TokenType, TypeRandomness)<br/>• Fabtoken: check redeemed sum == TotalValue"]
    I3 --> I4["4. IssueApplicationDataValidate"]

    DESER -->|"Auditing"| A1["AuditingSignaturesValidate"]
```

!!! note "Why is it as it is? — Binding `CommitmentIn` to the Ledger in `TransferSignatureValidate`"
    A zero-knowledge proof alone only proves that *some* note opening to `CommitmentIn` was spent. Without
    `ledgerInputOwner` loading the authoritative ledger state for `InputIDs[i]` and asserting
    `spend.CommitmentIn == ledgerOutput.CommitmentOut` (or recomputing it from a cleartext fabtoken + `UpgradeRandomness`,
    or comparing `InputTokens[i]` byte-for-byte for a ZKAT-DLOG input), an attacker could prove knowledge of a valid
    note $A$ while referencing someone else's token ID $B$. `TransferSignatureValidate` closes this gap *before*
    consuming owner signatures, and the ledger translator subsequently checks existence and deletes each spent key
    exactly once.

### Auditing (`AuditorService` and `audit`)

Before endorsing a request, `AuditorService.AuditorCheck` (`nogh/v1/auditor.go`) retrieves its own copy of every
spent token via `QueryEngine.ListAuditTokens` (retrying on pending-transaction races according to
`token.tms.<id>.auditor.auditTokensRetry`), runs `common.ValidateStructure`, and executes the rules in
`nogh/v1/audit/auditor.go`:

- **Identity inspection (`InspectIdentity`):** Every owner, sender, receiver, and issuer must have non-empty identity
  and audit info accepted by `Deserializer.MatchIdentity`. Script, multisig, and `boolpolicy` owners delegate to
  their typed deserializers.
- **Issue (`audit.IssueAuditValidate`):**
  - `IssueMetadata.Match` holds; every output has metadata and an owner (issues cannot redeem).
  - Every output note opens `CommitmentOut` under `PP.Curve` and `PP.CommitmentScheme`, carries `action.TokenType`
    (critical on plain issues where the validator does not bind cleartext `TokenType` to `TypeCommitment`), and
    carries `action.Issuer`.
  - Every owner and its ordered `Recipients` match their audit info; the issuer matches its audit info and is in
    `PP.Issuers()` (when non-empty).
  - Upgrade issuances run `checkUpgradeIssue` (fabtoken) or `checkDLogUpgradeIssue` (ZKAT-DLOG) first.
- **Transfer & redeem (`audit.TransferAuditValidate`):**
  - `TransferMetadata.Match` holds; `InputIDs` and `InputTokens` match spend count.
  - Each input's metadata `TokenID` equals `InputIDs[i]`, has exactly one sender matching the **auditor's own copy**
    of the spent token (the authoritative check) as well as `InputTokens[i]` (defense in depth), and matches its
    audit info.
  - Non-redeem outputs' owners and recipients match their audit info; redeem outputs (empty `Recipient`) must carry
    no owner audit info and no non-empty receivers.
  - Every output note (including redeem outputs) opens `CommitmentOut` and carries no `Issuer`.
  - **Value & type conservation (`checkTransferConservation`):** Every output note has the audited inputs' type and
    the output note values sum **exactly** to the audited input quantities (since `common.ValidateTransferActionTokenTypes`
    does not compare sums).
  - A transfer carries an issuer only if it redeems, and a named redeem issuer must appear in `PP.Issuers()`.

### Ownership Authorization and PQIdemix Post-Quantum Owners

- **Authorization chain:** `common.NewStandardAuthorization` runs first-match-wins: type-gated `htlc`, `multisig`,
  and `boolpolicy` authorizations run first (recording escrow tokens under prefixed IDs `htlc.sender<wallet>`,
  `htlc.recipient<wallet>`, `escrow<wallet>`, `policy<wallet>`), and plain wallet authorization runs last as the
  catch-all. Running wallet authorization first would misclassify composite escrow identities bound to a wallet.
- **Post-quantum PQIdemix owners (native):** Owner wallets natively use the 100% pure-Go lattice-based
  [PQIdemix](../services/identity-pqidemix-performance-design.md) identity (type `7`, `CGO_ENABLED=0`) alongside
  X.509. `PublicParams.PQIdemixIssuerPublicKeys` (`snarkpp.proto` field 16) requires at least one issuer public key.
  Wallets prefer earlier keys; signatures and audit info are accepted under any listed key.
  - Circuits never see owner identities, so rotating or adding PQIdemix issuer keys requires **no new circuit setup**.
  - A PQIdemix signature is ~43.3 KiB (`44,346 B`), exceeding Panurus's default `ResourceLimits` (`MaxSignatureBytes`
    4 KiB, `MaxRequestBytes` 256 KiB); **deployments MUST raise both on every validating peer** (tests and NWO
    topologies use `128 KiB` and `4 MiB`).
  - **Legacy ZKAT-DLOG upgrades:** Classical `idemix` / `idemixnym` keys are no longer stored on `zkatsnark`'s
    `PublicParams` (proto field `13` is reserved). Instead, when `LegacyDLogPublicParams` is embedded, `NewDeserializer`
    and `NewWalletService` derive legacy `idemix` / `idemixnym` verifiers and key managers directly from
    `LegacyDLog().PP.IdemixIssuerPublicKeys` so existing ZKAT-DLOG owners can continue upgrading seamlessly.

### Driver Wiring and Resource Limits

`Driver.NewTokenService` (`nogh/v1/driver/driver.go`) wires a TMS consistently with `zkatdlog`:

- **Resource limits:** Resolves `driver.ResourceLimitsProvider` (`token.validation.limits`) per TMS and passes it to
  `Validator` (stamping every deserialized action), `IssueService.maxOutputs` (bounding burn-and-re-issue splits),
  and `AuditorService.Limits`.
- **Circuit breaker & observability:** Wraps the wallet service with `observability.NewWalletServiceDecoratorWithConfig`
  (from the TMS `circuitBreaker` key, disabled by default) and injects the TMS-scoped metrics and OpenTelemetry
  tracer providers.
- **Policy identities:** `NewEIDRHDeserializer` registers `boolpolicy.NewAuditInfoDeserializer(d)` with the parent
  multiplex so composite policy identities sharing an enrollment ID resolve cleanly.

---

## Legacy Token Upgrades

Networks migrating from `fabtoken` or `zkatdlog` to `zkatsnark` upgrade existing UTXOs via two mutually exclusive
mechanisms (mirroring [Panurus Upgradability](https://github.com/LFDT-Panurus/panurus/blob/main/docs/upgradability.md#token-upgradability-ledger)):

1. **In place (inside an ordinary transfer):** The owner spends the legacy token directly alongside (or instead of)
   ZKAT-SNARK notes. No issuer interaction is needed.
2. **Through the issuer (burn-and-re-issue):** The owner proves consent off-chain (`SHA-256(challenge || tokens)`),
   and an authorized issuer redeems the legacy tokens as `IssueAction.Inputs` and mints equivalent ZKAT-SNARK notes
   (splitting totals exceeding `MaxTokenValue()` into $k = \lceil \text{total} / \text{MaxTokenValue} \rceil$ outputs).

### Upgrade Path Matrix

| Legacy Token Source | In Place (Transfer) | Burn-and-Re-Issue (Issuer) |
|---|:-:|:-:|
| Fabtoken, precision $p \le \min(\text{PrecisionValue}, \text{MaxBits})$ | **Yes** | No *(already spendable)* |
| Fabtoken, precision $p > \min(\text{PrecisionValue}, \text{MaxBits})$ | No | **Yes** |
| ZKAT-DLOG (BLS12-381), precision $p \le \min(\text{PrecisionValue}, \text{MaxBits})$ | **Yes** | No *(already spendable)* |
| ZKAT-DLOG (BLS12-381), precision $p > \min(\text{PrecisionValue}, \text{MaxBits})$ | No | **Yes** |
| ZKAT-DLOG (BN254) | No | No *(unsupported)* |

Every legacy format takes **exactly one path**: formats spendable in place are returned by
`TokensService.SupportedTokenFormats()` and excluded from `TokensUpgradeService` (verified by
`TestTokensService_InPlaceFabtokenFormats`). Under default parameters (`PrecisionValue = 64, MaxBits = 64`), all
64-bit fabtoken and BLS12-381 ZKAT-DLOG formats are spent in place.

```mermaid
flowchart TD
    TOK["Legacy UTXO on Ledger"] --> KIND{"Legacy Driver?"}
    KIND -->|"fabtoken"| F_P{"precision <=<br/>min(PrecisionValue, MaxBits)?"}
    KIND -->|"zkatdlog (BLS12-381)<br/>+ plonk + VKMigration"| D_P{"precision <=<br/>min(PrecisionValue, MaxBits)?"}
    KIND -->|"zkatdlog (BN254)<br/>or transparent backend"| NO["Not Upgradable"]

    F_P -->|"Yes"| F_IN["In-Place Transfer<br/>• Reinterpret as note {v, t, r}<br/>• Disclose UpgradeRandomness = r<br/>• Proven inside ActionCircuit"]
    F_P -->|"No"| F_ISS["Issuer Burn-and-Re-Issue<br/>• Off-chain owner consent proof<br/>• IssueAction.Inputs + TypeRandomness<br/>• TotalValue == sum(fabtoken)"]

    D_P -->|"Yes"| D_IN["In-Place Transfer<br/>• SpendDescription.Migration<br/>• MigrationCircuit + ActionCircuit<br/>• TransferAction reveals TokenType & TypeRandomness"]
    D_P -->|"No"| D_ISS["Issuer Burn-and-Re-Issue<br/>• IssueActionInput.Migration<br/>• MigrationCircuit + ActionCircuit<br/>• TotalValue == 0, actionType='issue-migration'"]
```

!!! warning "Security Rule — Open Issuer Policy Rejects Burn-and-Re-Issue"
    Because owner consent on burn-and-re-issue is verified off-chain by the issuer (the ledger requires only the
    issuer's signature), an open issuer policy (`PP.Issuers()` empty) would let *any* party burn anyone else's
    legacy tokens. Both the validator and auditor reject any `IssueAction` with non-empty `Inputs` under open policy
    (`issue.ErrOpenPolicyIssueWithInputs`).

### Upgrading Fabtoken Outputs

- **In place:** `TransferService.Transfer` parses the cleartext fabtoken output (`token.ParseFabtokenOutput`, checking
  $v \le \text{MaxTokenValue}$), wraps it in a fresh note $\{v, t, r\}$, proves it as an ordinary SNARK input in
  `ActionCircuit`, and discloses $r$ in `SpendDescription.UpgradeRandomness` (field 2). `TransferSignatureValidate`
  recomputes `NoteCommitment(v, t, UpgradeRandomness)` from the **cleartext ledger bytes** and asserts equality with
  `SpendDescription.CommitmentIn`. Because `CommitmentIn` is pinned to the ledger token's $(v, t)$, `ActionCircuit`
  conserves value and type across mixed fabtoken and ZKAT-SNARK inputs.
- **Through the issuer:** The owner runs `ttx.RequestTokensUpgrade` / `GenUpgradeProof` (plain X.509 or Idemix owners
  only; max `MaxUpgradeRequestTokens = 256` tokens). `Orchestrator.BuildUpgradeIssueAction` mints $k$ notes totaling
  the redeemed sum (refusing if $k > \text{ResourceLimits.MaxOutputs}$), attaches the verbatim ledger tokens in
  `IssueAction.Inputs`, and reveals `TypeRandomness`. `IssueUpgradeInputsValidate` verifies pairwise-distinct
  fabtoken inputs, `TypeCommitment == Commit(TokenType, TypeRandomness)`, and `TotalValue == redeemedSum`.

### Upgrading ZKAT-DLOG Outputs

- **Requirements & fail-closed guarantees:**
  - `PublicParams.LegacyDLogPublicParams` (`snarkpp.proto` field 15) embeds verbatim the serialized BLS12-381
    ZKAT-DLOG (`zkatdlognogh` v1) public parameters. `setup.PedersenGeneratorCoordsFromDLog` reads the three Pedersen
    generators $(G_0, G_1, G_2)$ from them and bakes $(G_1, G_2)$ into `MigrationCircuit` via `setup.SetupMigration`.
  - Both deployments must use **BLS12-381** and **`plonk`** (`plonkfri` and `hyperplonk` are BN254-only).
  - `pp.Validate` and `Validator.migrationConfigured` fail closed (`ErrMigrationNotConfigured`) if parameters, curve,
    proof system, or `VKMigration` are missing or inconsistent.
  - Because `PKMigration` (~130.8k constraints) enlarges serialized `PublicParams`, nodes distributing parameters over
    FSC P2P must raise `fsc.p2p.maxRecvMsgSize` and `fsc.p2p.maxSendMsgSize` above the 10 MiB default (e.g., 64 MiB).
- **How `MigrationCircuit` bridges into `ActionCircuit`:**
  For each ZKAT-DLOG input $k$, the prover samples a fresh salt $s_k$, computes
  $\text{vh}_k = \text{ValueHash}(v_k, s_k)$ (or Jubjub Pedersen $v_k V + s_k R$ under `pedersen`), and generates a
  `MigrationCircuit` proof showing that the ledger Pedersen commitment $C_k$ opens to `TokenTypePed(TokenType)` and
  to the value inside $\text{vh}_k$ with $v_k \in [1, 2^{\text{MaxBits}})$. The monolithic `ActionCircuit` takes
  $\text{vh}_k$ as public input `MigValueHashIn[k]`, re-opens $\text{vh}_k$ to $(v_k, s_k)$, and adds $v_k$ into the
  exact value-conservation sum.
  - **In-place transfer:** Each ZKAT-DLOG input sets `SpendDescription.Migration` (field 3), while `TransferAction`
    reveals `TokenType` (field 9) and `TypeRandomness` (field 10). Regular ZKAT-SNARK, fabtoken, and ZKAT-DLOG inputs
    of the same type can be mixed in one transfer.
  - **Burn-and-re-issue:** Each `IssueActionInput` sets `migration` (field 3), `IssueAction.TotalValue` is zero,
    `ActionHash` uses `"issue-migration"`, and `ActionCircuit` enforces $\sum v^{\text{mig}}_k = \sum v^{\text{out}}_j$.
    Values remain hidden on-chain; only the token type and input count are public.

!!! note "Why is it as it is? — Why ZKAT-DLOG Upgrades Reveal `TokenType`"
    ZKAT-DLOG encodes token types via `SHA-256(t) mod r`, whereas ZKAT-SNARK uses `SHA-256("zkatsnark/token-type/v1" || t)[:31]`.
    Hiding `TokenType` during migration would require proving *both* SHA-256 preimages in-circuit (~276k extra
    constraints for a 64-byte type). Revealing `TokenType` and `TypeRandomness` lets the validator compute both
    encodings natively and bind them outside the circuit, keeping `MigrationCircuit` within PLONK domain $2^{17}$.

---

## Public Parameters

### Parameter Schema and Canonical Wire Encoding

`pp.PublicParams` (`nogh/v1/pp/pp.go`, `snarkpp.proto`) is the single consensus-critical artifact shared by all
participants. Every cryptographic choice lives here—never in per-node config files—so provers and validators cannot
silently disagree on validity.

Notable wire-encoding rules (`PublicParams.Serialize` / `DeserializePublicParams`):

- **Backward-compatible default omission:** `commitment_scheme` (field 18) is omitted when `"poseidon2"`;
  `use_lookups` (19) and `native_lookups` (20) are omitted when `false`; `whir_log_inv_rate` (21) is canonicalized to
  `0` on the wire when set to the default `3` ($\rho = 1/8$) on HyperPlonk backends (non-canonical `3` on the wire is
  rejected on decode so `Hash()` is unique).
- **Key storage:** `plonk_srs` (field 17) holds the universal KZG SRS for `plonk` (empty for transparent backends);
  `pk_migration` (10), `vk_migration` (11), and `legacy_dlog_public_params` (15) are populated only when ZKAT-DLOG
  migration is configured.
- **Identities:** At least one `PQIdemixIssuerPublicKey` (field 16) is required; field 13 (`idemix_issuer_public_keys`)
  is reserved; `IssuerIdentities` (6) and `AuditorIdentities` (5) are optional. Legacy classical Idemix keys for
  ZKAT-DLOG upgrades are derived automatically from `legacy_dlog_public_params` (field 15).

### Generating and Updating Parameters

Both `tokengen` (`x/integration/cmd/tokengen`) and the NWO generator (`x/integration/nwo/token/generators/pp/zkatsnarkv1`)
delegate to `setup.GeneratePublicParams(setup.GenerateOptions{...})`:

```bash
tokengen gen zkatsnark.v1 \
  --pqidemix ./msp/pqidemix \
  --issuers ./msp/issuer --auditors ./msp/auditor \
  --proof-system plonk --curve bls12_381 --commitment-scheme poseidon2 --bits 64 \
  --output ./params
```

| Flag | Default | Meaning |
|---|---|---|
| `--pqidemix` | *(required)* | PQIdemix issuer directories (`msp/IssuerPublicKey` or `IssuerPublicKey`; one or more, earlier keys preferred) |
| `-s`, `--issuers` | none | Issuer MSP directories (X.509) |
| `-a`, `--auditors` | none | Auditor MSP directories (X.509) |
| `-p`, `--proof-system` | `plonk` | `plonk`, `plonkfri`, `hyperplonk`, `hyperplonk-johnson`, `hyperplonk-capacity`, or `binius64` |
| `-c`, `--curve` | `bls12_381` | `bn254` or `bls12_381` (`plonkfri` and `hyperplonk*` require `bn254`; `binius64` accepts either) |
| `--commitment-scheme` | `poseidon2` | `poseidon2`, `mimc`, `pedersen`, `sha256`, `sha256-compact`, `sha256-binius`, `sha3`, or `keccak256` |
| `--whir-log-inv-rate` | `0` (`= 3`) | Override BaseFold/WHIR inverse rate $\log_2(1/\rho)$ for `binius64` and `hyperplonk*` (`0` = default `3`, or `1`, `2`, `3`) |
| `-b`, `--bits` | `64` | `MaxBits` (`1..64`), circuit value bit-width |
| `--precision` | `0` (`= --bits`) | Token quantity precision, at most `--bits` |
| `--legacy-dlog` | none | Path to serialized BLS12-381 ZKAT-DLOG public parameters (triggers `SetupMigration`) |
| `-v`, `--version` | `0` (`= 1`) | Scheme version written to `zkatsnarkv<version>_pp.json` |
| `-x`, `--extra` | none | Extra data entries in `key=path` format (repeatable) |
| `-o`, `--output` | `.` | Output directory |

To rotate issuers, auditors, extras, or version **without re-running setup**:

```bash
tokengen update zkatsnark.v1 --input ./params/zkatsnarkv1_pp.json \
  --issuers ./msp/new-issuer --auditors ./msp/new-auditor --append --output ./updated
```

`tokengen pp print --input ./params/zkatsnarkv1_pp.json` prints a human-readable summary.

### Deployment Checks

`PublicParams.ValidateForDeployment()` returns an error when `IssuerIdentities` is empty (open-policy mode, which
`Validate()` permits for tests). `tokengen gen` / `update` emit this as a `WARNING:`; deployments should always
configure explicit issuers.

---

## Regression Vectors

Tests that prove and verify in the same run cannot catch breaking wire-format changes that alter prover and validator
simultaneously. `nogh/v1/regression/golden_test.go` (`TestGoldenVectors`) replays frozen requests committed under
`nogh/v1/regression/testdata/<proof-system>-<curve>-<MaxBits>`:

| Directory | Purpose | Cases |
|---|---|---|
| `plonk-bn254-16` | PLONK on BN254 with small range check | all |
| `plonk-bls12_381-64` | Production default (`pp.DefaultPublicParams`) | all |
| `plonkfri-bn254-16` | Transparent PLONK-FRI backend | `issues_0`, `transfers_0` |
| `hyperplonk-bn254-16` | Transparent HyperPlonk + WHIR backend | `issues_0`, `transfers_0` |

Each directory holds `params.txt` (base64 public parameters with proving keys stripped) and `testdata.json` (serialized
`TokenRequest`, anchor `txid`, metadata, audit inputs, ledger state, and `expected_error`). `TestGoldenVectors` checks
parameter round-trip serialization, full production validation (`core.NewValidatorDriverService`), action
re-serialization, and negative tampering (mutating frozen proofs/commitments must fail validation).

Regenerate vectors **only** on intentional breaking wire/circuit changes, and document the break in the PR:

```bash
cd x/token/core/zkatsnark/nogh/v1/regression/testdata/generator
go run .                              # all configurations
go run . -configs=plonk-bn254-16      # single configuration
```

---

## Labs Notes and Testing

### Status, Limits, and Panurus Collisions

- **Experimental & unaudited:** In-tree `plonkfri`, `hyperplonk`, and `binius64` backends have not undergone external cryptographic
  audit. `hyperplonk-johnson` additionally depends on unreviewed 2025 preprints, and `hyperplonk-capacity` depends on
  the unproven list-decoding capacity conjecture ([BCIKS20](#bibliography) Conj. 8.4).
- **Dependencies:** Separate Go module `github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark` depending on a
  Panurus `main` pseudo-version (no `replace` directive). Links pure-Go `pqidemix` (`CGO_ENABLED=0`); no C compiler or
  native libraries are required.
- **Session timeout:** Panurus's default `session.DefaultReceiveTimeout` is 10 s; slow proving on constrained machines
  can exceed it.
- **Chaincode:** The Fabric token chaincode does not register `zkatsnark`; only the in-process SDK does.
- **Potential collisions with upstream Panurus:** If upstream Panurus adds its own `zkatsnark` driver, the driver
  identifier `zkatsnark.v1`, package name `zkatsnarkv1`, `tokengen` subcommands, and `snarkactions`/`snarknote`/`snarkpp`
  protobuf registrations can collide. Register only one copy per binary.

### Running Unit, Fuzz, and Integration Tests

```bash
# Pure-Go modules unit tests (from repo root)
make unit-tests

# Sharded race-detector unit tests (shards: validator | setup | crypto | prover | rest | all)
make unit-tests-zkatsnark ZKATSNARK_SHARD=crypto
make unit-tests-zkatsnark-regression

# Local fuzz verification (from x/token/core/zkatsnark)
go test ./nogh/v1/... -run='^$' -fuzz='^FuzzIssueActionWithInputsDeserializeNoPanic$' -fuzztime=20s

# Chaguar (Fabric-X) integration suite (requires Docker + Fabric binaries)
make download-fabric fxconfig configtxgen integration-docker-images
make integration-tests-chaguar-zkatsnark TEST_FILTER="T1"
# Upgrade scenarios: T17 (fabtoken burn-and-re-issue), T18 (fabtoken in-place), T19 (ZKAT-DLOG in-place)
```

---

## Bibliography

- **[ACFY25]** Gal Arnon, Alessandro Chiesa, Giacomo Fenzi, and Eylon Yogev. *WHIR: Reed–Solomon Proximity Testing with Super-Fast Verification.* EUROCRYPT 2025 / [IACR ePrint 2024/1586](https://eprint.iacr.org/2024/1586).
- **[BBHR18]** Eli Ben-Sasson, Iddo Bentov, Yinon Horesh, and Michael Riabzev. *Fast Reed–Solomon Interactive Oracle Proofs of Proximity (FRI).* ICALP 2018 / [ECCC TR17-134](https://eccc.weizmann.ac.il/report/2017/134/).
- **[BCIKS20]** Eli Ben-Sasson, Dan Carmon, Yuval Ishai, Swastik Kopparty, and Shubhangi Saraf. *Proximity Gaps for Reed–Solomon Codes.* FOCS 2020 / [IACR ePrint 2020/654](https://eprint.iacr.org/2020/654).
- **[BSB22]** Matteo Campanelli, Antonio Faonio, Dario Fiore, Tianyu Li, and Helger Lipmaa. *Lookup Arguments: Improvements, Extensions and Applications to Zero-Knowledge Decision Trees* (and gnark's BSB22 commitment extension). [IACR ePrint 2022/1447](https://eprint.iacr.org/2022/1447) / [gnark `api.Commit`](https://github.com/consensys/gnark).
- **[CBBZ23]** Binyi Chen, Benedikt Bünz, Dan Boneh, and Zhenfei Zhang. *HyperPlonk: Plonk with Linear-Time Prover and High-Degree Custom Gates.* EUROCRYPT 2023 / [IACR ePrint 2022/1355](https://eprint.iacr.org/2022/1355).
- **[Crit25a]** *Mutual Correlated Agreement up to the Johnson Bound* (WHIR Johnson-regime soundness analysis referenced by `params.go`). [IACR ePrint 2025/2051](https://eprint.iacr.org/2025/2051).
- **[Crit25b]** *Improved Correlated Agreement Bounds for $s=2$* (Johnson-regime $s=2$ bound referenced by `params.go`). [IACR ePrint 2025/2110](https://eprint.iacr.org/2025/2110).
- **[GKS23]** Lorenzo Grassi, Dmitry Khovratovich, and Markus Schofnegger. *Poseidon2: A Faster Version of the Poseidon Hash Function.* AFRICACRYPT 2023 / [IACR ePrint 2023/323](https://eprint.iacr.org/2023/323).
- **[GWC19]** Ariel Gabizon, Zachary J. Williamson, and Oana Ciobotaru. *PLONK: Permutations over Lagrange-bases for Oecumenical Noninteractive arguments of Knowledge.* [IACR ePrint 2019/953](https://eprint.iacr.org/2019/953).
- **[HBHW]** Daira Hopwood, Sean Bowe, Taylor Hornby, and Nathan Wilcox. *Zcash Protocol Specification* (Sapling note commitment model & Jubjub embedded twisted Edwards curve). [zips.z.cash/protocol/protocol.pdf](https://zips.z.cash/protocol/protocol.pdf).
- **[KZG10]** Aniket Kate, Gregory M. Zaverucha, and Ian Goldberg. *Constant-Size Commitments to Polynomials and Their Applications.* ASIACRYPT 2010.
- **[PQIdemix]** Pure-Go lattice-based post-quantum anonymous credentials based on Falcon-512, LNP, and FIPS 204 ML-DSA-65 ([PQIdemix Performance Design](../services/identity-pqidemix-performance-design.md)).
- **[Pap23]** Shahar Papini and Ulrich Haböck. *Improving Logarithmic Derivative Lookups using GKR (LogUp-GKR).* [IACR ePrint 2023/1284](https://eprint.iacr.org/2023/1284).
- **[Ped91]** Torben Pryds Pedersen. *Non-Interactive and Information-Theoretic Secure Verifiable Secret Sharing.* CRYPTO 1991.
- **[gnark]** ConsenSys. *gnark: Fast zk-SNARK Library in Go.* [github.com/consensys/gnark](https://github.com/consensys/gnark).
- **[Panurus]** LFDT Panurus. *Token SDK Architecture, Configuration, Resource Limits, and Upgradability.* [github.com/LFDT-Panurus/panurus](https://github.com/LFDT-Panurus/panurus).
