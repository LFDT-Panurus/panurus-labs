# Few-Millisecond, High-Security Post-Quantum Anonymous Credentials for Panurus

**Status:** Implemented (Stage C2 — pure-Go + Go-Asm runtime in `GO_MODULES`, `CGO_ENABLED=0`; offline Falcon-512 cgo CA in `x/token/services/identity/pqidemix/ca`; Stage B formal/straight-line `P1` work remains open)  
**Target module:** `x/token/services/identity/pqidemix` *(independent pure-Go module; leaves [`x/token/services/identity/lazer`](../../x/token/services/identity/lazer/README.md) unmodified as the measured baseline)*  
**Related documentation:** [PQIdemix Performance Evaluation](identity-pqidemix-performance-evaluation.md) · [PQIdemix Kestrel Feasibility](identity-pqidemix-kestrel-feasibility.md) · [Lazer: post-quantum anonymous identities](identity-lazer.md) · [The Lazer Anonymous Credential Scheme](identity-lazer-anoncreds.md) · [Local patches to lazer](identity-lazer-patches.md)

> **Epistemic convention:** Throughout this report, figures are explicitly tagged as **Measured** (empirically timed on Intel Xeon Sapphire Rapids AVX-512IFMA), **Implemented** (verified in `x/token/services/identity/pqidemix`), **Projected** (analytical extrapolations for future backlog items), or **Open / Assumed** (unproven cryptographic assumptions or unverified Panurus core behaviors).

**Core requirements:**

1. **Idemix operational model:** Alice interacts **once** with the issuer to obtain one credential, then generates **unlimited** unlinkable pseudonyms and spends without contacting the issuer again (unless revoked or key lost).
2. **Few-millisecond `Sign` and `Verify` latency** (wire/proof size matters less in Panurus).
3. **Alice key recovery:** If Alice loses her wallet key, she obtains a new credential (with a new revocation handle `rh'`) for the **same `EID`** and spends her existing tokens owned by `nymEID`.
4. **Revocation compatibility:** Carry the current revocation-handle (`RH`) model—the auditor extracts `RH` from `AuditInfo` and checks it against a revocation list (with explicit spend-binding prerequisites documented in [§3.2](#32-alice-key-recovery-revocation-and-trust-tradeoffs)), while keeping the identity/presentation extensible for an optional verifier-side revocation proof in the future.
5. **Honest PQ security & pure-Go runtime:** Build `pqidemix` as a standalone pure-Go + Go-Asm module (`CGO_ENABLED=0`) independent from `lazer`, isolating the offline Falcon-512 cgo CA in `x/token/services/identity/pqidemix/ca`.

---

## 1. Executive Summary

### 1.1 Performance & Security Overview

*Measured on **Intel Xeon Processor (Sapphire Rapids)** (16 physical cores / 32 SMT, AVX-512IFMA, Go 1.27.5 `linux/amd64`, `CGO_ENABLED=0`). See [PQIdemix Performance Evaluation](identity-pqidemix-performance-evaluation.md) for the full `1 → 32` worker-scaling sweep, CV analysis, and comparison against classical `idemix` (`BLS12_381_BBS_GURVY`).*

| Metric (Intel Xeon Sapphire Rapids, AVX-512IFMA) | `lazer` Baseline *(Measured)* | **`pqidemix` Stage C2** *(Measured, 1-thread `testing.B`)* | **`pqidemix` 32-Worker Throughput** *(Measured)* | Speedup vs `lazer` |
|---|---:|---:|---:|---:|
| **`Sign(msg)`** *(ML-DSA-65)* | **156.6 ms** | **0.285 ms** *(285 µs, 5 allocs)* | **97,163/s** *(P50 230 µs)* | **549×** |
| **`Verify(msg, sig)` (cold `P2` — normal one-time nym)** | **83.8 ms** | **2.22 ms** *(8 allocs)* | **14,404/s** *(P50 2.18 ms, CV 6.6%)* | **37.7×** |
| **`Verify(msg, sig)` (cached `pres`)** *(see caveat below)* | 83.8 ms *(no cache)* | **0.0683 ms** *(68.3 µs, 4 allocs)* | **460,680/s** *(P50 67.6 µs)* | **1,227×** |
| **`Identity()`** *(off signing path)* | **232–239 ms** | **10.3–11.6 ms** *(78 allocs)* | **2,783/s** *(P50 9.70 ms)* | **20.6–22.8×** |
| **`MatchIdentity()` (cold `P2`)** *(auditor)* | **95.5 ms** | **2.15 ms** *(776 B, 8 allocs)* | **14,819/s** *(P50 2.14 ms, CV 3.8%)* | **44.4×** |
| **`MatchIdentity()` (cached `pres`)** *(auditor)* | 95.5 ms *(no cache)* | **0.0850 ms** *(85.0 µs, 5 allocs)* | **365,183/s** *(P50 84.7 µs, CV 11.4%)* | **1,124×** |
| **Issuer interactions** | **Once** (unlimited reuse) | **Once** (unlimited reuse) | — | — |
| **Alice key recovery (same EID, new RH)** | **Broken** | **Supported** *(Option 1 — see [§3.2](#32-alice-key-recovery-revocation-and-trust-tradeoffs) caveats)* | — | — |
| **Global security floor (core-SVP, Falcon-512 CA)** | **78C / 71Q** *(nym binding)* | **~120C / 109Q** *(single-forgery $\text{NTRU-ISIS}^{\mathcal{O}}$)* / **~96C / 87Q** *(non-interactive $2\beta$ diff)*; Stage B removes $O(Q^Q)$ `P1` rewinding *(classical-ROM SSE assumed; QROM open)* | — | — |
| **Signature wire size** *(ML-DSA-65 + `P2`)* | 52.1 KiB | **~43.3 KiB** *(38,722 B `P2` + 5,261 B ML-DSA-65 + 337 B `nymRH` + DER)* | — | **17% smaller** |

!!! warning "Critical caveats on the summary numbers"
    1. **Cold vs. cached `Verify`:** Panurus's standard unlinkable model uses **one fresh pseudonym (`nymEID`) per UTXO/spend**. Token verifier nodes therefore see each `pres` **once** (0% cross-transaction cache hit rate) and pay the **cold** `Verify` cost (**3.14 ms** single-threaded / **9,662/s** on 32 workers). The **68.5 µs** cached path applies *only* to same-node re-verification (e.g., endorse + commit in one process) or linkable pseudonym reuse.
    2. **Security floor honesty & why `Profile192` was dropped:** Claiming ≥156C / ≥142Q while the Issuer CA is Falcon-512 is an internal contradiction. Even on Falcon-512, `~120C / 109Q` requires an unwritten interactive $\text{NTRU-ISIS}^{\mathcal{O}}$ reduction (single-forgery bound), whereas non-interactive $2\beta$ kernel subtraction drops to **`~96C / 87Q`** (below NIST L1), and `P1` still has $O(Q^Q)$ multi-session rewinding until Stage B ([§5](#5-open-issue-1-formal-unforgeability-of-fixed-mathbfc_0)). Deployments requiring ≥128-bit PQ security without interactive single-forgery assumptions must upgrade the Issuer CA to **Falcon-1024** (`Profile256-F1024`: ~266C / 241Q single, **228C / 207Q** even under $2\beta$ diff; doubles credential rows `8 → 16` and makes `P2` ~1.7–2.0× slower; see [§7](#7-future-iterations-post-stage-c-backlog)).

### 1.2 Protocol Description

The scheme is a **post-quantum, Idemix-equivalent anonymous credential system** built from three lattice primitives:

1. **Blind Falcon-512 Credential (One-Time Issuance):** Alice holds five 32-byte attributes: a hidden wallet secret `usk`, plus issuer-verified hashes of `OU`, `EID` (enrollment ID), `RH` (revocation handle), and `role`. Alice commits to them as $\mathbf{t} = \mathbf{A}_r\mathbf{r} + \mathbf{A}_m\mathbf{m}$ with a zero-knowledge proof `P1` and sends $(\mathbf{t}, P_1)$ to the offline Issuer CA (`pqidemix/ca`). The Issuer verifies `P1`, picks a random binary vector $\boldsymbol\tau$, and samples a **Falcon-512** preimage $(\mathbf{s}_1, \mathbf{s}_2)$ of $\mathbf{t} + \mathbf{A}_\tau\boldsymbol\tau + \mathbf{c}_0$ (where $\mathbf{c}_0$ is a public non-zero target derived from the issuer public key). Alice never needs to contact the Issuer again.
2. **Pseudonymous Identity & Presentation (`P2`, Off the Signing Path):** Whenever Alice needs a fresh unlinkable identity (pre-generated in Panurus's `RecipientDataCache`), her wallet creates:
   - Two hardened Ajtai commitments (`k = 3`, `rho_cols = 11`, $\boldsymbol\rho \leftarrow U([-2, 2])$, `bnd_rho = 41`, ~141C/128Q binding & ~142C/129Q computational hiding): `nymEID` (337 B, **the on-ledger token owner identity**) and `nymRH` (337 B, committing to `RH`).
   - A fresh **ephemeral ML-DSA-65 (FIPS 204)** signing keypair `(esk, epk)`.
   - A single zero-knowledge presentation `P2` proving Alice holds a valid Falcon-512 credential from the Issuer whose `EID` and `RH` match `nymEID` and `nymRH`, **cryptographically bound to `epk`** via Fiat–Shamir context `ctx_P2`.
3. **Sub-Millisecond Signing (`ML-DSA-65`) & Fast Verification:**
   - **Signing (`0.282 ms`):** Alice signs the transaction message directly with the ephemeral `esk` (`ML-DSA-65`), attaching `{profileID, ephemAlgID, epk, nymRH, pres, ephemSig}`—completely eliminating `lazer`'s 156.6 ms `SoK` proof.
   - **Verification (`3.14 ms` cold; `68.5 µs` cached):** A token verifier checks `ML-DSA-65.Verify(epk, msg, ephemSig)`, then checks `P2` against `(ipk, nymEID, nymRH, epk)` (or hits its bounded verifier-local `pres` LRU cache).
   - **Auditing & Revocation:** `AuditInfo` gives the auditor `(eid, rh, nym_eid, nym_rh, opening_eid, opening_rh, epk, pres)`. The auditor checks `OpeningVerify` on `nymEID` and `nymRH`, checks `P2`, and (in Panurus's auditor layer—not currently implemented in `auditMatcher.Match`) checks `rh` against its revocation list. **Trust boundary:** A *standalone* auditor cannot spend because it holds no credential from the Issuer; however, under Option 1 (plaintext `opening_eid`), a **malicious Issuer + leaked `AuditInfo`** (or colluding Issuer + Auditor) *can* spend Alice's tokens ([§3.2](#32-alice-key-recovery-revocation-and-trust-tradeoffs)).

```mermaid
sequenceDiagram
    participant I as Issuer CA (Falcon-512)
    participant W as Alice's Wallet
    participant V as Verifier (Token Node)
    participant A as Auditor

    Note over W,I: 1. One-Time Blind Issuance (offline, never repeated unless lost/revoked)
    W->>I: masked attrs (t, P1) + revealed (OU, EID, RH, role) [usk hidden]
    I->>W: cred = (tau, s1, s2) [Falcon-512 preimage of t + A_tau*tau + c0]

    Note over W: 2. Identity() — Off Signing Path (12.6-12.9 ms, RecipientDataCache)
    W->>W: Fresh ML-DSA-65 (esk, epk), nymEID, nymRH, and P2 bound to epk
    W->>V: Publish owner identity = nymEID (337 B)
    W->>A: AuditInfo = {version, profileID, ephemAlgID, eid, rh, nymEID, nymRH, opening_eid, opening_rh, epk, pres}

    Note over W,V: 3. Spend / Sign (0.282 ms) & Verify (3.14 ms cold / 68.5 us cached)
    W->>V: Signature = {profileID, ephemAlgID, epk, nymRH, pres, ML-DSA-65.Sign(esk, msg)}
    V->>V: Verify ML-DSA-65(epk, msg) + PresVer(nymEID, nymRH, epk, pres)

    Note over A: 4. Audit & Revocation Check (Panurus Auditor Layer)
    A->>A: OpeningVerify(nymEID, eid) + OpeningVerify(nymRH, rh) + PresVer + check rh revoked & sig.nymRH == auditInfo.nymRH
```

### 1.3 Identity Lifecycle (Including Key Loss & Recovery)

An identity (`nymEID`) follows a five-stage lifecycle that matches Panurus's `idemixnym` model—including recovery if Alice loses her device (subject to the `IdentityStore` and revocation-auditing prerequisites in [§3.2](#32-alice-key-recovery-revocation-and-trust-tradeoffs)):

1. **Enrollment (Once):** Alice obtains one credential `cred` for her `(EID, RH, OU, role)` and stores her wallet secret (`usk || user_state`) in the keystore.
2. **Pseudonym Creation (`Identity(ctx, nil)`):** Alice derives unlimited unlinkable `nymEID` pseudonyms on demand (no Issuer interaction). Each pseudonym gets its own fresh `(esk, epk)`, `nymRH`, `pres`, `SignerInfo` (with `esk` encrypted at rest under `siKey`), and `AuditInfo`.
3. **Token Receipt & Audit:** A sender transfers a token to `nymEID` (337 B on-ledger) and shares `AuditInfo` with the auditor, who verifies `nymEID` belongs to `EID` and checks `RH` is not revoked.
4. **Spending (`Sign` → `Verify`):** Alice loads `SignerInfo` from `IdentityStore`, decrypts `esk`, signs the spend in `0.282 ms`, and token nodes verify the signature (`3.14 ms` cold, `68.5 µs` cached).
5. **Key Loss & Recovery (`Identity(ctx, oldAuditInfo)`):** If Alice loses her wallet/device, her old `RH` is revoked and the Issuer issues a **new credential `cred'`** for the **same `EID`** (with a new `usk'` and a fresh `RH'`). Obtaining `oldAuditInfo` for her unspent tokens from a wallet backup, vault, sender, or the Auditor, Alice calls `Identity(ctx, oldAuditInfo)` to mint a fresh `(esk', epk')`, a fresh `nymRH'` (for `RH'`), a new `pres'`, and a new `AuditInfo'` bound to the **exact same `nymEID`**, stores `SignerInfo` in her (fresh or upsert-capable) `IdentityStore`, and spends her existing token (presenting `AuditInfo'` to the Auditor so `nymRH'` is audited against `RH'`).

```mermaid
flowchart LR
    E["1. Enrollment\n(Once with Issuer CA)\ncred on (usk, EID, RH)"]
    P["2. Identity()\nFresh nymEID (337 B)\n+ (esk, epk) + P2"]
    R["3. Receive & Audit\nToken owned by nymEID\nAuditor checks EID & RH"]
    S["4. Spend\nSign with esk (0.282 ms)\nVerify epk + P2 (3.14 ms cold)"]
    L["5a. Key Lost / Device Wiped\nRevoke old RH\nIssuer issues cred' (same EID, new RH')"]
    K["5b. Recover Identity\nFetch oldAuditInfo from backup/auditor\nIdentity(oldAuditInfo) -> reuse nymEID\nFresh (esk', epk', nymRH', P2', AuditInfo')"]

    E --> P
    P -->|"Unlimited fresh\nunlinkable nyms"| P
    P --> R
    R --> S
    R -.->|"Device / key lost"| L
    L --> K
    K -->|"Store SignerInfo (fresh/upsert DB)\nSpend & re-audit with AuditInfo'"| S
```

---

## 2. Empirical Baseline Diagnosis & Implemented Speedups (Sapphire Rapids)

Measured on `Intel Xeon Processor (SapphireRapids)` (32 vCPUs, AVX-512IFMA). Full multi-worker scaling curves (`1 → 32` workers), latency percentiles, CV stability, and classical `idemix` comparisons are maintained in [PQIdemix Performance Evaluation](identity-pqidemix-performance-evaluation.md).

### 2.1 `lazer` Baseline vs. Ephemeral Signers (`cloudflare/circl`, Pure Go + Asm)

- **Original `lazer` (Measured):** `Identity` = **232–239 ms** (`P2 PresGen`: ~159 ms, `EqOpeningProve`: ~72 ms); `Sign` = **156.6 ms** (52.1 KiB sig = 36.9 KiB `P2` + ~15.2 KiB `SoK`); `Verify` = **83.8 ms** (`P2 PresVer`: ~72.2 ms, `SoK`: ~12 ms); `MatchIdentity` = **95.5 ms**.
- **ML-DSA-65 (FIPS 204, NIST L3, ~180C/165Q — Default, Measured):** `KeyGen` **0.143 ms**, **`Sign` 0.282 ms** *(end-to-end `pqidemix` `Sign` including canonical DER marshaling)*, **`Verify` 0.038 ms** *(raw ML-DSA check; `68.5 µs` end-to-end cached `pqidemix` `Verify`)*, wire `1,952 + 3,309 = 5,261 B`.
- **ML-DSA-44 (FIPS 204, NIST L2, ~123C/112Q — Optional, Measured):** `KeyGen` **0.075 ms**, `Sign` **0.491 ms**, `Verify` **0.027 ms**, wire `1,312 + 2,420 = 3,732 B`.
- **Wire size:** Replacing `SoK` (~15.2 KiB) with `ML-DSA-65` (5.26 KiB) while hardening `P2` to `Profile128` (`ProofLen = 38,722 B`, up from `36.9 KiB`) yields a net signature size of **`~43.3 KiB`** (`~44.3 KB`).

### 2.2 Root-Cause Breakdown of `lazer` `P2 PresVer` (**72.19 ms**) → `pqidemix` (**3.14 ms**)

| Sub-step of `lazer` `P2 PresVer` | `lazer` *(Measured)* | % | Verified Root Cause in `lazer` | How `pqidemix` Eliminated It *(Implemented)* |
|---|---:|---:|---|---|
| `_lnp_tbox_verify_sz_z3` | **29.07 ms** | 40.3% | 256× AES key schedules + scalar `_brandom`; ~2.8M 50% branch mispredictions; `svR` L1D spill | Inline 4-block AES-256-CTR (`aes256CTRBlocksNI`), non-escaping `RNG.Urandom`, L1D-tiled branchless AVX-512 bitmask accumulation (`szAcc4RowsFromBitsAVX512`) |
| `_lnp_tbox_verify_sz_z4` | **9.56 ms** | 13.2% | Same `_brandom`/branch issues + dense `vRpol * oDs` poly muls | Same branchless AVX-512 bitmask path (`dotFromBitsAVX512`) + transposed `ODsT` |
| Wrapper (`cbdc_p2_statement` + `set_statement` + SHAKE128) | **9.79 ms** | 13.6% | Re-converting `A → Ds`, `polymat_redp(Ds)`, hashing 390 KB `Ds`, `polymat_auto(oDs)` per call | Shared read-only per-IPK `StmtCache` (`Ds`, `oDs`, `ODsT`, and pre-finalized SHAKE128 snapshot) |
| `lnp_quad_many_verify` *(incl. `lnp_quad_verify`: 5.33 ms)* | **11.04 ms** | 15.3% | Per-poly `malloc`/`free`, unfactored quadratic SZ checks, 11–15 MB CRT matrices | Algebraic factorization of `quadManyVerify`, 52-bit Montgomery AVX-512IFMA NTT/MAC (`crtPolyDotIFMA`), GC-immune scratch free-lists (`verifyScratchCh`) |
| `sz_auto` (4.91) + `sz_l2` (3.72) + other `sz_*` (1.92) + decode (2.18) | **12.73 ms** | 17.6% | Sparse-poly accumulator merges & bit-at-a-time decoding | Word-level 64-bit bitstream `Decoder`, fused `nttInverseScaled`, Montgomery CRT reconstruction, `VZEROUPPER` after ML-DSA calls |
| **Total cold `Verify`** *(incl. ML-DSA-65 + DER)* | **83.8 ms** *(72.19 ms `P2` + 12 ms `SoK`)* | 100% | — | **3.14 ms** *(56.6 KB, 38 allocs; **26.7×** faster than `lazer`)* |

- **`Identity()` (`232–239 ms` → `11.7–11.8 ms`):** Eliminated `EqOpeningProve` (~72 ms), reduced rejection restarts from `~12.6×` to `2.06×` (`Log2Stdev1..4 = 23, 14, 18, 29`), factored `g1Vec = r1 + R2*s + R2^T*s` (skipping zero `r1` terms), added `NewProverStmtCache` / `ProveP2Cached`, used single-prime `p0`-NTT (`AcomNTT`) for `computeNym`, branchless Estrin `expNegUnit`, and applied AVX-512IFMA NTT/ECRT + `proveP2ScratchCh` reuse with explicit secret zeroization (`78 allocs/op`).
- **`MatchIdentity()` (`95.5 ms` → `3.12 ms` cold / `84.4 µs` cached):** On a `pres` cache hit, `MatchIdentity()` executes SIMD-scanned canonical JSON/base64 decoding (`auditDecodeScratchCh`, ~65–72 KiB `AuditInfo`) and two pure-Go `OpeningVerify` calls accelerated by precomputed `p0`-NTT `AcomNTT`, taking **84.4 µs** (`272 B`, `5 allocs`; **371,292/s** on 32 workers).

---

## 3. Protocol Specification

### 3.1 Canonical Context Binding, Config Versioning & Wire Formats

**Fixed-width 1-byte IDs:**

- `profileID`: `0x01` = `Profile128` (Falcon-512, `k=3, rho_cols=11`, `DELTA=1.0036`).
- `ephemAlgID`: `0x01` = `ML-DSA-65` (recommended default), `0x02` = `ML-DSA-44` (optional).
  - *Anonymity-set hygiene:* Plaintext `ephemAlgID` in `Signature`/`AuditInfo` splits the anonymity set if wallets vary it. Deployments SHOULD standardize on a single `ephemAlgID` (`0x01` ML-DSA-65), and verifiers MUST enforce a configured `ephemAlgID` allowlist (default: `{0x01}`).
  - *Falcon-512 ephemeral (`0x03`) deferred:* `cloudflare/circl` has no Falcon-512 implementation, and standard Falcon-512 is not key-prefixed. If ever added in a future revision, `ctx_sig` must include `SHA-256(epk)` and `enc_esk` decoding must switch length on `ephemAlgID`.

**Config (`config.go` in `pqidemix`):**

- Greenfield `ProtocolVersionV1 = 1` in `Config`/`SignerConfig`, carrying `profile_id` and `ephem_alg_id` from day one.
- Because `pqidemix` is an independent Go module (`github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix`), `x/token/services/identity/lazer` remains completely untouched and no v1→v2 migration of `lazer` artifacts is required.

**Unified `P2` context (length-prefixed `uint32` BE for variable fields):**

$$\texttt{ctx}_{P2} = \texttt{"panurus/pqidemix/id/v1"} \;\Vert\; \text{byte}(\texttt{profileID}) \;\Vert\; \text{byte}(\texttt{ephemAlgID}) \;\Vert\; \text{SHA-256}(\texttt{ipk}) \;\Vert\; \text{len}_{32}(\texttt{nymEID}) \Vert \texttt{nymEID} \;\Vert\; \text{len}_{32}(\texttt{nymRH}) \Vert \texttt{nymRH} \;\Vert\; \text{len}_{32}(\texttt{epk}) \Vert \texttt{epk}$$

**Ephemeral signature context (`89 B <= 255 B` for FIPS 204 ML-DSA `ctx`):**

$$\texttt{ctx}_{\text{sig}} = \texttt{"panurus/pqidemix/sig/v1"} \;\Vert\; \text{byte}(\texttt{profileID}) \;\Vert\; \text{byte}(\texttt{ephemAlgID}) \;\Vert\; \text{SHA-256}(\texttt{ipk}) \;\Vert\; \text{SHA-256}(\texttt{nymEID} \Vert \texttt{nymRH})$$

Passed natively via FIPS 204 ML-DSA `ctx` (ML-DSA internally hashes `tr = H(epk)` into `mu`, binding `epk`).

**Wire objects (all strictly canonical, bounded, exact-consumption decoded):**

- **Identity:** `nymEID` (**337 B** for `k=3`), wrapped in `TypedIdentity`.
- **Signature (canonical ASN.1 DER):** `{profileID int, ephemAlgID int, epk, nymRH, pres, ephemSig}` (zero-copy canonical DER decoder `unmarshalSignatureInto` rejects non-canonical lengths, trailing bytes, and unknown IDs, validates exact `epk`/`ephemSig` byte lengths per `ephemAlgID`, and bounds input by `maxSignatureLen = MaxLenPres() + maxNymLen + maxEphemWireLen + 128`).
- **AuditInfo (canonical JSON):** `{version: 1, profile_id, ephem_alg_id, eid, rh, nym_eid, nym_rh, opening_eid, opening_rh, epk, pres}` (`version == 1` required; bounded by `maxAuditInfoLen = 128 KiB`; `DeserializeAuditInfo` validates known `profile_id`/`ephem_alg_id` values and exact per-algorithm `epk` byte lengths, and `auditMatcher.Match` enforces the verifier's configured `ephemAlgID` allowlist).
- **SignerInfo (canonical JSON):** `{version: 1, profile_id, ephem_alg_id, enc_esk, epk, nym_rh, pres}` (`signerInfoADDomain = "panurus/pqidemix/signerinfo/ad/v1"`, using **length-prefixed** `len_32` framing over `(nymEID, profile_id, ephem_alg_id, epk, nym_rh, pres)`; bounded by `maxSignerInfoLen = 128 KiB`; `enc_esk` = 32 B ML-DSA seed AES-256-GCM encrypted under `siKey`, length-checked per `ephem_alg_id`; `deserializeSigner` verifies via `ephem.NewSignerChecked` that the decrypted seed re-derives `info.EPK`).
- **Forward-compatibility note:** `maxAuditInfoLen` and `maxSignerInfoLen` (`128 KiB`) suffice for `Profile128`'s ~65–72 KiB JSON, but future `Profile256-F1024` will need >128 KiB, and `PubKeyLen` must remain profile-aware (897 B for Falcon-512 vs. 1,793 B for Falcon-1024).
- **Secret-key hygiene (`AGENTS.md`):** `KeyManager.Close()` wipes `km.usk`, `km.siKey`, and credential buffers, synchronized against concurrent `Identity()` and `DeserializeSigner()` readers via `atomic.Bool` + `sync.RWMutex`. All prover/RNG/audit scratch buffers (`proveP2Scratch`, `RNG.rk`, `AuditInfo` openings in `MatchIdentity`) are explicitly zeroized after use. For `Signer`, caching the expanded ML-DSA-65 private key (~4 KB) gives **`0.282 ms`** `Sign`, whereas re-expanding from the 32 B seed and wiping after each `Sign` costs **`~0.42 ms`** and minimizes in-memory key exposure (note `tdriver.Signer` has no `Close()` method).

### 3.2 Alice Key Recovery, Revocation, and Trust Tradeoffs

- **Recovery flow (`eidRHCommitments` in `km.go`):**
  1. Check `ai.EID == k.conf.Signer.EnrollmentID` and `ai.ProfileID == currentProfileID` (**do NOT** require `ai.RH` to match—after key loss, Alice's new credential has a fresh revocation handle `rh' != rh`).
  2. Reconstruct `comEID` from plaintext `ai.OpeningEID` and verify `bytes.Equal(comEID.Nym, ai.NymEID)`.
  3. For `comRH`: if `ai.RH == k.conf.Signer.RevocationHandle`, reuse `ai.OpeningRH` and verify `bytes.Equal(comRH.Nym, ai.NymRH)`; if `ai.RH != k.conf.Signer.RevocationHandle` (key recovery), sample a **fresh** `anoncreds.Commit(attrRH)`.
  4. Generate fresh `(esk', epk')`, fresh `P2` (`pres'`), and fresh `AuditInfo'` for `(nymEID, nymRH')`. (Note: neither `AuditInfo` nor `P2` reveals/commits `OU` or `Role`, so recovery intentionally succeeds even if Alice's `OU` or `Role` changed in `cred'`.)
- **Explicit security tradeoffs of Option 1 (plaintext `opening_eid` in `AuditInfo`) — MUST be accepted by deployments:**
  1. **Regression vs. `lazer` — loss of per-pseudonym unstealability against a malicious Issuer:** `lazer` (`identity-lazer.md`) guarantees that *not even a malicious Issuer* can sign under an existing `nymEID` Alice created. Option 1 **relaxes this** (matching `idemixnym`): because every sender in Panurus's UTXO transfer flow legitimately receives `AuditInfo` to run `MatchIdentity`, a malicious Issuer (who can mint a credential for Alice's `EID` with any unrevoked `RH_evil`), or a second device holding a credential for the same `EID`, plus any observed or leaked `AuditInfo` (from a sender, audit store, or colluding auditor), **can spend Alice's existing tokens**—and revocation cannot stop a malicious Issuer because it picks an unrevoked `RH_evil`.
  2. **Revocation bypass & recovery deadlock unless Panurus Auditor binds `sig.NymRH == auditInfo.NymRH`:**
     - Under current Panurus interfaces, `Deserializer.MatchIdentity(ctx, id, ai)` does **not** take the spend `Signature` (and `auditMatcher.Match` in `audit.go` has no revocation check).
     - Consequently, if `cred_1` (`rh_1`) is stolen and `rh_1` is **revoked**, the thief + observed/leaked `AuditInfo_new` (carrying unrevoked `rh_2`, `nymRH_2`, and `opening_eid`) can still spend `nymEID_new` using `cred_1` (`sig.NymRH = nymRH_1`): verifiers do not check revocation, and an auditor checking only `AuditInfo_new` sees unrevoked `rh_2`.
     - Conversely, on a legitimate recovery spend of a pre-loss token whose stored `AuditInfo_1` carries revoked `rh_1`, an auditor checking `AuditInfo_1.RH` will reject Alice's spend unless Alice supplies the newly generated `AuditInfo'` (opening `nymRH'` to `rh'`).
     - **Requirement:** Option 1 + revocation is sound **only if** the Panurus Auditor inspects spend signatures and enforces `sig.NymRH == auditInfo.NymRH` (accepting `AuditInfo'` on recovery spends), OR token nodes enforce **verifier-side revocation** ([§7 #1](#7-future-iterations-post-stage-c-backlog)). Because `panurus-labs` does not modify core Panurus, until core Panurus adds `sig.NymRH` binding or verifier-side revocation is built, deployments requiring protection against a malicious Issuer or lacking Auditor-side `sig.NymRH` binding must use **Option 2 (`EncOpeningEID` to a recovery custodian, [§7 #3](#7-future-iterations-post-stage-c-backlog))**.
- **Panurus `IdentityStore` keep-first note:** Depending on the Panurus backend, `IdentityStore` may keep **either the first or the last written** `SignerInfo` on duplicate `nymEID` (`identity-lazer.md`). If a backend uses keep-first (`INSERT OR IGNORE` / `ON CONFLICT DO NOTHING`), recovering on a node that still holds old `SignerInfo_1` (encrypted under lost `siKey_1`) requires a fresh `IdentityStore` (or a delete-before-insert step).

### 3.3 Verifier-Local `pres` LRU Cache Safety Rules

- **Cache key:** `SHA-256(ctx_P2 || SHA-256(pres))` (32 bytes) — binds `ipk`, `profileID`, `ephemAlgID`, `nymEID`, `nymRH`, `epk`, and `pres` (zero replay/swap risk).
- **Storage, scope & DoS:** Concurrency-safe bounded LRU (`presCache`) scoped to `presVerifier` (or injected across `Deserializer` instances); stores **only 32-byte keys** (never ~39 KB `pres` bytes); **never caches negative results**.
- **Auditor rule:** `MatchIdentity()` may hit the cache *only* for `PresVer`; it **must always** execute `OpeningVerify(nymEID)` and `OpeningVerify(nymRH)` (and the Panurus auditor layer must always check `rh` against its revocation list and bind `sig.NymRH == auditInfo.NymRH`) on every call. (If verifier-side revocation epochs are added later, the revocation root/epoch must enter the cache key.)

### 3.4 Verification Walkthrough & Chain of Trust

Given public inputs `ipk` (Issuer CA public key), `nymEID` (337 B on-ledger token owner identity), `msg` (transaction payload), and `Signature = {profileID, ephemAlgID, epk, nymRH, pres, ephemSig}`, a token verifier executes three steps:

1. **Strict Parsing & Policy (`< 0.01 ms`):** Validate `len(nymEID) == 337`, bounded canonical ASN.1 DER (`unmarshalSignatureInto`, no trailing bytes), `profileID == 0x01`, `ephemAlgID` in the verifier's allowlist (default `{0x01}`), and exact per-algorithm byte lengths for `nymRH`, `epk`, `ephemSig`, and `pres`.
2. **Ephemeral Signature Check (`0.038 ms`):** Compute `ctx_sig` (89 B) and run `ML-DSA-65.Verify(epk, msg, ctx_sig, ephemSig)` (using `epkCache` read-lock fast path for repeated `epk`). Reject immediately on failure—before touching `pres` or the LRU cache—preventing unauthenticated DoS and cache-timing probes.
3. **Credential & Ownership Binding (`3.14 ms` cold; `0 ms` cached):** Compute `ctx_P2` and check the LRU cache under `SHA-256(ctx_P2 || SHA-256(pres))`. On miss, run `PresVer(ipk, nyms={nymEID, nymRH}, pres, ctx_P2)`, which canonically decodes `nymEID`/`nymRH` mod $12289$ into `-nyms` in `u` and verifies the LNP-tbox proof (`sz_z3`, `sz_z4`, `sz_auto`, `sz_l2`, `lnp_quad_many_verify`) with `ctx_P2` hashed into the Fiat–Shamir transcript. Cache only on success.

**Why this convinces the verifier that the token owner authorized `msg` (four-link chain):**

1. **`msg` $\leftarrow$ `esk` (ML-DSA-65 EUF-CMA, ~180C/165Q):** Only the holder of `esk` corresponding to `epk` could sign `msg` under `(ipk, profileID, ephemAlgID, nymEID, nymRH)`.
2. **`epk` $\leftarrow$ `P2` (Fiat–Shamir SSE of `P2`):** Because `epk` is bound inside `ctx_P2`, an attacker cannot substitute their own `epk_evil` into Alice's `pres` or forge a new `pres` for `epk_evil` without knowing a valid witness for `P2`.
3. **`P2` witness $\leftarrow$ `nymEID` opening + Falcon-512 credential (LNP-tbox soundness):** A valid `pres` proves knowledge of a short opening `(eid, opening_eid)` of `nymEID` ($\|\texttt{opening\_eid}\|_2 \le 41$), a short opening `(rh, opening_rh)` of `nymRH`, and a valid Issuer Falcon-512 preimage `(tau, s1, s2)` whose `EID` attribute matches `eid` in `nymEID` and whose `RH` attribute matches `rh` in `nymRH`.
4. **Binding, hiding & unforgeability (M-SIS + search-M-LWE + Falcon-512 CA):** M-SIS binding of `A_com` (~141C/128Q) prevents opening Alice's `nymEID` to another `EID`; search-M-LWE hiding of `A'_com` (~142C/129Q) prevents a party who already holds a credential for Alice's `EID` from spending `nymEID` without learning `opening_eid`; and unforgeability of the blind Falcon-512 credential ([§5](#5-open-issue-1-formal-unforgeability-of-fixed-mathbfc_0)) prevents minting a credential for Alice's `EID` without the Issuer.

**Trust-boundary caveats:** (a) Under Option 1 (plaintext `opening_eid` in `AuditInfo`), "the owner" means *any* party holding both a valid credential for Alice's `EID` and `AuditInfo`—including a malicious Issuer or a stolen unrevoked device ([§3.2](#32-alice-key-recovery-revocation-and-trust-tradeoffs)); (b) `Verify` does **not** check revocation (`nymRH` is hiding; revocation requires Auditor `sig.NymRH == auditInfo.NymRH` binding or [§7 #1](#7-future-iterations-post-stage-c-backlog)); (c) Links 2 and 4 rely on classical-ROM SSE of `P2` (unproven; QROM open) and the Falcon-512 unforgeability caveats in [§5](#5-open-issue-1-formal-unforgeability-of-fixed-mathbfc_0); (d) **Cold-`Verify` CPU DoS:** an unauthenticated attacker can mint their own ephemeral `(esk_evil, epk_evil)` and sign `msg` validly (~0.4 ms) with a crafted `pres` passing early norm/header checks to trigger full cold `PresVer` (~3.14 ms on Sapphire Rapids), so verifier nodes exposed to untrusted peers should apply rate-limiting/admission control.

---

## 4. Implemented `Profile128` Parameter Set & Runtime Architecture

| Component | Implemented Parameter (`internal/lnp/params.go`, `ca/cissuer/pqidemix_params.h`) | Core-SVP Security (C / Q) | Notes |
|---|---|---|---|
| **Issuer CA (Global Floor)** | Falcon-512 (`p=12289, d=512`) | **~120C / 109Q** *(single-forgery $\text{NTRU-ISIS}^{\mathcal{O}}$)*; **~96C / 87Q** *(non-interactive $2\beta$ diff)* | Honest global floor of `Profile128`; see [§5](#5-open-issue-1-formal-unforgeability-of-fixed-mathbfc_0) |
| **Nym Commitment `A_com`** | `k = 3`, `rho_cols = 11`, $\boldsymbol\rho \leftarrow U([-2, 2])$, `bnd_rho = 41` (`NymLen = 337 B`, `OpeningLen = 1,233 B`) | Binding **~141C / 128Q**, ISIS **~212C / 192Q**, M-LWE Hiding **~142C / 129Q** *(computational only)* | Replaces `lazer`'s `k=2, rho_cols=8` (78C/71Q) |
| **`P1` & `P2` Proof Systems** | `DELTA = 1.0036` (`popen` removed); `P2`: 2 nyms (`14` rows, `m1=67, m1ext=76, Z=9`), `kmsis = 25, m2 = 76`, `log2(q) = 51`, `ProofLen = 38,722 B` (`MaxProofLen = 46,467 B`) | **~135C / 123Q** *(CN11)* | Bit-exact with `pqidemix/ca` C reference (`ca/patches/0000-0013`) |
| **Rejection Sampling** | `Log2Stdev1 = 23, Log2Stdev2 = 14, Log2Stdev3 = 18, Log2Stdev4 = 29` (with patch 0010 `rej_onetime`) | **2.06×** avg restarts *(vs ~12.6× in `lazer`)* | Pure-Go prover uses branchless degree-13 `expNegUnit` (`< 2^-56` error) + constant-time CDF scan; full 128-bit fixed-point rejection + `dudect` remain future hardening |
| **Ephemeral Signer** | **ML-DSA-65** (FIPS 204, `ephemAlgID = 0x01`) | **~180C / 165Q** (NIST L3) | **Measured:** 0.282 ms `Sign` / 0.038 ms raw `Verify` |

**Module & Runtime Architecture (`CGO_ENABLED=0`):**

- **Pure-Go runtime (`x/token/services/identity/pqidemix`, in `GO_MODULES`):** Implements `KeyManager`, `KeyManagerProvider`, `Deserializer`, `AuditInfoDeserializer`, `ephem` (ML-DSA-65/44 via `cloudflare/circl`), `prover` (P1/P2 + `ProverStmtCache`), `verifier` (P2 + read-only `StmtCache`), and `internal/lnp` (pure-Go + `amd64` AVX-512IFMA / AES-NI assembly with runtime CPU dispatch and `-tags=purego` portable fallback).
- **Offline Issuer CA (`x/token/services/identity/pqidemix/ca`, in `TIDY_GO_MODULES`):** Isolates the Falcon-512 cgo issuer (`NewIssuerKey`, `IssueSignerConfig`, `cmd/pqidemixgen`) so wallets, verifiers, and auditors require no C compiler or `liblazer.a`.
- **Low-level optimizations:** Detailed in [PQIdemix Performance Evaluation §7](identity-pqidemix-performance-evaluation.md#7-summary-of-optimizations-security-invariants).

---

## 5. Open Issue #1: Formal Unforgeability of Fixed $\mathbf{c}_0$

1. **No known attack on fixed $\mathbf{c}_0$ beyond [BLNS23a]:** Structurally identical to [BLNS23a] (`blindsig.c`) with one extra attribute fixed to $m_5 \equiv 1$ (column $\mathbf{c}_0$). Linear combinations ($\mathsf{cred}_1 + \mathsf{cred}_2 - \mathsf{cred}_3$) fail both binary $\boldsymbol\tau$ ($2^{-212.5}$) and Falcon's exact $\ell_2$ bound ($< 2^{-350}$).
2. **Exact reduction boundary & current gaps:**
   - $Q = 0$: Tight reduction to standard non-interactive NTRU + M-ISIS (**~120C / 109Q**).
   - $Q \ge 1$, Case 1a ($\boldsymbol\tau^* = \boldsymbol\tau_i$, $\Delta\mathbf{s}_1 + \mathbf{B}\Delta\mathbf{s}_2 \equiv 0$, $(\Delta\mathbf{r}, \Delta\mathbf{m}) \ne \mathbf{0}$): Standard M-SIS (**>300 bits**; the degenerate same-attribute $(\Delta\mathbf{r}, \Delta\mathbf{m}) = \mathbf{0}$ subcase reduces to the $2\beta$ NTRU kernel without forging new attributes).
   - $Q \ge 1$, Case 1b & Case 2: Trapdoor-simulation obstruction forces an interactive **One-More-ISIS / [BLNS23b]-style $\text{NTRU-ISIS}^{\mathcal{O}}$** assumption (contrary to [identity-lazer-anoncreds.md §10.1](identity-lazer-anoncreds.md#101-unforgeability-of-credentials), [BLNS23a] itself shares this obstruction). Non-interactive kernel subtraction gives $2\beta = 11\,674$ (**~96C / 87Q** on Falcon-512; **228C / 207Q** on Falcon-1024); single-forgery interactive $\text{NTRU-ISIS}^{\mathcal{O}}$ keeps **~120C / 109Q** (formal proof not yet written).
   - **Multi-session `P1` rewinding gap:** Until Stage B makes `P1` straight-line extractable, `P1` suffers from **$O(Q^Q)$ multi-session rewinding** (no polynomial-time reduction for $Q = \omega(\log \lambda)$).
3. **Stage B straight-line `P1` design constraints (0% `Verify` cost):**
   - Making `P1` straight-line extractable via MLWE verifiable encryption of $(\mathbf{r}_i, \mathbf{m}_{\mathrm{priv},i})$ + `pk` context-binding eliminates $O(Q^Q)$ rewinding with **0% impact on `Sign` or `Verify`**, **provided two critical constraints are met**:
     1. **Nothing-up-my-sleeve CRS `pk_enc`:** The verifiable encryption public key `pk_enc` **must** be expanded from a public CRS hash (never generated by the Issuer), so no real-world party holds `sk_enc` and issuer blindness is preserved (only the security reduction embeds a trapdoor).
     2. **Malicious-prover noise budget & exact limb bounds:** A naive 2-limb MLWE ciphertext over `p = 12289` is **insufficient**: `P1` only bounds $\|\mathbf{r}\|_2 \le 109$ and $\|\mathbf{m}_{\mathrm{priv}}\|_2 \le 91$, so a malicious prover can set $\|\mathbf{r}\|_\infty \le 109$ (not the honest Gaussian `15–20`) and $\|\mathbf{m}_{\mathrm{priv}}\|_\infty \le 91$ (not the honest nibble bound `8`), and maximize encryption randomness up to `P1`'s $\ell_2$ bound, overflowing $\Delta/2 \approx 409$. Stage B must therefore either use a **larger encryption modulus** or **smaller-base/binary limb decomposition with explicit per-limb range constraints** covering both $\mathbf{r}$ and $\mathbf{m}_{\mathrm{priv}}$ (e.g., [LNP22]-style verifiable encryption), accepting the resulting one-time issuance cost.
4. **Simulation-soundness (classical ROM vs. QROM):**
   - **Classical-ROM weak SSE of `P2` is provable via a two-hybrid reduction (Stage B deliverable):** Binding `epk` inside `ctx_P2` only requires *weak* simulation-sound extractability (forging on a fresh `(stmt*, ctx*) != (stmt_i, ctx_i)`). Note that `P2` is **not** 4-round special-sound (Round 1 `R, R'` is a statistical Johnson–Lindenstrauss round; Rounds 2–3 `V, mu` are Schwartz–Zippel bad-challenge rounds; only **Round 4 `c`** is 2-special-sound), and it is a computational argument (M-SIS soundness + M-LWE HVZK over shared `A1, A2', B'`). The clean classical-ROM weak-SSE proof separates the hybrids:
     - *Hybrid 1 (M-LWE + patches `0004`/`0010`, no rewinding):* Replace real proofs from $\mathcal{O}_{\text{sim}}$ with HVZK-simulated proofs, which draw Rounds 1–3 honestly and **only program the RO at Round 4**.
     - *Hybrid 2 (Round-4-only rewinding + Rounds 1–3 union bound):* Because `ctx_P2` enters the initial digest `h_0` in `__lnp_hash_pp_and_statement` (before `abdlop_hashcomm`), collision resistance of the chained 256-bit SHAKE128 transcript ($O(Q^2/2^{256})$ classical) ensures a forgery on `(stmt*, ctx*) != (stmt_i, ctx_i)` queries an unprogrammed Round-4 RO point. Rewinding **only Round 4 (`c`)** extracts an ABDLOP opening of `(tA1*, tB*)` (or an M-SIS solution on `(A1, A2')`), and a union bound over the adversary's $Q$ RO queries to Rounds 1–3 (`R, R'`, `V`, `mu`) ensures the extracted opening satisfies the exact-$\ell_2$, binary, and linear constraints up to $Q\cdot(\varepsilon_{JL} + \varepsilon_V + \varepsilon_\mu)$ (tighter than $O(Q^4)$ tree extraction). *Strong* SSE (same `(stmt, ctx)`, $\pi^* \ne \pi_{\text{sim}}$) is not relied upon (and `lnp_quad_verify`'s `ghint` rounding allows trivial mod-$m$ malleation).
   - **QROM SSE of `P2` remains open:** Generic multi-round QROM measure-and-reprogram (Don–Fehr–Majenz, *The Measure-and-Reprogram Technique 2.0: Multi-Round Fiat-Shamir and More*, CRYPTO 2020, ePrint `2020/282`) incurs an $O(Q^{2\mu})$ loss—for `P2`'s $\mu = 4$ challenge rounds, ~$Q^8$ is vacuous for concrete parameters—and even with Round-4-only reprogramming, QROM round-by-round soundness of Rounds 1–3 remains open for LNP22. Achieving QROM extractability would require a straight-line compiler (e.g., CRS verifiable encryption / multi-round Fischlin/Unruh-style transforms, cf. *Straight-Line Knowledge Extraction for Multi-Round Protocols*, ePrint `2024/1724`), at substantial proof-size and compute cost.

---

## 6. Staged Implementation Roadmap

| Stage | Status | Scope & Outcomes |
|---|---|---|
| **Phase 0: Parameter & Codegen Gate** | **Done** | Generated `Profile128` parameters (`k=3, rho_cols=11, bnd_rho=41`, `DELTA=1.0036`, `kmsis=25, m2=76, log2(q)=51`, `ProofLen=38,722 B`, `2.06×` avg restarts) in `ca/cissuer/pqidemix_params.h` and `internal/lnp/params.go`. |
| **Stage A: `pqidemix` Protocol & Module** | **Done** | Created independent module `x/token/services/identity/pqidemix` (leaving `lazer` untouched), wired ML-DSA-65 (`ephemAlgID` allowlist), Option 1 key recovery, synchronized `KeyManager.Close()` secret wiping, bounded `presCache` LRU, parser fuzzers (`FuzzDeserializers`, `FuzzDeserializeAuditInfo`, `FuzzSignerInfoDecode`) in nightly CI, and `TestAliceKeyRecovery` / `TestAuditorCannotSign`. |
| **Stage C1: Pure-Go + Asm `Verifier`** | **Done** | Implemented pure-Go + `amd64` AVX-512IFMA / AES-NI `Verifier` (`PresVer`, `OpeningVerify`, read-only `StmtCache`, zero-alloc scratch pools) with `-tags=purego` fallback and bit-exact C-interop KATs. **Measured cold `Verify`: 3.14 ms** (9,662/s on 32w), **cached `Verify`: 68.5 µs** (453,834/s on 32w). |
| **Stage C2: Pure-Go `User` + `pqidemix/ca` Split** | **Done** | Ported `P1` & `P2` provers to pure Go + `amd64` AVX-512IFMA (`ProverStmtCache`, `ProveP2Cached`), isolated the Falcon-512 cgo CA in `x/token/services/identity/pqidemix/ca`, and moved `pqidemix` into `GO_MODULES` (`CGO_ENABLED=0`). **Measured `Identity`: 12.6–12.9 ms** (2,284/s on 32w), **`Sign`: 282 µs** (97,500/s on 32w). |
| **Stage B: Close Open Issue #1** | **Open** | 1. Design & implement straight-line extractable `P1` with **CRS `pk_enc`** and malicious-prover-safe verifiable encryption (0% `Verify` cost).<br>2. Write formal $\text{NTRU-ISIS}^{\mathcal{O}}$ proof doc, write the classical-ROM weak-SSE proof for `P2` (Hybrid-1 M-LWE + Hybrid-2 Round-4 rewinding & Rounds 1–3 union bound), and correct `identity-lazer-anoncreds.md §10.1`.<br>3. Decide whether `Profile256-F1024` (Falcon-1024, `228C/207Q` $2\beta$ diff) is required. |

---

## 7. Future Iterations (Post-Stage-C Backlog)

Items intentionally deferred out of Stage A–C so the core design stays focused, while ensuring `pqidemix` v1 wire formats (`profileID`, `ephemAlgID`, versioned `AuditInfo`/`SignerInfo`) remain forward-compatible:

1. **Verifier-Side Anonymous Revocation:** Attach an optional `revocationProof` (e.g., epoch-based accumulator or Merkle non-revocation proof via `Dachshund + Pack` or Kestrel/LaBRADOR folding, or short-lived epoch-refreshed credentials) so token nodes enforce revocation directly without relying on Auditor-side `sig.NymRH` binding; include `revocationEpoch`/`revocationRoot` in `ctx_P2` and the `pres` LRU cache key.
2. **High-Security Profile (`Profile256-F1024`, `profileID = 0x02`):** Upgrade the Issuer CA to **Falcon-1024** (~266C / 241Q single, **228C / 207Q** $2\beta$ diff), paired with `k = 4, rho_cols = 14`, `DELTA = 1.0032`, **ML-DSA-87** (NIST L5), profile-aware `PubKeyLen` (`1,793 B`), and raised `maxAuditInfoLen`/`maxSignerInfoLen` (>128 KiB) for deployments requiring true NIST Level 3–5 security.
3. **Optional Threshold / Recovery-Custodian `EncOpeningEID` (Option 2):** For deployments that cannot accept Option 1's loss of per-pseudonym unstealability against a malicious Issuer or lack Auditor-side `sig.NymRH` enforcement, encrypt `opening_eid` to an independent recovery key/custodian alongside a lightweight linear Schnorr `EIDProof` (< 0.5 ms).
4. **Transaction-Level `pres` Amortization:** Send `pres` once per transaction when multiple inputs/signatures share a pseudonym, reducing marginal signatures to ML-DSA-65 only (~3.3 KiB, 0.038 ms verify).
5. **Formal Proof, Constant-Time Hardening & QROM Tracking:** Commission/publish an external review of the fixed-`c0` $\text{NTRU-ISIS}^{\mathcal{O}}$ and classical-ROM weak-SSE (`P2`) reductions, add 128-bit fixed-point constant-time rejection sampling + `dudect` side-channel gating, and track QROM multi-round straight-line extraction results (e.g., *Straight-Line Knowledge Extraction for Multi-Round Protocols*, ePrint `2024/1724`; *Provably-Secure NIZKs From Multi-Round Oracle Proofs*, ePrint `2026/1167`).
6. **Optional Pure-Go Constant-Time Falcon-512 `Issuer`:** If eliminating the separate `x/token/services/identity/pqidemix/ca` cgo module becomes necessary, port Pornin's `fpr.c` emulated FP faithfully and gate it behind statistical timing-leak tests (`dudect`).
7. **Panurus Core & Operations:** Reserve a distinct `IdentityType` for `pqidemix` in core Panurus (`token/driver/wallet.go`), wire `nwo` integration topology and SKI cleanup provider, and add HSM/KMS backing + `mlock` for the offline Falcon CA key.

---

## Appendix: Alternatives Evaluated & Ruled Out

- **LaBRADOR (`lazer-crypto/labrador` `c1ae0e6`, `Dachshund + Pack`, `zk=1`, `LOGQ=38`):** Measured on Sapphire Rapids at **120.24 KiB, 1,360 ms prove, 670 ms verify** for single `P2` (6–8× slower than LNP-tbox; hard AVX-512 dependency; `LOGQ=32`/`36` fail for Falcon's norm bound). Only useful for huge witnesses (e.g., Merkle revocation trees).
- **Kestrel (Lattice Folding):** Evaluated in [PQIdemix Kestrel Feasibility](identity-pqidemix-kestrel-feasibility.md); similarly uncompetitive for single-credential `P2` ($M = 4{,}288$ coefficients), but a candidate for future batched verification or Merkle revocation proofs ([§7 #1](#7-future-iterations-post-stage-c-backlog)).
- **Option B1 (One-Time Revealed-Tag Linear-Only Credential):** Projected **~0.5–1.5 ms cold `Verify`**, but requires periodic issuer re-contact to replenish one-time credential pools—violating Panurus's single-issuance Idemix reference model.
