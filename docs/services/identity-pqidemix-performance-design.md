# Few-Millisecond Post-Quantum Anonymous Credentials for Panurus

**Status:** Implemented (100% pure-Go + Go-Asm module in `GO_MODULES`, `CGO_ENABLED=0`, single-use zero-cache runtime; Stage B formal proofs & side-channel verification open)  
**Target module:** `x/token/services/identity/pqidemix` *(replaces the former cgo `lazer` baseline)*  
**Related documentation:** [PQIdemix Performance Evaluation](identity-pqidemix-performance-evaluation.md) · [PQIdemix Kestrel Feasibility](identity-pqidemix-kestrel-feasibility.md)

> **Epistemic convention:** Every technical claim below is tagged as **Measured** (empirically timed on Intel Xeon Sapphire Rapids unless noted otherwise), **Implemented** (verified in `x/token/services/identity/pqidemix`), **Projected** (analytical extrapolations), or **Open / Assumed** (unproven cryptographic assumptions, heuristic security estimates, or unverified Panurus core behaviors).

**Overview:** `pqidemix` is an experimental, standalone post-quantum anonymous credential extension for Panurus modeled on Idemix. It replaces the former cgo `lazer` prototype—which required ~157 ms to sign and ~84 ms to verify—by binding a one-time blind Falcon-512 credential (`P2` presentation, generated off the signing path) to a fresh ephemeral ML-DSA-65 signing keypair, and re-implementing the lattice prover, verifier, and offline Falcon-512 Issuer CA in pure Go + Go assembly (`CGO_ENABLED=0`).

**Core requirements:**

1. **Idemix operational model (*Implemented*):** Alice interacts **once** with the Issuer to obtain a credential, then generates unlimited unlinkable pseudonyms and spends without contacting the Issuer again (unless revoked or key lost).
2. **Few-millisecond `Sign` and `Verify` latency (*Measured*):** Prioritize sub-millisecond spend signing and ~1–2 ms verification on server CPUs; larger wire proofs (~43.3 KiB) are accepted as a deliberate tradeoff.
3. **Alice key recovery (*Implemented — conditional, see [§3.2](#32-verification-chain-of-trust-key-recovery-and-trust-boundaries)*):** After wallet loss, Alice obtains a new credential (same `EID`, new revocation handle `RH'`) and spends existing tokens owned by `nymEID`.
4. **Revocation compatibility (*Open / Assumed end-to-end*):** Carry Panurus's revocation-handle (`RH`) model in `AuditInfo` while keeping the wire format extensible for future verifier-side revocation; full revocation enforcement currently depends on unbuilt Panurus Auditor spend-binding ([§3.2](#32-verification-chain-of-trust-key-recovery-and-trust-boundaries)).
5. **Pure-Go runtime & honest PQ security (*Implemented / Open*):** Build `pqidemix` and its offline Falcon-512 CA as a single `CGO_ENABLED=0` module, while stating security floors and open proof gaps candidly.

---

## 1. Executive Summary

*Measured on **Intel Xeon Processor (Sapphire Rapids)** (32 logical CPUs: 2 sockets × 8 physical cores × 2 SMT, AVX-512IFMA + VAES, Go 1.27.5 `linux/amd64`, `CGO_ENABLED=0`). Single-threaded latencies come from `testing.B`; 32-worker throughputs come from `token/services/benchmark` (3s runs). See [PQIdemix Performance Evaluation](identity-pqidemix-performance-evaluation.md#3-comparison-vs-classical-idemix-and-baseline) for full `1 → 32` worker sweeps, percentiles, CVs, and classical `idemix` (`BLS12_381_BBS_GURVY`) comparisons.*

| Metric (Sapphire Rapids, AVX-512IFMA + VAES) | Historical `lazer` *(Pre-removal cgo ref.)* | `pqidemix` Single-Use *(Measured, 1t `testing.B`)* | `pqidemix` Single-Use *(Measured, 32w)* | Speedup vs `lazer` |
|---|---:|---:|---:|---:|
| **`SpendSign`** *(cold `DeserializeSignerNoProbe` + `Sign` — real UTXO spend)* | — *(not separately recorded)* | **0.528 ms** *(140 KB, 18 allocs)* | **46,913/s** | — |
| **`Sign(msg)`** *(ML-DSA-65, lazy decrypt-expand-sign-wipe)* | 156.6 ms | **0.435 ms** *(133 KB, 9 allocs)* | **56,932/s** | **~360×** *(vs standalone `lazer` Sign)* |
| **`DeserializeSigner`** *(cold streaming JSON/base64 + AES-GCM)* | — | **0.0676 ms** *(7.6 KB, 9 allocs)* | **445,586/s** | — |
| **`Verify(msg, sig)`** *(cold `DeserializeVerifier` + `Verify`)* | 83.8 ms | **1.70 ms** *(1w P50 1.67 ms; 34.2 KB, 10 allocs)* | **17,910/s** *(1w CV 4.1%)* | **~49×** |
| **`Identity()`** *(fresh unlinkable nym, off signing path)* | 232–239 ms | **8.36 ms** *(490 KB, 75 allocs; 1w P50 7.51 ms)* | **3,501/s** *(P50 7.67 ms)* | **~28–29×** |
| **`MatchIdentity()`** *(cold `P2` + 2× `OpeningVerify`, auditor)* | 95.5 ms | **1.64 ms** *(776 B, 8 allocs)* | **19,165/s** *(1w CV 3.1%)* | **~58×** |
| **Signature wire size** *(ML-DSA-65 + `P2` + `nymRH` + DER)* | 52.1 KiB | **~43.3 KiB** *(44,344 B)* | — | **17% smaller** |
| **Key recovery (same `EID`, new `RH'`)** | Broken | **Conditional (Option 1)** *(see [§3.2](#32-verification-chain-of-trust-key-recovery-and-trust-boundaries))* | — | — |
| **Global security floor** *(Falcon-512 CA, BKZ core-SVP — **Open / Assumed**)* | ~78C / 71Q *(nym binding)* | **~96C / 87Q** *(non-interactive $2\beta$ diff)* · **~120C / 109Q** *(unwritten interactive $\text{NTRU-ISIS}^{\mathcal{O}}$)*; $O(Q^Q)$ `P1` rewinding open | — | — |

!!! warning "Key caveats to read before interpreting the headline numbers"
    1. **Single-use, zero-cache runtime (*Implemented*):** Panurus uses one fresh pseudonym (`nymEID`) per UTXO/spend. `pqidemix` keeps **zero** pseudonym, presentation, EPK, or `SignerInfo` caches (`presCache`, `epkCache`, and `siCache` were removed) and **never** caches private keys. Every `Verify` and `MatchIdentity` in `pqidemix` is 100% cold; every spend pays `SpendSign` (`0.527 ms`).
    2. **Security floor & proof gaps (*Open / Assumed*):** All bit-security numbers are heuristic BKZ core-SVP estimates (`0.292β` classical / `0.265β` quantum). Today, `pqidemix` has **no polynomial-time multi-session unforgeability proof** ($O(Q^Q)$ `P1` rewinding until Stage B), its non-interactive Falcon-512 floor is **`~96C / 87Q`** (below NIST Level 1), and classical-ROM weak simulation-sound extractability (`weak-SSE`) of `P2` is an unwritten sketch (QROM remains open). See [§3.3](#33-open-cryptographic-and-side-channel-issues).
    3. **Benchmark provenance, hardware & wire-size caveats (*Measured / Open*):**
       - *`lazer` baseline provenance:* The `lazer` figures are historical pre-removal cgo measurements from the same host class; exact C compiler/`-march` flags were not archived when `lazer` was deleted, so speedup ratios are indicative rather than strictly reproducible.
       - *Hardware bias & scaling:* Headline numbers require **AVX-512IFMA + VAES** (Sapphire Rapids). On Apple M1 Max (`arm64`, measured at Stage C3), `Verify` is ~2.7× slower (`4.67 ms`) and `Identity` is ~2× slower (`18.3 ms`); **AVX2-only `amd64` and `-tags=purego` are unmeasured**. Note also that `Verify`'s reported `32.8×` 1→32w scaling on 16 physical cores (32 SMT) is super-linear (>2.0× per physical core on AVX-512IFMA), which more plausibly reflects cold P-state/frequency-governor ramp-up during the 3s 1-worker run or hypervisor vCPU topology misreporting than true SMT scaling; longer (`10–30s`) runs are recommended for capacity planning.
       - *Variance (CV):* `Sign` (`56.3%` 1w) and `Identity` (`45.5%` 1w) have inherent geometric rejection-sampling variance ([§4.2](#42-speedup-and-low-cv-feasibility)), and 16–32w concurrency adds SMT/allocator jitter across short operations (`DeserializeSigner` rises from `8.7%` at 1w to `139.9%` at 32w).
       - *Wire footprint:* At `~43.3 KiB` (`44,344 B`) per signature (vs. ~1–2 KiB for classical `idemix`), `19,169` verifies/s represents **~850 MB/s (~811 MiB/s)** of raw signature bytes (~433 KiB for a 10-input UTXO transaction)—a material network and ledger-storage cost.

---

## 2. Protocol & Identity Lifecycle

### 2.1 High-Level Protocol

**Key terms:** `ipk` = Issuer Falcon-512 public key (`897 B`) · `usk` = Alice's hidden wallet secret · `EID` = Enrollment ID · `RH` = Revocation Handle · `nymEID` / `nymRH` = Ajtai commitments to `EID` / `RH` (337 B each) · `(esk, epk)` = ephemeral ML-DSA-65 keypair · `P1` = issuance ZK proof · `P2` = presentation ZK proof (`38,722 B`) · `siKey` = wallet-local AES-256-GCM key protecting `esk` at rest.

`pqidemix` combines three lattice primitives (*Implemented*):

1. **One-Time Blind Issuance (Offline Falcon-512 CA):** Alice commits to five 32-byte attributes—hidden `usk`, plus issuer-verified hashes of `OU`, `EID`, `RH`, and `role`—as $\mathbf{t} = \mathbf{A}_r\mathbf{r} + \mathbf{A}_m\mathbf{m}$ with a zero-knowledge proof `P1`. The offline Issuer CA (`x/token/services/identity/pqidemix/ca`) verifies `P1`, picks a random binary vector $\boldsymbol\tau$, and samples a Falcon-512 preimage $(\mathbf{s}_1, \mathbf{s}_2)$ of $\mathbf{t} + \mathbf{A}_\tau\boldsymbol\tau + \mathbf{c}_0$ (where $\mathbf{c}_0$ is a public non-zero target derived from `ipk`). Alice never contacts the Issuer again unless revoked or key lost.
2. **Pseudonymous Identity & Presentation (`P2`, Off the Signing Path):** When Alice needs a fresh unlinkable identity (pre-generated in Panurus's `RecipientDataCache`), her wallet creates:
   - Two hardened Ajtai commitments (`k = 3`, `rho_cols = 11`, $\boldsymbol\rho \leftarrow U([-2, 2])$, `bnd_rho = 41`): `nymEID` (337 B, **the on-ledger token owner identity**) and `nymRH` (337 B, committing to `RH`).
   - A fresh ephemeral **ML-DSA-65 (FIPS 204)** signing keypair `(esk, epk)`.
   - A single LNP-tbox zero-knowledge presentation `P2` (`38,722 B`) proving Alice holds a valid Falcon-512 credential from `ipk` whose `EID` and `RH` match `nymEID` and `nymRH`, **cryptographically bound to `epk`** via Fiat–Shamir context `ctx_P2`.
3. **Sub-Millisecond Signing (`ML-DSA-65`) & Cold Verification:**
   - **Spend Signing (`0.527 ms` end-to-end; `0.437 ms` standalone `Sign`):** Alice loads `SignerInfo`, decrypts `enc_esk`, re-derives and verifies `epk` (`ephem.SignCheckedTo`), signs the domain-separated SHA-256 pre-hash `prehashMsg(msg) = "pqidemix/ephem/sha256-prehash/v1" || SHA-256(msg)` with ML-DSA-65 directly into a freshly allocated canonical DER `Signature`, and wipes all secret material immediately.
   - **Verification (`1.70 ms` cold):** A token verifier parses `Signature`, checks `ML-DSA-65.Verify(epk, prehashMsg(msg), ctx_sig, ephemSig)` (`~0.038 ms` on 32 B; `~0.19 ms` on ~387 KiB `TokenRequest` via hardware SHA-NI with entry `VZEROUPPER`), and verifies `P2` against `(ipk, nymEID, nymRH, epk)`.
   - **Auditing & Revocation:** `AuditInfo` is shared with the token sender (to validate ownership) and the Auditor. The Auditor verifies `OpeningVerify` on `nymEID` and `nymRH`, verifies `P2`, and (in Panurus's auditor layer—not in `pqidemix`'s `auditMatcher.Match`) checks `RH` against a revocation list. See [§3.2](#32-verification-chain-of-trust-key-recovery-and-trust-boundaries) for the critical trust-boundary and revocation prerequisites.

```mermaid
sequenceDiagram
    participant I as Issuer CA (Falcon-512)
    participant W as Alice's Wallet
    participant V as Verifier (Token Node)
    participant A as Sender / Auditor

    Note over W,I: 1. One-Time Blind Issuance (offline)
    W->>I: masked attrs (t, P1) + revealed (OU, EID, RH, role) [usk hidden]
    I->>W: cred = (tau, s1, s2) [Falcon-512 preimage of t + A_tau*tau + c0]

    Note over W: 2. Identity() — Off Signing Path (9.26 ms, RecipientDataCache)
    W->>W: Fresh ML-DSA-65 (esk, epk), nymEID, nymRH, and P2 bound to epk
    W->>V: Publish owner identity = nymEID (337 B)
    W->>A: AuditInfo = {version, profileID, ephemAlgID, eid, rh, nymEID, nymRH, opening_eid, opening_rh, epk, pres}

    Note over W,V: 3. SpendSign (0.527 ms) & Cold Verify (1.70 ms)
    W->>V: Signature = {profileID, ephemAlgID, epk, nymRH, pres, ML-DSA-65.Sign(esk, prehashMsg(msg))}
    V->>V: Verify ML-DSA-65(epk, prehashMsg(msg), ctx_sig) + PresVer(ipk, nymEID, nymRH, epk, pres)

    Note over A: 4. Audit & Revocation (Panurus Auditor Layer)
    A->>A: OpeningVerify(nymEID, eid) + OpeningVerify(nymRH, rh) + PresVer + check rh & sig.nymRH
```

### 2.2 Identity Lifecycle & Key Recovery

An identity (`nymEID`) follows a five-stage lifecycle matching Panurus's `idemixnym` model (subject to the trust and revocation caveats in [§3.2](#32-verification-chain-of-trust-key-recovery-and-trust-boundaries)):

1. **Enrollment (Once):** Alice obtains `cred` for `(EID, RH, OU, role)` and stores her wallet secret (`usk || user_state`) in the keystore.
2. **Pseudonym Creation (`Identity(ctx, nil)`):** Alice derives unlimited unlinkable `nymEID` pseudonyms locally (`9.26 ms`), persisting `SignerInfo` (with `esk` encrypted under `siKey`) in `IdentityStore` and producing `AuditInfo`.
3. **Token Receipt & Audit:** A sender transfers a token to `nymEID` (337 B) and shares `AuditInfo` with the Auditor.
4. **Spending (`SpendSign` → `Verify`):** Alice loads `SignerInfo`, decrypts/expands `esk`, signs in `0.527 ms` (`0.437 ms` excluding decode), and wipes `esk`; validators verify cold in `1.70 ms`.
5. **Key Loss & Recovery (`Identity(ctx, oldAuditInfo)`, `eidRHCommitments` in `km.go`):** After device loss, Alice's old `RH` is revoked and the Issuer issues a **new credential `cred'`** for the **same `EID`** (new `usk'`, new `RH'`). Obtaining `oldAuditInfo` from a backup, vault, sender, or Auditor, Alice calls `Identity(ctx, oldAuditInfo)`:
   - Checks `ai.EID == current EID` and `ai.ProfileID == currentProfileID` (**does not** require `ai.RH`, `OU`, or `Role` to match—neither `AuditInfo` nor `P2` commits `OU` or `Role`, so recovery intentionally succeeds even if Alice's `OU` or `Role` changed in `cred'`).
   - Reconstructs `comEID` from plaintext `ai.OpeningEID` and verifies `bytes.Equal(comEID.Nym, ai.NymEID)`.
   - For `comRH`: if `ai.RH == current RH`, reuses `ai.OpeningRH` and verifies `bytes.Equal(comRH.Nym, ai.NymRH)`; if `ai.RH != current RH` (key recovery), samples a **fresh** `anoncreds.Commit(attrRH)`.
   - Mints a fresh `(esk', epk')`, fresh `P2` (`pres'`), and fresh `AuditInfo'` bound to the **exact same `nymEID`**, stores the new `SignerInfo`, and spends the token (presenting `AuditInfo'` to the Auditor so `nymRH'` is audited against `RH'`).

```mermaid
flowchart LR
    E["1. Enrollment (Once)\nIssuer CA issues cred\non (usk, EID, RH)"]
    P["2. Identity() (9.26 ms)\nFresh nymEID (337 B)\n+ (esk, epk) + P2"]
    R["3. Receive & Audit\nToken owned by nymEID\nAuditInfo shared"]
    S["4. Spend\nSpendSign (0.527 ms)\nCold Verify (1.70 ms)"]
    L["5a. Key Lost\nRevoke old RH\nIssuer issues cred' (same EID, RH')"]
    K["5b. Recover Identity\nIdentity(oldAuditInfo) -> same nymEID\nFresh (esk', epk', nymRH', P2', AuditInfo')"]

    E --> P
    P -->|"Unlimited fresh\nunlinkable nyms"| P
    P --> R
    R --> S
    R -.->|"Device / key lost"| L
    L --> K
    K -->|"Store SignerInfo (fresh/upsert DB)\nSpend & re-audit with AuditInfo'"| S
```

### 2.3 Wire Formats & Context Binding

All wire formats use greenfield `ProtocolVersionV1 = 1` (`config.go`) with fixed 1-byte algorithm identifiers, strict canonical encoding, bounded sizes, and exact-consumption decoding (*Implemented*):

- **Algorithm IDs:**
  - `profileID`: `0x01` = `Profile128` (Falcon-512, `k=3, rho_cols=11`, `DELTA=1.0036`).
  - `ephemAlgID`: `0x01` = **ML-DSA-65** (FIPS 204, NIST L3, ~180C/165Q, wire `1,952 + 3,309 = 5,261 B` — recommended default); `0x02` = **ML-DSA-44** (FIPS 204, NIST L2, ~123C/112Q, wire `1,312 + 2,420 = 3,732 B` — optional; an earlier `0.491 ms` figure was not apples-to-apples and is omitted until re-measured under the Single-Use harness).
  - *Anonymity-set hygiene:* Plaintext `ephemAlgID` in `Signature`/`AuditInfo` splits the anonymity set if wallets vary it. Deployments SHOULD standardize on `0x01`, and verifiers MUST enforce a configured `ephemAlgID` allowlist (default `{0x01}`).
  - *Falcon-512 ephemeral (`0x03`) deferred:* `cloudflare/circl` has no Falcon-512 implementation, and standard Falcon-512 is not key-prefixed. If ever added, `ctx_sig` must explicitly include `SHA-256(epk)` and `enc_esk` decoding must switch length on `ephemAlgID`.
- **`P2` Fiat–Shamir context** (length-prefixed `uint32` BE for variable fields):
  $$\texttt{ctx}_{P2} = \texttt{"panurus/pqidemix/id/v1"} \;\Vert\; \text{byte}(\texttt{profileID}) \;\Vert\; \text{byte}(\texttt{ephemAlgID}) \;\Vert\; \text{SHA-256}(\texttt{ipk}) \;\Vert\; \text{len}_{32}(\texttt{nymEID}) \Vert \texttt{nymEID} \;\Vert\; \text{len}_{32}(\texttt{nymRH}) \Vert \texttt{nymRH} \;\Vert\; \text{len}_{32}(\texttt{epk}) \Vert \texttt{epk}$$
- **Ephemeral signature context (`89 B <= 255 B` FIPS 204 ML-DSA `ctx`) & SHA-256 pre-hashing:**
  $$\texttt{ctx}_{\text{sig}} = \texttt{"panurus/pqidemix/sig/v1"} \;\Vert\; \text{byte}(\texttt{profileID}) \;\Vert\; \text{byte}(\texttt{ephemAlgID}) \;\Vert\; \text{SHA-256}(\texttt{ipk}) \;\Vert\; \text{SHA-256}(\texttt{nymEID} \Vert \texttt{nymRH})$$
  $$\texttt{prehashMsg}(msg) = \texttt{"pqidemix/ephem/sha256-prehash/v1"} \;\Vert\; \text{SHA-256}(msg)$$
  *(Passed into pure `circl` ML-DSA with `ctx = ctx_sig` and 64-byte message `prehashMsg(msg)`; ML-DSA internally hashes `tr = H(epk)` into `mu`, binding `epk`. Pre-hashing with SHA-256 + entry `VZEROUPPER` leverages hardware SHA-NI / ARMv8 SHA2 instead of scalar Keccak on ~387 KiB `TokenRequest`s. **Wire-compatibility & collision-resistance caveats:** (1) external pure FIPS 204 ML-DSA or FIPS 204 HashML-DSA verifiers will reject signatures unless they apply the same `prehashMsg` prefix; (2) SHA-256 caps message collision resistance at ~128C / ~85Q (BHT) rather than FIPS 204 §5.4's ≥192C recommendation for ML-DSA-65 — above `Profile128`'s Falcon-512 CA floor (`~96C/87Q`), but must be upgraded to SHA-384/SHA-512 for any future `Profile256-F1024`.)*

| Wire Object | Encoding & Fields | Size / Bound | Key Validation Rules |
|---|---|---|---|
| **Identity** | Raw `nymEID` in `TypedIdentity` | **337 B** | Exact length check (`337 B` for `Profile128`) |
| **Signature** | Canonical ASN.1 DER: `{profileID, ephemAlgID, epk, nymRH, pres, ephemSig}` | **~43.3 KiB** (`44,344 B`: `38,722 B` `P2` + `5,261 B` ML-DSA-65 + `337 B` `nymRH` + DER); bounded by `maxSignatureLen = MaxLenPres() + maxNymLen + maxEphemWireLen + 128` | Zero-copy canonical DER decoder (`unmarshalSignatureInto`) rejects non-canonical lengths, trailing bytes, unknown/disallowed `ephemAlgID`, and mismatched per-algorithm `epk`/`ephemSig` byte lengths |
| **AuditInfo** | Canonical JSON: `{version: 1, profile_id, ephem_alg_id, eid, rh, nym_eid, nym_rh, opening_eid, opening_rh, epk, pres}` | **~57.3 KiB**; cap `maxAuditInfoLen = 128 KiB` | `version == 1`, known `profile_id`/`ephem_alg_id`, exact `epk` length; `auditMatcher.Match` enforces verifier `ephemAlgID` allowlist |
| **SignerInfo** | Canonical JSON: `{version: 1, profile_id, ephem_alg_id, enc_esk, epk, nym_rh, pres}` | **~53.6 KiB**; cap `maxSignerInfoLen = 128 KiB` | `enc_esk` = 32 B ML-DSA seed AES-256-GCM encrypted under `siKey` with length-prefixed (`len_32`) AAD domain `signerInfoADDomain = "panurus/pqidemix/signerinfo/ad/v1"` over `(nymEID, profile_id, ephem_alg_id, epk, nym_rh, pres)`; `DeserializeSigner` authenticates `enc_esk` via AES-GCM ownership check and wipes `seed` immediately |

*Forward-compatibility note:* `128 KiB` caps suffice for `Profile128` (`~53.6–57.3 KiB`), but a future Falcon-1024 profile ([§5.2 #2](#52-post-stage-c-backlog)) will require raising JSON caps above `128 KiB` and keeping `PubKeyLen` profile-aware (`897 B` for Falcon-512 vs. `1,793 B` for Falcon-1024).

### 2.4 Caching Policy & Secret-Key Hygiene

- **Zero pseudonym/signature caches in `pqidemix` (*Implemented*):** Under single-use pseudonyms, former `presCache`, `epkCache`, and `signerInfoCache` caches had ~0% hit rate on Endorsers/Validators and added lock/memory overhead (and bypassed `mldsa65PKPool`); all three were removed. Only per-IPK read-only mathematical state (`StmtCache`, including `lnp.NewProverStmtCache` for the prover, and `sync.Once` public parameters), bounded scratch free-lists (`verifyScratchCh`, `proveP2ScratchCh`, `auditDecodeScratchCh` sized to `min(max(GOMAXPROCS, 1), 64)`), and fixed-size `128`-entry ML-DSA public-key pools (`mldsa65PKPool`, `mldsa44PKPool`) remain.
- **Driver-local `MatchIdentity` dedup in `zkatsnark` (*Implemented*):** Because core Panurus calls `MatchIdentity` 2–4× per pseudonym per transaction across `Request.IsValid`, `AuditorCheck`, `AuditRecord`, `ttxdb.AppendTransactionRecord`, and `tokens.CacheRequest` (tracked in `LFDT-Panurus/panurus#3112`), `x/token/core/zkatsnark/nogh/v1/driver/pqidemix.go` keeps a 256-entry (~16 KB), positive-only, content-addressed cache keyed by `SHA-256("zkatsnark/pqidemix/match/v1" || len64(id) || id || rawAuditInfo)`. `Verify` never touches this cache.
- **Secret-key hygiene (*Implemented*):**
  - `Signer` **never** caches plaintext seeds or expanded ML-DSA private keys: each `Sign` decrypts `enc_esk`, expands and verifies that the seed re-derives `info.EPK` (`ephem.SignCheckedTo`), signs directly into a freshly allocated canonical DER buffer, and wipes all secret material before returning.
  - `KeyManager.Close()` wipes `usk`, `siKey`, and prover witness buffers (`r, m, b2, c0` via `user.Clear()`; public `Cred` remains in config), synchronized against concurrent `Identity`, `DeserializeSigner`, and `Sign` readers via `atomic.Bool` + a 64-entry cache-line-padded `secretShards` array of `sync.RWMutex` (closing `KeyManager` also invalidates outstanding `Signer`s).
  - Prover scratch (`proveP2Scratch`, including rejected `z1`/`z21`), RNG round keys (`RNG.rk`), stack `siKey` copies, and `AuditInfo` openings in `Identity` and `MatchIdentity` are explicitly zeroized after use.

---

## 3. Security Analysis, Trust Boundaries & Open Issues

### 3.1 `Profile128` Parameters & Component Security

*All bit-security figures below are **Open / Assumed** heuristic BKZ core-SVP estimates (`0.292β` classical / `0.265β` quantum, CN11 / lattice-estimator style), not proven concrete bounds.*

| Component | Implemented Parameter (`internal/lnp/params.go`, `params_p1.go`) | Core-SVP Estimate (C / Q) | Notes |
|---|---|---|---|
| **Issuer CA (Global Floor)** | Falcon-512 (`p = 12289, d = 512`, `logn = 9`, `PubKeyLen = 897 B`) | **~96C / 87Q** *(non-interactive $2\beta$ diff)* · **~120C / 109Q** *(unwritten interactive $\text{NTRU-ISIS}^{\mathcal{O}}$)* | Honest global floor of `Profile128`; see [§3.3](#33-open-cryptographic-and-side-channel-issues) |
| **Nym Commitment `A_com`** | `k = 3`, `rho_cols = 11`, $\boldsymbol\rho \leftarrow U([-2, 2])$, `bnd_rho = 41` (`NymLen = 337 B`, `OpeningLen = 1,233 B`) | Binding **~141C / 128Q** · ISIS **~212C / 192Q** · M-LWE Hiding **~142C / 129Q** *(computational only)* | Replaces `lazer`'s `k=2, rho_cols=8` (~78C / 71Q) |
| **`P1` & `P2` Proof Systems** | `DELTA = 1.0036` (`popen` removed); `P2`: 2 nyms (`14` rows, `M1=67, M1Ext=76, Z=9`), `KMSIS=25, M2=76`, `log2(q)=51`, `ProofLen=38,722 B` (`MaxProofLen=46,467 B`) | **~135C / 123Q** *(CN11)* | Bit-exact with `lazer` C reference KATs (historical patches `0000–0013`) |
| **Rejection Sampling** | `Log2Stdev = {23, 14, 18, 29}` with `RejOnetime` (`Rej2 = 2`, historical patch `0010`) | Expected restarts: `M3·M4 ≈ 1.041×` (`z3/z4`) + `M1·(2·M2) = 1.8384 × 2.1534 ≈ 3.96×` (`quad`, incl. `1/2` sign check) *(vs ~12.6× in `lazer`)* | Uses branchless degree-13 `expNegUnit` (`< 2^-56` error) & full-table `cdfScan155`, **not** end-to-end constant-time ([§3.3 #4](#33-open-cryptographic-and-side-channel-issues)) |
| **Ephemeral Signer** | **ML-DSA-65** (FIPS 204, `0x01`) over `prehashMsg(msg)` (`SHA-256`); optional ML-DSA-44 (`0x02`, ~123C/112Q) | Key-forge **~180C / 165Q** (NIST L3); msg-collision **~128C / 85Q** (SHA-256 prehash) | **Measured:** `0.437 ms` standalone `Sign`, `0.038 ms` raw `Verify` (32 B); upgrade prehash to SHA-384/512 for `Profile256-F1024` |

*Why `Profile192` was dropped:* Claiming ≥156C / ≥142Q while the Issuer CA remains Falcon-512 is an internal contradiction. Deployments needing ≥128-bit PQ security without interactive single-forgery assumptions must upgrade the Issuer CA to **Falcon-1024** (`Profile256-F1024`: ~266C / 241Q single, **228C / 207Q** even under $2\beta$ diff; doubles credential rows `8 → 16` and slows `P2` by ~1.7–2.0× — [§5.2 #2](#52-post-stage-c-backlog)).

**Runtime architecture (*Implemented*):** `x/token/services/identity/pqidemix` (in `GO_MODULES`, `CGO_ENABLED=0`) contains `KeyManager`, `KeyManagerProvider`, `Deserializer`, `AuditInfoDeserializer`, `ephem` (`cloudflare/circl`), `prover`, `verifier`, `anoncreds` (including `Issuer` and `IssuerKeygen`), `internal/falcon512` (emulated-FP `FALCON_FPEMU` keygen, hardened `f*G - g*F = q` check over $\mathbb{Z}$, and preimage sampling), `internal/lnp` (pure Go + `amd64` AVX-512IFMA/VAES + `arm64` NTT/INTT asm with runtime dispatch and `-tags=purego` fallback), and the offline Issuer CA (`ca`, `ca/cmd/pqidemixgen`). Zero C compiler or `liblazer.a` is required, and **17 fuzz targets** across the module (including `internal/lnp.FuzzVerifyP1` and `verifier.FuzzPresVer` for `P2` proof decoding/`VerifyP2`) are wired into `.github/workflows/nightly-fuzz.yml`.

### 3.2 Verification Chain of Trust, Key Recovery and Trust Boundaries

Given `(ipk, nymEID, msg, Signature)`, a token verifier executes three steps:
1. **Strict Parsing & Policy (`< 0.01 ms`, *Implemented*):** Validate `len(nymEID) == 337`, bounded canonical DER (`unmarshalSignatureInto`, no trailing bytes), `profileID == 0x01`, `ephemAlgID` in allowlist (default `{0x01}`), and exact per-algorithm byte lengths for `nymRH`, `epk`, `ephemSig`, and `pres`.
2. **Ephemeral Signature Check (`0.038 ms` on 32 B, *Implemented*):** Compute `ctx_sig` (89 B) and `prehashMsg(msg)` (`"pqidemix/ephem/sha256-prehash/v1" || SHA-256(msg)`, with entry `VZEROUPPER` on amd64), and run `ML-DSA-65.Verify(epk, prehashMsg(msg), ctx_sig, ephemSig)` using pooled public-key scratch (`mldsa65PKPool`, zero heap allocations). Rejects malformed or forged ephemeral signatures before touching `pres` *(mitigates naive garbage/replay, though **not** unauthenticated CPU DoS—see Caveat 4 below)*.
3. **Credential & Ownership Binding (`~1.66 ms`, *Implemented*):** Compute `ctx_P2` and run `PresVer(ipk, {nymEID, nymRH}, pres, ctx_P2)` using the shared read-only per-IPK `StmtCache`, which canonically decodes `nymEID`/`nymRH` mod $12289$ into `-nyms` in `u`, enforces early `z1`, `z21`, and `hint` norm bounds, and verifies the LNP-tbox proof (`sz_z3`, `sz_z4`, `sz_auto`, `sz_l2`, `quadManyVerify`) with `ctx_P2` hashed into the Fiat–Shamir transcript.

**Four-link chain of trust (*Open / Assumed* on links 2–4 until Stage B):**
1. **`msg` ← `esk` (ML-DSA-65 EUF-CMA ~180C/165Q + SHA-256 prehash collision bound ~128C/85Q):** Only the holder of `esk` corresponding to `epk` can sign `prehashMsg(msg)` under `(ipk, profileID, ephemAlgID, nymEID, nymRH)`.
2. **`epk` ← `P2` (Fiat–Shamir weak-SSE of `P2`):** Because `epk` is bound inside `ctx_P2`, an attacker cannot substitute `epk_evil` into Alice's `pres` or forge a new `pres` for `epk_evil` without knowing a valid witness for `P2`.
3. **`P2` witness ← openings + credential (LNP-tbox soundness):** A valid `pres` proves knowledge of a short opening `(eid, opening_eid)` of `nymEID` ($\|\texttt{opening\_eid}\|_2 \le 41$), a short opening `(rh, opening_rh)` of `nymRH`, and a valid Issuer Falcon-512 preimage `(tau, s1, s2)` whose `EID` and `RH` attributes match `nymEID` and `nymRH`.
4. **Binding, hiding & unforgeability (M-SIS + search-M-LWE + Falcon-512 CA):** M-SIS binding of `A_com` (~141C/128Q) prevents opening Alice's `nymEID` to another `EID`; search-M-LWE hiding of `A'_com` (~142C/129Q) prevents a party holding a credential for Alice's `EID` from spending `nymEID` without learning `opening_eid`; blind Falcon-512 unforgeability ([§3.3 #1](#33-open-cryptographic-and-side-channel-issues)) prevents minting a credential for Alice's `EID` without the Issuer.

**Critical trust-boundary & operational caveats (MUST be accepted by deployments):**

1. **Option 1 security regression vs. `lazer` (loss of malicious-Issuer unstealability):** `lazer` guaranteed that *not even a malicious Issuer* could spend an existing `nymEID` Alice created. Option 1 puts plaintext `opening_eid` in `AuditInfo` (matching `idemixnym`). Because every token sender in Panurus legitimately receives `AuditInfo` to run `MatchIdentity`, **a malicious Issuer** (which can mint a credential for Alice's `EID` with any unrevoked `RH_evil`), **a colluding Issuer + Auditor**, or **a second device on the same `EID`**, given any observed/leaked `AuditInfo`, **can spend Alice's existing tokens**—and revocation cannot stop a malicious Issuer. *(A standalone Auditor still cannot spend because it holds no Issuer credential.)*
2. **Active revocation bypass & recovery deadlock without Panurus Auditor spend-binding (*Open / Assumed*):**
   - Core Panurus's `Deserializer.MatchIdentity(ctx, id, ai)` does **not** receive `Signature`, and `pqidemix`'s `auditMatcher.Match` performs no revocation check.
   - **Bypass:** If `cred_1` (`rh_1`) is stolen and `rh_1` is revoked, the thief + any leaked `AuditInfo_new` (carrying unrevoked `rh_2`, `nymRH_2`, and plaintext `opening_eid`) can spend `nymEID_new` using `cred_1` (`sig.NymRH = nymRH_1`): verifiers do not check revocation, and an auditor checking only `AuditInfo_new` sees unrevoked `rh_2`.
   - **Deadlock:** On a legitimate recovery spend of a pre-loss token whose stored `AuditInfo_1` carries revoked `rh_1`, an auditor checking `AuditInfo_1.RH` will reject Alice's spend unless Alice supplies the newly generated `AuditInfo'` (opening `nymRH'` to `rh'`).
   - **Prerequisite:** Option 1 + revocation is sound **only if** the Panurus Auditor inspects spend signatures and enforces `sig.NymRH == auditInfo.NymRH` (accepting `AuditInfo'` on recovery), OR token nodes enforce verifier-side revocation ([§5.2 #1](#52-post-stage-c-backlog)). Deployments lacking this—or requiring malicious-Issuer unstealability—must use **Option 2 (`EncOpeningEID` to a recovery custodian, [§5.2 #3](#52-post-stage-c-backlog))**.
3. **Panurus `IdentityStore` keep-first behavior:** If a Panurus storage backend uses keep-first (`INSERT OR IGNORE` / `ON CONFLICT DO NOTHING`) on duplicate `nymEID`, recovering on a node still holding old `SignerInfo_1` (encrypted under lost `siKey_1`) requires a fresh `IdentityStore` or delete-before-insert.
4. **Cold-`Verify` CPU DoS amplification (~4×):** An unauthenticated attacker can mint their own `(esk_evil, epk_evil)`, sign `msg` validly (~0.4 ms, or reuse one ephemeral keypair across many messages), and attach a crafted `pres` passing early header/norm checks to force full `1.70 ms` `PresVer`. Exposed verifier nodes require rate-limiting / admission control.
5. **Signature malleability & `IdentityType` collision:** `VerifyP2`'s `ghint` rounding (`internal/lnp/poly.go`) allows trivial mod-$m$ malleation of `pres` for the same `(stmt, ctx)`; Panurus consumers must not assume `Signature` byte-uniqueness (e.g., as a txid). Also, until a distinct `IdentityType` is reserved in core Panurus ([§5.2 #6](#52-post-stage-c-backlog)), check for `IdentityType` collisions when registering alongside classical `idemix`.

### 3.3 Open Cryptographic and Side-Channel Issues

All items below are **Open / Assumed** and define the scope of **Stage B** (formal security) and ongoing hardening:

1. **Fixed-`c0` Falcon-512 unforgeability reduction boundary:**
   - Structurally identical to [BLNS23a] (Bootle–Lyubashevsky–Nguyen–Sorniotti 2023, `blindsig.c`) with one extra attribute fixed to $m_5 \equiv 1$ (column $\mathbf{c}_0$). Linear combinations ($\mathsf{cred}_1 + \mathsf{cred}_2 - \mathsf{cred}_3$) fail both binary $\boldsymbol\tau$ ($(3/4)^{512} = 2^{-212.5}$) and Falcon's exact $\ell_2$ bound ($< 2^{-350}$).
   - **$Q = 0$:** Tight reduction to standard non-interactive NTRU + M-ISIS (**~120C / 109Q**).
   - **$Q \ge 1$, Case 1a** ($\boldsymbol\tau^* = \boldsymbol\tau_i$, $\Delta\mathbf{s}_1 + \mathbf{B}\Delta\mathbf{s}_2 \equiv 0$, $(\Delta\mathbf{r}, \Delta\mathbf{m}) \ne \mathbf{0}$): Standard M-SIS (**>300 bits**). The degenerate same-attribute subcase $(\Delta\mathbf{r}, \Delta\mathbf{m}) = \mathbf{0}$ reduces to the $2\beta$ NTRU kernel without forging new attributes.
   - **$Q \ge 1$, Cases 1b & 2:** Trapdoor-simulation obstruction (shared by [BLNS23a]) forces an interactive **One-More-ISIS / [BLNS23b]-style $\text{NTRU-ISIS}^{\mathcal{O}}$** assumption. Non-interactive kernel subtraction gives $2\beta = 11\,674$ (**`~96C / 87Q`** on Falcon-512; **`228C / 207Q`** on Falcon-1024); single-forgery interactive $\text{NTRU-ISIS}^{\mathcal{O}}$ keeps **`~120C / 109Q`**, but the formal proof is not yet written.
2. **Multi-session `P1` rewinding ($O(Q^Q)$) & Stage B straight-line `P1` constraints:**
   - Today, `P1` suffers from **$O(Q^Q)$ multi-session rewinding** (no polynomial-time reduction for $Q = \omega(\log \lambda)$).
   - Stage B aims to make `P1` straight-line extractable via MLWE verifiable encryption of $(\mathbf{r}_i, \mathbf{m}_{\mathrm{priv},i})$ + `pk` context-binding (**0% `Sign`/`Verify` cost**), subject to two hard constraints:
     - **Nothing-up-my-sleeve CRS `pk_enc`:** Must be expanded from a public CRS hash (never Issuer-generated) so no real-world party holds `sk_enc` and issuer blindness holds (only the security reduction embeds a trapdoor).
     - **Malicious-prover noise budget & exact limb bounds:** A naive 2-limb MLWE ciphertext over $p = 12289$ is **insufficient**: `P1` only bounds $\|\mathbf{r}\|_2 \le 109$ and $\|\mathbf{m}_{\mathrm{priv}}\|_2 \le 91$, so a malicious prover can set $\|\mathbf{r}\|_\infty \le 109$ (not the honest Gaussian `15–20`) and $\|\mathbf{m}_{\mathrm{priv}}\|_\infty \le 91$ (not the honest nibble bound `8`), and maximize encryption randomness up to `P1`'s $\ell_2$ bound, overflowing $\Delta/2 \approx 409$. Stage B must therefore use either a **larger encryption modulus** or **smaller-base/binary limb decomposition with explicit per-limb range constraints** covering both $\mathbf{r}$ and $\mathbf{m}_{\mathrm{priv}}$ (e.g., [LNP22]-style verifiable encryption), accepting the resulting one-time issuance cost.
3. **Simulation-soundness of `P2` (Classical-ROM two-hybrid sketch vs. QROM gap):**
   - *Classical-ROM weak-SSE (**Open — proof sketch only, Stage B deliverable**):* Binding `epk` inside `ctx_P2` needs only *weak* SSE (forging on a fresh `(stmt*, ctx*) != (stmt_i, ctx_i)`). `P2` is **not** 4-round special-sound (Round 1 `R, R'` is a statistical Johnson–Lindenstrauss round; Rounds 2–3 `V, mu` are Schwartz–Zippel bad-challenge rounds; only **Round 4 `c`** is 2-special-sound), and it is a computational argument (M-SIS soundness + M-LWE HVZK over shared `A1, A2', B'`). The planned two-hybrid reduction separates:
     - *Hybrid 1 (M-LWE + patches `0004`/`0010`, no rewinding):* Replace real proofs from $\mathcal{O}_{\text{sim}}$ with HVZK-simulated proofs, which draw Rounds 1–3 honestly and **only program the RO at Round 4**.
     - *Hybrid 2 (Round-4-only rewinding + Rounds 1–3 union bound):* Because `ctx_P2` enters the initial digest `h_0` before commitment hashing, collision resistance of the chained 256-bit SHAKE128 transcript ($O(Q_H^2 / 2^{256})$ classical, where $Q_H$ is the RO query bound) ensures a forgery on `(stmt*, ctx*) != (stmt_i, ctx_i)` queries an unprogrammed Round-4 RO point. Rewinding **only Round 4 (`c`)** extracts an ABDLOP opening of `(tA1*, tB*)` (or an M-SIS solution on `(A1, A2')`), and a union bound over the adversary's $Q_H$ RO queries to Rounds 1–3 (`R, R'`, `V`, `mu`) ensures exact-$\ell_2$, binary, and linear soundness up to $Q_H(\varepsilon_{JL} + \varepsilon_V + \varepsilon_\mu)$ (tighter than $O(Q_H^4)$ tree extraction). *Strong* SSE (same `(stmt, ctx)`, $\pi^* \ne \pi_{\text{sim}}$) is not relied upon (see `ghint` malleability in §3.2 Caveat 5).
     - *Open Stage B proof obligations:* Adaptive $\mathcal{O}_{\text{sim}}$ RO-programming consistency and abort bounds on the rewound branch, invertibility of challenge differences $\bar{c} = c - c'$ in $R_q = \mathbb{Z}_q[X]/(X^{64}+1)$, and propagation of the $2B_1$ relaxed-extraction slack into JL/SZ and Falcon-512 forgery bounds.
   - *QROM SSE (**Open**):* Generic multi-round QROM measure-and-reprogram (Don–Fehr–Majenz, *The Measure-and-Reprogram Technique 2.0: Multi-Round Fiat-Shamir and More*, CRYPTO 2020, ePrint `2020/282`) incurs an $O(Q_H^{2\mu})$ loss—for `P2`'s $\mu = 4$ challenge rounds, ~$Q_H^8$ is vacuous for concrete parameters—and even with Round-4-only reprogramming, QROM round-by-round soundness of Rounds 1–3 remains open for LNP22. Achieving QROM extractability would require a straight-line compiler (e.g., CRS verifiable encryption / multi-round Fischlin/Unruh-style transforms, cf. *Straight-Line Knowledge Extraction for Multi-Round Protocols*, ePrint `2024/1724`), at substantial proof-size and compute cost. *(Note: Lean 4–verified Theorem 3.5 of `2026-3585.pdf` provides a drop-in CLT-free exact modular soundness theorem for `z3`'s 256-row $\mathrm{Bin}_1$ projection; see [PQIdemix Kestrel Feasibility §2.2](identity-pqidemix-kestrel-feasibility.md).)*
4. **Side-channel / constant-time status (*Implemented — constant-time-oriented; NOT end-to-end constant-time*):**
   - `internal/falcon512` implements Pornin's emulated-FP `FALCON_FPEMU` integer arithmetic, and `internal/lnp` uses branchless degree-13 `expNegUnit` (`< 2^-56` error), full-table AVX-512/generic `cdfScan155`, and branchless `dotFloat64`/`gaussian155`.
   - **Known gaps:** (a) `RejStandard`, `RejBimodal`, and `RejOnetime` (`internal/lnp/gaussian.go`) call Go stdlib `float64` `math.Log`/`math.Log1p`/`math.Exp` on secret-dependent inner products `<z, v>` (non-constant-time, 53-bit precision); (b) `internal/lnp/prove.go` short-circuits on `RejStandard` before `RejOnetime` and `l2SqrU128` norm checks (leaking via timing whether rejection occurred on witness `s1`, randomness `s2`, or norm bounds); (c) Go's `gc` compiler provides no constant-time codegen guarantee even for integer code; (d) **no `dudect` statistical timing-leak testing has been run yet** on `internal/lnp`, `internal/falcon512`, or `circl` ML-DSA-65.

---

## 4. Performance Diagnosis & Theoretical Ceilings

### 4.1 Why `lazer` Was Slow & How `pqidemix` Fixed It

*For the full Go/assembly kernel inventory and security invariants, see [PQIdemix Performance Evaluation §7](identity-pqidemix-performance-evaluation.md#7-summary-of-optimizations-and-security-invariants).*

| `lazer` `P2 PresVer` Sub-Step | `lazer` *(Ref.)* | % of `P2` | Verified Root Cause in `lazer` | Algorithmic & Runtime Fix in `pqidemix` *(Implemented)* |
|---|---:|---:|---|---|
| `_lnp_tbox_verify_sz_z3` | 29.07 ms | 40.3% | 256× AES key schedules + scalar `_brandom`; ~2.8M 50% branch mispredictions; `svR` L1D spill | 16-block AVX-512 VAES (`aes256CTRBlocksVAES`) + AES-NI fallback, non-escaping `RNG`, 16-row × 4-byte-unrolled AVX-512 bitmask accumulation (`szAcc4RowsBlockAVX512`), branchless tiled generic fallback on `arm64`/`purego` |
| `_lnp_tbox_verify_sz_z4` | 9.56 ms | 13.2% | Same `_brandom`/branch issues + dense `vRpol * oDs` poly muls | Direct Z4 contraction (`oDs_az1 = ODs * auto(z1)`, `268 → 14` dots) + `szAcc4RowsBlockAVX512` + `CRTAuto` (0-NTT automorphism) |
| Wrapper (`cbdc_p2_statement` + `set_statement` + SHAKE128) | 9.79 ms | 13.6% | Re-converting `A → Ds`, `polymat_redp(Ds)`, hashing 390 KB `Ds`, `polymat_auto(oDs)` per call | Shared read-only per-IPK `StmtCache` (`Ds`, `oDs`, `ODsT`, and pre-finalized SHAKE128 snapshot) |
| `lnp_quad_many_verify` *(incl. `lnp_quad_verify`: 5.33 ms)* | 11.04 ms | 15.3% | Per-poly `malloc`/`free`, unfactored quadratic SZ checks, 11–15 MB CRT matrices | Algebraic factorization of `quadManyVerify`, early `z21` norm check, division-free 2-prime Garner `CRTFromPoly2` (`p0InvModP1Mont` + `remPosQ`), lazy 104-bit `crtPolyDotIFMA`, 0-`DIVQ` `diagToCRTDispatch`, `CRTAuto`/`CRTSub`/`CRTAdd`, GC-immune `verifyScratchCh` |
| `sz_auto` (4.91) + `sz_l2` (3.72) + other `sz_*` (1.92) + decode (2.18) | 12.73 ms | 17.6% | Sparse-poly accumulator merges & bit-at-a-time decoding | Word-level 64-bit bitstream `Decoder` + `bits.TrailingZeros64` unary `Grandom3`, fused `nttInverseScaledIFMA` / `nttInverseScaledArm64`, Montgomery CRT reconstruction, `VZEROUPPER` after `circl` ML-DSA calls |
| **Subtotal `P2 PresVer`** | **72.19 ms** | **100.0%** | — | **~1.66 ms** |
| **+ `SoK` / ML-DSA-65 + DER** | **~11.6 ms** | — | `lazer` `SoK` verify (~15.2 KiB) | **~0.04 ms** (`DeserializeVerifier` + `ML-DSA-65.Verify`) |
| **Total cold `Verify`** | **83.8 ms** | — | — | **1.70 ms** *(34.2 KB, 10 allocs; ~49× faster than `lazer`)* |

- **`Sign` (`156.6 ms` → `0.437 ms`; `SpendSign` `0.527 ms`):** Replaced `lazer`'s `SoK` proof (~15.2 KiB) with FIPS 204 **ML-DSA-65** (`5,261 B` wire; lazy decrypt-expand-sign-wipe via `ephem.SignCheckedTo`), plus streaming `SignerInfo` JSON/base64 decoding (`68.2 µs`, 7.6 KB, 9 allocs).
- **`Identity` (`232–239 ms` → `9.26 ms`; M1 Max `arm64` Stage C3: `43.8 → 18.3 ms`, `2.39×`):** Eliminated `EqOpeningProve` (~72 ms), lowered `P2` rejection restarts from `~12.6×` to `~1.04×` (`z3/z4`) + `~3.96×` (`quadManyProveForP`, including `RejOnetime`'s `1/2` sign check), factored `g1Vec = r1 + R2*s + R2^T*s`, eliminated double-NTT of `sz[0..1].betaCol0/1` and 228 unnecessary mod-`Q` round-trips in `mulSparseR2ForP`/`R2^T*s`, applied 2-prime CRT in the `quad` loop (`w`, `BPrime*y21`), `CRTAuto`, 0-NTT `diagToCRTDispatch`, 16-row `szAcc4RowsBlock` + `remPosQ`, 16-block VAES, `cdfScan155AVX512`, and `proveP2ScratchCh` reuse (`75 allocs/op`).
- **`MatchIdentity` (`95.5 ms` → `1.68 ms`):** Same cold `P2` speedup plus SIMD-scanned canonical JSON/base64 decoding (`auditDecodeScratchCh`) and two pure-Go `OpeningVerify` calls accelerated by precomputed `p0`-NTT `AcomNTT` (`776 B`, `8 allocs/op`).

### 4.2 Speedup and Low-CV Feasibility

**Measured Sapphire Rapids hotspots (`go tool pprof`, `linux/amd64`):**
- **Cold `Verify` (`1.70 ms`):** `szAcc4RowsBlockAVX512` (~21%, near Sapphire Rapids's 2-per-cycle `VPADDQ`/`VPSUBQ` port-0/5 ALU ceiling), `crtPolyDotIFMA` (~15%, streaming 7.26 MB of 3-prime `PublicParams`/`ODs`), `nttForwardFromPolyIFMA` (~9%), `Grandom3` + `aes256CTRBlocksVAES` + `SHAKE128` + ML-DSA-65 verify (~25%), misc (`szAuto`, `CRTFromPoly2`, `DCompress`, ~30%).
- **Cold `Identity` (`9.26 ms`):** `gaussian155` / `berExp` / `expNegUnit` / `cdfSampler155` (~25–28% cum, scalar Go `berExp` + `expNegUnit` dominates), `crtPolyDotIFMA` (~14%), `nttForwardFromPolyIFMA` (~11%), `nttInverseScaledIFMA` (~5%), `szAcc4RowsBlockAVX512` + `dotFromBitsAVX512` + VAES (~9%).
- **Single-Use `Sign` (`437 µs`) / `SpendSign` (`527 µs`):** ~281 µs inside `cloudflare/circl`'s `mldsa65.SignTo` (1-way scalar Go `KeccakF1600` 27.5%, `invNttAVX2` 14.7%, `mulHatAVX2` 12.0%, `nttAVX2` 7.6%, poly ops ~26%), plus ~156 µs fixed AES-GCM decrypt + key-expand + `epk` check + wipe (and +68.2 µs `DeserializeSigner` + ~22 µs `DeserializeSignerNoProbe`/harness delta for `SpendSign`).

**Geometric CV Lower-Bound Approximation (*Projected*):**

For a single-threaded, single-lane rejection loop $T = T_{\text{fixed}} + \sum_{i=1}^N X_i$ with per-attempt acceptance probability $p$ and loop time share $\alpha_{\text{loop}}$, the Law of Total Variance yields an **approximate lower bound** $\text{CV}(T) \gtrsim \alpha_{\text{loop}}\sqrt{1-p}$ *(ignoring fixed-part variance, per-iteration variance, and ML-DSA's early-abort asymmetry on rejected iterations)*:
1. **`Sign` / `SpendSign` (FIPS 204 ML-DSA-65, $p \approx 0.195, \mathbb{E}[N] \approx 5.1 \implies \sqrt{1-p} \approx 89.7\%$):** With Single-Use fixed overhead (~156 µs in `Sign` + ~20 µs pre-loop `SignTo` setup; ~224 µs in `SpendSign`), $\alpha_{\text{loop}} \approx 0.60$ (`Sign`) / `0.50` (`SpendSign`), giving approximate floors of **~54%** and **~45%**—closely matching **Measured** 1w CVs of **56.3%** and **44.4%**.
2. **`Identity` (`Profile128` `P2`, `quad` loop $p_{12} \approx 0.2526 \implies \sqrt{1-p_{12}} \approx 86.5\%$):** Loop 1 (`z3/z4`, $E[N_{34}] \approx 1.041$) adds negligible variance; Loop 2 (`quad`, $E[N_{12}] \approx 3.96$) has $\alpha_{\text{loop}} \approx 0.51$, giving an approximate floor of **~44%**—matching **Measured** 1w CV of **45.5%**.
3. **Deterministic paths (`Verify`, `MatchIdentity`, `DeserializeSigner`):** Zero rejection loops (`3.2%–8.7%` CV at 1w). However, at 16–32 workers, SMT/allocator/scheduler contention causes short operations to exhibit sharp CV jumps (`DeserializeSigner`: `8.7% → 139.9%`; `Sign`: `56.3% → 95.2%`), whereas longer `Verify`/`MatchIdentity` stay at `3.0%–5.7%`.

**Tiered Path to Further Speedup & Low CV (*Projected* — preserving security):**

| Operation | Current Single-Use *(Measured, SPR)* | Tier 1 *(Bit-exact, zero wire/param change)* | Tier 2 *(Wire-compatible / local / optional `ephemAlgID`)* | Tier 3 *(Protocol / `Profile v2`)* |
|---|---|---|---|---|
| **Cold `Verify`** | **1.70 ms** *(19,169/s @ 32w)* | **~1.45–1.55 ms** via compact 2-prime `PublicParams` (`A1`/`A2Prime`/`BPrime`: 5.82 → 3.88 MB) + fused `crtPolyDot2IFMA`. *(2× 1t infeasible due to `szAcc4RowsBlockAVX512` port-0/5 ALU floor.)* | **~0.90–1.05 ms** (CV <8%) via adaptive 2-thread intra-call `VerifyP2` (`{Z3,Z4} ∥ {w1,f,z}`, disabled at high concurrency), or `VerifyBatch` *(amortizes L3 matrix reads across blocks; requires bisection DoS guard)*. | Dropping `nymRH` (`MaxCom = 1`) saves `P2` time, **but** pairing with verifier-side revocation adds a non-revocation proof that may offset the gain. |
| **Cold `Identity`** | **9.26 ms** *(3,374/s @ 32w)* | **~6.2–7.2 ms** via compact 2-prime `PublicParams` + AVX-512 `berExp`/`expNegUnit` in `PolyGrandom`. *(1-lane CV stays ~35–45%.)* | **~4.5–5.0 ms (stacked on Tier 1; ~6.3 ms standalone)**, CV ~15–22% via speculative `k=2..4` domain-separated parallel `quad` lanes *(wiping all losing lanes; tradeoff: burns `k×` CPU/bandwidth, lowering aggregate multi-worker throughput)*; or **<10 µs, CV <5%** on request path via `RecipientDataCache`. | Replacing `RejOnetime` (`Rej2=2`, fixed 50% reject) with `RejStandard` (`Rej2=1`) cuts restarts & CV (~15–18%), **but** raising `Log2Stdev2`/`KMSIS` to preserve ~135C/123Q M-SIS increases proof size and slows `Verify`. |
| **`SpendSign` / `Sign`** | **527 µs / 437 µs** *(47.1k / 55.7k/s @ 32w)* | **~320–350 µs / ~240–270 µs** (~1.6–1.7×) via custom Go-Asm FIPS 204 ML-DSA-65 (4/8-way AVX-512 `KeccakF1600` + AVX-512 NTT replacing `circl`'s scalar Keccak); **~2×+** only if ML-DSA key expansion is also vectorized. *(CV stays high.)* | **CV <10%** requires a non-rejection-loop `ephemAlgID` (e.g., Falcon-512 `0x03`, matching CA floor ~120C/109Q, ~0.2–0.3 ms Sign; requires emulated FP + `SHA-256(epk)` in `ctx_sig` + network-wide allowlist to avoid anonymity-set splitting). | Same as Tier 2 (`ephemAlgID` is already negotiated in v1 wire format). |

*Explicitly ruled out:* Cross-call `(y, w1)` precomputation and WOTS+ one-time signatures (catastrophic key recovery on process fork, retry, or state reuse).

---

## 5. Implementation Status, Backlog & Alternatives

### 5.1 Staged Implementation Roadmap

| Stage | Status | Summary of Outcomes |
|---|---|---|
| **Phase 0: Parameter & Codegen Gate** | **Done** | Generated `Profile128` parameters (`k=3, rho_cols=11, bnd_rho=41, DELTA=1.0036, kmsis=25, m2=76, log2(q)=51, ProofLen=38,722 B`) in `internal/lnp/params.go`, `params_p1.go`, and `internal/lnp/params/pqidemix_p{1,2}_params.py`. |
| **Stage A: `pqidemix` Protocol & Module** | **Done** | Created standalone `x/token/services/identity/pqidemix`, wired ML-DSA-65 (`ephemAlgID` allowlist), Option 1 key recovery, synchronized `KeyManager.Close()` secret wiping, `TestAliceKeyRecovery` / `TestAuditorCannotSign`, and nightly parser/subpackage fuzzers (now 17 targets). |
| **Stage C1–C2: Pure-Go + Asm Runtime** | **Done** | Ported `Verifier` and `User` (`P1`/`P2`) to pure Go + `amd64` AVX-512IFMA / AES-NI (`StmtCache`, bounded scratch pools) and moved `pqidemix` into `GO_MODULES` (`CGO_ENABLED=0`). |
| **Stage C3: VAES, `CRTAuto`, 2-Prime CRT & ARM64 NTT** | **Done** | Added 16-block VAES (`aes256CTRBlocksVAES`), 16-row tiled `szAcc4RowsBlockAVX512`, 0-NTT `CRTAuto`, division-free 2-prime CRT, `cdfScan155AVX512`, prover 2-prime CRT, and `arm64` NTT/INTT asm (`Verify` 2.46× and `Identity` 2.39× faster on M1 Max). |
| **Stage C4: Pure-Go Falcon-512 CA & `VerifyP1`** | **Done** | Ported Falcon-512 (`logn=9`, `FALCON_FPEMU`) keygen, hardened keypair check (`f*G - g*F = q` over $\mathbb{Z}$), and preimage sampling (`internal/falcon512`), added pure-Go `VerifyP1` (`internal/lnp/verify_p1.go`) and `anoncreds.Issuer`, merged `ca/` into `pqidemix`, removed all cgo/`liblazer.a` code, and enabled `amd64`+`arm64` `CGO_ENABLED=0` + `-race` CI. |
| **Stage C5: Single-Use Zero-Cache Refactor** | **Done** | Removed `presCache`, `epkCache`, and `signerInfoCache`; switched `Signer` to lazy decrypt-expand-sign-wipe (`ephem.SignCheckedTo`, zero cached keys); added streaming `SignerInfo` decode (`68.2 µs`, 7.6 KB) and 64-shard `secretShards`; isolated 256-entry `MatchIdentity` dedup in `zkatsnark`. |
| **Stage B: Formal Security & Side-Channel Gate** | **Open** | 1. Design & implement straight-line extractable `P1` (CRS `pk_enc` + malicious-prover-safe verifiable encryption, 0% `Verify` cost).<br>2. Write formal fixed-`c0` $\text{NTRU-ISIS}^{\mathcal{O}}$ and classical-ROM weak-SSE (`P2`) proofs.<br>3. Decide whether `Profile256-F1024` (Falcon-1024, `228C/207Q` $2\beta$ diff) is required. |

### 5.2 Post-Stage-C Backlog

Items intentionally deferred while keeping `ProtocolVersionV1` wire formats forward-compatible:

1. **Verifier-Side Anonymous Revocation:** Attach an optional HVZK `revocationProof` (e.g., epoch-based accumulator or Merkle non-revocation proof via `Dachshund + Pack` / LaBRADOR, or short-lived epoch-refreshed credentials) so token nodes enforce revocation directly without relying on Auditor-side `sig.NymRH` binding; include `revocationEpoch`/`revocationRoot` in `ctx_P2`. *(Kestrel is excluded unless an HVZK variant is developed.)*
2. **High-Security Profile (`Profile256-F1024`, `profileID = 0x02`):** Upgrade Issuer CA to **Falcon-1024** (~266C / 241Q single, **228C / 207Q** $2\beta$ diff), paired with `k=4, rho_cols=14`, `DELTA=1.0032`, **ML-DSA-87** (NIST L5), profile-aware `PubKeyLen` (`1,793 B`), and raised JSON caps (>128 KiB).
3. **Recovery-Custodian `EncOpeningEID` (Option 2):** Encrypt `opening_eid` to an independent recovery key/custodian alongside a lightweight linear Schnorr `EIDProof` (< 0.5 ms) for deployments requiring malicious-Issuer unstealability or lacking Auditor `sig.NymRH` enforcement.
4. **Transaction-Level `pres` Amortization:** Send `pres` once per transaction when multiple inputs/signatures share a pseudonym, reducing marginal signatures to ML-DSA-65 only (~3.3 KiB, 0.038 ms verify).
5. **Formal Review, Constant-Time Hardening, `dudect` & QROM Tracking:** Commission/publish an external review of the fixed-`c0` $\text{NTRU-ISIS}^{\mathcal{O}}$ and classical-ROM weak-SSE (`P2`) reductions; replace `float64` `math.Log`/`math.Exp` in `Rej*` with 128-bit fixed-point arithmetic; remove the `prove.go` `RejStandard` short-circuit timing oracle; add automated `dudect` CI gating for `internal/lnp` and `internal/falcon512`; and track QROM multi-round straight-line extraction (*Straight-Line Knowledge Extraction for Multi-Round Protocols*, ePrint `2024/1724`; *Provably-Secure NIZKs From Multi-Round Oracle Proofs*, ePrint `2026/1167`).
6. **Panurus Core & Operations:** Reserve a distinct `IdentityType` in core Panurus (`token/driver/wallet.go`), wire `nwo` integration topology and SKI cleanup provider, measure AVX2-only `amd64` / `purego` baselines, and add HSM/KMS backing + `mlock` for the offline Falcon CA key.

---

## Appendix: Alternatives Evaluated & Ruled Out

- **LaBRADOR (`lazer-crypto/labrador` `c1ae0e6`, `Dachshund + Pack`, `zk=1`, `LOGQ=38`):** Measured on Sapphire Rapids at **120.24 KiB, 1,360 ms prove, 670 ms verify** for single `P2` (**~147× slower to prove and ~394× slower to verify** than current `pqidemix`, and 6–8× slower even than historical `lazer`; hard AVX-512 dependency; `LOGQ=32`/`36` fail Falcon's norm bound). Only suitable for much larger witnesses (e.g., Merkle revocation trees).
- **Kestrel / Peregrine (Lattice Folding):** Evaluated in [PQIdemix Kestrel Feasibility](identity-pqidemix-kestrel-feasibility.md). Strictly worse for single-credential `P2` ($M = 4{,}288$ coefficients; larger 48–78 KiB proofs and slower) and **provides zero HVZK**, ruling it out for both `P2` and anonymous revocation proofs unless an HVZK variant is invented. *(Two narrow takeaways apply: Lean 4–verified Theorem 3.5 for `z3` in Stage B, and an optional `arm64` 4-byte LUT transpose.)*
- **Option B1 (One-Time Revealed-Tag Linear-Only Credential):** Projected **~0.5–1.5 ms cold `Verify`**, but requires periodic Issuer re-contact to replenish one-time credential pools—violating Panurus's single-issuance Idemix reference model.
