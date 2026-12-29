# Few-Millisecond, High-Security Post-Quantum Anonymous Credentials for Panurus

**Status:** Implemented (Stage C4 — 100% pure-Go + Go-Asm module in `GO_MODULES`, `CGO_ENABLED=0`, including pure-Go constant-time `FALCON_FPEMU` Falcon-512 CA & `P1` verifier in `x/token/services/identity/pqidemix/ca`, AVX-512IFMA/VAES on `amd64`, and NTT/INTT asm on `arm64`; Stage B formal/straight-line `P1` work remains open)  
**Target module:** `x/token/services/identity/pqidemix` *(100% pure-Go + Go-Asm module; replaces the former cgo `lazer` baseline)*  
**Related documentation:** [PQIdemix Performance Evaluation](identity-pqidemix-performance-evaluation.md) · [PQIdemix Kestrel Feasibility](identity-pqidemix-kestrel-feasibility.md)

> **Epistemic convention:** Throughout this report, figures are explicitly tagged as **Measured** (empirically timed on Intel Xeon Sapphire Rapids AVX-512IFMA), **Implemented** (verified in `x/token/services/identity/pqidemix`), **Projected** (analytical extrapolations for future backlog items), or **Open / Assumed** (unproven cryptographic assumptions or unverified Panurus core behaviors).

**Core requirements:**

1. **Idemix operational model:** Alice interacts **once** with the issuer to obtain one credential, then generates **unlimited** unlinkable pseudonyms and spends without contacting the issuer again (unless revoked or key lost).
2. **Few-millisecond `Sign` and `Verify` latency** (wire/proof size matters less in Panurus).
3. **Alice key recovery:** If Alice loses her wallet key, she obtains a new credential (with a new revocation handle `rh'`) for the **same `EID`** and spends her existing tokens owned by `nymEID`.
4. **Revocation compatibility:** Carry the current revocation-handle (`RH`) model—the auditor extracts `RH` from `AuditInfo` and checks it against a revocation list (with explicit spend-binding prerequisites documented in [§3.2](#32-alice-key-recovery-revocation-and-trust-tradeoffs)), while keeping the identity/presentation extensible for an optional verifier-side revocation proof in the future.
5. **Honest PQ security & pure-Go runtime:** Build `pqidemix` (including its offline Falcon-512 Issuer CA in `x/token/services/identity/pqidemix/ca`) as a single standalone pure-Go + Go-Asm module (`CGO_ENABLED=0`) independent from `lazer`.

---

## 1. Executive Summary

### 1.1 Performance & Security Overview

*Measured on **Intel Xeon Processor (Sapphire Rapids)** (32 logical CPUs: 2 sockets × 8 cores × 2 SMT, AVX-512IFMA + VAES, Go 1.27.5 `linux/amd64`, `CGO_ENABLED=0`). See [PQIdemix Performance Evaluation](identity-pqidemix-performance-evaluation.md) for the full Stage C3 `1 → 32` worker-scaling sweep, regenerated scaling plot, and comparison against classical `idemix` (`BLS12_381_BBS_GURVY`).*

| Metric (Intel Xeon Sapphire Rapids, AVX-512IFMA + VAES) | `lazer` Baseline *(Measured)* | **`pqidemix` Single-Use** *(Measured, 1-thread `testing.B`)* | **`pqidemix` Single-Use 32-Worker Throughput** *(Measured)* | Speedup vs `lazer` |
|---|---:|---:|---:|---:|
| **`SpendSign`** *(cold `DeserializeSignerNoProbe` + 1× `Sign` — real UTXO spend)* | **156.6 ms** | **0.527 ms** *(527 µs, 140 KB, 18 allocs)* | **47,140/s** *(P50 494 µs, CV 44.4%/52.1%/93.5%)* | **297×** |
| **`Sign(msg)`** *(ML-DSA-65, lazy decrypt-expand-sign-wipe, no cached key)* | **156.6 ms** | **0.437 ms** *(437 µs, 133 KB, 9 allocs)* | **55,667/s** *(P50 406 µs, CV 56.3%/58.6%/95.2%)* | **358×** |
| **`DeserializeSigner`** *(cold streaming JSON/base64 + AES-GCM check, no `siCache`)* | — | **0.0682 ms** *(68.2 µs, 7.6 KB, 9 allocs)* | **459,436/s** *(30.5× scaling, P50 66.3 µs, P95 74.2 µs)* | — |
| **`Verify(msg, sig)`** *(cold `DeserializeVerifier` + `Verify` — normal one-time nym)* | **83.8 ms** | **1.70 ms** *(34.2 KB, 10 allocs)* | **19,169/s** *(32.8× scaling, P50 1.65 ms, CV 3.2%/6.3%/5.7%)* | **49.2×** |
| **`Identity()`** *(fresh unlinkable nym, off signing path)* | **232–239 ms** | **9.26 ms** *(490 KB, 75 allocs; 1w P50 7.80 ms)* | **3,374/s** *(31.1× scaling, P50 8.12 ms, CV 45.5%/43.9%/43.3%)* | **25.0–25.8×** |
| **`MatchIdentity()`** *(cold `P2`, auditor)* | **95.5 ms** | **1.68 ms** *(776 B, 8 allocs)* | **19,692/s** *(31.7× scaling, P50 1.61 ms, CV 4.1%/2.8%/3.0%)* | **56.7×** |
| **Issuer interactions** | **Once** (unlimited reuse) | **Once** (unlimited reuse) | — | — |
| **Alice key recovery (same EID, new RH)** | **Broken** | **Supported** *(Option 1 — see [§3.2](#32-alice-key-recovery-revocation-and-trust-tradeoffs) caveats)* | — | — |
| **Global security floor (core-SVP, Falcon-512 CA)** | **78C / 71Q** *(nym binding)* | **~120C / 109Q** *(single-forgery $\text{NTRU-ISIS}^{\mathcal{O}}$)* / **~96C / 87Q** *(non-interactive $2\beta$ diff)*; Stage B removes $O(Q^Q)$ `P1` rewinding *(classical-ROM SSE assumed; QROM open)* | — | — |
| **Signature wire size** *(ML-DSA-65 + `P2`)* | 52.1 KiB | **~43.3 KiB** *(38,722 B `P2` + 5,261 B ML-DSA-65 + 337 B `nymRH` + DER)* | — | **17% smaller** |

!!! warning "Critical caveats on the summary numbers"
    1. **Single-use pseudonym & single-verify model (no `pqidemix` caches):** Panurus's unlinkable model uses **one fresh pseudonym (`nymEID`) per UTXO/spend**. `pqidemix` keeps **zero** pseudonym, presentation, EPK, or `SignerInfo` caches (`presCache`, `epkCache`, and `siCache` were removed), and `Signer` caches no private keys. During `zkatsnark` validation (`validator_transfer_sig.go`), Endorsers execute `GetOwnerVerifier` (`DeserializeVerifier`, syntactic 337 B check ~50 ns) + `Verifier.Verify` (**1.70 ms** single-threaded / **19,169/s** on 32 workers, **32.8× scaling**, **5.7% CV** — zero cache overhead and no CV spike), while Owners pay the 1-shot `SpendSign` cost (**0.527 ms** single-threaded / **47,140/s** on 32 workers) on every spend. See [PQIdemix Performance Evaluation](identity-pqidemix-performance-evaluation.md#3-comparison-vs-classical-idemix-and-baseline) for the exact discrepancy breakdown against the earlier Stage C3 cached benchmarks.
    2. **Inherent geometric CV on `Sign` and `Identity`:** Both FIPS 204 ML-DSA-65 (`Sign`: $p \approx 0.195 \implies \text{CV}_{\text{loop}} = \sqrt{1-p} \approx 89.7\%$) and `Profile128` `P2` (`Identity`: `quad` loop $p_{12} \approx 0.253 \implies \text{CV}_{\text{loop}} \approx 86.5\%$) have **mathematically unavoidable geometric rejection-sampling variance** in single-threaded, single-lane execution (see [§2.3](#23-2x-speedup-and-low-cv-feasibility-analysis-amdahls-law-cv-floors-and-tiered-roadmap)). Only deterministic paths (`VerifyCold`, `MatchIdentityCold`, `MatchIdentityCached`) have single-digit CV (`1.6%–7.0%` at `1w–16w`).
    3. **Security floor honesty & why `Profile192` was dropped:** Claiming ≥156C / ≥142Q while the Issuer CA is Falcon-512 is an internal contradiction. Even on Falcon-512, `~120C / 109Q` requires an unwritten interactive $\text{NTRU-ISIS}^{\mathcal{O}}$ reduction (single-forgery bound), whereas non-interactive $2\beta$ kernel subtraction drops to **`~96C / 87Q`** (below NIST L1), and `P1` still has $O(Q^Q)$ multi-session rewinding until Stage B ([§5](#5-open-issue-1-formal-unforgeability-of-fixed-c0)). Deployments requiring ≥128-bit PQ security without interactive single-forgery assumptions must upgrade the Issuer CA to **Falcon-1024** (`Profile256-F1024`: ~266C / 241Q single, **228C / 207Q** even under $2\beta$ diff; doubles credential rows `8 → 16` and makes `P2` ~1.7–2.0× slower; see [§7](#7-future-iterations-post-stage-c-backlog)).

### 1.2 Protocol Description

The scheme is a **post-quantum, Idemix-equivalent anonymous credential system** built from three lattice primitives:

1. **Blind Falcon-512 Credential (One-Time Issuance):** Alice holds five 32-byte attributes: a hidden wallet secret `usk`, plus issuer-verified hashes of `OU`, `EID` (enrollment ID), `RH` (revocation handle), and `role`. Alice commits to them as $\mathbf{t} = \mathbf{A}_r\mathbf{r} + \mathbf{A}_m\mathbf{m}$ with a zero-knowledge proof `P1` and sends $(\mathbf{t}, P_1)$ to the offline Issuer CA (`pqidemix/ca`). The Issuer verifies `P1`, picks a random binary vector $\boldsymbol\tau$, and samples a **Falcon-512** preimage $(\mathbf{s}_1, \mathbf{s}_2)$ of $\mathbf{t} + \mathbf{A}_\tau\boldsymbol\tau + \mathbf{c}_0$ (where $\mathbf{c}_0$ is a public non-zero target derived from the issuer public key). Alice never needs to contact the Issuer again.
2. **Pseudonymous Identity & Presentation (`P2`, Off the Signing Path):** Whenever Alice needs a fresh unlinkable identity (pre-generated in Panurus's `RecipientDataCache`), her wallet creates:
   - Two hardened Ajtai commitments (`k = 3`, `rho_cols = 11`, $\boldsymbol\rho \leftarrow U([-2, 2])$, `bnd_rho = 41`, ~141C/128Q binding & ~142C/129Q computational hiding): `nymEID` (337 B, **the on-ledger token owner identity**) and `nymRH` (337 B, committing to `RH`).
   - A fresh **ephemeral ML-DSA-65 (FIPS 204)** signing keypair `(esk, epk)`.
   - A single zero-knowledge presentation `P2` proving Alice holds a valid Falcon-512 credential from the Issuer whose `EID` and `RH` match `nymEID` and `nymRH`, **cryptographically bound to `epk`** via Fiat–Shamir context `ctx_P2`.
3. **Sub-Millisecond Signing (`ML-DSA-65`) & Fast Verification:**
   - **Signing (`0.281 ms`):** Alice signs the transaction message directly with the ephemeral `esk` (`ML-DSA-65`), writing the signature directly into the tail of a pre-encoded canonical DER prefix (`{profileID, ephemAlgID, epk, nymRH, pres, ephemSig}`)—completely eliminating `lazer`'s 156.6 ms `SoK` proof.
   - **Verification (`1.69 ms` cold; `68.7 µs` cached):** A token verifier checks `ML-DSA-65.Verify(epk, msg, ephemSig)`, then checks `P2` against `(ipk, nymEID, nymRH, epk)` (or hits its bounded verifier-local `pres` sharded CLOCK cache).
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

    Note over W: 2. Identity() — Off Signing Path (8.89 ms, RecipientDataCache)
    W->>W: Fresh ML-DSA-65 (esk, epk), nymEID, nymRH, and P2 bound to epk
    W->>V: Publish owner identity = nymEID (337 B)
    W->>A: AuditInfo = {version, profileID, ephemAlgID, eid, rh, nymEID, nymRH, opening_eid, opening_rh, epk, pres}

    Note over W,V: 3. Spend / Sign (0.281 ms) & Verify (1.69 ms cold / 68.7 us cached)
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
4. **Spending (`Sign` → `Verify`):** Alice loads `SignerInfo` from `IdentityStore`, decrypts `esk`, signs the spend in `0.281 ms`, and token nodes verify the signature (`1.69 ms` cold, `68.7 µs` cached).
5. **Key Loss & Recovery (`Identity(ctx, oldAuditInfo)`):** If Alice loses her wallet/device, her old `RH` is revoked and the Issuer issues a **new credential `cred'`** for the **same `EID`** (with a new `usk'` and a fresh `RH'`). Obtaining `oldAuditInfo` for her unspent tokens from a wallet backup, vault, sender, or the Auditor, Alice calls `Identity(ctx, oldAuditInfo)` to mint a fresh `(esk', epk')`, a fresh `nymRH'` (for `RH'`), a new `pres'`, and a new `AuditInfo'` bound to the **exact same `nymEID`**, stores `SignerInfo` in her (fresh or upsert-capable) `IdentityStore`, and spends her existing token (presenting `AuditInfo'` to the Auditor so `nymRH'` is audited against `RH'`).

```mermaid
flowchart LR
    E["1. Enrollment\n(Once with Issuer CA)\ncred on (usk, EID, RH)"]
    P["2. Identity()\nFresh nymEID (337 B)\n+ (esk, epk) + P2"]
    R["3. Receive & Audit\nToken owned by nymEID\nAuditor checks EID & RH"]
    S["4. Spend\nSign with esk (0.281 ms)\nVerify epk + P2 (1.69 ms cold)"]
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
- **ML-DSA-65 (FIPS 204, NIST L3, ~180C/165Q — Default, Measured):** `KeyGen` **0.143 ms**, **`Sign` 0.281 ms** *(end-to-end `pqidemix` `Sign` using pre-encoded canonical DER prefix + `SignTo`, 4 allocs)*, **`Verify` 0.038 ms** *(raw ML-DSA check; `68.7 µs` end-to-end cached `pqidemix` `Verify`)*, wire `1,952 + 3,309 = 5,261 B`.
- **ML-DSA-44 (FIPS 204, NIST L2, ~123C/112Q — Optional):** wire `1,312 + 2,420 = 3,732 B` *(an earlier `0.491 ms` figure was not apples-to-apples with cached-key ML-DSA-65 and is omitted until re-measured under the same harness)*.
- **Wire size:** Replacing `SoK` (~15.2 KiB) with `ML-DSA-65` (5.26 KiB) while hardening `P2` to `Profile128` (`ProofLen = 38,722 B`, up from `36.9 KiB`) yields a net signature size of **`~43.3 KiB`** (`~44.3 KB`).

### 2.2 Root-Cause Breakdown of `lazer` `P2 PresVer` (**72.19 ms**) → `pqidemix` Stage C3 (**1.69 ms**)

| Sub-step of `lazer` `P2 PresVer` | `lazer` *(Measured)* | % | Verified Root Cause in `lazer` | How `pqidemix` Stage C3 Eliminated It *(Implemented)* |
|---|---:|---:|---|---|
| `_lnp_tbox_verify_sz_z3` | **29.07 ms** | 40.3% | 256× AES key schedules + scalar `_brandom`; ~2.8M 50% branch mispredictions; `svR` L1D spill | 16-block AVX-512 VAES (`aes256CTRBlocksVAES`) + AES-NI fallback, non-escaping `RNG`, 16-row × 4-byte-unrolled AVX-512 bitmask accumulation (`szAcc4RowsBlockAVX512`), branchless tiled generic fallback on `arm64`/`purego` |
| `_lnp_tbox_verify_sz_z4` | **9.56 ms** | 13.2% | Same `_brandom`/branch issues + dense `vRpol * oDs` poly muls | Direct Z4 contraction (`oDs_az1 = ODs * auto(z1)`, 268 → 14 dots) + `szAcc4RowsBlockAVX512` + `CRTAuto` (0-NTT automorphism) |
| Wrapper (`cbdc_p2_statement` + `set_statement` + SHAKE128) | **9.79 ms** | 13.6% | Re-converting `A → Ds`, `polymat_redp(Ds)`, hashing 390 KB `Ds`, `polymat_auto(oDs)` per call | Shared read-only per-IPK `StmtCache` (`Ds`, `oDs`, `ODsT`, and pre-finalized SHAKE128 snapshot) |
| `lnp_quad_many_verify` *(incl. `lnp_quad_verify`: 5.33 ms)* | **11.04 ms** | 15.3% | Per-poly `malloc`/`free`, unfactored quadratic SZ checks, 11–15 MB CRT matrices | Algebraic factorization of `quadManyVerify`, early `z21` norm check, division-free 2-prime Garner `CRTFromPoly2` (`p0InvModP1Mont` + `remPosQ`), lazy 104-bit `crtPolyDotIFMA`, 0-`DIVQ` `diagToCRTDispatch`, `CRTAuto`/`CRTSub`/`CRTAdd`, GC-immune `verifyScratchCh` |
| `sz_auto` (4.91) + `sz_l2` (3.72) + other `sz_*` (1.92) + decode (2.18) | **12.73 ms** | 17.6% | Sparse-poly accumulator merges & bit-at-a-time decoding | Word-level 64-bit bitstream `Decoder` + `bits.TrailingZeros64` unary `Grandom3`, fused `nttInverseScaledIFMA` / `nttInverseScaledArm64`, Montgomery CRT reconstruction, `VZEROUPPER` after ML-DSA calls |
| **Total cold `Verify`** *(incl. ML-DSA-65 + DER)* | **83.8 ms** *(72.19 ms `P2` + 12 ms `SoK`)* | 100% | — | **1.69 ms** *(33.8 KB, 8 allocs; **49.6×** faster than `lazer`)* |

- **`Identity()` (`232–239 ms` → `8.89 ms` on Sapphire Rapids; `43.8 → 18.3 ms` `2.39×` on Apple M1 Max `arm64`):** Eliminated `EqOpeningProve` (~72 ms), reduced `P2` rejection restarts from `~12.6×` to **`~1.04×` (`z3/z4`) + `~3.96×` (`quadManyProveForP`, including `RejOnetime`'s `1/2` half-space check)**, factored `g1Vec = r1 + R2*s + R2^T*s`, eliminated double-NTT of `sz[0..1].betaCol0/1` and 228 unnecessary mod-`Q` round-trips in `mulSparseR2ForP`/`R2^T*s`, applied 2-prime CRT in the `quad` loop (`w`, `BPrime*y21`), `CRTAuto`, 0-NTT `diagToCRTDispatch`, 16-row `szAcc4RowsBlock` + `remPosQ`, 16-block VAES, constant-time AVX-512 `cdfScan155AVX512`, branchless `dotFloat64`/`gaussian155`/`RejOnetime`, and `proveP2ScratchCh` reuse (`78 allocs/op`).
- **`MatchIdentity()` (`95.5 ms` → `1.61 ms` cold / `84.9 µs` cached):** Cold `MatchIdentity()` reaches **19,668/s** on 32 workers with **4.2% CV**. On a `pres` cache hit, `MatchIdentity()` executes SIMD-scanned canonical JSON/base64 decoding (`auditDecodeScratchCh`) and two pure-Go `OpeningVerify` calls accelerated by precomputed `p0`-NTT `AcomNTT`, taking **84.9 µs** (`272 B`, `5 allocs`; **366,980/s** on 32 workers).

### 2.3 2x Speedup and Low-CV Feasibility Analysis (Amdahl's Law, CV Floors, and Tiered Roadmap)

To evaluate whether cold `Identity()`, `Sign(msg)`, and cold `Verify(msg, sig)` can be **doubled again** from Stage C2 (`10.3–11.6 ms`, `285 µs`, `2.22 ms`) while keeping **low CV** and **strictly preserving security**, we profiled Stage C3 directly on Sapphire Rapids (`amd64`) and applied Amdahl's Law and exact rejection-sampling variance bounds.

**Empirically Measured Sapphire Rapids Stage C3 Hotspots (`go tool pprof`, `linux/amd64`):**

- **Cold `Verify` (`1.69 ms`, 1.31× over Stage C2):** `szAcc4RowsBlockAVX512` (~21%, near Sapphire Rapids's 2-per-cycle `VPADDQ`/`VPSUBQ` port-0/5 ceiling), `crtPolyDotIFMA` (~15%, streaming 7.26 MB of 3-prime `PublicParams`/`ODs`), `nttForwardFromPolyIFMA` (~9%), `Grandom3` + `aes256CTRBlocksVAES` + `SHAKE128` + ML-DSA-65 verify (~25%), misc (`szAuto`, `CRTFromPoly2`, `DCompress`, ~30%).
- **Cold `Identity` (`8.89 ms`, 1.16–1.30× over Stage C2):** `gaussian155` / `berExp` / `expNegUnit` / `cdfSampler155` (~25–28% cum, scalar Go `berExp` + `expNegUnit` dominates), `crtPolyDotIFMA` (~14%), `nttForwardFromPolyIFMA` (~11%), `nttInverseScaledIFMA` (~5%), `szAcc4RowsBlockAVX512` + `dotFromBitsAVX512` + VAES (~9%).
- **`Sign(msg)` (`281 µs`, 1.01× over Stage C2):** **~96%** is inside `cloudflare/circl`'s `mldsa65.SignTo` (`KeccakF1600` 1-way scalar Go 27.5%, `invNttAVX2` 14.7%, `mulHatAVX2` 12.0%, `nttAVX2` 7.6%, poly ops ~26%).

**Proven Mathematical CV Lower Bounds (*Analytical-Bound*):**

For any single-threaded, single-lane rejection-sampling loop with per-attempt acceptance probability $p$ and loop runtime fraction $\alpha_{\text{loop}}$, the attempt count $N \sim \text{Geometric}(p)$ has $\text{CV}(N) = \sqrt{1-p}$ and end-to-end $\text{CV}(T) = \alpha_{\text{loop}}\sqrt{1-p}$:

1. **`Sign(msg)` (FIPS 204 ML-DSA-65):** $p \approx 0.195$ ($\mathbb{E}[N] \approx 5.1$) $\implies \text{CV}(N) = \mathbf{89.7\%}$. With $\alpha_{\text{loop}} \approx 0.90$, the **exact single-lane CV floor is ~80%** (matching our **Measured** 1w CV of **81.0%**). **No single-threaded, single-lane FIPS 204 ML-DSA-65 implementation can achieve `<20%` CV** without throughput-destroying constant-iteration padding.
2. **`Identity()` (`Profile128` `P2`):** Loop 1 (`z3/z4`) has $E[N_{34}] = M_3 M_4 \approx 1.041\times$ (negligible variance); Loop 2 (`quadManyProveForP`) has $E[N_{12}] = M_1 \cdot (2 M_2) = 1.8384 \times 2.1534 \approx \mathbf{3.96\times}$ ($p_{12} \approx 0.2526 \implies \text{CV}(N_{12}) = \mathbf{86.5\%}$). With $\alpha_{\text{loop}} \approx 0.51$, the **single-lane CV floor is ~44%** (matching our **Measured** 1w CV of **44.2%**).
3. **`VerifyCold` / `MatchIdentityCold`:** Completely deterministic (no rejection loop) $\implies$ **CV 2.2%–5.4%** at `1w–16w`.

**Tiered Path to Full 2× Speedup & Low CV (Preserving Security):**

| Operation | Stage C2 → **Stage C3 *(Measured, SPR)*** | **Remaining Tier 1 Ceiling** *(Bit-exact, zero wire/param change — Projected)* | **Tier 2** *(Wire-compatible / local / optional `ephemAlgID` — Projected)* | **Tier 3** *(Protocol / `Profile v2` — Projected)* |
|---|---|---|---|---|
| **Cold `Verify`** | 2.22 → **1.69 ms** (**1.31×**; `arm64`: 11.5 → **4.67 ms**, **2.46×**) | **~1.45–1.55 ms** via compact 2-prime `PublicParams` (`A1`/`A2Prime`/`BPrime`: 5.82 → 3.88 MB) + fused `crtPolyDot2IFMA`. *(2× 1-thread infeasible in Tier 1 due to `szAcc4RowsBlockAVX512` port-0/5 ALU floor.)* | **~0.90–1.05 ms** (**>2.1×**, CV <8%) via adaptive 2-thread intra-call `VerifyP2` (`{Z3,Z4} ∥ {w1,f,z}`, disabled at high concurrency); or `VerifyBatch` (amortizes L3 matrix reads across blocks, requires bisection DoS guard). | **≤1.0 ms** via `MaxCom = 1` (paired with verifier-side epoch revocation, [§7 #1](#7-future-iterations-post-stage-c-backlog)). |
| **Cold `Identity()`** | 10.3–11.6 → **8.89 ms** (**1.16–1.30×**; `arm64`: 43.8 → **18.3 ms**, **2.39×**) | **~6.0–7.0 ms** via compact 2-prime `PublicParams` + AVX-512 `berExp`/`expNegUnit` in `PolyGrandom`. *(CV stays ~35–45% in 1-lane Tier 1.)* | **~4.2–4.8 ms** (**>2.2×**) & **CV ~13–22%** via speculative parallel `quad` (`k=2..4` domain-separated lanes, wiping all losing lanes); or **<10 µs, CV <5%** on request path via Panurus `RecipientDataCache`. | **~5.0–5.5 ms, CV ~15–18%** by replacing `RejOnetime` (`Rej2=2`, fixed 50% reject) with `RejStandard` (`Rej2=1`) + adjusted `Log2Stdev2`/`KMSIS` to preserve ~135C/123Q M-SIS. |
| **`Sign(msg)`** | 285 → **281 µs** (`99,032/s` on 32w) | **~85–120 µs** (**2.4–3.3×**) via custom Go-Asm FIPS 204 ML-DSA-65 (4/8-way AVX-512 `KeccakF1600` + AVX-512 NTT replacing `circl`'s scalar Keccak). *(CV stays ~78–82%.)* | **CV <5–10%** requires a non-rejection-loop `ephemAlgID` (e.g., **Falcon-512** `0x03`, matching CA floor ~120C/109Q, ~0.2–0.3 ms Sign, requires constant-time emulated FP + `SHA-256(epk)` in `ctx_sig` + network-wide allowlist to avoid anonymity-set splitting). *(Cross-call `(y,w1)` precomputation and WOTS+ OTS are **explicitly ruled out** due to catastrophic key recovery on fork/retry/reuse.)* | Same as Tier 2 (`ephemAlgID` is already negotiated in v1 wire format). |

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
- `pqidemix` is an independent pure-Go module (`github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix`) with its own clean `ProtocolVersionV1` wire formats and no legacy v1→v2 migration overhead.

**Unified `P2` context (length-prefixed `uint32` BE for variable fields):**

$$\texttt{ctx}_{P2} = \texttt{"panurus/pqidemix/id/v1"} \;\Vert\; \text{byte}(\texttt{profileID}) \;\Vert\; \text{byte}(\texttt{ephemAlgID}) \;\Vert\; \text{SHA-256}(\texttt{ipk}) \;\Vert\; \text{len}_{32}(\texttt{nymEID}) \Vert \texttt{nymEID} \;\Vert\; \text{len}_{32}(\texttt{nymRH}) \Vert \texttt{nymRH} \;\Vert\; \text{len}_{32}(\texttt{epk}) \Vert \texttt{epk}$$

**Ephemeral signature context (`89 B <= 255 B` for FIPS 204 ML-DSA `ctx`):**

$$\texttt{ctx}_{\text{sig}} = \texttt{"panurus/pqidemix/sig/v1"} \;\Vert\; \text{byte}(\texttt{profileID}) \;\Vert\; \text{byte}(\texttt{ephemAlgID}) \;\Vert\; \text{SHA-256}(\texttt{ipk}) \;\Vert\; \text{SHA-256}(\texttt{nymEID} \Vert \texttt{nymRH})$$

Passed natively via FIPS 204 ML-DSA `ctx` (ML-DSA internally hashes `tr = H(epk)` into `mu`, binding `epk`).

**Wire objects (all strictly canonical, bounded, exact-consumption decoded):**

- **Identity:** `nymEID` (**337 B** for `k=3`), wrapped in `TypedIdentity`.
- **Signature (canonical ASN.1 DER):** `{profileID int, ephemAlgID int, epk, nymRH, pres, ephemSig}` (zero-copy canonical DER decoder `unmarshalSignatureInto` rejects non-canonical lengths, trailing bytes, and unknown IDs, validates exact `epk`/`ephemSig` byte lengths per `ephemAlgID`, and bounds input by `maxSignatureLen = MaxLenPres() + maxNymLen + maxEphemWireLen + 128`).
- **AuditInfo (canonical JSON):** `{version: 1, profile_id, ephem_alg_id, eid, rh, nym_eid, nym_rh, opening_eid, opening_rh, epk, pres}` (`version == 1` required; bounded by `maxAuditInfoLen = 128 KiB`; `DeserializeAuditInfo` validates known `profile_id`/`ephem_alg_id` values and exact per-algorithm `epk` byte lengths, and `auditMatcher.Match` enforces the verifier's configured `ephemAlgID` allowlist).
- **SignerInfo (canonical JSON):** `{version: 1, profile_id, ephem_alg_id, enc_esk, epk, nym_rh, pres}` (`signerInfoADDomain = "panurus/pqidemix/signerinfo/ad/v1"`, using **length-prefixed** `len_32` framing over `(nymEID, profile_id, ephem_alg_id, epk, nym_rh, pres)`; bounded by `maxSignerInfoLen = 128 KiB`; `enc_esk` = 32 B ML-DSA seed AES-256-GCM encrypted under `siKey`, length-checked per `ephem_alg_id`; `deserializeSigner` authenticates `enc_esk` via AES-GCM ownership check and wipes `seed` immediately, while `Signer.Sign` verifies via `ephem.SignCheckedTo` that the decrypted seed re-derives `info.EPK`).
- **Forward-compatibility note:** `maxAuditInfoLen` and `maxSignerInfoLen` (`128 KiB`) suffice for `Profile128`'s ~65–72 KiB JSON, but future `Profile256-F1024` will need >128 KiB, and `PubKeyLen` must remain profile-aware (897 B for Falcon-512 vs. 1,793 B for Falcon-1024).
- **Secret-key hygiene (`AGENTS.md`):** `KeyManager.Close()` wipes `km.usk`, `km.siKey`, and credential buffers, synchronized against concurrent `Identity()`, `DeserializeSigner()`, and `Signer.Sign()` readers via `atomic.Bool` + `sync.RWMutex` (closing `KeyManager` also revokes outstanding `Signer`s). All prover/RNG/audit scratch buffers (`proveP2Scratch` including rejected `z1`/`z21`, `RNG.rk`, `AuditInfo` openings in `Identity` and `MatchIdentity`) are explicitly zeroized after use. `Signer` never caches plaintext seeds or expanded ML-DSA private keys: each `Sign` decrypts `enc_esk`, expands and checks the keypair (`ephem.SignCheckedTo`), signs directly into a single DER buffer, and wipes all secret material before returning (identical 1-shot `DeserializeSigner + Sign` latency in Panurus).

### 3.2 Alice Key Recovery, Revocation, and Trust Tradeoffs

- **Recovery flow (`eidRHCommitments` in `km.go`):**
  1. Check `ai.EID == k.conf.Signer.EnrollmentID` and `ai.ProfileID == currentProfileID` (**do NOT** require `ai.RH` to match—after key loss, Alice's new credential has a fresh revocation handle `rh' != rh`).
  2. Reconstruct `comEID` from plaintext `ai.OpeningEID` and verify `bytes.Equal(comEID.Nym, ai.NymEID)`.
  3. For `comRH`: if `ai.RH == k.conf.Signer.RevocationHandle`, reuse `ai.OpeningRH` and verify `bytes.Equal(comRH.Nym, ai.NymRH)`; if `ai.RH != k.conf.Signer.RevocationHandle` (key recovery), sample a **fresh** `anoncreds.Commit(attrRH)`.
  4. Generate fresh `(esk', epk')`, fresh `P2` (`pres'`), and fresh `AuditInfo'` for `(nymEID, nymRH')`. (Note: neither `AuditInfo` nor `P2` reveals/commits `OU` or `Role`, so recovery intentionally succeeds even if Alice's `OU` or `Role` changed in `cred'`.)
- **Explicit security tradeoffs of Option 1 (plaintext `opening_eid` in `AuditInfo`) — MUST be accepted by deployments:**
  1. **Regression vs. `lazer` — loss of per-pseudonym unstealability against a malicious Issuer:** The former `lazer` design guaranteed that *not even a malicious Issuer* can sign under an existing `nymEID` Alice created. Option 1 **relaxes this** (matching `idemixnym`): because every sender in Panurus's UTXO transfer flow legitimately receives `AuditInfo` to run `MatchIdentity`, a malicious Issuer (who can mint a credential for Alice's `EID` with any unrevoked `RH_evil`), or a second device holding a credential for the same `EID`, plus any observed or leaked `AuditInfo` (from a sender, audit store, or colluding auditor), **can spend Alice's existing tokens**—and revocation cannot stop a malicious Issuer because it picks an unrevoked `RH_evil`.
  2. **Revocation bypass & recovery deadlock unless Panurus Auditor binds `sig.NymRH == auditInfo.NymRH`:**
     - Under current Panurus interfaces, `Deserializer.MatchIdentity(ctx, id, ai)` does **not** take the spend `Signature` (and `auditMatcher.Match` in `audit.go` has no revocation check).
     - Consequently, if `cred_1` (`rh_1`) is stolen and `rh_1` is **revoked**, the thief + observed/leaked `AuditInfo_new` (carrying unrevoked `rh_2`, `nymRH_2`, and `opening_eid`) can still spend `nymEID_new` using `cred_1` (`sig.NymRH = nymRH_1`): verifiers do not check revocation, and an auditor checking only `AuditInfo_new` sees unrevoked `rh_2`.
     - Conversely, on a legitimate recovery spend of a pre-loss token whose stored `AuditInfo_1` carries revoked `rh_1`, an auditor checking `AuditInfo_1.RH` will reject Alice's spend unless Alice supplies the newly generated `AuditInfo'` (opening `nymRH'` to `rh'`).
     - **Requirement:** Option 1 + revocation is sound **only if** the Panurus Auditor inspects spend signatures and enforces `sig.NymRH == auditInfo.NymRH` (accepting `AuditInfo'` on recovery spends), OR token nodes enforce **verifier-side revocation** ([§7 #1](#7-future-iterations-post-stage-c-backlog)). Because `panurus-labs` does not modify core Panurus, until core Panurus adds `sig.NymRH` binding or verifier-side revocation is built, deployments requiring protection against a malicious Issuer or lacking Auditor-side `sig.NymRH` binding must use **Option 2 (`EncOpeningEID` to a recovery custodian, [§7 #3](#7-future-iterations-post-stage-c-backlog))**.
- **Panurus `IdentityStore` keep-first note:** Depending on the Panurus backend, `IdentityStore` may keep **either the first or the last written** `SignerInfo` on duplicate `nymEID`. If a backend uses keep-first (`INSERT OR IGNORE` / `ON CONFLICT DO NOTHING`), recovering on a node that still holds old `SignerInfo_1` (encrypted under lost `siKey_1`) requires a fresh `IdentityStore` (or a delete-before-insert step).

### 3.3 Single-Use Pseudonym Caching Policy (Zero Caches in `pqidemix`)

- **No pseudonym, presentation, EPK, or `SignerInfo` caches in `pqidemix`:** Under Panurus's unlinkable model, each pseudonym is used **once** and each signature is expected to be verified **once**. Former `presCache`, `epkCache`, and `signerInfoCache` caches had 0% hit rate on Endorsers/Validators and single-use spends, added memory and lock overhead (and bypassed `mldsa65PKPool`), and inflated microbenchmarks; all three have been removed from `pqidemix`. Only per-IPK read-only mathematical state (`StmtCache`, `ProverStmtCache`, `sync.Once` public parameters) and bounded scratch free-lists (`verifyScratchCh`, `proveP2ScratchCh`, `auditDecodeScratchCh`, `mldsa*PKPool`, sized to `min(GOMAXPROCS, 64)`) are retained.
- **Driver-local `MatchIdentity` dedup in `zkatsnark`:** Because core Panurus invokes `MatchIdentity` 2–4× per pseudonym per transaction across `Request.IsValid`, `AuditorCheck`, `AuditRecord`, `ttxdb.AppendTransactionRecord`, and `tokens.CacheRequest` (tracked upstream in `LFDT-Panurus/panurus#3112`), `x/token/core/zkatsnark/nogh/v1/driver/pqidemix.go` keeps a small 256-entry (~16 KB), positive-only, content-addressed `MatchIdentity` cache keyed by `SHA-256("zkatsnark/pqidemix/match/v1" || len64(id) || id || rawAuditInfo)`. `Verify` never touches this cache.

### 3.4 Verification Walkthrough & Chain of Trust

Given public inputs `ipk` (Issuer CA public key), `nymEID` (337 B on-ledger token owner identity), `msg` (transaction payload), and `Signature = {profileID, ephemAlgID, epk, nymRH, pres, ephemSig}`, a token verifier executes three steps:

1. **Strict Parsing & Policy (`< 0.01 ms`):** Validate `len(nymEID) == 337`, bounded canonical ASN.1 DER (`unmarshalSignatureInto`, no trailing bytes), `profileID == 0x01`, `ephemAlgID` in the verifier's allowlist (default `{0x01}`), and exact per-algorithm byte lengths for `nymRH`, `epk`, `ephemSig`, and `pres`.
2. **Ephemeral Signature Check (`0.038 ms`):** Compute `ctx_sig` (89 B) and run `ML-DSA-65.Verify(epk, msg, ctx_sig, ephemSig)` using pooled public-key scratch (`mldsa65PKPool`, zero heap allocations). Reject immediately on failure—before touching `pres`—preventing unauthenticated DoS.
3. **Credential & Ownership Binding (`1.69 ms` cold):** Compute `ctx_P2` and run `PresVer(ipk, nyms={nymEID, nymRH}, pres, ctx_P2)` using the shared read-only per-IPK `StmtCache`, which canonically decodes `nymEID`/`nymRH` mod $12289$ into `-nyms` in `u`, enforces early `z1`, `z21`, and `hint` norm bounds, and verifies the LNP-tbox proof (`sz_z3`, `sz_z4`, `sz_auto`, `sz_l2`, `lnp_quad_many_verify`) with `ctx_P2` hashed into the Fiat–Shamir transcript.

**Why this convinces the verifier that the token owner authorized `msg` (four-link chain):**

1. **`msg` $\leftarrow$ `esk` (ML-DSA-65 EUF-CMA, ~180C/165Q):** Only the holder of `esk` corresponding to `epk` could sign `msg` under `(ipk, profileID, ephemAlgID, nymEID, nymRH)`.
2. **`epk` $\leftarrow$ `P2` (Fiat–Shamir SSE of `P2`):** Because `epk` is bound inside `ctx_P2`, an attacker cannot substitute their own `epk_evil` into Alice's `pres` or forge a new `pres` for `epk_evil` without knowing a valid witness for `P2`.
3. **`P2` witness $\leftarrow$ `nymEID` opening + Falcon-512 credential (LNP-tbox soundness):** A valid `pres` proves knowledge of a short opening `(eid, opening_eid)` of `nymEID` ($\|\texttt{opening\_eid}\|_2 \le 41$), a short opening `(rh, opening_rh)` of `nymRH`, and a valid Issuer Falcon-512 preimage `(tau, s1, s2)` whose `EID` attribute matches `eid` in `nymEID` and whose `RH` attribute matches `rh` in `nymRH`.
4. **Binding, hiding & unforgeability (M-SIS + search-M-LWE + Falcon-512 CA):** M-SIS binding of `A_com` (~141C/128Q) prevents opening Alice's `nymEID` to another `EID`; search-M-LWE hiding of `A'_com` (~142C/129Q) prevents a party who already holds a credential for Alice's `EID` from spending `nymEID` without learning `opening_eid`; and unforgeability of the blind Falcon-512 credential ([§5](#5-open-issue-1-formal-unforgeability-of-fixed-c0)) prevents minting a credential for Alice's `EID` without the Issuer.

**Trust-boundary caveats:** (a) Under Option 1 (plaintext `opening_eid` in `AuditInfo`), "the owner" means *any* party holding both a valid credential for Alice's `EID` and `AuditInfo`—including a malicious Issuer or a stolen unrevoked device ([§3.2](#32-alice-key-recovery-revocation-and-trust-tradeoffs)); (b) `Verify` does **not** check revocation (`nymRH` is hiding; revocation requires Auditor `sig.NymRH == auditInfo.NymRH` binding or [§7 #1](#7-future-iterations-post-stage-c-backlog)); (c) Links 2 and 4 rely on classical-ROM SSE of `P2` (unproven; QROM open) and the Falcon-512 unforgeability caveats in [§5](#5-open-issue-1-formal-unforgeability-of-fixed-c0); (d) **Cold-`Verify` CPU DoS:** an unauthenticated attacker can mint their own ephemeral `(esk_evil, epk_evil)` and sign `msg` validly (~0.4 ms) with a crafted `pres` passing early norm/header checks to trigger full cold `PresVer` (~1.69 ms on Sapphire Rapids), so verifier nodes exposed to untrusted peers should apply rate-limiting/admission control.

---

## 4. Implemented `Profile128` Parameter Set & Runtime Architecture

| Component | Implemented Parameter (`internal/lnp/params.go`, `internal/lnp/params_p1.go`) | Core-SVP Security (C / Q) | Notes |
|---|---|---|---|
| **Issuer CA (Global Floor)** | Falcon-512 (`p=12289, d=512`) | **~120C / 109Q** *(single-forgery $\text{NTRU-ISIS}^{\mathcal{O}}$)*; **~96C / 87Q** *(non-interactive $2\beta$ diff)* | Honest global floor of `Profile128`; see [§5](#5-open-issue-1-formal-unforgeability-of-fixed-c0) |
| **Nym Commitment `A_com`** | `k = 3`, `rho_cols = 11`, $\boldsymbol\rho \leftarrow U([-2, 2])$, `bnd_rho = 41` (`NymLen = 337 B`, `OpeningLen = 1,233 B`) | Binding **~141C / 128Q**, ISIS **~212C / 192Q**, M-LWE Hiding **~142C / 129Q** *(computational only)* | Replaces `lazer`'s `k=2, rho_cols=8` (78C/71Q) |
| **`P1` & `P2` Proof Systems** | `DELTA = 1.0036` (`popen` removed); `P2`: 2 nyms (`14` rows, `m1=67, m1ext=76, Z=9`), `kmsis = 25, m2 = 76`, `log2(q) = 51`, `ProofLen = 38,722 B` (`MaxProofLen = 46,467 B`) | **~135C / 123Q** *(CN11)* | Bit-exact with `lazer` C reference (patches `0000-0013`) |
| **Rejection Sampling** | `Log2Stdev1 = 23, Log2Stdev2 = 14, Log2Stdev3 = 18, Log2Stdev4 = 29` (with patch 0010 `rej_onetime`) | **`~1.04×` (`z3/z4`) + `~3.96×` (`quad`, incl. `RejOnetime`'s `1/2` sign check)** *(vs ~12.6× in `lazer`)* | Pure-Go prover uses branchless degree-13 `expNegUnit` (`< 2^-56` error), constant-time AVX-512/generic `cdfScan155`, and branchless `dotFloat64`/`gaussian155`/`RejOnetime` (no secret-dependent early exit); 128-bit fixed-point rejection (replacing 53-bit `float64` `math.Log`/`math.Exp`) + `dudect` gating remain open hardening |
| **Ephemeral Signer** | **ML-DSA-65** (FIPS 204, `ephemAlgID = 0x01`) | **~180C / 165Q** (NIST L3) | **Measured:** 0.281 ms `Sign` / 0.038 ms raw `Verify` |

**Module & Runtime Architecture (`CGO_ENABLED=0`):**

- **Pure-Go module (`x/token/services/identity/pqidemix`, in `GO_MODULES`):** Implements `KeyManager`, `KeyManagerProvider`, `Deserializer`, `AuditInfoDeserializer`, `ephem` (ML-DSA-65/44 via `cloudflare/circl`), `prover` (`P1`/`P2` + `ProverStmtCache`), `verifier` (`P2` + read-only `StmtCache`), `anoncreds` (including `Issuer` and `IssuerKeygen`), `internal/falcon512` (pure-Go constant-time `FALCON_FPEMU` Falcon-512 keygen/keycheck/preimage-sampling), `internal/lnp` (pure-Go + `amd64` AVX-512IFMA/VAES + `arm64` NTT/INTT assembly with runtime CPU dispatch and `-tags=purego` portable fallback), and the offline Issuer CA (`ca` + `ca/cmd/pqidemixgen`). Zero C compiler or `liblazer.a` required anywhere.
- **Low-level optimizations:** Detailed in [PQIdemix Performance Evaluation §7](identity-pqidemix-performance-evaluation.md#7-summary-of-optimizations-and-security-invariants).

---

## 5. Open Issue 1: Formal Unforgeability of Fixed c0

1. **No known attack on fixed $\mathbf{c}_0$ beyond [BLNS23a]:** Structurally identical to [BLNS23a] (`blindsig.c`) with one extra attribute fixed to $m_5 \equiv 1$ (column $\mathbf{c}_0$). Linear combinations ($\mathsf{cred}_1 + \mathsf{cred}_2 - \mathsf{cred}_3$) fail both binary $\boldsymbol\tau$ ($2^{-212.5}$) and Falcon's exact $\ell_2$ bound ($< 2^{-350}$).
2. **Exact reduction boundary & current gaps:**
   - $Q = 0$: Tight reduction to standard non-interactive NTRU + M-ISIS (**~120C / 109Q**).
   - $Q \ge 1$, Case 1a ($\boldsymbol\tau^* = \boldsymbol\tau_i$, $\Delta\mathbf{s}_1 + \mathbf{B}\Delta\mathbf{s}_2 \equiv 0$, $(\Delta\mathbf{r}, \Delta\mathbf{m}) \ne \mathbf{0}$): Standard M-SIS (**>300 bits**; the degenerate same-attribute $(\Delta\mathbf{r}, \Delta\mathbf{m}) = \mathbf{0}$ subcase reduces to the $2\beta$ NTRU kernel without forging new attributes).
   - $Q \ge 1$, Case 1b & Case 2: Trapdoor-simulation obstruction forces an interactive **One-More-ISIS / [BLNS23b]-style $\text{NTRU-ISIS}^{\mathcal{O}}$** assumption (note [BLNS23a] itself shares this obstruction). Non-interactive kernel subtraction gives $2\beta = 11\,674$ (**~96C / 87Q** on Falcon-512; **228C / 207Q** on Falcon-1024); single-forgery interactive $\text{NTRU-ISIS}^{\mathcal{O}}$ keeps **~120C / 109Q** (formal proof not yet written).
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
| **Phase 0: Parameter & Codegen Gate** | **Done** | Generated `Profile128` parameters (`k=3, rho_cols=11, bnd_rho=41`, `DELTA=1.0036`, `kmsis=25, m2=76, log2(q)=51`, `ProofLen=38,722 B`, `~1.04×` `z3/z4` + `~3.96×` `quad` restarts) in `internal/lnp/params.go`, `internal/lnp/params_p1.go`, and `internal/lnp/params/pqidemix_p{1,2}_params.py` (superseding the initial C header in Stage C4). |
| **Stage A: `pqidemix` Protocol & Module** | **Done** | Created independent module `x/token/services/identity/pqidemix` (leaving `lazer` untouched), wired ML-DSA-65 (`ephemAlgID` allowlist), Option 1 key recovery, synchronized `KeyManager.Close()` secret wiping, bounded `presCache` CLOCK cache, parser fuzzers (`FuzzDeserializers`, `FuzzDeserializeAuditInfo`, `FuzzSignerInfoDecode`) in nightly CI, and `TestAliceKeyRecovery` / `TestAuditorCannotSign`. |
| **Stage C1–C2: Pure-Go + Asm Runtime & `pqidemix/ca` Split** | **Done** | Ported `Verifier` and `User` (`P1`/`P2`) to pure Go + `amd64` AVX-512IFMA / AES-NI (`StmtCache`, `ProverStmtCache`, GC-immune scratch pools), isolated Falcon-512 cgo CA in `x/token/services/identity/pqidemix/ca`, moved `pqidemix` into `GO_MODULES` (`CGO_ENABLED=0`). Stage C2 Sapphire Rapids: `VerifyCold` 2.22 ms (14,404/s), `Identity` 10.3–11.6 ms (2,783/s), `Sign` 285 µs (97,163/s). |
| **Stage C3: VAES, `CRTAuto`, Prover 2-Prime CRT, ARM64 NTT & Constant-Time Hardening** | **Done** | Added 16-block VAES (`aes256CTRBlocksVAES`), 4-byte-unrolled `szAcc4RowsBlockAVX512`, `CRTAuto` (0-NTT automorphism), 0-`DIVQ` `CRTFromPoly2`/`diagToCRTDispatch`, word-level `Grandom3`, AVX-512 `cdfScan155AVX512`, prover 2-prime CRT + double-NTT/round-trip elision, early `z21` norm check, branchless `dotFloat64`/`gaussian155`/`RejOnetime`, pre-encoded DER prefix + `SignTo`, and `arm64` NTT/INTT asm + zero-alloc RNG fallback. **Measured Sapphire Rapids:** `VerifyCold` **1.69 ms** (**18,515/s**, CV 2.4% at 1w), `MatchIdentityCold` **1.61 ms** (**19,668/s**, CV 4.2% at 32w), `Identity` **8.89 ms** (**3,370/s**), `Sign` **281 µs** (**99,032/s**). **Measured M1 Max (`arm64`):** `VerifyCold` 11.5 → **4.67 ms** (**2.46×**), `Identity` 43.8 → **18.3 ms** (**2.39×**). |
| **Stage C4: Pure-Go Constant-Time Falcon-512 CA & `VerifyP1`** | **Done** | Ported Falcon-512 (`logn=9`) keygen, hardened keypair check (`f*G - g*F = q` over $\mathbb{Z}$), and preimage sampling using constant-time `FALCON_FPEMU` (`internal/falcon512`), added pure-Go `VerifyP1` (`internal/lnp/verify_p1.go`) and `anoncreds.Issuer`, merged `ca/` into the `pqidemix` Go module, removed all cgo/`liblazer.a`/patches, and added `amd64`+`arm64` `CGO_ENABLED=0` + `-race` CI gating. |
| **Stage B: Close Open Issue #1** | **Open** | 1. Design & implement straight-line extractable `P1` with **CRS `pk_enc`** and malicious-prover-safe verifiable encryption (0% `Verify` cost).<br>2. Write formal $\text{NTRU-ISIS}^{\mathcal{O}}$ proof doc and write the classical-ROM weak-SSE proof for `P2` (Hybrid-1 M-LWE + Hybrid-2 Round-4 rewinding & Rounds 1–3 union bound).<br>3. Decide whether `Profile256-F1024` (Falcon-1024, `228C/207Q` $2\beta$ diff) is required. |

---

## 7. Future Iterations (Post-Stage-C Backlog)

Items intentionally deferred out of Stage A–C so the core design stays focused, while ensuring `pqidemix` v1 wire formats (`profileID`, `ephemAlgID`, versioned `AuditInfo`/`SignerInfo`) remain forward-compatible:

1. **Verifier-Side Anonymous Revocation:** Attach an optional `revocationProof` (e.g., epoch-based accumulator or Merkle non-revocation proof via `Dachshund + Pack` or Kestrel/LaBRADOR folding, or short-lived epoch-refreshed credentials) so token nodes enforce revocation directly without relying on Auditor-side `sig.NymRH` binding; include `revocationEpoch`/`revocationRoot` in `ctx_P2` and the `pres` LRU cache key.
2. **High-Security Profile (`Profile256-F1024`, `profileID = 0x02`):** Upgrade the Issuer CA to **Falcon-1024** (~266C / 241Q single, **228C / 207Q** $2\beta$ diff), paired with `k = 4, rho_cols = 14`, `DELTA = 1.0032`, **ML-DSA-87** (NIST L5), profile-aware `PubKeyLen` (`1,793 B`), and raised `maxAuditInfoLen`/`maxSignerInfoLen` (>128 KiB) for deployments requiring true NIST Level 3–5 security.
3. **Optional Threshold / Recovery-Custodian `EncOpeningEID` (Option 2):** For deployments that cannot accept Option 1's loss of per-pseudonym unstealability against a malicious Issuer or lack Auditor-side `sig.NymRH` enforcement, encrypt `opening_eid` to an independent recovery key/custodian alongside a lightweight linear Schnorr `EIDProof` (< 0.5 ms).
4. **Transaction-Level `pres` Amortization:** Send `pres` once per transaction when multiple inputs/signatures share a pseudonym, reducing marginal signatures to ML-DSA-65 only (~3.3 KiB, 0.038 ms verify).
5. **Formal Proof, Constant-Time Hardening & QROM Tracking:** Commission/publish an external review of the fixed-`c0` $\text{NTRU-ISIS}^{\mathcal{O}}$ and classical-ROM weak-SSE (`P2`) reductions, add 128-bit fixed-point constant-time rejection sampling + `dudect` side-channel gating, and track QROM multi-round straight-line extraction results (e.g., *Straight-Line Knowledge Extraction for Multi-Round Protocols*, ePrint `2024/1724`; *Provably-Secure NIZKs From Multi-Round Oracle Proofs*, ePrint `2026/1167`).
6. **Statistical Timing-Leak Gating (`dudect`) for Pure-Go Falcon-512 `Issuer`:** `internal/falcon512` already uses Pornin's emulated constant-time `FALCON_FPEMU` integer arithmetic; adding automated `dudect` side-channel CI gating remains open hardening.
7. **Panurus Core & Operations:** Reserve a distinct `IdentityType` for `pqidemix` in core Panurus (`token/driver/wallet.go`), wire `nwo` integration topology and SKI cleanup provider, and add HSM/KMS backing + `mlock` for the offline Falcon CA key.

---

## Appendix: Alternatives Evaluated & Ruled Out

- **LaBRADOR (`lazer-crypto/labrador` `c1ae0e6`, `Dachshund + Pack`, `zk=1`, `LOGQ=38`):** Measured on Sapphire Rapids at **120.24 KiB, 1,360 ms prove, 670 ms verify** for single `P2` (6–8× slower than LNP-tbox; hard AVX-512 dependency; `LOGQ=32`/`36` fail for Falcon's norm bound). Only useful for huge witnesses (e.g., Merkle revocation trees).
- **Kestrel (Lattice Folding):** Evaluated in [PQIdemix Kestrel Feasibility](identity-pqidemix-kestrel-feasibility.md); similarly uncompetitive for single-credential `P2` ($M = 4{,}288$ coefficients), but a candidate for future batched verification or Merkle revocation proofs ([§7 #1](#7-future-iterations-post-stage-c-backlog)).
- **Option B1 (One-Time Revealed-Tag Linear-Only Credential):** Projected **~0.5–1.5 ms cold `Verify`**, but requires periodic issuer re-contact to replenish one-time credential pools—violating Panurus's single-issuance Idemix reference model.
