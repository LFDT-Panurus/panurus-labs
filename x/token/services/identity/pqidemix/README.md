# pqidemix: high-performance post-quantum anonymous identities

A `membership.KeyManager` / `KeyManagerProvider` / `Deserializer` implementing
post-quantum Idemix-equivalent anonymous credentials for Panurus owner wallets.
Identity type `pqidemix` (7), defined in `km.go` (not reserved in core Panurus).

Status: **experimental**. The entire module — including wallets, verifiers,
auditors, and the offline Falcon-512 issuer CA in [`ca/`](ca/) — is **100% pure
Go + Go-Asm (`CGO_ENABLED=0`)** and registered in `GO_MODULES` (no C compiler or
`liblazer.a` required anywhere).

Documentation:

- [Few-Millisecond, High-Security Post-Quantum Anonymous Credentials for Panurus](../../../../../docs/services/identity-pqidemix-performance-design.md)
- [PQIdemix Performance Evaluation & Experiment Directives](../../../../../docs/services/identity-pqidemix-performance-evaluation.md)
- [PQIdemix Kestrel Feasibility](../../../../../docs/services/identity-pqidemix-kestrel-feasibility.md)
- [PQIdemix Same-Owner Signature Feasibility](../../../../../docs/services/identity-pqidemix-same-owner-feasibility.md)

## Design

- **One-time blind Falcon-512 issuance:** Alice enrolls once with the pure-Go
  offline Issuer CA (`pqidemix/ca`) for 5 attributes (`usk`, `OU`, `EID`, `RH`,
  `role`) and generates unlimited unlinkable pseudonyms offline in pure Go.
- **Pseudonymous identity (`nymEID`, 337 B):** Hardened Ajtai commitment
  (`k=3, rho_cols=11, bnd_rho=41`) to `H(EID)`.
- **Sub-millisecond ephemeral signing (`ML-DSA-65`, FIPS 204):** `Identity()`
  generates a fresh ephemeral keypair `(esk, epk)` and binds `epk` into a single
  `P2` presentation over `(nymEID, nymRH)` via canonical length-prefixed `ctx_P2`.
  `Sign(msg)` signs directly with `esk` under the 89-byte FIPS 204 context `ctx_sig`.
- **Fast pure-Go verification:** `Verifier.Verify` checks strict canonical ASN.1
  DER and the verifier's `ephemAlgID` allowlist (default `{ML-DSA-65}`), verifies
  `ML-DSA` first (using pooled public-key buffers `mldsa65PKPool`/`mldsa44PKPool`),
  then checks `P2` using a shared read-only per-IPK statement cache
  (`*anoncreds.StmtCache`). No pseudonym, presentation, or ephemeral public-key
  cache is kept in `pqidemix`: under Panurus's unlinkable model, each pseudonym
  is used once and each signature is expected to be verified once.
- **No cached private keys:** `Signer` holds only public metadata and AES-GCM
  ciphertext `EncESK`; each `Sign` decrypts the ephemeral seed, expands and
  verifies the keypair (`ephem.SignCheckedTo`), signs directly into a single
  ASN.1 DER buffer, and wipes all secret material before returning.
- **Alice key recovery (Option 1):** `AuditInfo` carries `opening_eid` and
  `opening_rh` in the clear so that after key loss, Alice can obtain a new
  credential for the same `EID` (with a fresh revocation handle `RH'`) and call
  `Identity(ctx, oldAuditInfo)` to mint a fresh `(esk', epk', nymRH', P2')`
  bound to the exact same `nymEID`. See the design report §3.2 for trust-boundary
  and revocation-binding caveats.

## Layout

- `config.go` — `ProtocolVersionV1`, `Profile128`, `Config`, `SignerConfig`, on-disk I/O
- `schema.go` — attribute layout, `idxCom = {IdxEID, IdxRH}`, `ctxP2`, `ctxSig`, `signerInfoAD`
- `identity.go` — canonical ASN.1 DER `Signature`, refcounted `presVerifier`, `Verifier`
- `audit.go` — canonical JSON `AuditInfo` and `auditMatcher`
- `km.go` — `KeyManager` (Option 1 recovery, synchronized `Close()` secret wiping), `SignerInfo`, lazy decrypt-sign-wipe `Signer`
- `kmp.go` — `KeyManagerProvider`, `WrappedKeyManager`
- `deserializer.go` — `Deserializer` (with `ephemAlgID` allowlist option), `AuditInfoDeserializer`
- `prover.go` — `ProverLimiter`
- `strictjson.go` — strict/canonical JSON decoding
- `ephem/` — ephemeral ML-DSA-65 / ML-DSA-44 wrapper (`cloudflare/circl` AVX2 default; build with `-tags stdlib_mldsa` to use Go 1.27 stdlib `crypto/mldsa` with zero `circl` runtime code and zero `>32 KB` public-key unpack allocations)
- `internal/falcon512/` — pure-Go constant-time (`FALCON_FPEMU`) Falcon-512 keygen, keycheck, and preimage sampling
- `internal/lnp/` — pure-Go + Go-Asm LNP/ABDLOP lattice core (`P1`/`P2` prove & verify, `CGO_ENABLED=0`)
- `prover/` — pure-Go P1/P2 prover, commitments, and credential verification
- `verifier/` — pure-Go P2 verifier, read-only `StmtCache`, and opening verification
- `anoncreds/` — pure-Go facade (`Issuer`, `User`, `Commitment`, `Verifier`, `StmtCache`)
- `ca/` — pure-Go offline Falcon-512 Issuer CA package and `cmd/pqidemixgen` CLI
- `testdata/kat_credentials.json` — pre-issued C-reference KAT credentials for wire-compatibility tests

## Building and testing

From `x/token/services/identity/pqidemix`:

```
CGO_ENABLED=0 go test -count=1 ./...
go test -race -count=1 ./...
CGO_ENABLED=0 go test -bench=BenchmarkPQIdemix -benchmem .
```

Or from the repository root (included in `GO_MODULES`):

```
make pqidemix-test
make unit-tests-race
```
