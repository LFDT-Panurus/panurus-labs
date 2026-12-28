# pqidemix: high-performance post-quantum anonymous identities

A `membership.KeyManager` / `KeyManagerProvider` / `Deserializer` implementing
post-quantum Idemix-equivalent anonymous credentials for Panurus owner wallets.
Identity type `pqidemix` (8), defined in `km.go` (not reserved in core Panurus).

Status: **experimental**. The entire module — including wallets, verifiers,
auditors, and the offline Falcon-512 issuer CA in [`ca/`](ca/) — is **100% pure
Go + Go-Asm (`CGO_ENABLED=0`)** and registered in `GO_MODULES` (no C compiler or
`liblazer.a` required anywhere). Leaves
[`x/token/services/identity/lazer`](../lazer/README.md) unmodified as the measured
baseline.

Documentation:

- [Few-Millisecond, High-Security Post-Quantum Anonymous Credentials for Panurus](../../../../../docs/services/identity-pqidemix-performance-design.md)
- [PQIdemix Performance Evaluation & Experiment Directives](../../../../../docs/services/identity-pqidemix-performance-evaluation.md)
- [PQIdemix Kestrel Feasibility](../../../../../docs/services/identity-pqidemix-kestrel-feasibility.md)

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
  `ML-DSA` first, then checks `P2` using a shared read-only per-IPK statement
  cache (`*anoncreds.StmtCache`) and a bounded verifier-local LRU cache storing
  only 32-byte `SHA-256(ctx_P2 || SHA-256(pres))` keys.
- **Alice key recovery (Option 1):** `AuditInfo` carries `opening_eid` and
  `opening_rh` in the clear so that after key loss, Alice can obtain a new
  credential for the same `EID` (with a fresh revocation handle `RH'`) and call
  `Identity(ctx, oldAuditInfo)` to mint a fresh `(esk', epk', nymRH', P2')`
  bound to the exact same `nymEID`. See the design report §3.2 for trust-boundary
  and revocation-binding caveats.

## Layout

- `config.go` — `ProtocolVersionV1`, `Profile128`, `Config`, `SignerConfig`, on-disk I/O
- `schema.go` — attribute layout, `idxCom = {IdxEID, IdxRH}`, `ctxP2`, `ctxSig`, `signerInfoAD`
- `identity.go` — canonical ASN.1 DER `Signature`, `presCache` LRU, refcounted `presVerifier`, `Verifier`
- `audit.go` — canonical JSON `AuditInfo` and `auditMatcher`
- `km.go` — `KeyManager` (Option 1 recovery, synchronized `Close()` secret wiping), `SignerInfo`, `Signer`
- `kmp.go` — `KeyManagerProvider`, `WrappedKeyManager`
- `deserializer.go` — `Deserializer` (with allowlist & cache options), `AuditInfoDeserializer`
- `prover.go` — `ProverLimiter`
- `strictjson.go` — strict/canonical JSON decoding
- `ephem/` — ephemeral ML-DSA-65 / ML-DSA-44 wrapper (`cloudflare/circl`)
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
