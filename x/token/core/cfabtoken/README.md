# cfabtoken: committed fabtoken driver

> **Experimental.** Not audited, not production-ready. APIs and wire formats can change.

`cfabtoken` hides token data from the readers of the ledger. It does not hide it from the endorsers.

- A token on the ledger is a SHA-256 hash commitment `H(type, value, bf)`. It is the typed token `hashcomm` (type `3`, see `x/token/services/tokens/core/hashcomm`).
- The action carries the opening of every commitment. It is transparent, as in fabtoken. There are no zero-knowledge proofs.
- An owner identity is a hash commitment `H(eid, r)` to the enrollment ID, with a fresh 32-byte `r` for each output.
- A signature is `{x509 cert, r, sigma}`. The cert names the same enrollment ID.
  `sigma` is valid under the cert key. The verifier checks `H(eid of cert, r) == owner`.
- There is no elliptic curve and no discrete logarithm. The binding of the commitments does not rest on a quantum-vulnerable assumption.
  The signatures do: use ML-DSA certificates for owners, issuers and auditors (see the docs).
- Issuers and auditors are plain x509 identities, as in fabtoken.
- HTLC scripts are supported. Their sender and recipient are eid-commitment identities.
- Legacy input tokens from Panurus (`fabtoken`, type `1`, and `comm` / ZKAT-DLOG, type `2`) are supported both in place during transfers and via issuer-mediated burn-and-re-issue (`TokensUpgradeService`). `comm` inputs require embedding the legacy ZKAT-DLOG public parameters in `PublicParams.LegacyDLogPublicParams`.

## Packages

| Package | Content |
|---------|---------|
| `nogh/v1/setup` | Public parameters |
| `nogh/v1/token` | Binds the `hashcomm` token type to the quantity precision |
| `nogh/v1/identity` | eid commitment, signature, key manager, audit info |
| `nogh/v1/actions` | Issue and transfer actions |
| `nogh/v1/validator` | Commitment, balance, owner and signature checks |
| `nogh/v1` | Issue, transfer, auditor and tokens services |
| `nogh/v1/driver` | Driver, wallet service, deserializers |

## Limits

- Endorsers and auditors see types, values, and enrollment IDs. The token request, with certs and openings, is not on the ledger. Panurus must store only its hash (verified by the T10 integration test).
- The commitments are hiding in the random oracle model, not perfectly.
- The token type `3` of `hashcomm` is not reserved in Panurus.
- The identity type is `8`. Panurus uses `1` to `6`, pqidemix uses `7`. A future collision is possible.
- The driver reads the owner CAs from the public parameters extras `x509_owner_roots` and `x509_owner_intermediates`. Without them, it fails closed.
- A certificate is checked against the owner CAs. There is no revocation check, and the identity binds the enrollment ID, not a key. Any valid certificate of the same enrollment ID can sign if the signer knows `r`.
- HTLC deadlines are checked against each endorser's clock. The endorsers must have synchronized clocks.
- Only one legacy ZKAT-DLOG public parameters generation can be embedded in `PublicParams.LegacyDLogPublicParams`. No range proofs: values are bounded by the public parameters.

## Test

```bash
make unit-tests                              # includes this module
make integration-tests-chaguar-cfabtoken TEST_FILTER="T1"   # needs Docker, see AGENTS.md
```
