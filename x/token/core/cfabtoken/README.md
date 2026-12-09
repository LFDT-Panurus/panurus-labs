# cfabtoken: committed fabtoken driver

> **Experimental.** Not audited, not production-ready. APIs and wire formats can change.

`cfabtoken` hides token data from the readers of the ledger. It does not hide it from the endorsers.

- A token on the ledger is a Pedersen commitment `Com(type, value, bf)`, as in zkatdlog.
- The action carries the opening of every commitment. It is transparent, as in fabtoken. There are no zero-knowledge proofs.
- An owner identity is a Pedersen commitment `Com(eid, r)` to the enrollment ID, with a fresh `r` for each output.
- A signature is `{x509 cert, r, sigma}`. The cert names the same enrollment ID.
  `sigma` is valid under the cert key. The verifier checks `Com(eid of cert, r) == owner`.
- Issuers and auditors are plain x509 identities, as in fabtoken.
- HTLC scripts are supported. Their sender and recipient are eid-commitment identities.

## Packages

| Package | Content |
|---------|---------|
| `v1/nogh/setup` | Public parameters, generators |
| `v1/nogh/token` | Token commitment, opening, ledger token |
| `v1/nogh/identity` | eid commitment, signature, key manager, audit info |
| `v1/nogh/actions` | Issue and transfer actions |
| `v1/nogh/validator` | Commitment, balance, owner and signature checks |
| `v1/nogh` | Issue, transfer, auditor and tokens services |
| `v1/nogh/driver` | Driver, wallet service, deserializers |

## Limits

- Endorsers and auditors see types, values, and enrollment IDs. The token request, with certs and openings, is not on the ledger. Panurus must store only its hash (verified by the T10 integration test).
- The identity type is `8`. Panurus uses `1` to `6`, lazer uses `7`. A future collision is possible.
- The driver reads the owner CAs from the public parameters extras `x509_owner_roots` and `x509_owner_intermediates`. Without them, it fails closed.
- No token upgrade from other drivers. No range proofs: values are bounded by the public parameters.

## Test

```bash
make unit-tests                              # includes this module
make integration-tests-chaguar-cfabtoken TEST_FILTER="T1"   # needs Docker, see AGENTS.md
```
