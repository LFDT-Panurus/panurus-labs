# hashcomm: hash-commitment token type

> **Experimental.** Not audited, not production-ready.

A token representation for the Panurus tokens service (`token/services/tokens`), next to `fabtoken` (type `1`, clear) and
`comm` (type `2`, Pedersen commitment). `hashcomm` is type `3`: the token data on the ledger is a SHA-256 commitment to
`(type, value, bf)`.

- `Token{Owner, Data}` is the ledger form. `Data` is a 32-byte digest. `Serialize` wraps it in a Panurus `TypedToken` of type `3`.
- `Metadata{Type, Value, BF, Issuer}` is the opening. `BF` is 32 random bytes. `Serialize` wraps it in a `TypedMetadata` of type `3`.
- `Commit` is `SHA-256(label | type | value | bf)`, each part prefixed by its 4-byte length. `Digest` is the same construction for other labels.
- The commitment has no algebraic structure, so it does not rest on the discrete logarithm. Binding is SHA-256 preimage and collision resistance.
  Hiding is computational (random oracle model), with 256 bits of randomness.
- The driver [cfabtoken](../../../../core/cfabtoken/README.md) uses it. See its [documentation](../../../../../../docs/drivers/cfabtoken.md).

## Limits

- Type `3` is not reserved in Panurus. A future Panurus token type may collide with it.
- Not homomorphic: a balance cannot be checked on commitments, only on openings (transparent validation, as in cfabtoken).
- Computational hiding instead of the perfect hiding of Pedersen.

## Test

```bash
go test ./...
go test -run='^$' -fuzz='^FuzzMetadataDeserialize$' -fuzztime=20s .
```
