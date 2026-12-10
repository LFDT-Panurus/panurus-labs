# hashcomm: hash-commitment token type

!!! warning "Experimental"
    This token type lives in [Panurus Labs](../README.md). It is experimental and not audited. See the
    [module README](../../x/token/services/tokens/core/hashcomm/README.md).

The Panurus tokens service (`token/services/tokens`) stores tokens in a typed form: `TypedToken{Type, Token}` and `TypedMetadata{Type, Metadata}`.
Panurus defines two types. `hashcomm` (`x/token/services/tokens/core/hashcomm`) adds a third.

| Type | Package | Ledger data | Hiding | Binding |
|------|---------|-------------|--------|---------|
| `1` | `fabtoken` | clear token | none | n/a |
| `2` | `comm` | Pedersen commitment (BN254 `G1`) | perfect | discrete log |
| `3` | `hashcomm` | SHA-256 commitment | computational (random oracle) | SHA-256 preimage and collision resistance |

## Commitment

```
C = SHA-256( len(label) label | len(type) type | 8 value | 32 bf )     label = "cfabtoken.token.v1"
```

Every length is 4 bytes, big endian, and the value is a `uint64`. `bf` is 32 bytes from `crypto/rand`.
The encoding is injective. The cfabtoken driver uses the same `Digest` function, with the label `cfabtoken.eid.v1`, for the owner commitment.

## API

| Item | Role |
|------|------|
| `Type` | The type identifier, `3`. |
| `Token`, `Token.Serialize`, `Token.Deserialize` | The ledger form. `Data` is exactly 32 bytes. The wrapper is a `TypedToken` of type `3`. |
| `Metadata`, `NewMetadata`, `Serialize`, `Deserialize` | The opening. A blinding factor that is not 32 bytes, another type and trailing bytes are rejected. |
| `Commit`, `Verify` | Compute a commitment, and check that it opens to a `Metadata`. |
| `ToClear` | Verify a token against its opening and return the clear Panurus token. |
| `WrapTokenWithType`, `UnmarshalTypedToken`, `WrapMetadataWithType`, `UnmarshalTypedMetadata` | The same helpers as `comm`. They check the type. |

## Why a hash

A validator that checks the balance on the openings, as cfabtoken does, does not need homomorphic commitments. A hash commitment then keeps the ledger
data hidden and binding, and removes the elliptic curve, so a quantum computer cannot open it to another value.
See [Post-quantum security](../drivers/cfabtoken.md#post-quantum-security) for the analysis.
It does not work for a driver that proves relations between commitments in zero knowledge, such as `zkatsnark`.

## Limits

- Type `3` is not reserved in Panurus.
- The hiding is computational, not perfect.
- The type is fuzzed: `FuzzMetadataDeserialize` and `FuzzTokenDeserialize` (`.github/workflows/nightly-fuzz.yml`).
