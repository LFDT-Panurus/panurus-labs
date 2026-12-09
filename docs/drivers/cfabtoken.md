# cfabtoken Driver

!!! warning "Experimental"
    This driver lives in [Panurus Labs](../README.md). It is experimental, not audited and not
    production-ready. See the [module README](https://github.com/LFDT-Panurus/panurus-labs/blob/main/x/token/core/cfabtoken/README.md) for the limits.

The `cfabtoken` driver (`x/token/core/cfabtoken`) gives privacy against the readers of the ledger, not against the endorsers.

## Model

| Item | On the ledger | In the token request |
|------|---------------|----------------------|
| Token | `C = g0^H(type) · g1^value · g2^bf` | opening `(type, value, bf)` |
| Owner | `E = h0^H(eid) · h1^r` | `(eid, r)` and the x509 certificate |
| Signature | none | `{cert, r, sigma}` |

The generators come from `HashToG1` with fixed labels. The public parameters validation recomputes them.

## Validation

The validator, for every action:

1. Opens every input and output commitment and compares it with the ledger value.
2. Checks one token type, non-zero outputs, and `sum(inputs) == sum(outputs)` with overflow checks.
3. Checks that every output owner is an eid-commitment identity or an HTLC script made of them.
4. Verifies each input signature: the cert chains to the owner CAs, `Com(eid of cert, r) == owner`, and `sigma` verifies.
5. For an issue: the issuer is in the public parameters and signed. For a redeem: the same, when issuers are set.

## Auditing

The auditor receives the openings and the audit info `(eid, r, cert)` of every owner.
It recomputes each commitment, checks the cert chain, and checks that the cert's enrollment ID matches the commitment.

## Public parameters

The tokengen of the labs (`x/integration/cmd/tokengen`) generates them with the owner CAs in the extras.

## Tests

Unit tests run with `make unit-tests`.
The integration suite runs with `make integration-tests-chaguar-cfabtoken TEST_FILTER="T1"`.
It includes a privacy check: the ledger holds only commitments, and the request bytes are not in the rwset.
