# zkatsnark: ZKAT-SNARK token driver

A Panurus token driver (`zkatsnark`, `nogh` v1) that proves transfers, issues and upgrades
with SNARKs (gnark: groth16, plonk, and the transparent plonk-FRI and HyperPlonk + WHIR
over BN254) and a setup-time configurable commitment scheme (`poseidon2` default, `mimc`,
`sha256`, `sha3`, `keccak256`, `pedersen`) instead of the Bulletproof-style proofs of `zkatdlog`. It is a port of Panurus pull request
[#2540](https://github.com/LFDT-Panurus/panurus/pull/2540), rebased onto Panurus `main`
(`v0.28.1-0.20261130092825-8c17a088210e`).

Status: **experimental**. Do not use it in production.

## Limits

- The port follows an open, unmerged pull request. The driver, the wire formats, the
  public-parameter layout and the circuits can change without notice.
- Not security reviewed. The in-tree plonk-FRI and HyperPlonk + WHIR provers and verifiers
  (`nogh/v1/crypto/internal/plonkfri` and `nogh/v1/crypto/internal/hyperplonk`, derived from
  ConsenSys gnark) have no audit. The `hyperplonk-johnson` variant additionally relies on
  unreviewed preprints (ePrint 2025/2110 and 2025/2051) for smaller proofs.
- Proving is slow. Under the race detector the unit tests take many minutes, so CI shards them
  (`make unit-tests-zkatsnark ZKATSNARK_SHARD=<validator|setup|crypto|prover|rest|all>`).
- Panurus is not changed. Panurus `session.DefaultReceiveTimeout` (10 s) is shorter than in the
  pull request (30 s). Slow proving can exceed it.
- The Panurus `zkatdlog` benchmark helper `LoadOwnerIdentityByType` that the pull request exports
  is copied in `nogh/v1/testutils/owner_identity.go`. It can drift from Panurus.
- The driver identifier and the protobuf package names can collide with the same driver, if
  Panurus later adds it.
- Integration tests (NWO/FSC suites) are not part of this module.

## Layout

- `nogh/v1`: service, issue, transfer, auditor, validator, drivers (`nogh/v1/driver`).
- `nogh/v1/crypto`, `nogh/v1/prover`, `nogh/v1/prepared`: circuits and proving.
- `nogh/v1/setup`, `nogh/v1/pp`: public parameters.
- `nogh/protos`, `nogh/protos-go`: wire format. The `go_package` options point to this module.
  The generated files were patched in place (raw descriptor lengths), not regenerated.
- `nogh/v1/regression`: golden-data regression tests. `nogh/v1/testutils`: test fixtures.
- `nogh/v1/initial_design.md`: initial design notes.

## Testing

```
make unit-tests-zkatsnark ZKATSNARK_SHARD=all   # race detector, sharded in CI
make unit-tests-zkatsnark-regression
go test ./...                                   # in this directory
```

The module has 15 `FuzzXxx` targets. Run one with
`go test <pkg> -run='^$' -fuzz='^FuzzXxx$' -fuzztime=20s`.
