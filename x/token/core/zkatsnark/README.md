# zkatsnark: ZKAT-SNARK token driver

A Panurus token driver (`zkatsnark`, `nogh` v1) that proves transfers, issues and upgrades
with SNARKs (gnark, plonk-FRI over BN254) instead of the Bulletproof-style proofs of
`zkatdlog`. It is a port of Panurus pull request
[#2540](https://github.com/LFDT-Panurus/panurus/pull/2540), rebased onto Panurus `main`
(`v0.28.1-0.20261130092825-8c17a088210e`).

Status: **experimental**. Do not use it in production.

## Limits

- The port follows an open, unmerged pull request. The driver, the wire formats, the
  public-parameter layout and the circuits can change without notice.
- Not security reviewed. The in-tree plonk-FRI prover and verifier
  (`nogh/v1/crypto/internal/plonkfri`, derived from ConsenSys gnark) have no audit.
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

## Benchmarks

From the repository root:

```bash
make zkatsnark-bench
make zkatsnark-bench-sizes
make zkatsnark-bench-parallel
```

Override `ZKATSNARK_BENCH_PROOF_SYSTEM` (`groth16` | `plonk` | `plonkfri` | `all`),
`ZKATSNARK_BENCH_CURVES`, `ZKATSNARK_BENCH_TIME`, or `ZKATSNARK_BENCH_ARGS` (for
example `-max_bits=32`, `-workers=1,4`, `-cpu=1,4,8`). See
[docs/drivers/zkatsnark.md](../../../../docs/drivers/zkatsnark.md#benchmarks) for the full
suite layout and measured sizes.
