# zkatsnark: ZKAT-SNARK token driver

A Panurus token driver (`zkatsnark`, `nogh` v1) that proves transfers, issues and upgrades
with SNARKs (gnark: plonk, and the transparent plonk-FRI and HyperPlonk + WHIR
over BN254, plus optional opt-in Small-Field HyperPlonk + WHIR over Goldilocks
$\mathbb{F}_{p^4}$ via `hyperplonk-goldilocks`, `hyperplonk-goldilocks-johnson`, and
benchmark-only `hyperplonk-goldilocks-capacity` with `Curve = ecc.UNKNOWN`) and a setup-time configurable commitment scheme (`poseidon2` default, `mimc`,
`sha256`, `sha256-compact`, `sha3`, `keccak256`, `pedersen`; Goldilocks supports `poseidon2`, `sha256-compact`, and `sha256`) with opt-in LogUp lookup acceleration:
`PublicParams.UseLookups` (`-lookups` benchmark flag, default `false`; supported by
`plonk`, `hyperplonk`, `hyperplonk-johnson`, and `hyperplonk-capacity`, rejected by `plonkfri`),
protocol-level native LogUp-GKR lookups (`PublicParams.NativeLookups` / `-native_lookups`
benchmark flag, default `false`, zero overhead when disabled; supported on `hyperplonk*`
and `hyperplonk-goldilocks*` variants, mutually exclusive with `UseLookups`), and configurable WHIR
rate (`PublicParams.WHIRLogInvRate` / `-whir_log_inv_rate`, `0` = default `3` on BN254 or `2` on Goldilocks,
supported `1`, `2`, `3` on `hyperplonk*` and `hyperplonk-goldilocks*` variants) instead of the Bulletproof-style proofs of `zkatdlog`. It is a port of Panurus pull request
[#2540](https://github.com/LFDT-Panurus/panurus/pull/2540), rebased onto Panurus `main`
(`v0.28.1-0.20261130092825-8c17a088210e`).

Status: **experimental**. Do not use it in production.

## Limits

- The port follows an open, unmerged pull request. The driver, the wire formats, the
  public-parameter layout and the circuits can change without notice.
- Not security reviewed. The in-tree plonk-FRI and HyperPlonk + WHIR provers and verifiers
  (`nogh/v1/crypto/internal/plonkfri` and `nogh/v1/crypto/internal/hyperplonk`, derived from
  ConsenSys gnark) have no audit. The `hyperplonk-johnson` variant additionally relies on
  unreviewed preprints (ePrint 2025/2110 and 2025/2051) for smaller proofs, and the
  `hyperplonk-capacity` variant relies on the unproven list-decoding capacity conjecture
  (BCIKS20 Conj. 8.4 / WHIR §6.2) for the smallest proofs and fastest verification. For the 128-bit
  round-by-round soundness field-size constraints of WHIR (`UniqueDecoding` vs. `Johnson`) when
  considering small-field extensions, see
  [WHIR Small-Field 128-Bit Soundness](../../../../docs/drivers/zkatsnark.md#whir-small-field-128-bit-soundness-uniquedecoding-vs-johnson).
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
  - HyperPlonk + WHIR hardware acceleration: ARM64 and AMD64 assembly are enabled by default
    on `arm64` (33 kernels) and `amd64` (98 kernels across `internal/frvec`, `internal/whir`,
    `internal/par`, `goldilocks/internal/{e4,gvec,whir}`, and `nogh/v1/internal/fastsha256`
    — 131 total `^TEXT` kernels: SHA-NI, 16-way AVX-512F SHA-256 Merkle prover & verifier,
    ADX/BMI2 lazy radix-4 FFT and `frvec`, Goldilocks AVX-512F `gvec`/FFT and `e4` kernels,
    and runtime-dispatched 8-way AVX-512 IFMA52 radix-$2^{52}$ SOA kernels; disable with
    `-tags purego`), Apple Silicon
    Metal GPU offloading is opt-in via `-tags metal` (`darwin/arm64` with cgo), and a CUDA scaffold
    (`-tags cuda`, `internal/whir/internal/cuda`) currently falls back to CPU.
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

The module has 25 `FuzzXxx` targets. Run one with
`go test <pkg> -run='^$' -fuzz='^FuzzXxx$' -fuzztime=20s`.
