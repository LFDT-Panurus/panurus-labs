# pqidemix/ca: offline Falcon-512 Certificate Authority

Standalone offline Certificate Authority module for `pqidemix`. It generates
Falcon-512 issuer keypairs and performs blind credential issuance (`P1`) via
the native `lazer` C library, producing on-disk issuer keys and signer
configurations consumed by the pure-Go
[`x/token/services/identity/pqidemix`](../README.md) runtime module.

Status: **experimental**.

## Layout

- `ca.go` — `NewIssuerKey`, `IssueSignerConfig`, `IssueSignerConfigWithAlg`,
  `WriteIssuerKeys`, `ReadIssuerKeys`, `WriteSignerConfig`, `NewConfig`
- `cissuer/` — cgo bindings to `anoncreds.c` and `liblazer.a` for Falcon-512
  keygen, attribute masking, blind issuance, and user state export
- `cmd/pqidemixgen/` — CLI tool for offline key generation and enrollment:
  ```
  pqidemixgen ca-keygen    -out DIR
  pqidemixgen signerconfig -ca DIR -out DIR -eid EID -ou OU [-role ROLE] [-rh RH] [-alg mldsa65|mldsa44]
  ```
- `patches/` — local patch series applied to upstream `lazer` by
  `make pqidemix-ca-install`

## Building and testing

Because `cissuer` links against `liblazer.a` (built from upstream `lazer` plus
`patches/`), this module is kept out of `GO_MODULES` and managed through
`pqidemix.mk` in the repository root:

```
make pqidemix-ca-install
make pqidemix-ca-test
make pqidemix-ca-checks
```
