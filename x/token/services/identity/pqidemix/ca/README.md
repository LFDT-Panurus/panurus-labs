# pqidemix/ca: pure-Go offline Falcon-512 Certificate Authority

Offline Certificate Authority package for `pqidemix`. It generates Falcon-512
issuer keypairs and performs blind credential issuance (`P1`) in **100% pure Go
(`CGO_ENABLED=0`)**, producing on-disk issuer keys and signer configurations
consumed by [`x/token/services/identity/pqidemix`](../README.md).

Status: **experimental**.

## Layout

- `ca.go` — `NewIssuerKey`, `IssueSignerConfig`, `IssueSignerConfigWithAlg`,
  `WriteIssuerKeys`, `ReadIssuerKeys`, `WriteSignerConfig`, `NewConfig`
- `cmd/pqidemixgen/` — pure-Go CLI tool for offline key generation and enrollment:
  ```
  pqidemixgen ca-keygen    -out DIR [-force]
  pqidemixgen signerconfig -ca DIR -out DIR -eid EID -ou OU [-role ROLE] [-rh RH] [-alg mldsa65|mldsa44] [-force]
  ```

## Building and testing

`ca` is part of the pure-Go `x/token/services/identity/pqidemix` module in
`GO_MODULES` (no C compiler or `liblazer.a` required):

```
cd x/token/services/identity/pqidemix
CGO_ENABLED=0 go build ./ca/cmd/pqidemixgen
CGO_ENABLED=0 go test -count=1 ./ca/...
go test -race -count=1 ./ca/...
```
