# Panurus Labs Documentation

Panurus Labs hosts experimental extensions of [Panurus](https://github.com/LFDT-Panurus/panurus).
The extensions are not production-ready.

## Extensions

Each extension is its own Go module.
Its documentation lives in this site and in the `README.md` of its module.

| Extension | Module path | Documentation |
|-----------|-------------|---------------|
| lazer: post-quantum anonymous identities | `github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/lazer` | [Lazer identities](services/identity-lazer.md), [credential scheme](services/identity-lazer-anoncreds.md), [local patches](services/identity-lazer-patches.md) |
| pqidemix: fast post-quantum anonymous credentials | `github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix` | [Performance & protocol design](services/identity-pqidemix-performance-design.md), [performance evaluation](services/identity-pqidemix-performance-evaluation.md), [Kestrel feasibility](services/identity-pqidemix-kestrel-feasibility.md) |
| zkatsnark: zero-knowledge SNARK token driver (gnark) | `github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark` | [ZKAT-SNARK driver](drivers/zkatsnark.md) |
| hashcomm: hash-commitment token type | `github.com/LFDT-Panurus/panurus-labs/x/token/services/tokens/core/hashcomm` | [hashcomm token type](services/tokens-hashcomm.md) |
| cfabtoken: committed fabtoken driver | `github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken` | [cfabtoken driver](drivers/cfabtoken.md) |

## Development

- [Development Guide](development/development.md): repository layout, how to add an extension, Makefile, CI and documentation.
- [Panurus Documentation](https://github.com/LFDT-Panurus/panurus/blob/main/docs/README.md): the concepts and APIs that the extensions build on.
- [Panurus Development Guidelines](https://github.com/LFDT-Panurus/panurus/blob/main/docs/development/development.md): the coding and testing conventions that also apply here.
