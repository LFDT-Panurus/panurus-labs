# Panurus Labs

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202-blue" alt="License"></a>
  <a href="https://github.com/LFDT-Panurus/panurus-labs/actions/workflows/tests.yml"><img src="https://github.com/LFDT-Panurus/panurus-labs/actions/workflows/tests.yml/badge.svg?branch=main" alt="Tests"></a>
  <a href="https://github.com/LFDT-Panurus/panurus-labs/actions/workflows/codeql-analysis.yml"><img src="https://github.com/LFDT-Panurus/panurus-labs/actions/workflows/codeql-analysis.yml/badge.svg?branch=main" alt="CodeQL"></a>
</p>

Panurus Labs is the place to experiment with extensions of [Panurus](https://github.com/LFDT-Panurus/panurus).
An extension adds a driver, a service, or another component on top of Panurus, without changing Panurus.
An extension that matures can move to Panurus.

# Disclaimer

The extensions in this repository are experimental.
They are not production-ready, they have not been audited, and their APIs can change at any time.
Use them at your own risk.

# Layout

- Every extension is its own Go module.
- The module directory mirrors the Panurus package that the extension extends, under `x/`.
  For example, an identity extension lives in `x/token/services/identity/<name>`,
  with module path `github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/<name>`.
- An extension depends on Panurus as a regular Go module, without a `replace` directive.

# Extensions

| Extension | Module path | Status | Documentation |
|-----------|-------------|--------|---------------|
| lazer: post-quantum anonymous identities | `github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/lazer` | Experimental | [README](x/token/services/identity/lazer/README.md) |
| pqidemix: fast post-quantum anonymous credentials (ML-DSA + LNP-tbox) | `github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix` | Experimental | [README](x/token/services/identity/pqidemix/README.md), [design](docs/services/identity-pqidemix-performance-design.md), [evaluation](docs/services/identity-pqidemix-performance-evaluation.md) |
| zkatsnark: zero-knowledge SNARK token driver (gnark) | `github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark` | Experimental | [README](x/token/core/zkatsnark/README.md), [docs](docs/drivers/zkatsnark.md) |
| hashcomm: hash-commitment token type for the tokens service | `github.com/LFDT-Panurus/panurus-labs/x/token/services/tokens/core/hashcomm` | Experimental | [README](x/token/services/tokens/core/hashcomm/README.md), [docs](docs/services/tokens-hashcomm.md) |
| cfabtoken: committed fabtoken driver (privacy against ledger readers) | `github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken` | Experimental | [README](x/token/core/cfabtoken/README.md), [docs](docs/drivers/cfabtoken.md) |

# Build and Test

```bash
make install-tools   # development tools and golangci-lint
make checks          # static checks
make lint            # golangci-lint
make unit-tests      # unit tests of the pure-Go modules
make docs            # documentation site (needs `make docs-install`)
```

An extension with a native build has its own targets. Its README lists them.

# Useful Links

- [`Documentation`](docs/README.md): The entry point for the Panurus Labs documentation.
- [`Development`](docs/development/development.md): Repository layout, how to add an extension, Makefile and CI.
- [`Contributing`](CONTRIBUTING.md): How to contribute to the project.
- [`Security`](SECURITY.md): How to report a security vulnerability.
- [`Panurus`](https://github.com/LFDT-Panurus/panurus): The project that these extensions build on.
- `Feedback`: Submit your issues [`here`](https://github.com/LFDT-Panurus/panurus-labs/issues).
  You can reach us on [Discord](https://discord.gg/hyperledger) in #panurus.

# License

This project is licensed under the Apache 2 License - see the [`LICENSE`](LICENSE) file for details
