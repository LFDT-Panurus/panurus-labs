# Development Guide

Panurus Labs follows the Panurus development conventions.
See the [Panurus General Guidelines](https://github.com/LFDT-Panurus/panurus/blob/main/docs/development/general.md),
[Idiomatic Go](https://github.com/LFDT-Panurus/panurus/blob/main/docs/development/idiomatic.md) and
[Testing Guide](https://github.com/LFDT-Panurus/panurus/blob/main/docs/development/testing.md).
This page describes only what is specific to this repository.

## Repository Layout

- Every extension is its own Go module.
- The module directory mirrors the Panurus package that the extension extends, under `x/`.
  For example, an identity service extension lives in `x/token/services/identity/<name>`,
  with module path `github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/<name>`.
- The repository root has no `go.mod`.
  The `tools` module pins the development tools.
- An extension depends on a released Panurus version or on a pseudo-version of a Panurus `main` commit.
  It does not use a `replace` directive.
- An extension does not change Panurus.
  If it needs a constant that Panurus does not define (for example, an identity type), it defines the constant locally and documents the possible collision.

## Adding an Extension

1. Create the module under its mirrored path in `x/`.
2. Add a `README.md` to the module: what the extension does, its status, and how to build and test it.
3. Register the module in the `Makefile`:
    - A pure-Go module goes in `GO_MODULES`.
      `make checks`, `make lint` and `make unit-tests` then cover it, and so does the `Tests` workflow.
    - A module that needs a native build (for example, a cgo library) stays out of `GO_MODULES`.
      Add an `<extension>.mk` file at the repository root, and include it in the `Makefile` under "Extension makefiles".
      The file appends the module to `TIDY_GO_MODULES`, and adds its own build, check and test targets.
      To reuse the generic checks, run them on the module only:
      `$(MAKE) licensecheck gofmt goimports misspell ineffassign govet gofix staticcheck govulncheck lint GO_MODULES=<module>`.
      If the module tree holds files that misspell must skip, append a pattern to `MISSPELL_SKIP`.
      Add a workflow for the module under `.github/workflows/`, and add its jobs to `.mergify.yml`.
4. Wire every `FuzzXxx` target into a nightly fuzz workflow (see [Fuzz Testing](#fuzz-testing)).
5. Add the extension to the table in [the documentation home](../README.md) and in the root `README.md`.
   Add its pages to the `nav` of `mkdocs.yml`.

`make modules-check` fails if a tracked `go.mod` is not in `TIDY_GO_MODULES`.

## Makefile

| Target | What it does |
|--------|--------------|
| `make install-tools` | Installs the tools of `tools/tools.go` and golangci-lint. |
| `make checks` | Runs `checks-fast` (license, gofmt, goimports, misspell, ineffassign, modules-check, tidy-check) and `checks-heavy` (go vet, go fix, staticcheck, govulncheck) on `GO_MODULES`. |
| `make lint` | Runs golangci-lint on `GO_MODULES`. `make lint-auto-fix` also applies the fixes. |
| `make unit-tests` | Runs the unit tests of `GO_MODULES`, except `x/integration` (Docker suites; see `zkatsnark.mk`). `make unit-tests-race` adds the race detector. |
| `make tidy` | Runs `go mod tidy` in `TIDY_GO_MODULES`. |
| `make update-dep DEP=<module> VER=<version>` | Sets a dependency version in every module that requires it, then tidies. |
| `make docs` | Builds the documentation site in strict mode (same as `make docs-build`). |
| `make docs-install`, `make docs-serve` | Installs the pinned MkDocs dependencies, and serves the site locally. |

Extension makefiles add their own targets.
The README of each extension lists them.

## Fuzz Testing

Add a `FuzzXxx` test to every exported function that parses untrusted bytes.
Seed the corpus with valid, empty and malformed inputs.
Add every target to the matrix of a nightly fuzz workflow under `.github/workflows/`.
A target that is not in a matrix runs only its seed corpus, in the unit tests.

## Documentation

The site is built with [MkDocs](https://www.mkdocs.org/) and the [Material theme](https://squidfunk.github.io/mkdocs-material/).

```bash
python3 -m venv .venv && . .venv/bin/activate
make docs-install
make docs-serve   # http://127.0.0.1:8000
make docs         # mkdocs build --strict
```

The `Check Markdown links` workflow checks the links. Run the offline check locally with:

```bash
lychee --offline --include-fragments --no-progress 'docs/**/*.md' '*.md' 'x/**/*.md'
```

## Commits and Pull Requests

See [DEVELOPMENT.md](../../DEVELOPMENT.md):
DCO sign-off on every commit (`git commit -s`), linear history, and Conventional Commit subjects.
