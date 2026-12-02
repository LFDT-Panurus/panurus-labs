# Panurus Labs

Experimental extensions of [Panurus](https://github.com/LFDT-Panurus/panurus).
Every extension is its own Go module under a mirrored path in `x/`.
See [docs/development/development.md](docs/development/development.md) for the layout and how to add an extension.

## 🚀 Quick Reference Commands

### Testing
- `make unit-tests` - Unit tests of the modules in `GO_MODULES`
- `make unit-tests-race` - Same, with the race detector
- Extensions with a native build have their own targets (see the extension's `<name>.mk` and README)
- `make unit-tests-zkatsnark ZKATSNARK_SHARD=<shard>` - zkatsnark driver unit tests under `-race` (CI shards)
- `make integration-tests-chaguar-zkatsnark TEST_FILTER="T1"` - zkatsnark integration suite (needs Docker, `make download-fabric fxconfig configtxgen integration-docker-images`)

### Development & CI Preparation
- `make install-tools` - Install development dependencies
- `make fmt` - Format code using gofmt
- `make lint` - Check code style
- `make lint-auto-fix` - Auto-fix linting issues (recommended pre-commit)
- `make checks` - Run all pre-CI checks (license, fmt, vet, etc.)
- `make docs` - Build the documentation site in strict mode

### Maintenance
- `make tidy` - Synchronize Go dependencies
- `make update-dep DEP=github.com/LFDT-Panurus/panurus VER=<version>` - Move every module to a Panurus version

## 🏗️ Repository Conventions

- **One module per extension**, at the path that mirrors the Panurus package it extends
  (e.g. `x/token/services/identity/<name>`, module `github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/<name>`).
- **Do not change Panurus.** Depend on a Panurus release or `main` pseudo-version, without a `replace` directive.
  Define locally what Panurus does not provide, and document possible collisions.
- **Register every module** in the `Makefile`: in `GO_MODULES` if it is pure Go, else in its own `<name>.mk`
  that appends to `TIDY_GO_MODULES`. `make modules-check` enforces it.
- **Experimental**: state the status and limits of each extension in its README.

## 🧪 Testing Strategy

### Unit Tests
- Located alongside implementation code (`*_test.go`)
- Use testify for assertions (`assert` for values, `require` for error handling)
- Prefer table-driven tests
- New behaviour needs a test that fails without the change

### Fuzz Testing
- Add a `FuzzXxx` test (Go native fuzzing) to every exported function that parses
  untrusted bytes (deserializers, wire-format decoders, signature/identity parsers),
  when the entry point is added or touched.
- Seed the corpus with `f.Add(...)`: valid input, empty input, truncated/malformed
  input, and known historical edge cases.
- Verify locally before committing: `go test <pkg> -run='^$' -fuzz='^FuzzXxx$' -fuzztime=20s`,
  plus a plain `go test <pkg>` run.
- **Wire every new `FuzzXxx` target into a nightly fuzz workflow** under `.github/workflows/`.
  A target that is not in a matrix runs only its seed corpus.

## 📝 Development Conventions

### Coding Standards
Follow the Panurus conventions ([AGENTS.md](https://github.com/LFDT-Panurus/panurus/blob/main/AGENTS.md#coding-standards)):
- **Error Handling**: Handle errors explicitly; avoid blank identifier for errors
- **Error Construction**: Never use `fmt.Errorf` (or `fmt` at all) to build or wrap errors. Use `github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors` (`errors.New`, `errors.Errorf`, `errors.Wrap`, `errors.Wrapf`, `errors.WithMessage`, `errors.Join`, etc.).
- **Interfaces**: Define small, focused interfaces on consumer side; favor composition
- **Concurrency**: Avoid shared state; validate with the race detector
- **Globals**: Avoid global variables for testability
- **Secret Keys**: Never cache private keys; load them only when needed, and wipe them after use
- **Documentation**: All exported functions MUST have Godoc comments

### Git Workflow
- **DCO Sign-off**: All commits MUST be signed off (`git commit -s`)
- **Conventional Commits**: e.g. `feat(identity): ...`, `ci(identity): ...`, `build: ...`, `docs: ...`
- **Linear History**: Use rebase workflow; avoid merge commits
- **License**: Apache License, Version 2.0, with the SPDX header in every source file

### Issue & PR Metadata (Workflow Rule)
- **Open an issue before non-trivial work**, unless one already exists. Describe the problem/impact only.
- **Link the PR to its issue** with `Fixes #N` / `Closes #N` in the PR body.
- Never push directly or open a PR without the user's explicit go-ahead; confirm before
  `git push` and before `gh pr create`.

### Plan Documentation (Workflow Rule)
Before implementing any task:
1. Create `plan.md` in project root (it is git-ignored) with:
   - Clear goal description
   - Numbered implementation steps
   - "Implementation Progress" section with `[ ] Pending` checkboxes
2. Update immediately when completing steps: `[x] Done` + brief change notes
3. Log blockers/decisions under `## Notes & Decisions`
4. Mark plan as `✅ COMPLETE` when finished

### Documentation Updates (Workflow Rule)
Before marking a task complete, update the relevant documentation:
- The extension's `README.md` and its pages under `docs/` must match the code.
- A new extension gets a row in the extensions table of `README.md` and `docs/README.md`, and its pages in the `mkdocs.yml` `nav`.
- `make docs` must pass (strict mode).
