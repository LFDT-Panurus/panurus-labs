TOP = .

# Go modules that the generic targets check, lint and test (checks.mk, unit-tests.mk, lint).
# Add a module here when it builds and tests with plain `go build` and `go test`.
# x/integration builds with plain `go build`; unit-tests.mk skips its Docker-based suites.
# A module that needs a native build (for example, a cgo library) stays out of this list:
# its own <extension>.mk adds the targets for it (see docs/development/development.md).
GO_MODULES := x/token/core/zkatsnark x/token/core/cfabtoken x/token/services/tokens/core/hashcomm x/token/services/identity/pqidemix x/integration
# Go modules that `make tidy` and `make tidy-check` cover. An extension makefile that keeps its
# module out of GO_MODULES appends the module here. `make modules-check` fails if a module is missing.
TIDY_GO_MODULES := $(GO_MODULES) tools

# include the checks target
include $(TOP)/checks.mk
# include the unit-test targets
include $(TOP)/unit-tests.mk

# Extension makefiles: one include for each extension that needs its own targets.
# the lazer (post-quantum identity) targets
include $(TOP)/lazer.mk
# the pqidemix (post-quantum identity) targets
include $(TOP)/pqidemix.mk
# the zkatsnark driver targets
include $(TOP)/zkatsnark.mk
# the cfabtoken driver targets (uses the integration variables of zkatsnark.mk)
include $(TOP)/cfabtoken.mk

all: install-tools checks unit-tests

.PHONY: install-tools
# install tools required for development and testing
install-tools:
# Thanks for great inspiration https://marcofranssen.nl/manage-go-tools-via-go-modules
	@echo Installing tools from tools/tools.go
	@cd tools; cat tools.go | grep _ | awk -F'"' '{print $$2}' | xargs -tI % bash -c 'go install % || (sleep 2 && go install %)'
	@$(MAKE) install-linter-tool

.PHONY: tidy
# tidy up go modules
tidy:
	@echo "Tidying Go modules..."
	@for dir in $(TIDY_GO_MODULES); do \
		echo "  Tidying module: $$dir"; \
		(cd $$dir && go mod tidy) || exit 1; \
	done

.PHONY: lint
# run various linters
lint:
	@echo "Running Go Linters..."
	@for dir in $(GO_MODULES); do \
		echo "  Linting module: $$dir"; \
		(cd $$dir && golangci-lint run --color=always --timeout=4m ./...) || exit 1; \
	done

.PHONY: lint-auto-fix
# run linters with auto-fix
lint-auto-fix:
	@echo "Running Go Linters with auto-fix..."
	@for dir in $(GO_MODULES); do \
		echo "  Linting module: $$dir"; \
		(cd $$dir && golangci-lint run --color=always --timeout=4m --fix ./...) || exit 1; \
	done

.PHONY: install-linter-tool
# install golangci-lint
# Number of attempts for the CDN download below; overridable, e.g. LINTER_INSTALL_ATTEMPTS=5.
LINTER_INSTALL_ATTEMPTS ?= 3
install-linter-tool:
	@echo "Installing golangci Linter"
# The install script downloads the pinned release binary from GitHub's CDN, which
# intermittently returns 504 (Gateway Time-out). Its own retry budget is too short to
# ride out those windows, so retry up to $(LINTER_INSTALL_ATTEMPTS) times with escalating backoff.
	@for i in $$(seq 1 $(LINTER_INSTALL_ATTEMPTS)); do \
	  curl -sSfL https://raw.githubusercontent.com/golangci/golangci-lint/HEAD/install.sh | sh -s -- -b $(HOME)/go/bin v2.14.0 && break; \
	  if [ "$$i" = "$(LINTER_INSTALL_ATTEMPTS)" ]; then echo "golangci-lint install failed after $(LINTER_INSTALL_ATTEMPTS) attempts" >&2; exit 1; fi; \
	  echo "golangci-lint install attempt $$i failed; retrying in $$((i*10))s" >&2; sleep $$((i*10)); \
	done

.PHONY: fmt
fmt: ## Run gofmt on every module in GO_MODULES
	@echo "Running gofmt..."
	@for dir in $(GO_MODULES); do \
		echo "  Formatting module: $$dir"; \
		(cd $$dir && find . -path './.git' -prune -o -name '*.go' -print | xargs gofmt -l -s -w); \
	done

.PHONY: update-dep
# set a dependency to a version in every module that requires it, e.g.
# make update-dep DEP=github.com/LFDT-Panurus/panurus VER=v0.0.0-...
update-dep:
	@test -n "$(DEP)" || (echo "usage: make update-dep DEP=module/path VER=vX.Y.Z" && exit 1)
	@test -n "$(VER)" || (echo "usage: make update-dep DEP=module/path VER=vX.Y.Z" && exit 1)
	@find . -name go.mod -not -path '*/vendor/*' -exec bash -ec '\
		for mod do \
			dir=$$(dirname "$$mod"); \
			cd "$$dir" || exit 1; \
			if go list -m all | grep -q "^$(DEP) "; then \
				echo "==> $$(pwd)"; \
				go get "$(DEP)@$(VER)" || exit 1; \
			fi; \
			cd - >/dev/null || exit 1; \
		done \
	' bash {} +
	@$(MAKE) tidy

.PHONY: docs-install
# Install documentation dependencies
docs-install:
	pip install -r requirements.txt --require-hashes

.PHONY: docs-serve
# Serve documentation locally for development
docs-serve:
	mkdocs serve

.PHONY: docs-build
# Build the static documentation site for production
docs-build:
	mkdocs build --strict

.PHONY: docs
# Build the documentation site (same as docs-build)
docs: docs-build
