.PHONY: checks
checks: checks-fast checks-heavy

.PHONY: checks-fast
# fast, purely textual checks (no compilation). Run in CI's 'checks' job.
checks-fast: licensecheck gofmt goimports misspell ineffassign modules-check tidy-check

.PHONY: checks-heavy
# compile-heavy static analysis (invokes the Go type-checker across all
# modules). Run in CI's parallel 'lint' job alongside golangci-lint.
# govulncheck also needs network access to fetch the vuln database.
checks-heavy: govet gofix staticcheck govulncheck

.PHONY: licensecheck
licensecheck:
	@echo Running license check
	@for dir in $(GO_MODULES); do \
		echo "  Checking licenses in module: $$dir"; \
		(cd $$dir && find . -path './.git' -prune -o -name '*.go' -not -name '*.pb.go' -print | xargs addlicense -check) || (echo "Missing license headers in $$dir"; exit 1); \
	done

.PHONY: gofmt
gofmt:
	@echo Running gofmt
	@for dir in $(GO_MODULES); do \
		echo "  Checking format in module: $$dir"; \
		(cd $$dir && { \
			OUTPUT="$$(find . -path './.git' -prune -o -name '*.go' -not -name '*.pb.go' -print | xargs gofmt -l -s || true)"; \
			if [ -n "$$OUTPUT" ]; then \
				echo "The following gofmt issues were flagged in $$dir:"; \
				echo "$$OUTPUT"; \
				echo "The gofmt command 'gofmt -l -s -w' must be run for these files"; \
				exit 1; \
			fi; \
		}) || exit 1; \
	done

.PHONY: goimports
goimports:
	@echo Running goimports
	@for dir in $(GO_MODULES); do \
		echo "  Checking imports in module: $$dir"; \
		(cd $$dir && { \
			OUTPUT="$$(find . -path './.git' -prune -o -name '*.go' -not -name '*.pb.go' -print | xargs goimports -l || true)"; \
			if [ -n "$$OUTPUT" ]; then \
				echo "The following files contain goimports errors in $$dir:"; \
				echo "$$OUTPUT"; \
				echo "The goimports command 'goimports -l -w' must be run for these files"; \
				exit 1; \
			fi; \
		}) || exit 1; \
	done

.PHONY: govet
govet:
	@echo Running go vet
	@for dir in $(GO_MODULES); do \
		echo "  Checking module: $$dir"; \
		(cd $$dir && go vet -all $$(go list ./...)) || exit 1; \
	done

.PHONY: gofix
gofix:
	@echo Running go fix
	@for dir in $(GO_MODULES); do \
		echo "  Checking module: $$dir"; \
		(cd $$dir && { \
			OUTPUT="$$(go fix -diff ./... 2>&1 | grep -v '^go: warning:' | grep -v '^no packages to fix')"; \
			if [ -n "$$OUTPUT" ]; then \
				echo "go fix found modernization opportunities in $$dir:"; \
				echo "$$OUTPUT"; \
				echo ""; \
				echo "Run 'make gofix-apply' to apply these changes automatically."; \
				exit 1; \
			fi; \
		}) || exit 1; \
	done
	@echo "✓ No go fix suggestions - code is up to date."

.PHONY: gofix-apply
gofix-apply:
	@echo Applying go fix to all modules
	@for dir in $(GO_MODULES); do \
		echo "  Applying fixes to module: $$dir"; \
		(cd $$dir && go fix ./...); \
	done
	@echo "✓ go fix applied to all modules."

# Extended regular expression of the paths (relative to the module root) that misspell skips.
# An extension makefile may append to it, e.g. MISSPELL_SKIP := $(MISSPELL_SKIP)|\.patch$$
MISSPELL_SKIP := \.golangci\.yml|testdata

.PHONY: misspell
misspell:
	@echo Running misspell
	@for dir in $(GO_MODULES); do \
		echo "  Checking spelling in module: $$dir"; \
		(cd $$dir && { \
			OUTPUT="$$(find . -path './.git' -prune -o -type f -print | grep -vE '$(MISSPELL_SKIP)' | xargs misspell || true)"; \
			if [ -n "$$OUTPUT" ]; then \
				echo "The following files in $$dir have spelling errors:"; \
				echo "$$OUTPUT"; \
				exit 1; \
			fi; \
		}) || exit 1; \
	done

.PHONY: staticcheck
staticcheck:
	@echo Running staticcheck
	@for dir in $(GO_MODULES); do \
		echo "  Checking module: $$dir"; \
		(cd $$dir && { \
			OUTPUT="$$(staticcheck -tests=false ./... | grep -v .pb.go || true)"; \
			if [ -n "$$OUTPUT" ]; then \
				echo "The following staticcheck issues were flagged in $$dir:"; \
				echo "$$OUTPUT"; \
				exit 1; \
			fi; \
		}) || exit 1; \
	done

.PHONY: govulncheck
# scan for known vulnerabilities in the module's dependencies, restricted to
# vulnerabilities reachable from actually-called code (govulncheck's call-graph
# analysis, as opposed to a plain dependency-version scan). Findings listed in
# ci/govulncheck-allowlist.txt (e.g. no fix published upstream) don't fail the
# build; see that file for the reasoning behind each entry.
govulncheck:
	@echo Running govulncheck
	@for dir in $(GO_MODULES); do \
		echo "  Checking module: $$dir"; \
		(cd $$dir && $(CURDIR)/ci/scripts/govulncheck.sh) || exit 1; \
	done

.PHONY: gocyclo
gocyclo:
	@echo Running gocyclo
	@for dir in $(GO_MODULES); do \
		echo "  Checking module: $$dir"; \
		(cd $$dir && gocyclo -over 15 $$(go list -f '{{.Dir}}' ./...)) || { echo "Found some code with a Cyclomatic complexity over 15 in $$dir! Better refactor"; exit 1; }; \
	done

.PHONY: ineffassign
ineffassign:
	@echo Running ineffassign
	@for dir in $(GO_MODULES); do \
		echo "  Checking module: $$dir"; \
		(cd $$dir && ineffassign $$(go list -f '{{.Dir}}' ./...)) || exit 1; \
	done

.PHONY: modules-check
# check that every tracked Go module is in TIDY_GO_MODULES, so that no module escapes `make tidy`
modules-check:
	@echo "Checking that every Go module is listed..."
	@fail=0; \
	for m in $$(git ls-files -- go.mod '*/go.mod' | xargs -n1 dirname | sort -u); do \
		case " $(TIDY_GO_MODULES) " in \
			*" $$m "*) ;; \
			*) echo "module $$m is not in TIDY_GO_MODULES: add it to GO_MODULES (Makefile) or append it in its extension makefile" >&2; fail=1 ;; \
		esac; \
	done; \
	exit $$fail

.PHONY: tidy-check
# check that go modules are tidy (run 'make tidy' to fix)
tidy-check:
	@echo "Checking Go modules are tidy..."
	@for dir in $(TIDY_GO_MODULES); do \
		echo "  Checking module: $$dir"; \
		(cd $$dir && go mod tidy) || exit 1; \
	done
	@if git diff --name-only | grep -qE '(go\.mod|go\.sum)'; then \
		echo ""; \
		echo "The following go.mod/go.sum files are not tidy:"; \
		git diff --name-only | grep -E '(go\.mod|go\.sum)'; \
		echo ""; \
		echo "Run 'make tidy' to fix this."; \
		exit 1; \
	fi
	@echo "✓ All Go modules are tidy."
