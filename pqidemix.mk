# Support for the pqidemix (post-quantum anonymous credential) offline CA module
# in x/token/services/identity/pqidemix/ca. The runtime module
# x/token/services/identity/pqidemix is pure Go and lives in GO_MODULES; the
# offline CA module stays out of GO_MODULES because its cissuer package uses cgo
# and links a native library, liblazer.a, that is not part of this repository.
# These targets build lazer with the pqidemix patch series and install what the
# CA module links against into $(PQIDEMIX_PREFIX), so that `make pqidemix-ca-test`
# (or plain `go test` in the CA module) works.
#
# Prerequisites: a C/C++ toolchain, make, cmake, unzip, patch, git, GMP and MPFR
# (e.g. `apt-get install build-essential cmake unzip patch git libgmp-dev libmpfr-dev`
# or `brew install cmake gmp mpfr`).
#
# Where the lazer sources come from:
#   (unset)                    LAZER_REPO at the pinned LAZER_COMMIT (the default)
#   LAZER_REF=<branch or tag>  LAZER_REPO at that ref instead of the pinned commit
#   LAZER_SRC=/path/to/lazer   copy of a local checkout (it is never built in place)
# Either way, the local patches in $(PQIDEMIX_PATCHES) are then applied, in
# lexical order, to the copy in $(PQIDEMIX_BUILD); the LAZER_SRC checkout itself
# is never modified. A patch that does not apply exactly (no fuzz, not already
# applied) fails the build. The revision that was built and the applied patches
# with their sha256 are recorded in $(PQIDEMIX_PREFIX)/REVISION.
#
# Examples:
#   make pqidemix-ca-install
#   make pqidemix-ca-install LAZER_SRC=$$HOME/go/src/github.com/lazer-crypto/lazer
#   make pqidemix-ca-test
#   make pqidemix-bench

PQIDEMIX_MODULE    ?= x/token/services/identity/pqidemix
PQIDEMIX_CA_MODULE ?= x/token/services/identity/pqidemix/ca
TIDY_GO_MODULES    += $(PQIDEMIX_CA_MODULE)
# Skip .patch files in misspell when pqidemix.mk is included standalone without lazer.mk.
ifeq (,$(findstring \.patch,$(MISSPELL_SKIP)))
MISSPELL_SKIP      := $(MISSPELL_SKIP)|\.patch$$
endif
# Defaults in case pqidemix.mk is included standalone without lazer.mk.
LAZER_REPO         ?= https://github.com/lazer-crypto/lazer.git
LAZER_COMMIT       ?= b958e247a2fdb9593b3c25c9603c6c5305c19420
LAZER_REF          ?=
LAZER_SRC          ?=
LAZER_CFLAGS       ?=
# The cgo directives of the cissuer package point at this directory (relative to the
# package), so it is not configurable.
PQIDEMIX_PREFIX  := $(CURDIR)/.pqidemix-lazer
PQIDEMIX_BUILD   := $(PQIDEMIX_PREFIX)/build
# Local fixes and optimizations to lazer, applied by pqidemix-ca-fetch.
PQIDEMIX_PATCHES := $(CURDIR)/$(PQIDEMIX_CA_MODULE)/patches
PQIDEMIX_SHA256  := $(shell command -v sha256sum >/dev/null 2>&1 && echo sha256sum || echo 'shasum -a 256')
PQIDEMIX_LIBS     = $(PQIDEMIX_PREFIX)/lib/liblazer.a $(PQIDEMIX_PREFIX)/lib/libhexl.a $(PQIDEMIX_PREFIX)/include/lazer.h $(PQIDEMIX_PREFIX)/include/src/moduli.h

.PHONY: pqidemix-ca-install pqidemix-install
# build lazer and install lazer.h, liblazer.a and libhexl.a into $(PQIDEMIX_PREFIX)
pqidemix-ca-install: pqidemix-ca-fetch
	@echo "Building lazer for pqidemix CA in $(PQIDEMIX_BUILD)"
	@rm -f $(PQIDEMIX_BUILD)/liblazer.a $(PQIDEMIX_BUILD)/lazer.h
	$(MAKE) -C $(PQIDEMIX_BUILD) liblazer.a lazer.h $(if $(strip $(LAZER_CFLAGS)),CFLAGS="$(LAZER_CFLAGS)")
	@mkdir -p $(PQIDEMIX_PREFIX)/include/src $(PQIDEMIX_PREFIX)/lib
	cp $(PQIDEMIX_BUILD)/lazer.h $(PQIDEMIX_PREFIX)/include/lazer.h
	@# lazer.h includes "src/moduli.h" relative to itself
	cp $(PQIDEMIX_BUILD)/src/moduli.h $(PQIDEMIX_PREFIX)/include/src/moduli.h
	cp $(PQIDEMIX_BUILD)/liblazer.a $(PQIDEMIX_PREFIX)/lib/liblazer.a
	cp "$$(find $(PQIDEMIX_BUILD)/third_party/hexl-development/build -name libhexl.a | head -n 1)" $(PQIDEMIX_PREFIX)/lib/libhexl.a
	@mv $(PQIDEMIX_BUILD)/.lazer-revision $(PQIDEMIX_PREFIX)/REVISION
	@cat $(PQIDEMIX_PREFIX)/REVISION
	@echo "pqidemix lazer installed in $(PQIDEMIX_PREFIX), run 'make pqidemix-ca-test'"

pqidemix-install: pqidemix-ca-install

.PHONY: pqidemix-ca-fetch
# get a fresh copy of the lazer sources in $(PQIDEMIX_BUILD)
pqidemix-ca-fetch:
	@rm -rf $(PQIDEMIX_BUILD)
	@mkdir -p $(PQIDEMIX_PREFIX)
ifeq ($(strip $(LAZER_SRC)),)
	git init -q $(PQIDEMIX_BUILD)
	git -C $(PQIDEMIX_BUILD) fetch -q --depth 1 $(LAZER_REPO) $(or $(strip $(LAZER_REF)),$(LAZER_COMMIT))
	git -C $(PQIDEMIX_BUILD) checkout -q FETCH_HEAD
	@printf 'repo:   %s\nref:    %s\ncommit: %s\n' "$(LAZER_REPO)" "$(or $(strip $(LAZER_REF)),pinned)" \
		"$$(git -C $(PQIDEMIX_BUILD) rev-parse HEAD)" > $(PQIDEMIX_BUILD)/.lazer-revision
else
	@test -d "$(LAZER_SRC)/src" || { echo "LAZER_SRC=$(LAZER_SRC) is not a lazer checkout"; exit 1; }
	@mkdir -p $(PQIDEMIX_BUILD)
	@# copy the sources, but not build products nor the extracted third-party trees
	cd $(LAZER_SRC) && tar -cf - --exclude=.git --exclude='*.o' --exclude=liblazer.a --exclude=liblazer.so \
		--exclude=lazer.h --exclude=third_party/hexl-development --exclude=third_party/Falcon-impl-20211101 . \
		| tar -xf - -C $(PQIDEMIX_BUILD)
	@{ printf 'source: %s\n' "$(abspath $(LAZER_SRC))"; \
	   if git -C $(LAZER_SRC) rev-parse -q HEAD >/dev/null 2>&1; then \
	     printf 'commit: %s%s\n' "$$(git -C $(LAZER_SRC) rev-parse HEAD)" \
	       "$$(test -z "$$(git -C $(LAZER_SRC) status --porcelain --untracked-files=no)" || echo ' (with uncommitted changes)')"; \
	   else echo 'commit: unknown (not a git checkout)'; fi; } > $(PQIDEMIX_BUILD)/.lazer-revision
endif
	@# apply the local patches strictly: no fuzz, no reversed or
	@# already applied patch, no partial application
	@printf 'patches:\n' >> $(PQIDEMIX_BUILD)/.lazer-revision
	@set -e; for p in $$(ls $(PQIDEMIX_PATCHES)/*.patch 2>/dev/null | LC_ALL=C sort); do \
		echo "Applying $$(basename $$p)"; \
		patch --forward --strip=1 --fuzz=0 --batch --quiet -d $(PQIDEMIX_BUILD) -i $$p \
			|| { echo "pqidemix lazer patch $$(basename $$p) does not apply to $(PQIDEMIX_BUILD)"; exit 1; }; \
		printf '  %s  %s\n' "$$($(PQIDEMIX_SHA256) < $$p | cut -d' ' -f1)" "$$(basename $$p)" \
			>> $(PQIDEMIX_BUILD)/.lazer-revision; \
	done

.PHONY: pqidemix-ca-check
# check that pqidemix lazer is installed
pqidemix-ca-check:
	@for f in $(PQIDEMIX_LIBS); do \
		test -f $$f || { echo "$$f not found, run 'make pqidemix-ca-install' first"; exit 1; }; \
	done
	@if test -f $(PQIDEMIX_PREFIX)/REVISION; then sed 's/^/pqidemix-lazer /' $(PQIDEMIX_PREFIX)/REVISION; \
	else echo "pqidemix-lazer revision unknown (installed before REVISION was recorded)"; fi
	@# the installed lazer must have been built with the current patches: an older
	@# build still links, without the fixes
	@want="$$(for p in $$(ls $(PQIDEMIX_PATCHES)/*.patch 2>/dev/null | LC_ALL=C sort); do \
		printf '  %s  %s\n' "$$($(PQIDEMIX_SHA256) < $$p | cut -d' ' -f1)" "$$(basename $$p)"; done)"; \
	got="$$(test -f $(PQIDEMIX_PREFIX)/REVISION && sed -n '/^patches:/,$$p' $(PQIDEMIX_PREFIX)/REVISION | sed 1d)"; \
	test "$$want" = "$$got" || { echo "the installed pqidemix lazer was not built with the patches in $(PQIDEMIX_PATCHES), run 'make pqidemix-ca-install'"; exit 1; }

.PHONY: pqidemix-ca-test
# run the unit tests of the pqidemix CA module (needs pqidemix-ca-install)
pqidemix-ca-test: pqidemix-ca-check
	cd $(PQIDEMIX_CA_MODULE) && go test -race -count=1 -timeout 30m ./...

.PHONY: pqidemix-ca-test-short
# like pqidemix-ca-test without the race detector
pqidemix-ca-test-short: pqidemix-ca-check
	cd $(PQIDEMIX_CA_MODULE) && go test -count=1 -timeout 30m ./...

.PHONY: pqidemix-ca-checks
# static checks of the pqidemix CA module: the targets of checks.mk and lint on this
# module only (tidy-check already covers it through TIDY_GO_MODULES)
pqidemix-ca-checks: pqidemix-ca-check
	$(MAKE) licensecheck gofmt goimports misspell ineffassign govet gofix staticcheck govulncheck lint GO_MODULES=$(PQIDEMIX_CA_MODULE)

.PHONY: pqidemix-bench
# print sizes and timings of the pure-Go pqidemix identities
pqidemix-bench:
	cd $(PQIDEMIX_MODULE) && CGO_ENABLED=0 go test -run XXX -bench . -benchtime 3x -v ./

.PHONY: pqidemix-ca-clean pqidemix-clean
# remove the installed pqidemix lazer
pqidemix-ca-clean:
	rm -rf $(PQIDEMIX_PREFIX)/* $(PQIDEMIX_PREFIX)/.[!.]* 2>/dev/null; rmdir $(PQIDEMIX_PREFIX) 2>/dev/null; true

pqidemix-clean: pqidemix-ca-clean
