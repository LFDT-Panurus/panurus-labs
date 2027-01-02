# Unit tests of the Go modules in GO_MODULES. CI runs `make unit-tests` in .github/workflows/tests.yml.
# A module that is not in GO_MODULES (for example, a cgo module) has its own test target in its
# extension makefile, and its own workflow.

# RACE=1 runs the unit tests with the race detector.
RACE ?=
ifeq ($(RACE),1)
RACE_FLAG = -race
export GORACE = history_size=7
endif

# x/integration holds Docker-based ginkgo suites; zkatsnark.mk runs them.
UNIT_TEST_MODULES := $(filter-out x/integration,$(GO_MODULES))

.PHONY: unit-tests
# run the unit tests of every module in GO_MODULES, reporting every failing module
unit-tests:
	@fail=""; \
	for m in $(UNIT_TEST_MODULES); do \
		echo "Testing module $$m"; \
		(cd $$m && go test $(RACE_FLAG) -p 1 -timeout 30m -cover ./...) || fail="$$fail $$m"; \
	done; \
	if [ -n "$$fail" ]; then echo "$@: failing modules:$$fail" >&2; exit 1; fi

.PHONY: unit-tests-race
# run the unit tests of every module in GO_MODULES with the race detector
unit-tests-race:
	@$(MAKE) unit-tests RACE=1
