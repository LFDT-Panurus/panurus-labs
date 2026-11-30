# Targets for the ZKAT-SNARK driver in x/token/core/zkatsnark. The module is in GO_MODULES, so
# `make unit-tests` covers it. These targets shard the slow race-enabled run for CI.
# See x/token/core/zkatsnark/README.md.

ZKATSNARK_DIR := x/token/core/zkatsnark

.PHONY: unit-tests-zkatsnark
# run one shard of the zkatsnark unit tests under the race detector, with coverage written to
# $(ZKATSNARK_DIR)/profile.cov. ZKATSNARK_SHARD is one of validator, setup, crypto, prover, rest, or all
# (the default: every shard sequentially).
unit-tests-zkatsnark:
	@export GORACE=history_size=7; cd $(ZKATSNARK_DIR); go test -race -timeout 60m -coverpkg=./... -coverprofile=profile.cov $$(../../../../ci/scripts/zkatsnark-packages.sh $(ZKATSNARK_SHARD))

.PHONY: unit-tests-zkatsnark-regression
# run the zkatsnark regression tests under the race detector
unit-tests-zkatsnark-regression:
	@cd $(ZKATSNARK_DIR); go test -race -timeout 0 -cover $$(go list ./... | grep 'regression')

# ---- Integration tests (x/integration) ----
# x/integration is its own module, kept out of GO_MODULES: its ginkgo suites need Docker and the
# Fabric binaries, so `make unit-tests` must not run them. `make tidy` and `make tidy-check` cover it
# once it exists. It mirrors Panurus integration/ (see docs/development/development.md).

ZKATSNARK_INTEGRATION_MODULE := x/integration
ifneq ($(wildcard $(ZKATSNARK_INTEGRATION_MODULE)/go.mod),)
TIDY_GO_MODULES += $(ZKATSNARK_INTEGRATION_MODULE)
endif

# pinned versions, same as Panurus
FABRIC_VERSION ?= 3.1.4
FABRIC_CA_VERSION ?= 1.5.7
FABRIC_TWO_DIGIT_VERSION = $(shell echo $(FABRIC_VERSION) | cut -d '.' -f 1,2)
FABRIC_X_TOOLS_VERSION ?= v1.0.3
FABRIC_X_COMMITTER_VERSION ?= 1.0.7

# The fabric binaries live outside the repository tree (chaincode packaging needs a stable path).
FABRIC_BINARY_BASE ?= $(abspath $(TOP)/../fabric)
FAB_BINS ?= $(FABRIC_BINARY_BASE)/bin
# FSC's fabric-x network looks up fxconfig and configtxgen in the fabric-x subdirectory of FAB_BINS.
FAB_BINS_FABRIC_X = $(FAB_BINS)/fabric-x

# ginkgo options and label filter of the integration suite (labels T1, T2, ..., or "T1 && websocket")
GINKGO_TEST_OPTS ?=
GINKGO_TEST_OPTS += --keep-going -cover
TEST_FILTER ?=

ZKATSNARK_ITEST_DIR := $(ZKATSNARK_INTEGRATION_MODULE)/token/fungible/zkatsnarkchaguar

.PHONY: download-fabric
# download the fabric binaries into $(FABRIC_BINARY_BASE)
download-fabric:
	./ci/scripts/download_fabric.sh $(FABRIC_BINARY_BASE) $(FABRIC_VERSION) $(FABRIC_CA_VERSION)

.PHONY: fxconfig
# install fxconfig into $(FAB_BINS_FABRIC_X)
fxconfig:
	@mkdir -p $(FAB_BINS_FABRIC_X)
	@env GOBIN=$(FAB_BINS_FABRIC_X) go install github.com/hyperledger/fabric-x/tools/fxconfig@$(FABRIC_X_TOOLS_VERSION)

.PHONY: configtxgen
# install the fabric-x configtxgen into $(FAB_BINS_FABRIC_X)
configtxgen:
	@mkdir -p $(FAB_BINS_FABRIC_X)
	@env GOBIN=$(FAB_BINS_FABRIC_X) go install github.com/hyperledger/fabric-x/tools/configtxgen@$(FABRIC_X_TOOLS_VERSION)

.PHONY: integration-docker-images
# pull the docker images of the integration tests (fabric and fabric-x committer)
integration-docker-images:
	docker pull ghcr.io/hyperledger/fabric-baseos:$(FABRIC_TWO_DIGIT_VERSION)
	docker image tag ghcr.io/hyperledger/fabric-baseos:$(FABRIC_TWO_DIGIT_VERSION) hyperledger/fabric-baseos:latest
	docker pull ghcr.io/hyperledger/fabric-ccenv:$(FABRIC_TWO_DIGIT_VERSION)
	docker image tag ghcr.io/hyperledger/fabric-ccenv:$(FABRIC_TWO_DIGIT_VERSION) hyperledger/fabric-ccenv:latest
	docker pull ghcr.io/hyperledger/fabric-x-committer-test-node:$(FABRIC_X_COMMITTER_VERSION)
	docker tag ghcr.io/hyperledger/fabric-x-committer-test-node:$(FABRIC_X_COMMITTER_VERSION) hyperledger/fabric-x-committer-test-node:$(FABRIC_X_COMMITTER_VERSION)

.PHONY: integration-tests-chaguar-zkatsnark
# run the zkatsnark integration suite. TEST_FILTER is a ginkgo label filter, e.g. TEST_FILTER="T1".
# Needs ginkgo on PATH, Docker, `make download-fabric fxconfig configtxgen integration-docker-images`.
integration-tests-chaguar-zkatsnark:
	cd $(ZKATSNARK_ITEST_DIR); export FAB_BINS=$(FAB_BINS); ginkgo $(GINKGO_TEST_OPTS) --label-filter="$(TEST_FILTER)" .

# One target per label, so that CI runs them as parallel jobs. T14 is disabled in CI until the
# boolpolicy audit-info deserializer fix (Panurus #2591) is available.
ZKATSNARK_ITEST_LABELS := T1 T2 T2.1 T3 T4 T5 T6 T7 T8 T9 T11 T12 T13 T14 T17 T18

define ZKATSNARK_ITEST_RULE
.PHONY: integration-tests-chaguar-zkatsnark-$(shell echo $(1) | tr 'T' 't')
integration-tests-chaguar-zkatsnark-$(shell echo $(1) | tr 'T' 't'):
	$$(MAKE) integration-tests-chaguar-zkatsnark TEST_FILTER="$(1)"
endef
$(foreach l,$(ZKATSNARK_ITEST_LABELS),$(eval $(call ZKATSNARK_ITEST_RULE,$(l))))
