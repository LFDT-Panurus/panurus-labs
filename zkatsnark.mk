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

# ---- Benchmarks (x/token/core/zkatsnark) ----
# ZKATSNARK_BENCH_PROOF_SYSTEM: groth16 | plonk | plonkfri | all
# ZKATSNARK_BENCH_CURVES: comma-separated mathlib curve names (e.g. BN254,BLS12_381_BBS_GURVY)
ZKATSNARK_BENCH_PROOF_SYSTEM ?= groth16
ZKATSNARK_BENCH_CURVES       ?= BN254,BLS12_381_BBS_GURVY
ZKATSNARK_BENCH_TIME         ?= 1x
ZKATSNARK_BENCH_ARGS         ?=
ZKATSNARK_PRIMITIVE_PKGS     := ./nogh/v1/crypto/mimc ./nogh/v1/crypto/mimc/bn254 ./nogh/v1/crypto/edwards ./nogh/v1/crypto/internal/plonkfri/nativefri
ZKATSNARK_BENCH_PKGS         := ./nogh/v1/setup ./nogh/v1/prepared ./nogh/v1/prover ./nogh/v1 ./nogh/v1/validator

.PHONY: zkatsnark-bench
# run the zkatsnark primitive, circuit, prover, service, auditor, and validator benchmarks
zkatsnark-bench:
	@cd $(ZKATSNARK_DIR) && go test -run='^$$' -bench='.' -benchmem -benchtime=$(ZKATSNARK_BENCH_TIME) $(ZKATSNARK_PRIMITIVE_PKGS)
	@cd $(ZKATSNARK_DIR) && go test -run='^$$' -bench='.' -benchmem -benchtime=$(ZKATSNARK_BENCH_TIME) $(ZKATSNARK_BENCH_PKGS) -proof_system=$(ZKATSNARK_BENCH_PROOF_SYSTEM) -curves=$(ZKATSNARK_BENCH_CURVES) $(ZKATSNARK_BENCH_ARGS)

.PHONY: zkatsnark-bench-sizes
# print constraint counts and serialized key, proof, action, and TokenRequest sizes
zkatsnark-bench-sizes:
	@cd $(ZKATSNARK_DIR) && go test -run='^$$' -bench='^Benchmark(Setup|Prover|Validator)Sizes$$' -benchtime=1x -v ./nogh/v1/setup ./nogh/v1/prover ./nogh/v1/validator -proof_system=all -curves=$(ZKATSNARK_BENCH_CURVES) $(ZKATSNARK_BENCH_ARGS)

.PHONY: zkatsnark-bench-parallel
# run the parallel throughput benchmarks across worker goroutines
zkatsnark-bench-parallel:
	@cd $(ZKATSNARK_DIR) && go test -run='^TestParallelBenchmark' -v ./nogh/v1 ./nogh/v1/validator -proof_system=$(ZKATSNARK_BENCH_PROOF_SYSTEM) -curves=$(ZKATSNARK_BENCH_CURVES) $(ZKATSNARK_BENCH_ARGS)

# ---- Integration tests (x/integration) ----
# x/integration is its own module. It is in GO_MODULES, so the checks, lint and tidy cover it, but
# unit-tests.mk filters it out: its ginkgo suites need Docker and the Fabric binaries. The targets
# below run them. It mirrors Panurus integration/ (see docs/development/development.md).

# pinned versions, same as Panurus
FABRIC_VERSION ?= 3.1.4
FABRIC_CA_VERSION ?= 1.5.7
FABRIC_TWO_DIGIT_VERSION = $(shell echo $(FABRIC_VERSION) | cut -d '.' -f 1,2)
CHAGUAR_TOOLS_VERSION ?= v1.0.4
CHAGUAR_COMMITTER_VERSION ?= 1.0.8

# The fabric binaries live outside the repository tree (chaincode packaging needs a stable path).
FABRIC_BINARY_BASE ?= $(abspath $(TOP)/../fabric)
FAB_BINS ?= $(FABRIC_BINARY_BASE)/bin
# FSC's Chaguar network looks up fxconfig and configtxgen in the chaguar subdirectory of FAB_BINS.
FAB_BINS_CHAGUAR = $(FAB_BINS)/chaguar

# ginkgo options and label filter of the integration suite (labels T1, T2, ..., or "T1 && websocket")
GINKGO_TEST_OPTS ?=
GINKGO_TEST_OPTS += --keep-going -cover
TEST_FILTER ?=

ZKATSNARK_ITEST_DIR := x/integration/token/fungible/zkatsnarkchaguar

.PHONY: download-fabric
# download the fabric binaries into $(FABRIC_BINARY_BASE)
download-fabric:
	./ci/scripts/download_fabric.sh $(FABRIC_BINARY_BASE) $(FABRIC_VERSION) $(FABRIC_CA_VERSION)

.PHONY: fxconfig
# install fxconfig into $(FAB_BINS_CHAGUAR)
fxconfig:
	@mkdir -p $(FAB_BINS_CHAGUAR)
	@env GOBIN=$(FAB_BINS_CHAGUAR) go install github.com/hyperledger/fabric-x/tools/fxconfig@$(CHAGUAR_TOOLS_VERSION)

.PHONY: configtxgen
# install the Chaguar configtxgen into $(FAB_BINS_CHAGUAR)
configtxgen:
	@mkdir -p $(FAB_BINS_CHAGUAR)
	@env GOBIN=$(FAB_BINS_CHAGUAR) go install github.com/hyperledger/fabric-x/tools/configtxgen@$(CHAGUAR_TOOLS_VERSION)

.PHONY: integration-docker-images
# pull the docker images of the integration tests (fabric and the Chaguar committer)
integration-docker-images:
	docker pull ghcr.io/hyperledger/fabric-baseos:$(FABRIC_TWO_DIGIT_VERSION)
	docker image tag ghcr.io/hyperledger/fabric-baseos:$(FABRIC_TWO_DIGIT_VERSION) hyperledger/fabric-baseos:latest
	docker pull ghcr.io/hyperledger/fabric-ccenv:$(FABRIC_TWO_DIGIT_VERSION)
	docker image tag ghcr.io/hyperledger/fabric-ccenv:$(FABRIC_TWO_DIGIT_VERSION) hyperledger/fabric-ccenv:latest
	docker pull ghcr.io/chaguar/committer-test-node:$(CHAGUAR_COMMITTER_VERSION)

.PHONY: integration-tests-chaguar-zkatsnark
# run the zkatsnark integration suite. TEST_FILTER is a ginkgo label filter, e.g. TEST_FILTER="T1".
# Needs ginkgo on PATH, Docker, `make download-fabric fxconfig configtxgen integration-docker-images`.
integration-tests-chaguar-zkatsnark:
	cd $(ZKATSNARK_ITEST_DIR); export FAB_BINS=$(FAB_BINS); ginkgo $(GINKGO_TEST_OPTS) --label-filter="$(TEST_FILTER)" .

# One target per label, so that CI runs them as parallel jobs. T14 is disabled in CI until the
# boolpolicy audit-info deserializer fix (Panurus #2591) is available.
ZKATSNARK_ITEST_LABELS := T1 T2 T2.1 T3 T4 T5 T6 T7 T8 T9 T11 T12 T13 T14 T17 T18 T19

define ZKATSNARK_ITEST_RULE
.PHONY: integration-tests-chaguar-zkatsnark-$(shell echo $(1) | tr 'T' 't')
integration-tests-chaguar-zkatsnark-$(shell echo $(1) | tr 'T' 't'):
	$$(MAKE) integration-tests-chaguar-zkatsnark TEST_FILTER="$(1)"
endef
$(foreach l,$(ZKATSNARK_ITEST_LABELS),$(eval $(call ZKATSNARK_ITEST_RULE,$(l))))
