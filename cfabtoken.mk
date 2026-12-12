# Targets for the cfabtoken driver in x/token/core/cfabtoken. The module is in GO_MODULES, so
# `make unit-tests` covers it. The integration suite is in x/integration (its own module).
# See x/token/core/cfabtoken/README.md.

CFABTOKEN_ITEST_DIR := x/integration/token/fungible/cfabtoken

.PHONY: integration-tests-chaguar-cfabtoken
# run the cfabtoken integration suite. TEST_FILTER is a ginkgo label filter, e.g. TEST_FILTER="T1".
# Needs ginkgo on PATH, Docker, `make download-fabric fxconfig configtxgen integration-docker-images`
# (defined in zkatsnark.mk).
integration-tests-chaguar-cfabtoken:
	cd $(CFABTOKEN_ITEST_DIR); export FAB_BINS=$(FAB_BINS); ginkgo $(GINKGO_TEST_OPTS) --label-filter="$(TEST_FILTER)" .

# One target per label, so that CI runs them as parallel jobs.
# T2.1, T3, T4, T5, T8, T12, T14 and T15 of zkatsnark have no cfabtoken counterpart (see the suite).
CFABTOKEN_ITEST_LABELS := T1 T2 T6 T7 T9 T10 T11 T13 T17 T18 T19 T20

define CFABTOKEN_ITEST_RULE
.PHONY: integration-tests-chaguar-cfabtoken-$(shell echo $(1) | tr 'T' 't')
integration-tests-chaguar-cfabtoken-$(shell echo $(1) | tr 'T' 't'):
	$$(MAKE) integration-tests-chaguar-cfabtoken TEST_FILTER="$(1)"
endef
$(foreach l,$(CFABTOKEN_ITEST_LABELS),$(eval $(call CFABTOKEN_ITEST_RULE,$(l))))
