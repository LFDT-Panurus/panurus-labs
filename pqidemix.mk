# Support targets for the pqidemix (post-quantum anonymous credential) pure-Go
# module in x/token/services/identity/pqidemix (including its offline CA package
# x/token/services/identity/pqidemix/ca and pqidemixgen CLI).
#
# The entire module is 100% pure Go + Go-Asm (CGO_ENABLED=0) and lives in
# GO_MODULES, so `make unit-tests`, `make unit-tests-race`, `make checks`, and
# `make lint` cover it directly.

PQIDEMIX_MODULE ?= x/token/services/identity/pqidemix

.PHONY: pqidemix-test
# run pure-Go (CGO_ENABLED=0) and race-detector unit tests of pqidemix
pqidemix-test:
	cd $(PQIDEMIX_MODULE) && CGO_ENABLED=0 go test -count=1 ./...
	cd $(PQIDEMIX_MODULE) && go test -race -count=1 ./...

.PHONY: pqidemix-bench
# print sizes and timings of the pure-Go pqidemix identities
pqidemix-bench:
	cd $(PQIDEMIX_MODULE) && CGO_ENABLED=0 go test -run XXX -bench . -benchtime 3x -v ./
