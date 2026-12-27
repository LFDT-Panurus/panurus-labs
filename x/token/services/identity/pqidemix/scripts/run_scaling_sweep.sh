#!/usr/bin/env bash
# Copyright IBM Corp. All Rights Reserved.
#
# SPDX-License-Identifier: Apache-2.0
#
# Sequential unprofiled worker-scaling sweep for pqidemix and classical idemix
# using the Panurus token/services/benchmark parallel harness.
#
# Usage:
#   ./x/token/services/identity/pqidemix/scripts/run_scaling_sweep.sh
#
# Environment variables:
#   OUT_DIR        Directory where raw logs are saved (default: /tmp/pqidemix-results)
#   WORKERS        Space-separated worker counts (default: "1 2 4 8 16 24 32")
#   DURATION       Optional -duration flag passed to the harness (e.g. "10s", "30s")
#   RUN_PQIDEMIX   Set to 0 to skip pqidemix sweep (default: 1)
#   RUN_IDEMIX     Set to 0 to skip classical idemix sweep (default: 1)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PQ_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

OUT_DIR="${OUT_DIR:-/tmp/pqidemix-results}"
WORKERS="${WORKERS:-1 2 4 8 16 24 32}"
DURATION="${DURATION:-}"
RUN_PQIDEMIX="${RUN_PQIDEMIX:-1}"
RUN_IDEMIX="${RUN_IDEMIX:-1}"

mkdir -p "${OUT_DIR}"

EXTRA_ARGS=()
if [[ -n "${DURATION}" ]]; then
  EXTRA_ARGS+=("-duration=${DURATION}")
fi

if [[ "${RUN_PQIDEMIX}" == "1" ]]; then
  echo "Building pqidemix test binary..."
  (cd "${PQ_DIR}" && CGO_ENABLED=0 go test -c -o "${OUT_DIR}/pqidemix.test" .)
  PQ_LOG="${OUT_DIR}/pqidemix_sweep.log"
  rm -f "${PQ_LOG}"
  for w in ${WORKERS}; do
    echo "Running pqidemix sweep: workers=${w}"
    echo "=== WORKERS=${w} ===" >> "${PQ_LOG}"
    (cd "${PQ_DIR}" && "${OUT_DIR}/pqidemix.test" \
      -test.v \
      -test.run='^TestParallelBenchmarkPQIdemix(KMIdentity|Sign|VerifyCold|VerifyCached|DeserializeSigner$|MatchIdentityCold|MatchIdentityCached)$' \
      -workers="${w}" \
      "${EXTRA_ARGS[@]}") >> "${PQ_LOG}" 2>&1
  done
  rm -f "${OUT_DIR}/pqidemix.test"
  echo "Saved ${PQ_LOG}"
fi

if [[ "${RUN_IDEMIX}" == "1" ]]; then
  PANURUS_DIR="$(cd "${PQ_DIR}" && go list -m -f '{{.Dir}}' github.com/LFDT-Panurus/panurus)"
  IDEMIX_DIR="${PANURUS_DIR}/token/services/identity/idemix"
  echo "Building classical idemix test binary from ${IDEMIX_DIR}..."
  (cd "${IDEMIX_DIR}" && CGO_ENABLED=0 go test -c -o "${OUT_DIR}/idemix.test" .)
  IDEMIX_LOG="${OUT_DIR}/idemix_sweep.log"
  rm -f "${IDEMIX_LOG}"
  for w in ${WORKERS}; do
    echo "Running classical idemix sweep: workers=${w}"
    echo "=== WORKERS=${w} ===" >> "${IDEMIX_LOG}"
    (cd "${IDEMIX_DIR}" && "${OUT_DIR}/idemix.test" \
      -test.v \
      -test.run='^TestParallelBenchmarkIdemix(KMIdentity|Sign|Verify|DeserializeSigner)$' \
      -workers="${w}" \
      "${EXTRA_ARGS[@]}") >> "${IDEMIX_LOG}" 2>&1
  done
  rm -f "${OUT_DIR}/idemix.test"
  echo "Saved ${IDEMIX_LOG}"
fi

echo "Worker-scaling sweep complete."
