/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package validator_test

import (
	"flag"

	mathlib "github.com/IBM/mathlib"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/setup"
)

// defaultBenchmarkProofSystem is used when -proof_system is not set.
const defaultBenchmarkProofSystem = setup.ProofSystemPlonk

// defaultBenchmarkCommitmentScheme is used when -commitment_scheme is not set.
const defaultBenchmarkCommitmentScheme = setup.CommitmentPoseidon2

var (
	benchProofSystem            = flag.String("proof_system", "", "ZK proof system to benchmark: plonk, plonkfri, hyperplonk or hyperplonk-johnson (default plonk)")
	benchCommitmentScheme       = flag.String("commitment_scheme", "", "commitment scheme to benchmark: poseidon2, mimc, sha256, sha3, keccak256 or pedersen (default poseidon2)")
	benchUseLookups             = flag.Bool("lookups", false, "enable LogUp lookup tables for in-circuit SHA-256 (supported by plonk, hyperplonk, hyperplonk-johnson)")
	benchNativeLookups          = flag.Bool("native_lookups", false, "enable native LogUp-GKR lookup tables for in-circuit SHA-256 (supported by hyperplonk, hyperplonk-johnson; mutually exclusive with -lookups)")
	benchWHIRLogInvRate         = flag.Int("whir_log_inv_rate", 0, "override WHIR log2(1/ρ) for hyperplonk / hyperplonk-johnson (0 = default 3; supported: 1, 2, 3)")
	benchOctopus                = flag.Bool("octopus", true, "Octopus batched Merkle multi-proofs (versionV9/v11/v12/v13 compact wire format) for hyperplonk")
	benchBatchedStatement       = flag.Bool("batched_statement", true, "single-absorb batched WHIR statement binding (versionV12/v13 wire format) for hyperplonk")
	benchLocalVK                = flag.Bool("local_vk", false, "omit Round-0 tree-0 VK leaves/co-paths on pinned arities (versionV13 local-VK wire format) for hyperplonk")
	benchAdaptiveParallelVerify = flag.Bool("adaptive_parallel_verify", false, "opt-in adaptive par.Claim-gated Sig || ZK overlap during transfer verification")
	benchMaxFinalVars           = flag.Int("max_final_vars", 0, "override WHIR MaxFinalVars early-stopping threshold for hyperplonk (0 = default 3)")
)

// benchmarkProofSystem returns the proof system selected via the
// -proof_system flag, falling back to defaultBenchmarkProofSystem when the
// flag is not set.
func benchmarkProofSystem() (string, error) {
	str := *benchProofSystem
	if len(str) == 0 {
		return defaultBenchmarkProofSystem, nil
	}

	return setup.ParseProofSystem(str)
}

// benchmarkCommitmentScheme returns the in-circuit hash function selected via the
// -commitment_scheme flag, falling back to defaultBenchmarkCommitmentScheme when the
// flag is not set.
func benchmarkCommitmentScheme() (string, error) {
	str := *benchCommitmentScheme
	if len(str) == 0 {
		return defaultBenchmarkCommitmentScheme, nil
	}

	return setup.ParseCommitmentScheme(str)
}

// curveFromCaseID maps a benchmark.Case's mathlib CurveID (selected via the
// shared -curves flag, see token/services/benchmark.Curves) to the
// gnark-crypto ecc.ID the zkatsnark driver understands. Every BLS12-381
// mathlib variant maps to the single gnark-crypto ecc.BLS12_381.
func curveFromCaseID(id mathlib.CurveID) (ecc.ID, error) {
	switch id {
	case mathlib.BN254:
		return ecc.BN254, nil
	case mathlib.BLS12_381, mathlib.BLS12_381_GURVY, mathlib.BLS12_381_BBS, mathlib.BLS12_381_BBS_GURVY:
		return ecc.BLS12_381, nil
	default:
		return 0, errors.Errorf("unsupported curve ID [%d] for zkatsnark benchmarks: want BN254 or a BLS12_381 variant", id)
	}
}
