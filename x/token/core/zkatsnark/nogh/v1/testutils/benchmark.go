/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package testutils

import (
	"flag"
	"fmt"
	"strings"

	mathlib "github.com/IBM/mathlib"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/params"
	benchmark2 "github.com/LFDT-Panurus/panurus/token/services/benchmark"
)

// DefaultBenchmarkProofSystem is used when -proof_system is not set.
const DefaultBenchmarkProofSystem = "groth16"

var (
	benchProofSystem = flag.String("proof_system", "", "ZK proof system to benchmark: groth16, plonk, plonkfri, or all (default groth16)")
	benchMaxBits     = flag.Int("max_bits", 0, "MaxBits value bit-width override for zkatsnark benchmarks (1..64, default 64)")
)

// BenchmarkTarget identifies one (proofSystem, curve, maxBits) combination for benchmarks.
type BenchmarkTarget struct {
	ProofSystem string
	Curve       ecc.ID
	MaxBits     int
}

// Name returns a stable sub-benchmark label such as "groth16/BN254/bits64".
func (t BenchmarkTarget) Name() string {
	return fmt.Sprintf("%s/%s/bits%d", t.ProofSystem, t.Curve, t.MaxBits)
}

// BenchmarkProofSystem returns the single proof system selected via -proof_system,
// falling back to DefaultBenchmarkProofSystem when unset.
func BenchmarkProofSystem() (string, error) {
	str := strings.TrimSpace(strings.ToLower(*benchProofSystem))
	if len(str) == 0 {
		return DefaultBenchmarkProofSystem, nil
	}

	switch str {
	case "groth16", "plonk", "plonkfri":
		return str, nil
	default:
		return "", errors.Errorf("invalid proof_system [%s]: want groth16, plonk or plonkfri", *benchProofSystem)
	}
}

// BenchmarkProofSystems returns the proof systems selected via -proof_system.
// When -proof_system=all, it returns groth16, plonk, and plonkfri.
// When unset, it returns DefaultBenchmarkProofSystem.
func BenchmarkProofSystems() ([]string, error) {
	str := strings.TrimSpace(strings.ToLower(*benchProofSystem))
	if str == "all" {
		return []string{"groth16", "plonk", "plonkfri"}, nil
	}

	ps, err := BenchmarkProofSystem()
	if err != nil {
		return nil, err
	}

	return []string{ps}, nil
}

// BenchmarkMaxBits returns the MaxBits override selected via -max_bits,
// falling back to params.DefaultMaxBits when unset.
func BenchmarkMaxBits() (int, error) {
	v := *benchMaxBits
	if v == 0 {
		return params.DefaultMaxBits, nil
	}
	if v < 0 || v > params.MaxAllowedBits {
		return 0, errors.Errorf("invalid max_bits [%d]: want 1..%d", v, params.MaxAllowedBits)
	}

	return v, nil
}

// CurveFromCaseID maps a benchmark.Case's mathlib CurveID (selected via the
// shared -curves flag, see token/services/benchmark.Curves) to the
// gnark-crypto ecc.ID the zkatsnark driver understands. Every BLS12-381
// mathlib variant maps to the single gnark-crypto ecc.BLS12_381.
func CurveFromCaseID(id mathlib.CurveID) (ecc.ID, error) {
	switch id {
	case mathlib.BN254:
		return ecc.BN254, nil
	case mathlib.BLS12_381, mathlib.BLS12_381_GURVY, mathlib.BLS12_381_BBS, mathlib.BLS12_381_BBS_GURVY:
		return ecc.BLS12_381, nil
	default:
		return 0, errors.Errorf("unsupported curve ID [%d] for zkatsnark benchmarks: want BN254 or a BLS12_381 variant", id)
	}
}

// CurvesFromBenchmarkFlags returns the deduplicated gnark-crypto curves selected
// by the shared -curves flag, defaulting to BN254 (or the provided defaults).
func CurvesFromBenchmarkFlags(defaults ...mathlib.CurveID) ([]ecc.ID, error) {
	if len(defaults) == 0 {
		defaults = []mathlib.CurveID{mathlib.BN254}
	}
	curveIDs := benchmark2.Curves(defaults...)
	seen := make(map[ecc.ID]struct{}, len(curveIDs))
	curves := make([]ecc.ID, 0, len(curveIDs))
	for _, id := range curveIDs {
		curve, err := CurveFromCaseID(id)
		if err != nil {
			return nil, err
		}
		if _, ok := seen[curve]; ok {
			continue
		}
		seen[curve] = struct{}{}
		curves = append(curves, curve)
	}

	return curves, nil
}

// IsSupportedTarget reports whether proofSystem supports curve.
func IsSupportedTarget(proofSystem string, curve ecc.ID) bool {
	if proofSystem == "plonkfri" {
		return curve == ecc.BN254
	}

	return (proofSystem == "groth16" || proofSystem == "plonk") && (curve == ecc.BN254 || curve == ecc.BLS12_381)
}

// BenchmarkTargets expands the selected -proof_system, -curves (defaulting to
// defaultCurves if unset), and -max_bits flags into valid BenchmarkTarget items.
func BenchmarkTargets(defaultCurves ...mathlib.CurveID) ([]BenchmarkTarget, error) {
	proofSystems, err := BenchmarkProofSystems()
	if err != nil {
		return nil, err
	}
	curves, err := CurvesFromBenchmarkFlags(defaultCurves...)
	if err != nil {
		return nil, err
	}
	maxBits, err := BenchmarkMaxBits()
	if err != nil {
		return nil, err
	}

	var targets []BenchmarkTarget
	for _, ps := range proofSystems {
		for _, curve := range curves {
			if !IsSupportedTarget(ps, curve) {
				continue
			}
			targets = append(targets, BenchmarkTarget{
				ProofSystem: ps,
				Curve:       curve,
				MaxBits:     maxBits,
			})
		}
	}
	if len(targets) == 0 {
		return nil, errors.Errorf("no supported (proof_system=%v, curves=%v) benchmark combinations", proofSystems, curves)
	}

	return targets, nil
}
