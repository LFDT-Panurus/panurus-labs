/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package validator_test

import (
	mathlib "github.com/IBM/mathlib"
	"github.com/consensys/gnark-crypto/ecc"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/testutils"
)

func benchmarkProofSystem() (string, error) {
	return testutils.BenchmarkProofSystem()
}

func benchmarkMaxBits() (int, error) {
	return testutils.BenchmarkMaxBits()
}

func curveFromCaseID(id mathlib.CurveID) (ecc.ID, error) {
	return testutils.CurveFromCaseID(id)
}
