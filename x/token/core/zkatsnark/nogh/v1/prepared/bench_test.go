/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package prepared_test

import (
	"testing"

	mathlib "github.com/IBM/mathlib"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prepared"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/setup"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/testutils"
)

func setupTargetPP(b *testing.B, target testutils.BenchmarkTarget) *pp.PublicParams {
	b.Helper()

	p := pp.DefaultPublicParams()
	p.ProofSystem = target.ProofSystem
	p.Curve = target.Curve
	p.MaxBits = target.MaxBits
	out, err := setup.SetupAll(p)
	require.NoError(b, err)

	return out
}

func BenchmarkNewParams(b *testing.B) {
	targets, err := testutils.BenchmarkTargets(mathlib.BN254, mathlib.BLS12_381_BBS_GURVY)
	require.NoError(b, err)

	for _, target := range targets {
		p := setupTargetPP(b, target)
		b.Run(target.Name(), func(b *testing.B) {
			for b.Loop() {
				base, err := prepared.NewParams(p)
				require.NoError(b, err)
				require.NotNil(b, base)
			}
		})
	}
}

func BenchmarkNewProverFrom(b *testing.B) {
	targets, err := testutils.BenchmarkTargets(mathlib.BN254, mathlib.BLS12_381_BBS_GURVY)
	require.NoError(b, err)

	for _, target := range targets {
		p := setupTargetPP(b, target)
		base, err := prepared.NewParams(p)
		require.NoError(b, err)

		b.Run(target.Name(), func(b *testing.B) {
			for b.Loop() {
				prov, err := prepared.NewProverFrom(base)
				require.NoError(b, err)
				require.NotNil(b, prov)
			}
		})
	}
}

func BenchmarkNewVerifierFrom(b *testing.B) {
	targets, err := testutils.BenchmarkTargets(mathlib.BN254, mathlib.BLS12_381_BBS_GURVY)
	require.NoError(b, err)

	for _, target := range targets {
		p := setupTargetPP(b, target)
		base, err := prepared.NewParams(p)
		require.NoError(b, err)

		b.Run(target.Name(), func(b *testing.B) {
			for b.Loop() {
				ver, err := prepared.NewVerifierFrom(base)
				require.NoError(b, err)
				require.NotNil(b, ver)
			}
		})
	}
}
