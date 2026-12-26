/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	"testing"

	fr "github.com/consensys/gnark-crypto/field/goldilocks"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/e4"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/transcript"
)

func randBaseTable(t *testing.T, n int) []fr.Element {
	t.Helper()
	out := make([]fr.Element, n)
	for i := range out {
		var x e4.E4
		_, err := x.SetRandom()
		require.NoError(t, err)
		out[i] = x.B0.A0
	}

	return out
}

func TestGoldilocksWHIRBatchOpenVerifyAndSoundness(t *testing.T) {
	tests := []struct {
		name     string
		numVars  int
		logRate  int
		regime   Regime
		maxFinal int
	}{
		{"UniqueDecoding_m10_r2_final6", 10, 2, UniqueDecoding, 6},
		{"Johnson_m10_r2_final6", 10, 2, Johnson, 6},
		{"Johnson_m11_r1_final3", 11, 1, Johnson, 0},
		{"UniqueDecoding_m8_r3_singleRound", 8, 3, UniqueDecoding, 6},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			params, err := NewParamsWithOptions(tc.numVars, tc.logRate, 4, 128, tc.regime, tc.maxFinal, 0)
			require.NoError(t, err)

			n := 1 << tc.numVars
			// Tree 0: 3 unsalted preprocessed base-field polynomials (Q, C, S).
			q, c, s := randBaseTable(t, n), randBaseTable(t, n), randBaseTable(t, n)
			cPre, err := CommitBase(params, q, c, s)
			require.NoError(t, err)

			// Tree 1: 1 salted base-field witness polynomial (W).
			w := randBaseTable(t, n)
			cW, err := CommitBaseSalted(params, w)
			require.NoError(t, err)
			defer cW.Release()

			// Salted E4 ZK mask M.
			mask, err := SampleAndCommitMask(params)
			require.NoError(t, err)
			defer mask.Release()

			// Build 2 random point forms + 1 sparse AtIndex pad form.
			pt1 := make([]e4.E4, tc.numVars)
			pt2 := make([]e4.E4, tc.numVars)
			for i := range tc.numVars {
				_, err = pt1[i].SetRandom()
				require.NoError(t, err)
				_, err = pt2[i].SetRandom()
				require.NoError(t, err)
			}
			var padC0, padC1 e4.E4
			_, err = padC0.SetRandom()
			require.NoError(t, err)
			_, err = padC1.SetRandom()
			require.NoError(t, err)
			forms := []Form{
				At(pt1),
				At(pt2),
				{
					{Coef: padC0, Index: 3, AtIndex: true},
					{Coef: padC1, Index: n - 1, AtIndex: true},
				},
			}

			committed := []*CommittedBase{cPre, cW}
			values, maskValues := EvaluationsWithMask(committed, mask, forms)

			pTr := transcript.New("test-whir")
			proof, err := OpenBatchWithMask(pTr, params, committed, forms, values, maskValues, mask)
			require.NoError(t, err)

			roots := []Digest{cPre.Root, cW.Root}
			nbPolys := []int{3, 1}
			salted := []bool{false, true}
			rc := NewRootCache(cPre.Root, params.Rounds[0].Leaves())

			// Cold RootCache verify.
			vTr1 := transcript.New("test-whir")
			require.NoError(t, VerifyBatchWithCache(vTr1, params, roots, nbPolys, salted, forms, values, proof, rc))

			// Warm RootCache verify.
			vTr2 := transcript.New("test-whir")
			require.NoError(t, VerifyBatchWithCache(vTr2, params, roots, nbPolys, salted, forms, values, proof, rc))

			// Negative 1: Tampered evaluation value must be rejected.
			badVals := make([][]e4.E4, len(values))
			for i := range values {
				badVals[i] = append([]e4.E4(nil), values[i]...)
			}
			one := e4.One()
			badVals[3][0].Add(&badVals[3][0], &one)
			vTrBad1 := transcript.New("test-whir")
			require.Error(t, VerifyBatchWithCache(vTrBad1, params, roots, nbPolys, salted, forms, badVals, proof, rc))

			// Negative 2: Tampered Octopus co-path digest must be rejected even with warm RootCache!
			var bo *BaseOpening
			if len(proof.Rounds) > 0 {
				bo = proof.Rounds[0].BaseOpen
			} else {
				bo = proof.FinalBase
			}
			if bo != nil && len(bo.BaseOctopus[0]) > 0 {
				orig := bo.BaseOctopus[0][len(bo.BaseOctopus[0])-1]
				bo.BaseOctopus[0][len(bo.BaseOctopus[0])-1][0] ^= 0xff
				vTrBad2 := transcript.New("test-whir")
				require.Error(t, VerifyBatchWithCache(vTrBad2, params, roots, nbPolys, salted, forms, values, proof, rc))
				bo.BaseOctopus[0][len(bo.BaseOctopus[0])-1] = orig
			}
		})
	}
}
