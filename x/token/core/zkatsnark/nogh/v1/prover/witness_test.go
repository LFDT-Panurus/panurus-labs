/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package prover_test

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/poseidon2"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prover"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/setup"
	snarktoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/token"
)

func TestBuildActionWitness_SatisfiableBothCurves(t *testing.T) {
	for _, curve := range []ecc.ID{ecc.BLS12_381, ecc.BN254} {
		t.Run(curve.String(), func(t *testing.T) {
			p := pp.DefaultPublicParams()
			p.Curve = curve
			cs, err := setup.CompileActionCircuit(p, 1, 0, 2)
			require.NoError(t, err)

			suite, err := poseidon2.ForCurve(curve)
			require.NoError(t, err)
			tr, err := suite.RandomFieldElement()
			require.NoError(t, err)
			tc, err := snarktoken.ComputeTypeCommitment("USD", tr, curve)
			require.NoError(t, err)

			inNote, err := snarktoken.NewRandomNote(100, "USD", curve)
			require.NoError(t, err)
			inCM, err := inNote.Commitment(curve)
			require.NoError(t, err)
			out1, err := snarktoken.NewRandomNote(60, "USD", curve)
			require.NoError(t, err)
			out1CM, err := out1.Commitment(curve)
			require.NoError(t, err)
			out2, err := snarktoken.NewRandomNote(40, "USD", curve)
			require.NoError(t, err)
			out2CM, err := out2.Commitment(curve)
			require.NoError(t, err)

			actionHash := prover.ComputeActionHash(
				snarktoken.ActionTypeTransfer, tc, 0,
				[]prover.ProofResult{{Commitment: inCM}},
				[]prover.ProofResult{{Commitment: out1CM}, {Commitment: out2CM}},
			)
			assign, err := prover.BuildActionWitness(
				curve, p.MaxBits, "USD", tr, tc,
				[]prover.NoteWitness{{Value: 100, RandomnessBytes: inNote.Randomness, CommitmentBytes: inCM}},
				nil,
				[]prover.NoteWitness{
					{Value: 60, RandomnessBytes: out1.Randomness, CommitmentBytes: out1CM},
					{Value: 40, RandomnessBytes: out2.Randomness, CommitmentBytes: out2CM},
				},
				0, actionHash,
			)
			require.NoError(t, err)

			w, err := frontend.NewWitness(assign, curve.ScalarField())
			require.NoError(t, err)
			require.NoError(t, cs.IsSolved(w))
		})
	}
}
